//! riskrated trace runtime for Rust (tracer id `rust-cargo-v1`).
//!
//! Standard library only. The tracer copies this crate into the sandbox copy of the project and
//! adds it as a path dependency of every package that has an instrumented file. The instrumented
//! source calls four functions, always as `::rr_trace_rt::<name>(...)`:
//!
//! * `begin(k)` starts one evaluation of decision `k` and returns a guard;
//! * `cond(k, pos, v)` / `cond_t(k, pos, v)` record that condition `pos` evaluated to `v` and
//!   return `v` unchanged (`cond_t` marks the observation tainted: the condition looks like it
//!   has side effects);
//! * `end(guard, outcome)` closes the evaluation and returns `outcome` unchanged.
//!
//! Every observation is filed under the test that was running: libtest runs each test on a thread
//! named after the test, so the runtime uses `<test binary>::<thread name>`. A thread without a
//! name (one a test spawned) or named `main` files under `<outside-test>`, which is never evidence.
//!
//! The runtime does nothing unless `RR_TRACE_MODE=trace` and the other `RR_TRACE_*` variables are
//! set, so an instrumented copy that is built and run by hand behaves as the original does.
//! It writes one file per process in the `rr-trace-jsonl-v1` format: the header when the process
//! first records anything, the aggregated observations and the `end` line when the process exits
//! normally (`atexit`). A process that is killed leaves a file without `end`, which the reader
//! reports as truncated.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs::OpenOptions;
use std::io::Write;
use std::panic::Location;
use std::sync::{Mutex, OnceLock};

const SCHEMA: &str = "rr-trace-jsonl-v1";
const TRACER_ID: &str = "rust-cargo-v1";
const OUTSIDE: &str = "<outside-test>";

struct Frame {
    k: u32,
    label: String,
    conds: Vec<(u32, bool)>,
    tainted: bool,
}

thread_local! {
    static FRAMES: RefCell<Vec<Frame>> = const { RefCell::new(Vec::new()) };
}

struct Site {
    k: u32,
    file: String,
    start: u32,
    end: u32,
}

struct Cfg {
    stem: String,
    sites: Vec<Site>,
    out: Mutex<Out>,
}

struct Out {
    file: std::fs::File,
    written: Vec<u8>,
    lines: u64,
    counts: BTreeMap<(String, u32, String), u64>,
    anomalies: BTreeMap<&'static str, u64>,
    ended: bool,
    broken: bool,
}

static CFG: OnceLock<Option<Cfg>> = OnceLock::new();

extern "C" {
    fn atexit(callback: extern "C" fn()) -> i32;
}

extern "C" fn at_exit() {
    let _ = std::panic::catch_unwind(finish_file);
}

fn cfg() -> Option<&'static Cfg> {
    CFG.get_or_init(init).as_ref()
}

fn env(name: &str) -> Option<String> {
    std::env::var(name).ok()
}

fn lock(out: &Mutex<Out>) -> std::sync::MutexGuard<'_, Out> {
    out.lock().unwrap_or_else(|e| e.into_inner())
}

/// The executable's name without the `-<16 hex digits>` suffix cargo adds to test binaries.
fn exe_stem() -> String {
    let stem = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_stem().map(|s| s.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "unknown".to_string());
    if let Some(at) = stem.len().checked_sub(17) {
        let (head, tail) = stem.split_at(at);
        if tail.starts_with('-') && tail[1..].bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')) {
            return head.to_string();
        }
    }
    stem
}

/// SHA-256 over what the tracer pins: file name, NUL, bytes, NUL for each runtime file, in order.
fn runtime_version() -> String {
    let mut data: Vec<u8> = Vec::new();
    data.extend_from_slice(b"Cargo.toml\0");
    data.extend_from_slice(include_bytes!("Cargo.toml"));
    data.push(0);
    data.extend_from_slice(b"rr_trace_rt.rs\0");
    data.extend_from_slice(include_bytes!("rr_trace_rt.rs"));
    data.push(0);
    sha256_hex(&data)
}

fn init() -> Option<Cfg> {
    if env("RR_TRACE_MODE").as_deref() != Some("trace") {
        return None;
    }
    let dir = env("RR_TRACE_DIR")?;
    let run_id = env("RR_TRACE_RUN_ID")?;
    let role = env("RR_TRACE_ROLE")?;
    let plan_hash = env("RR_TRACE_PLAN_HASH")?;
    let stem = exe_stem();
    let worker: String = stem
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '_' { c } else { '_' })
        .collect();
    let pid = std::process::id();
    let path = std::path::Path::new(&dir).join(format!("process-{role}-{worker}-{pid}.jsonl"));
    let mut file = OpenOptions::new().write(true).create_new(true).open(path).ok()?;
    let header = format!(
        "{{\"t\":\"header\",\"schema\":{},\"run_id\":{},\"role\":{},\"tracer_id\":{},\
         \"runtime_version\":{},\"plan_hash\":{},\"worker\":{},\"pid\":{}}}\n",
        json(SCHEMA),
        json(&run_id),
        json(&role),
        json(TRACER_ID),
        json(&runtime_version()),
        json(&plan_hash),
        json(&worker),
        pid
    );
    file.write_all(header.as_bytes()).ok()?;
    file.flush().ok()?;
    let mut sites = Vec::new();
    if let Some(path) = env("RR_TRACE_SITES") {
        let text = std::fs::read_to_string(path).ok()?;
        for line in text.lines() {
            let mut parts = line.split('\t');
            let k = parts.next()?.parse().ok()?;
            let file = parts.next()?.to_string();
            let start = parts.next()?.parse().ok()?;
            let end = parts.next()?.parse().ok()?;
            sites.push(Site { k, file, start, end });
        }
    }
    let out = Out {
        file,
        written: header.into_bytes(),
        lines: 1,
        counts: BTreeMap::new(),
        anomalies: BTreeMap::new(),
        ended: false,
        broken: false,
    };
    // SAFETY: `atexit` is the C library function; the callback is a plain `extern "C" fn()`.
    unsafe {
        atexit(at_exit);
    }
    Some(Cfg { stem, sites, out: Mutex::new(out) })
}

fn json(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn finish_file() {
    let Some(cfg) = cfg() else { return };
    let mut out = lock(&cfg.out);
    if out.ended {
        return;
    }
    out.ended = true;
    let mut text = String::new();
    let mut lines = 0u64;
    for ((label, k, token), count) in &out.counts {
        text.push_str(&format!(
            "{{\"t\":\"obs\",\"test\":{},\"k\":{},\"token\":{},\"count\":{}}}\n",
            json(label),
            k,
            json(token),
            count
        ));
        lines += 1;
    }
    for (name, count) in &out.anomalies {
        text.push_str(&format!(
            "{{\"t\":\"anomaly\",\"name\":{},\"count\":{}}}\n",
            json(name),
            count
        ));
        lines += 1;
    }
    let mut all = std::mem::take(&mut out.written);
    all.extend_from_slice(text.as_bytes());
    let total = out.lines + lines;
    let end = format!(
        "{{\"t\":\"end\",\"exit_status\":-1,\"lines\":{},\"digest\":{}}}\n",
        total,
        json(&sha256_hex(&all))
    );
    if out.broken {
        return;
    }
    let ok = out.file.write_all(text.as_bytes()).is_ok()
        && out.file.write_all(end.as_bytes()).is_ok()
        && out.file.flush().is_ok();
    if !ok {
        out.broken = true;
    }
}

fn note(cfg: &Cfg, name: &'static str) {
    let mut out = lock(&cfg.out);
    *out.anomalies.entry(name).or_insert(0) += 1;
}

fn current_label(cfg: &Cfg) -> String {
    match std::thread::current().name() {
        Some(name) if name != "main" => format!("{}::{}", cfg.stem, name),
        _ => OUTSIDE.to_string(),
    }
}

fn site_ok(cfg: &Cfg, k: u32, at: &Location<'_>) -> bool {
    if cfg.sites.is_empty() {
        return true;
    }
    let file = at.file().replace('\\', "/");
    let line = at.line();
    cfg.sites.iter().any(|s| {
        s.k == k
            && line >= s.start
            && line <= s.end
            && (s.file == file
                || s.file.ends_with(&format!("/{file}"))
                || file.ends_with(&format!("/{}", s.file)))
    })
}

/// One evaluation of one decision in progress. Dropping it without `end` (a panic, `?`, `return`,
/// `break` or `continue` inside the decision) discards the evaluation and counts it.
#[must_use]
pub struct Guard {
    k: u32,
    live: bool,
}

impl Drop for Guard {
    fn drop(&mut self) {
        if !self.live {
            return;
        }
        let k = self.k;
        let _ = FRAMES.try_with(|frames| {
            let mut frames = frames.borrow_mut();
            if frames.last().map(|f| f.k) == Some(k) {
                frames.pop();
            }
        });
        if let Some(cfg) = cfg() {
            note(cfg, "interrupted-evaluation");
        }
    }
}

#[track_caller]
pub fn begin(k: u32) -> Guard {
    let Some(cfg) = cfg() else { return Guard { k, live: false } };
    if !site_ok(cfg, k, Location::caller()) {
        note(cfg, "probe-from-unexpected-site");
        return Guard { k, live: false };
    }
    let label = current_label(cfg);
    let pushed = FRAMES
        .try_with(|frames| {
            frames.borrow_mut().push(Frame { k, label, conds: Vec::new(), tainted: false })
        })
        .is_ok();
    Guard { k, live: pushed }
}

fn record(k: u32, pos: u32, value: bool, tainted: bool, at: &Location<'_>) {
    let Some(cfg) = cfg() else { return };
    if !site_ok(cfg, k, at) {
        note(cfg, "probe-from-unexpected-site");
        return;
    }
    let stored = FRAMES.try_with(|frames| {
        let mut frames = frames.borrow_mut();
        match frames.last_mut() {
            Some(frame) if frame.k == k => {
                frame.conds.push((pos, value));
                frame.tainted |= tainted;
                true
            }
            _ => false,
        }
    });
    if stored != Ok(true) {
        note(cfg, "probe-without-start");
    }
}

/// Records that condition `pos` of decision `k` evaluated to `value`; returns `value`.
#[track_caller]
pub fn cond(k: u32, pos: u32, value: bool) -> bool {
    record(k, pos, value, false, Location::caller());
    value
}

/// Like `cond`, for a condition that looks like it has side effects: the observation is tainted.
#[track_caller]
pub fn cond_t(k: u32, pos: u32, value: bool) -> bool {
    record(k, pos, value, true, Location::caller());
    value
}

/// Closes the evaluation `guard` started and returns `outcome` unchanged.
pub fn end(mut guard: Guard, outcome: bool) -> bool {
    if !guard.live {
        return outcome;
    }
    guard.live = false;
    let k = guard.k;
    let Some(cfg) = cfg() else { return outcome };
    let frame = FRAMES
        .try_with(|frames| {
            let mut frames = frames.borrow_mut();
            if frames.last().map(|f| f.k) == Some(k) {
                frames.pop()
            } else {
                None
            }
        })
        .ok()
        .flatten();
    let Some(frame) = frame else {
        note(cfg, "outcome-without-start");
        return outcome;
    };
    if frame.conds.is_empty() {
        note(cfg, "interrupted-evaluation");
        return outcome;
    }
    let mut token = String::new();
    for (i, (pos, value)) in frame.conds.iter().enumerate() {
        if i > 0 {
            token.push(',');
        }
        token.push_str(&pos.to_string());
        token.push(if *value { 'T' } else { 'F' });
    }
    token.push('>');
    token.push(if outcome { 'T' } else { 'F' });
    if frame.tainted {
        token.push_str("!side-effect");
    }
    let mut out = lock(&cfg.out);
    *out.counts.entry((frame.label, k, token)).or_insert(0) += 1;
    outcome
}

// ---- SHA-256 (FIPS 180-4), because the standard library has none -----------------------------

const K256: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

fn sha256_hex(data: &[u8]) -> String {
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut message = data.to_vec();
    message.push(0x80);
    while message.len() % 64 != 56 {
        message.push(0);
    }
    message.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for block in message.chunks(64) {
        let mut w = [0u32; 64];
        for (i, chunk) in block.chunks(4).enumerate() {
            w[i] = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16].wrapping_add(s0).wrapping_add(w[i - 7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ (!e & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K256[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (slot, add) in h.iter_mut().zip([a, b, c, d, e, f, g, hh]) {
            *slot = slot.wrapping_add(add);
        }
    }
    h.iter().map(|word| format!("{word:08x}")).collect()
}
