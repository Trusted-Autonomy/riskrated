// expect: fetch::1 ## if ## A and B ## a ;; b ## ok
// expect: fetch::2 ## argument ## A or B ## a ;; b ## ok
// expect: raw::1 ## other ## not A and B ## p.is_null() ;; ok ## ok
pub async fn fetch(a: bool, b: bool) -> bool {
    if a && b {
        return true;
    }
    helper(a || b).await
}

async fn helper(x: bool) -> bool {
    x
}

pub fn raw(p: *const u8, ok: bool) -> bool {
    unsafe { !p.is_null() && ok }
}
