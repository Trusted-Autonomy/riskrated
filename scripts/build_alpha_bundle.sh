#!/usr/bin/env bash
# Build an offline alpha bundle to hand to a tester: the riskrated wheel plus every dependency wheel
# for THIS machine's OS, CPU and Python (tree-sitter wheels are compiled, so the bundle is not
# portable across platforms). Needs `uv` and network access to PyPI for the dependency wheels.
#
#   scripts/build_alpha_bundle.sh [OUT_DIR]      default OUT_DIR=dist-alpha
#   RR_TARGET=linux-x86_64 RR_PYTHON=3.12 scripts/build_alpha_bundle.sh   cross-build for Ubuntu 24.04
#
# RR_TARGET is linux-x86_64 or linux-aarch64 (default: this machine). RR_PYTHON is the tester's
# Python minor version (default: this machine's python3). Ubuntu 24.04 ships Python 3.12.
#
# Output: OUT_DIR/riskrated-alpha-<version>-<os>-<arch>-py<major.minor>.tar.gz and its .sha256.
# The tester needs only the same OS, CPU and Python minor version, and no network:
#   tar xzf <bundle>.tar.gz && cd <bundle> && ./install.sh
set -euo pipefail
cd "$(dirname "$0")/.."

out="${1:-dist-alpha}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

pyver="${RR_PYTHON:-$(python3 -c 'import sys; print("%d.%d" % sys.version_info[:2])')}"
target="${RR_TARGET:-}"
platform_args=()
case "$target" in
  "")
    os="$(uname -s | tr '[:upper:]' '[:lower:]')"; arch="$(uname -m)" ;;
  linux-x86_64)
    os=linux; arch=x86_64
    platform_args=(--python-version "$pyver" --implementation cp --abi "cp${pyver/./}" --abi abi3 --abi none
      --platform manylinux2014_x86_64 --platform manylinux_2_17_x86_64 --platform manylinux_2_28_x86_64
      --platform linux_x86_64) ;;
  linux-aarch64)
    os=linux; arch=aarch64
    platform_args=(--python-version "$pyver" --implementation cp --abi "cp${pyver/./}" --abi abi3 --abi none
      --platform manylinux2014_aarch64 --platform manylinux_2_17_aarch64 --platform manylinux_2_28_aarch64
      --platform linux_aarch64) ;;
  *) echo "unknown RR_TARGET '$target' (linux-x86_64 or linux-aarch64)" >&2; exit 2 ;;
esac

uv build --wheel --out-dir "$work/wheel" >/dev/null
wheel="$(ls "$work/wheel"/riskrated-*.whl)"
version="$(basename "$wheel" | cut -d- -f2)"
name="riskrated-alpha-$version-$os-$arch-py$pyver"
bundle="$work/$name"
mkdir -p "$bundle/wheelhouse"
cp "$wheel" "$bundle/wheelhouse/"
# The explainer PDF must match its markdown; rebuild with scripts/build_explainer_pdf.py if this fails.
python3 scripts/build_explainer_pdf.py --check
cp LICENSE NOTICE README.md "$bundle/"
# Docs and the worked example, so the tester needs no repository. Plans and validation records stay out.
mkdir -p "$bundle/docs"
tar -C docs --exclude=plans --exclude=validation --exclude='*.pdf' --exclude='*.pdf.sha256' -cf - . \
  | tar -C "$bundle/docs" -xf -
cp docs/what-is-riskrated.pdf "$bundle/docs/"
tar -C examples -cf - . | { mkdir -p "$bundle/examples"; tar -C "$bundle/examples" -xf -; }

# Download dependency wheels with this interpreter's pip so the tags match the tester's machine.
uv venv -q --seed --python "$pyver" "$work/venv"
"$work/venv/bin/python" -m pip download -q --only-binary=:all: -d "$bundle/wheelhouse" \
  "${platform_args[@]}" "$bundle/wheelhouse/$(basename "$wheel")[rust,typescript,c,cpp,go,java,kotlin]"

cat > "$bundle/install.sh" <<'EOF'
#!/usr/bin/env bash
# Installs riskrated and all language extras with no network. Usage: ./install.sh [DIR]
#
# Route 1 (preferred): a virtual environment at DIR (default ~/riskrated-alpha-venv).
# Route 2 (when `python3 -m venv` is unavailable, e.g. Ubuntu without python3-venv): unpack the
# wheels into DIR/lib and write DIR/bin/rr. Needs only python3. No sudo, no pip.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
target="${1:-$HOME/riskrated-alpha-venv}"
wheel="$(ls "$here"/wheelhouse/riskrated-*.whl)"
if python3 -m venv "$target" 2>/dev/null && "$target/bin/python" -m pip --version >/dev/null 2>&1; then
  "$target/bin/python" -m pip install --no-index --find-links "$here/wheelhouse" \
    "$wheel[rust,typescript,c,cpp,go,java,kotlin]"
  echo "Installed. Use: $target/bin/rr --version"
else
  echo "No usable python3 venv or pip; unpacking the wheels into $target instead."
  rm -rf "$target"
  mkdir -p "$target/lib" "$target/bin"
  for w in "$here"/wheelhouse/*.whl; do python3 -m zipfile -e "$w" "$target/lib"; done
  cat > "$target/bin/rr" <<LAUNCH
#!/usr/bin/env bash
export PYTHONPATH="$target/lib\${PYTHONPATH:+:\$PYTHONPATH}"
exec python3 -c 'import sys; from riskrated.cli import main; sys.argv[0] = "rr"; raise SystemExit(main())' "\$@"
LAUNCH
  chmod +x "$target/bin/rr"
  echo "Installed. Use: $target/bin/rr --version"
fi
EOF
chmod +x "$bundle/install.sh"

cat > "$bundle/README.txt" <<EOF
riskrated alpha $version for $os $arch, Python $pyver.

Pre-release. Reviewed by AI only. It reports evidence against checks you state and makes no
compliance or certification claim. Not for production gates.

License: Apache-2.0 (files LICENSE and NOTICE).

Install (no network):   ./install.sh [VENV_DIR]     (default: ~/riskrated-alpha-venv)
Check:                  VENV_DIR/bin/rr --version
Start:                  docs/start-here.md  (examples/seatwise is a small worked project)

Needs on your machine, only for the part you use:
  Python tracing:       pytest
  Rust tracing:         cargo (the run is offline: cargo test --offline)
  TypeScript tracing:   Node 23.6 or newer
  C and C++ tracing:    a C compiler and your own build and test command
  rr draft:             the claude CLI logged in, or ANTHROPIC_API_KEY. Not needed for anything else.
EOF

mkdir -p "$out"
# --no-xattrs: bsdtar on macOS otherwise writes extended headers that GNU tar warns about on Linux.
noxattr=(); tar --no-xattrs --version >/dev/null 2>&1 && noxattr=(--no-xattrs)
COPYFILE_DISABLE=1 tar ${noxattr[@]+"${noxattr[@]}"} -C "$work" -czf "$out/$name.tar.gz" "$name"
( cd "$out" && shasum -a 256 "$name.tar.gz" > "$name.tar.gz.sha256" )
echo "$out/$name.tar.gz"
