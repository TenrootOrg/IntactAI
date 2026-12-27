#!/bin/bash
# Build fusion_rs in the official Rust image (nothing is installed on this machine) and put the
# module next to the Python code. `build.sh test` runs the library's own tests.
#   CARGO_DIR   where the downloaded libraries and the build are kept (default: ~/.cache/fusion_rs)
#   OUT         where the module goes (default: modules/backend/services/fusion)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cache=${CARGO_DIR:-$HOME/.cache/fusion_rs}
mkdir -p "$cache/registry" "$cache/target"
run() {
    docker run --rm --cpus "${CPUS:-4}" --memory "${MEMORY:-4g}" -u "$(id -u):$(id -g)" -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e PYO3_NO_PYTHON=1 \
        -v "$here:/src" -v "$cache/registry:/cargo" -v "$cache/target:/target" -w /src rust:1-slim-trixie nice -n 10 "$@"
}
if [ "${1:-}" = test ]; then
    shift
    run cargo test --release --no-default-features --lib "$@"
else
    run cargo build --release "$@"
    cp "$cache/target/release/libfusion_rs.so" "${OUT:-$here/../../services/fusion}/fusion_rs.abi3.so"
fi
