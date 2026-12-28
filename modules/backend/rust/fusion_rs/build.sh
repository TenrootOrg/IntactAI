#!/bin/bash
# Build fusion_rs in the official Rust image (nothing is installed on this machine) and put the
# module next to the Python code. `build.sh test` runs the library's own tests.
#   CARGO_DIR   where the downloaded libraries and the build are kept (default: ~/.cache/fusion_rs)
#   OUT         where the module goes (default: modules/backend/services/fusion)
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
cache=${CARGO_DIR:-$HOME/.cache/fusion_rs}
mkdir -p "$cache/registry" "$cache/target"
# Two builds at the same time, no more: each needs up to 3 GB.
until { exec 9>"/tmp/fusion_rs-build.1" && flock -n 9; } || { exec 9>"/tmp/fusion_rs-build.2" && flock -n 9; }; do
    [ -n "${said:-}" ] || { echo "waiting for one of the two build places"; said=1; }
    sleep 2
done
run() {
    docker run --rm --cpus "${CPUS:-2}" --memory "${MEMORY:-3g}" -u "$(id -u):$(id -g)" -e CARGO_HOME=/cargo -e CARGO_TARGET_DIR=/target -e PYO3_NO_PYTHON=1 \
        -v "$here:/src" -v "$cache/registry:/cargo" -v "$cache/target:/target" -w /src rust:1.100-slim-trixie nice -n 10 "$@"
}
if [ "${1:-}" = test ]; then
    shift
    run cargo test --release --locked --no-default-features --lib "$@"
else
    run cargo build --release --locked "$@"
    cp "$cache/target/release/libfusion_rs.so" "${OUT:-$here/../../services/fusion}/fusion_rs.abi3.so"
fi
