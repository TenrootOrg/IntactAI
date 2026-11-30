#!/bin/bash
# Build a synthetic upgrade package for testing upgrade.sh.
#
#   scripts/dev/make_test_package.sh <tag> <out.tar> module=version [module=version ...]
#
# Produces a real, fully-formed package -- correct manifest, correct per-file
# sha256 map, a source/intact tree -- carrying whatever pins you name. That is
# the only way to make every module actually swap: the real releases barely
# move any pins (20260726 -> 20260809 changes 2 of 9), so an upgrade between
# two of them skips seven modules as "already at target" and proves nothing.
#
# By default the package carries NO image tars, because upgrade.sh's
# _u_ensure_image checks the local docker store first and both the baseline
# and target images are already on a test box. Pass --with-images to docker
# save them in, which additionally exercises the tar-loading path.
#
# --with-images knows the image names of portainer, elk, iris, volweb,
# timesketch and plaso only. Any other module is listed as NOT saved at the
# end; pre-load those images on the box instead.
#
# It builds NO engine asset (<tag>-engine.tar.gz). An offline run of this
# package therefore needs INTACT_UPGRADE_REEXEC=1 (skips the engine fetch, so
# the box's own scripts/upgrade.sh drives the run), or a
# scripts/build_engine_asset.sh output placed beside the package.
#
# DEV ONLY. This fabricates a release; never point a real appliance at one.
set -euo pipefail

usage() { sed -n '2,26p' "$0" | sed 's/^# \?//'; exit "${1:-0}"; }

WITH_IMAGES=0
ARGS=()
for a in "$@"; do
    case "$a" in
        --with-images) WITH_IMAGES=1 ;;
        --help|-h) usage 0 ;;
        *) ARGS+=("$a") ;;
    esac
done
set -- "${ARGS[@]}"
(( $# >= 3 )) || usage 2

TAG="$1"; OUT="$2"; shift 2
PINS=("$@")

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
WORK="$(mktemp -d)"
trap 'rm -rf "$WORK"' EXIT
ROOT="${WORK}/intact-upgrade-${TAG}"
mkdir -p "${ROOT}/images" "${ROOT}/source/intact"

echo "[make-test-package] tag=${TAG}"

# The source tree the intact module mirrors in, and that the stage-0 re-exec
# hands over to.
#
# NOT a tar with a hand-maintained --exclude list. That list once missed
# modules/nginx/ssl/nginx-cert.key, modules/iris/config/certificates/rootCA/
# irisRootCAKey.pem and modules/timesketch/secrets/postgres.env -- three real
# secrets that rode straight into a package under /tmp on a live box, because
# nobody updates an exclude list when a new secret-bearing path is added
# somewhere else in the tree. `git ls-files` cannot have that failure mode: it
# enumerates exactly what git considers TRACKED, which .gitignore already
# keeps every one of those paths out of (confirmed: all three are gitignored,
# .env is not -- the tracked .env files are safe defaults/templates, not live
# secrets). Reading the LISTED paths from the working tree rather than
# `git archive`-ing a commit is deliberate too: a commit would freeze this at
# whatever was last committed and silently drop whatever local change is
# actually being tested.
if [[ -d "${REPO}/lib" ]]; then
    # Not modules/*/.env: they are tracked, but on a box they hold its own
    # values, and packing them would mirror them onto the test target.
    # versions.yaml: a real package ships the release pins there (the
    # installer seeds the box record from it); these are the checkout's, not
    # the module=version pins named above, which only reach the manifest.
    ( cd "$REPO" && git ls-files -z -- install.sh versions.yaml lib scripts modules ':!modules/*/.env' \
        | tar -cf - --null -T - 2>/dev/null ) \
      | tar -C "${ROOT}/source/intact" -xf - 2>/dev/null || true
    echo "[make-test-package] staged source/intact"
fi

# Optional: docker save the target images so the tar-loading path runs too.
NOT_SAVED=()
if (( WITH_IMAGES )); then
    for pin in "${PINS[@]}"; do
        mod="${pin%%=*}"; ver="${pin#*=}"
        case "$mod" in
            portainer)
                docker save -o "${ROOT}/images/portainer-ce-${ver}.tar"    "portainer/portainer-ce:${ver}"
                docker save -o "${ROOT}/images/portainer-agent-${ver}.tar" "portainer/agent:${ver}" ;;
            elk)
                docker save -o "${ROOT}/images/elasticsearch-${ver}.tar" "docker.elastic.co/elasticsearch/elasticsearch:${ver}"
                docker save -o "${ROOT}/images/kibana-${ver}.tar"        "docker.elastic.co/kibana/kibana:${ver}"
                docker save -o "${ROOT}/images/logstash-${ver}.tar"      "docker.elastic.co/logstash/logstash:${ver}" ;;
            iris)
                docker save -o "${ROOT}/images/iris-app-${ver}.tar"   "ghcr.io/dfir-iris/iriswebapp_app:${ver}"
                docker save -o "${ROOT}/images/iris-db-${ver}.tar"    "ghcr.io/dfir-iris/iriswebapp_db:${ver}"
                docker save -o "${ROOT}/images/iris-nginx-${ver}.tar" "ghcr.io/dfir-iris/iriswebapp_nginx:${ver}" ;;
            volweb)
                docker save -o "${ROOT}/images/volweb-backend-${ver}.tar"  "forensicxlab/volweb-backend:${ver}"
                docker save -o "${ROOT}/images/volweb-frontend-${ver}.tar" "forensicxlab/volweb-frontend:${ver}" ;;
            timesketch)
                docker save -o "${ROOT}/images/timesketch-${ver}.tar" "us-docker.pkg.dev/osdfir-registry/timesketch/timesketch:${ver}" ;;
            plaso)
                docker save -o "${ROOT}/images/plaso-${ver}.tar" "log2timeline/plaso:${ver}" ;;
            # presidio, velociraptor, intact (backend/nginx/tusd) and the
            # <module>_<dep> sidecar pins: no image list here. Saying "saved"
            # for them was false, and the offline run then failed on a pull.
            *)  NOT_SAVED+=("${mod}=${ver}"); continue ;;
        esac
        echo "[make-test-package] saved images for ${mod}=${ver}"
    done
fi

# Manifest last: the sha256 map must describe the tree as it finally is, and
# it is computed rather than copied. Merging manifests unions these maps and
# errors on a conflict; recomputing one would verify nothing.
python3 - "$ROOT" "$TAG" "${PINS[@]}" <<'PY'
import hashlib, json, os, sys
root, tag, pins = sys.argv[1], sys.argv[2], sys.argv[3:]
def sha(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for c in iter(lambda: fh.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()
shas = {}
for r, _, files in os.walk(root):
    for f in files:
        full = os.path.join(r, f)
        rel = os.path.relpath(full, root)
        if rel == "manifest.json" or os.path.islink(full):
            continue
        shas[rel] = sha(full)
versions = dict(p.split("=", 1) for p in pins)
versions.setdefault("intact", tag)

# Sidecar pins go in contents.transitive_versions, the shape the real CI
# packager emits and the shape _u_stamp_transitive reads. Named on the
# command line as <module>_<dep>=<version>, e.g. timesketch_postgres=15.6-alpine.
_DEPS = {
    "timesketch": ("opensearch", "postgres", "redis", "nginx"),
    "iris": ("rabbitmq",),
    "volweb": ("postgres", "redis"),
    "intact": ("tusd",),
}
transitive = {}
for mod, deps in _DEPS.items():
    for dep in deps:
        key = ("backend_tusd" if (mod, dep) == ("intact", "tusd")
               else "%s_%s" % (mod, dep))
        if key in versions:
            transitive.setdefault(mod, {})[dep] = versions.pop(key)
json.dump({
    "package_version": "1.0",
    "created": "1970-01-01T00:00:00Z",
    "created_by": "make_test_package.sh",
    "versions": versions,
    "contents": {
        "release_tag": tag,
        "pins_source": "target-release",
        "transitive_versions": transitive,
        "sha256": shas,
    },
}, open(os.path.join(root, "manifest.json"), "w"), indent=2)
print("[make-test-package] manifest: %d pins, %d sidecar pin(s), %d checksummed files"
      % (len(versions), sum(len(v) for v in transitive.values()), len(shas)))
PY

mkdir -p "$(dirname "$OUT")"
tar -C "$WORK" -cf "$OUT" "intact-upgrade-${TAG}"
echo "[make-test-package] wrote ${OUT} ($(du -h "$OUT" | cut -f1))"
if (( ${#NOT_SAVED[@]} )); then
    echo "[make-test-package] WARNING: --with-images did NOT save images for: ${NOT_SAVED[*]}" >&2
    echo "[make-test-package]          pre-load them on the target box" >&2
fi
