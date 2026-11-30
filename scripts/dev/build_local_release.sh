#!/usr/bin/env bash
# DEV-ONLY TOOL. Not part of the shipped product, not run by CI, not run by
# install.sh/upgrade — this exists purely so changes to the backend/frontend
# can be exercised through the REAL package + apply pipeline (a genuine
# <tag>-package.tar, applied through the real offline-upgrade code
# path) without cutting an actual GitHub release for every iteration, and
# without re-downloading the ~5.5G of module assets that never change
# between backend-only edits.
#
# What it does:
#   1. The other 8 modules (elk/iris/timesketch/plaso/velociraptor/volweb/
#      portainer/presidio) are downloaded ONCE per tag into a local cache
#      and reused on every later run for that tag — they don't change when
#      you're iterating on backend code, so there's no reason to re-fetch
#      them over a slow link every time.
#   2. The `intact` module (backend + frontend + tusd) is rebuilt from
#      CURRENT source EVERY run, using the same
#      scripts/ci/build_release_package.py CI itself uses — run inside the
#      already-running intact_backend container (it already has the docker
#      socket + every backend dependency installed) so no extra image needs
#      building. Docker's layer cache means this is fast unless
#      requirements*.txt actually changed.
#   3. The fresh `intact` asset + the cached 8 are combined into one real
#      <tag>-package.tar, ready for the normal offline-upgrade apply
#      path (or Import Upgrade Package in the dashboard).
#
# Usage: scripts/dev/build_local_release.sh <tag> [out_dir]
#
#   <tag> must be a PUBLISHED release: step 1 downloads its 8 module assets
#   from GitHub, so a fake or dev tag has nothing to download. It must also
#   never be the tag the box is running: step 2 bakes intact-backend:<tag>, and
#   reusing that name for current source replaces the running image under the
#   same tag. To package under a fake or dev tag, use
#   scripts/dev/build_local_release_assets.sh, which builds every module from
#   this checkout and downloads nothing from the release.
#
#   Delete the cache to force a re-download of the 8 cached modules:
#     rm -rf ~/.cache/intact-local-release/<tag>
set -euo pipefail

TAG="${1:?usage: build_local_release.sh <tag> [out_dir]}"
OUT_DIR="${2:-.}"
REPO_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
CACHE_DIR="${INTACT_LOCAL_RELEASE_CACHE:-$HOME/.cache/intact-local-release}/$TAG"
BACKEND_CONTAINER="${INTACT_BACKEND_CONTAINER:-intact_backend}"
# INTACT_LOCAL_RELEASE_MODULES narrows it (e.g. "velociraptor" for a quick
# core + Velociraptor box); use its own INTACT_LOCAL_RELEASE_CACHE, since the
# cache is one tarball per tag.
# presidio is in ALWAYS_INSTALLED (lib/upgrade/plan.sh), so every install expects its asset.
CACHED_MODULES="${INTACT_LOCAL_RELEASE_MODULES:-elk,iris,timesketch,plaso,velociraptor,volweb,portainer,presidio}"

log() { printf '[local-release] %s\n' "$1"; }
err() { printf '[local-release][ERROR] %s\n' "$1" >&2; }

mkdir -p "$OUT_DIR" "$CACHE_DIR"
OUT_DIR="$(cd "$OUT_DIR" && pwd)"

if ! docker inspect "$BACKEND_CONTAINER" >/dev/null 2>&1; then
    err "container '$BACKEND_CONTAINER' is not running -- this needs a live"
    err "backend container (docker socket + backend deps already installed)"
    exit 1
fi

# ── Step 1: the 8 non-backend module assets, downloaded once per tag ──────
CACHE_TAR="$CACHE_DIR/subset.tar"
if [ ! -f "$CACHE_TAR" ]; then
    log "no cache yet for $TAG -- downloading the 8 non-backend module assets once"
    log "(future runs for this tag reuse this; delete $CACHE_DIR to force a refresh)"
    tmp="$CACHE_DIR/.download"
    rm -rf "$tmp"; mkdir -p "$tmp"
    "$REPO_DIR/scripts/prepare_package.sh" "$TAG" "$tmp" "$CACHED_MODULES"
    found="$(find "$tmp" -maxdepth 1 -name "$TAG-package.tar*" | head -1)"
    if [ -z "$found" ]; then
        err "prepare_package.sh did not produce the expected output in $tmp"
        exit 1
    fi
    mv "$found" "$CACHE_TAR"
    rm -rf "$tmp"
    log "cached -> $CACHE_TAR"
else
    log "reusing cached 8-module assets: $CACHE_TAR"
fi

# The cache holds the PUBLISHED release's module images. When this checkout's
# versions.yaml pins newer ones, the package silently carries the old images and
# an offline install dies with "No such image: ...:9.5.6" (2026-11-16). Stop
# before the slow intact build rather than ship a package that cannot install.
_pin_idx="$CACHE_DIR/.pin-check.index.json"
tar -xOf "$CACHE_TAR" "$TAG.index.json" > "$_pin_idx" || {
    err "could not read $TAG.index.json from $CACHE_TAR"; exit 1; }
set +e
# HEAD's versions.yaml, not the working file: a tracked file edited here is
# staged as committed, so HEAD's is the one step 2 packages (see the staging
# note below).
_pin_drift="$(python3 "$REPO_DIR/scripts/dev/check_cached_pins.py" \
    "$_pin_idx" <(git -C "$REPO_DIR" show HEAD:versions.yaml) "$CACHED_MODULES" 2>&1)"
_pin_rc=$?
set -e
rm -f "$_pin_idx"
if [ "$_pin_rc" -eq 3 ]; then
    _drifted="$(printf '%s\n' "$_pin_drift" | cut -d: -f1 | paste -sd, -)"
    err "the cached $TAG bundle is not at this checkout's versions.yaml pins:"
    printf '%s\n' "$_pin_drift" | sed 's/^/[local-release][ERROR]   /' >&2
    err "a package from it would fail an offline install with 'No such image'."
    err "Build those modules at the checkout's pins instead:"
    err "  scripts/dev/build_local_release_assets.sh $TAG <out_dir> $_drifted"
    err "(or leave the module list off to build the whole release from this checkout)"
    exit 1
elif [ "$_pin_rc" -ne 0 ]; then
    err "could not compare the cached bundle with versions.yaml pins:"
    printf '%s\n' "$_pin_drift" >&2
    exit 1
fi

# ── Step 2: rebuild the intact module fresh, from current source ──────────
# /app/data inside the backend container is bind-mounted to the box's
# data/ dir on the host -- staging the current repo checkout under there
# (in a dotfile-prefixed subdir, kept out of the way of real data) makes it
# reachable from inside the container without touching /app/workdir, which
# is the box's own live install checkout, not this dev repo.
BOX_DATA_HOST="$(docker inspect "$BACKEND_CONTAINER" \
    --format '{{range .Mounts}}{{if eq .Destination "/app/data"}}{{.Source}}{{end}}{{end}}')"
if [ -z "$BOX_DATA_HOST" ]; then
    err "could not resolve $BACKEND_CONTAINER's /app/data mount on the host"
    exit 1
fi
SRC_STAGING_HOST="$BOX_DATA_HOST/.local_release_src"
SRC_STAGING_CT="/app/data/.local_release_src"
OUT_STAGING_HOST="$BOX_DATA_HOST/.local_release_out"
OUT_STAGING_CT="/app/data/.local_release_out"

log "syncing current source ($REPO_DIR) into the backend container's reach"
rm -rf "$SRC_STAGING_HOST" "$OUT_STAGING_HOST"
mkdir -p "$SRC_STAGING_HOST" "$OUT_STAGING_HOST"
# Every tracked file this box has edited or deleted goes in AS COMMITTED, not
# as it sits on disk: config.yaml (its GitHub token), modules/*/.env, and any
# other per-box edit -- a local build of 2026-11-24 shipped this box's edited
# data/custom_artifacts/Custom__Elastic__Flows__Upload.yaml. So a dev package
# carries no uncommitted change at all: commit what you want in it.
# git archive keeps each file's committed mode; with no path it would archive
# the whole tree, hence the guard.
_stage_committed() {   # <repo> <stage>
    local -a _paths=()
    mapfile -d '' -t _paths < <(
        { git -C "$1" diff -z --name-only --diff-filter=MD HEAD
          git -C "$1" ls-files -z -- config.yaml 'modules/*/.env'; } | sort -zu)
    (( ${#_paths[@]} )) || return 0
    git -C "$1" archive --format=tar HEAD -- "${_paths[@]}" | tar -x -C "$2"
}
# TRACKED files only. This rsynced the whole working tree minus .git, and on a
# box that is the live install: config.yaml.pre-upgrade-backup (the GitHub
# token and module passwords), the install/upgrade logs, data/ with the
# Velociraptor CA, modules/nginx/html/downloads and modules/velociraptor/clients
# would all have been staged. `git ls-files` cannot pick up an untracked secret
# path nobody thought to exclude. --ignore-missing-args: a tracked file deleted
# in the working tree is not an error. The tracked config.yaml and
# modules/*/.env files hold this box's values (config.yaml its GitHub token),
# so they are staged as committed, which is what CI builds from. The pins come
# from versions.yaml (the box runs its own record, data/state/versions.yaml).
git -C "$REPO_DIR" ls-files -z -- ':!config.yaml' ':!modules/*/.env' \
    | rsync -a --from0 --ignore-missing-args --files-from=- "$REPO_DIR/" "$SRC_STAGING_HOST/"
_stage_committed "$REPO_DIR" "$SRC_STAGING_HOST"

log "rebuilding the intact module asset from current source (this is the slow"
log "step only the FIRST time -- Docker's layer cache makes reruns fast unless"
log "requirements*.txt actually changed)"
# --commit is HEAD, so the packager stamps org.intact.commit on the backend
# image and its stale-image check (package.py, _prepare_backend_images) can
# fire. Without it the commit was empty, the check was skipped, and an
# intact-backend:<tag> image left from an older build was reused as-is: the
# package shipped old code under a fresh build's name. It does not trip the
# "tag moved mid-build" check: that compares against the tag's commit as git
# resolves it in the container's working directory (/app), which is not a
# checkout, so there is nothing to compare against.
docker exec \
    -e INTACT_PATH="$SRC_STAGING_CT" \
    "$BACKEND_CONTAINER" \
    python3 "$SRC_STAGING_CT/scripts/ci/build_release_package.py" \
        --tag "$TAG" --module intact \
        --commit "$(git -C "$REPO_DIR" rev-parse HEAD)" \
        --out "$OUT_STAGING_CT" \
        --work-dir "$OUT_STAGING_CT/intact-upgrade-$TAG"

INTACT_ASSET="$(find "$OUT_STAGING_HOST" -maxdepth 1 -name "$TAG-intact.tar*" | head -1)"
if [ -z "$INTACT_ASSET" ]; then
    err "expected $TAG-intact.tar[.gz] under $OUT_STAGING_HOST, found:"
    ls -la "$OUT_STAGING_HOST" >&2 || true
    exit 1
fi
log "built -> $(basename "$INTACT_ASSET") ($(du -h "$INTACT_ASSET" | cut -f1))"

# ── Step 3: combine the fresh intact asset with the cached 8 ──────────────
WORK="$(mktemp -d -p "$OUT_DIR" .local-release-XXXXXX)"
trap 'rm -rf "$WORK"' EXIT
log "unpacking the cached 8-module bundle"
tar -xf "$CACHE_TAR" -C "$WORK"
cp "$INTACT_ASSET" "$WORK/"
# The cached bundle carries the PUBLISHED release's engine, and the box runs
# that engine, not this source's (2026-11-16: the dev box upgrade ran an old
# env_file parser and stopped Velociraptor). Rebuild it from current source.
log "rebuilding the upgrade engine from current source"
bash "$REPO_DIR/scripts/build_engine_asset.sh" "$TAG" "$REPO_DIR" "$WORK" || {
    err "could not build the upgrade engine from $REPO_DIR"; exit 1; }

INDEX="$WORK/$TAG.index.json"
if [ ! -f "$INDEX" ]; then
    err "expected $INDEX from the cached bundle, not found"
    exit 1
fi
# build_release_package.py already wrote a <asset>.meta.json sidecar with
# the sha256/size it computed -- reuse that instead of hashing a multi-
# hundred-MB file a second time.
META="$INTACT_ASSET.meta.json"
if [ ! -f "$META" ]; then
    err "expected $META alongside the built asset, not found"
    exit 1
fi
python3 - "$INDEX" "$(basename "$INTACT_ASSET")" "$META" <<'PY'
import json, sys
idx_path, asset, meta_path = sys.argv[1:4]
idx = json.load(open(idx_path))
meta = json.load(open(meta_path))
idx.setdefault("assets", {})["intact"] = {
    "asset": asset, "version": "local",
    "size": meta["size"], "sha256": meta["sha256"], "parts": [],
}
json.dump(idx, open(idx_path, "w"), indent=2)
PY

# The merged root manifest carries the RELEASE's checksums for every module's
# files -- including the intact module this run just rebuilt from current
# source. Left as downloaded, every changed file fails verification on the box
# ("CHECKSUM MISMATCH ... 71 corrupt", 2026-11-08) and the upgrade refuses.
# Re-merge: the other modules' entries stay, the intact module's come from the
# fresh asset's own manifest (all `source/` files are the intact module's).
if [ -f "$WORK/$TAG.manifest.json" ]; then
    INTACT_MAN="$WORK/.intact-manifest.json"
    if [ -f "$INTACT_ASSET.manifest.json" ]; then
        cp "$INTACT_ASSET.manifest.json" "$INTACT_MAN"
    else
        tar -xzOf "$INTACT_ASSET" --wildcards '*/manifests/intact.json' > "$INTACT_MAN" 2>/dev/null || true
    fi
    if [ ! -s "$INTACT_MAN" ]; then
        err "no manifest for the rebuilt intact asset -- the merged manifest cannot be fixed"
        exit 1
    fi
    python3 - "$WORK/$TAG.manifest.json" "$INTACT_MAN" <<'PY'
import json, sys
merged_path, intact_path = sys.argv[1:3]
m = json.load(open(merged_path))
ic = (json.load(open(intact_path)).get("contents") or {})
fresh = ic.get("sha256") or {}
if not fresh:
    sys.exit("the rebuilt intact asset's manifest lists no checksums")
old = m.setdefault("contents", {}).get("sha256") or {}
merged = {k: v for k, v in old.items() if not k.startswith("source/") and k not in fresh}
merged.update(fresh)
m["contents"]["sha256"] = merged
if ic.get("transitive_versions"):
    m["contents"].setdefault("transitive_versions", {}).update(ic["transitive_versions"])
json.dump(m, open(merged_path, "w"), indent=2)
print(f"[local-release] merged manifest: {len(old)} -> {len(merged)} checksummed files "
      f"({len(fresh)} from the rebuilt intact asset)")
PY
    rm -f "$INTACT_MAN"
fi

# index.json FIRST, deliberately -- same reason prepare_package.sh does this:
# the Import UI peeks at only the first few MB of the upload to show what's
# in it, so the index needs to be in the opening KB, not wherever a bare `ls`
# would alphabetically sort it (it would NOT be first: "-elk..." sorts before
# ".index..." on the '-' vs '.' byte).
ASSETS=()
while IFS= read -r -d '' _a; do
    ASSETS+=("$_a")
done < <(find "$WORK" -maxdepth 1 \( -name "$TAG-*.tar.gz" -o -name "$TAG-*.tar" \) -printf '%P\0' | sort -z)

# The merged root manifest, when the cached bundle carried one. Without it the
# target dies in upkg_read_manifest with "per-module manifests but no merged
# manifest.json" -- prepare_package.sh started wrapping it, and this tool
# unpacks a prepare_package.sh bundle, so dropping it here would silently
# reintroduce the very failure that fix removed. Kept as `<tag>.manifest.json`,
# NOT `manifest.json`: upkg_expand_args's wrapper detector refuses a tar with a
# top-level member named exactly manifest.json, so renaming it would turn off
# unwrapping altogether.
WRAP_EXTRA=()
[ -f "$WORK/$TAG.manifest.json" ] && WRAP_EXTRA+=("$TAG.manifest.json")
# The engine's checksum too. The asset loop above takes only .tar/.tar.gz, so
# it was dropped -- and the installed bootstrap extracts '*-engine.tar.gz' and
# '*-engine.tar.gz.sha256' in ONE tar call, which fails when either is absent:
# "could not obtain the upgrade engine" from a package that carried it.
[ -f "$WORK/$TAG-engine.tar.gz.sha256" ] && WRAP_EXTRA+=("$TAG-engine.tar.gz.sha256")

FINAL="$OUT_DIR/$TAG-package-local.tar"
log "wrapping final package -> $FINAL"
tar -cf "$FINAL" -C "$WORK" "$TAG.index.json" "${WRAP_EXTRA[@]}" "${ASSETS[@]}"

log "verifying the wrapped package"
if ! tar -tf "$FINAL" >/dev/null 2>&1; then
    err "the wrapped package failed its integrity check (tar cannot read it back)"
    exit 1
fi

log "done: $FINAL ($(du -h "$FINAL" | cut -f1))"
log "upload this via Settings -> Apply Uploaded Package, or point the offline"
log "apply flow at it directly."
