#!/bin/bash
# Intact.AI upgrade — shared plumbing the per-module files in this directory
# all lean on: compose wrappers, image resolution, sidecar pin stamping,
# pg_dump. Timesketch, Velociraptor and intact each need enough of their own
# machinery to live in their own top-level file (lib/upgrade/timesketch/,
# lib/upgrade/velociraptor/, lib/upgrade/intact/); everything here is common
# to the simpler version-swap-plus-a-little-care modules: elk, iris,
# portainer, volweb, plaso, aws_sigma, o365rc.

# Module passwords (migration off the tracked files, rotation, marker). Sourced
# from here because upgrade.sh's source list is the general flow and this file
# is loaded by every run that loads a module.
source "$(dirname "${BASH_SOURCE[0]}")/creds.sh"

_u_module_dir() { echo "${SCRIPT_DIR}/modules/$1"; }
_u_env_file()   { echo "${SCRIPT_DIR}/modules/$1/.env"; }

# Everything a module's compose file expects to find on disk before it can
# start: `./x:` bind mounts AND `env_file:` entries. Prints one relative path
# per line, tagged `mount` or `envfile` -- they fail differently and are worth
# telling apart.
#
# env_file was the omission that mattered. The mount-asset delivery in
# lib/upgrade/intact/assets.sh has always parsed `./x:` volumes, and env_file
# is a separate compose directive it never looked at -- which is exactly how
# portainer's secrets/agent.env went missing on a customer upgrade while elk's
# bind-mounted script was being handled two functions away.
_u_compose_sources() {
    local compose="$1"
    [[ -f "$compose" ]] || return 0
    # `./x` AND `../x`. Parent-relative is not exotic: portainer mounts the
    # shared TLS pair as ../nginx/ssl/nginx-cert.crt, and matching only `./`
    # made those two invisible here -- so Docker fabricated directories at
    # /certs/cert.pem and portainer died with "failed copying supplied certs:
    # read /certs/cert.pem: is a directory". Same fabricated-directory class as
    # elk's exit 126, found on a real 0726 -> 0811 run (2026-08-12) precisely
    # because this function could not see the mount.
    #
    # `./` is stripped, `../` is kept: the caller resolves ${dir}/${rel}, and
    # modules/portainer/../nginx/ssl/x is the correct path.
    grep -oE '^[[:space:]]*-[[:space:]]*\.\.?/[^:]+:' "$compose" 2>/dev/null \
        | sed -E 's/^[[:space:]]*-[[:space:]]*//; s/:$//; s#^\./##' \
        | sed 's/^/mount /'
    # The long form `- path: x` + `required: false` (the module password
    # stores, which a box without that module never has) is optional: compose
    # starts without it, so it is not reported. Reporting it refused every
    # `up` of the backend on a box without ELK or Timesketch.
    awk '
        function flush() { if (p != "" && p !~ /^\$/) print "envfile " p; p = "" }
        /^[[:space:]]*env_file:/ { flush(); inblock = 1; next }
        inblock && /^[[:space:]]*-[[:space:]]*path:/ {
            flush(); p = $0
            sub(/^[[:space:]]*-[[:space:]]*path:[[:space:]]*/, "", p); gsub(/["\047]/, "", p); sub(/^\.\//, "", p)
            next
        }
        inblock && /^[[:space:]]*required:[[:space:]]*false/ { p = ""; next }
        # Every entry inside an env_file: block is a path, so match the list
        # item rather than a path shape -- the bare `- .env` form (backend,
        # iris, velociraptor) has no leading ./ and was being skipped.
        inblock && /^[[:space:]]*-[[:space:]]*[^[:space:]]/ {
            flush(); p = $0
            sub(/^[[:space:]]*-[[:space:]]*/, "", p); sub(/^\.\//, "", p)
            next
        }
        inblock && /^[[:space:]]*required:/ { next }
        inblock && !/^[[:space:]]*-/ { flush(); inblock = 0 }
        END { flush() }
    ' "$compose" 2>/dev/null
}

# Refuse to run `compose up` into the exit-126 trap.
#
# Docker fabricates an empty DIRECTORY for a bind-mount source that does not
# exist, so a container that execs it dies with `exit 126` and an error naming
# a path rather than a cause -- and a missing env_file makes compose refuse
# outright with "env file ... not found". Both happened on one customer
# upgrade (2026-08-12: elk's config/setup-kibana-user.sh and portainer's
# secrets/agent.env), and in both cases the run had already stopped the module
# before anything noticed.
#
# Checked HERE, in the one function every module starts through, rather than in
# each module: this class has now appeared in three modules and the next one
# should not depend on someone remembering.
#
# A fabricated empty directory is REMOVED when the repo tracks a regular file
# at that path -- that is what turns the crash loop back into a working
# container, and it is safe because a non-empty directory (elk's config/pipeline
# is a legitimate directory mount) is never touched.
# The shared Nginx TLS pair, mounted by portainer, elk and timesketch as
# ../nginx/ssl/nginx-cert.{crt,key}. install.sh generates it in
# generate_certificates() (lib/modules/shared.sh) -- the upgrade engine never
# did, so on a box where the pair was missing Docker fabricated two empty
# DIRECTORIES at those paths and portainer died with
#   failed copying supplied certs: read /certs/cert.pem: is a directory
# Observed on a real 0726 -> 0811 run, 2026-08-12. Same class as portainer's
# agent.env: generated per box, never shipped in a package, so an upgrade that
# only delivers files can never supply it.
#
# Idempotent, so every module that mounts the pair can call it. Only generates
# when the cert is genuinely absent -- an existing cert is left alone, because
# replacing it would break every already-trusted client.
_u_ensure_nginx_cert() {
    local ssl="${SCRIPT_DIR}/modules/nginx/ssl"
    local crt="${ssl}/nginx-cert.crt" key="${ssl}/nginx-cert.key"
    mkdir -p "$ssl"

    # Clear Docker's fabricated empty directories first: openssl cannot write
    # a file over a directory, so without this the generation below fails.
    local p
    for p in "$crt" "$key"; do
        if [[ -d "$p" && -z "$(ls -A "$p" 2>/dev/null)" ]]; then
            rmdir "$p" 2>/dev/null && log_warn "  removed the empty directory Docker left at ${p#${SCRIPT_DIR}/}"
        fi
    done

    if [[ -f "$crt" && -f "$key" ]]; then
        log_info "  shared Nginx TLS cert present"
        return 0
    fi

    # Match install.sh's subject so a regenerated cert is indistinguishable
    # from the one the installer would have written.
    local domain
    domain="$(awk -F': *' '/^domain:/ {print $2; exit}' "${SCRIPT_DIR}/config.yaml" 2>/dev/null | tr -d '"\r')"
    [[ -n "$domain" ]] || domain=localhost

    log_info "  generating shared Nginx TLS cert for domain: ${domain}"
    openssl req -x509 -nodes -days 365 -newkey "${INTACT_CERT_KEY:-rsa:2048}" \
        -keyout "$key" -out "$crt" \
        -subj "/CN=${domain}/O=Intact.AI/C=US" 2>/dev/null || {
        log_error "  openssl failed to generate ${crt#${SCRIPT_DIR}/}"
        return 1
    }
    # 640 not 600: Kibana runs as uid 1000 in gid 0 and reads this same key.
    chmod 640 "$key" 2>/dev/null || true
    log_success "  generated shared Nginx TLS cert"
}

# Move per-box state into data/state and leave symlinks behind.
#
# Runs as the FIRST step of the intact module, which is first in UPGRADE_ORDER,
# so every later module -- and every compose up in this run -- already sees the
# migrated layout. See lib/state_registry.sh for why symlinks rather than
# repointed compose files: a 20260726 box is already shipped and its composes
# cannot be changed, so the historical paths have to keep working.
#
# Idempotent. Safe to run on a box that has already migrated, on one that never
# generated a given secret, and on one where only some paths exist.
_u_state_migrate() {
    local n=0 rel
    for rel in "${STATE_PATHS[@]}"; do
        if state_is_migrated "$SCRIPT_DIR" "$rel"; then
            continue
        fi
        # Also when the live path is GONE but data/state still has it (a fresh
        # extract over an upgraded box's data/, a hand cleanup of modules/*/
        # secrets): that copy is the only one of the module passwords, and the
        # password migration right after this must find it there instead of
        # warning "stored nowhere". state_migrate_one re-links it.
        local canon="${SCRIPT_DIR}/$(state_canonical_path "$rel")"
        if [[ -e "${SCRIPT_DIR}/${rel}" ]] || { [[ -e "$canon" ]] && ! _state_is_empty_skeleton "$canon"; }; then
            [[ -e "${SCRIPT_DIR}/${rel}" ]] || mkdir -p "$(dirname "${SCRIPT_DIR}/${rel}")"
            if state_migrate_one "$SCRIPT_DIR" "$rel"; then
                log_info "  moved ${rel} -> $(state_canonical_path "$rel")"
                n=$((n + 1))
            else
                log_error "  could not move ${rel} into data/state"
                return 1
            fi
        fi
    done
    if (( n )); then
        log_success "  ${n} state file(s) now persist in data/state/"
    else
        log_info "  per-box state already persists in data/state/"
    fi
    return 0
}

# Undo: put every migrated path back where it was.
_u_state_unmigrate() {
    local rel
    for rel in "${STATE_PATHS[@]}"; do
        state_unmigrate_one "$SCRIPT_DIR" "$rel" \
            || log_warn "  could not restore ${rel} from data/state"
    done
    return 0
}

# Copy a missing bind-mount source out of the package.
#
# _intact_refresh_sidecars already delivers every module's mount assets -- but
# it runs inside the INTACT module, and on a 0726 box intact is upgraded by the
# OLD Python engine in phase 1, which has no such step. Phase 2 then starts elk
# against a freshly delivered compose file whose companion config files were
# never delivered, Docker fabricates a directory at
# ./config/setup-kibana-user.sh, and the setup container execs a directory:
# exit 126. That is one of the two failures on real customer 0726 -> 0811
# imports (the other was portainer's agent.env).
#
# Delivering here makes each module self-sufficient: it stops mattering which
# engine handled intact, or whether intact ran in this invocation at all
# (--only elk, a single-module repair).
#
# Only paths inside the module's own directory. A `../` source belongs to some
# other module and is delivered when that module is iterated -- or, like the
# shared TLS pair, is generated per box and is not in the package at all.
_u_deliver_from_package() {
    local dir="$1" rel="$2"
    [[ -n "${UPKG_DIR:-}" ]] || return 1
    [[ "$rel" == ../* ]] && return 1
    local module from
    module="$(basename "$dir")"
    from="${UPKG_DIR}/source/intact/modules/${module}/${rel}"
    [[ -e "$from" ]] || return 1
    mkdir -p "$(dirname "${dir}/${rel}")" 2>/dev/null || return 1
    cp -a "$from" "${dir}/${rel}" 2>/dev/null || return 1
}

_u_precheck_compose_sources() {
    local dir="$1"
    local compose="${dir}/docker-compose.yaml"
    [[ -f "$compose" ]] || return 0
    local kind rel src missing=0

    while read -r kind rel; do
        [[ -n "${rel:-}" ]] || continue
        src="${dir}/${rel}"

        # Docker's leftover: an empty directory where a file belongs.
        if [[ -d "$src" && -z "$(ls -A "$src" 2>/dev/null)" ]]; then
            if rmdir "$src" 2>/dev/null; then
                log_warn "  removed the empty directory Docker left at ${rel}"
            fi
        fi

        [[ -e "$src" ]] && continue

        # Repair before reporting: a mount the package can supply is not a
        # problem, it is a file that has not been copied yet.
        if [[ "$kind" == "mount" ]] && _u_deliver_from_package "$dir" "$rel"; then
            log_info "  delivered ${rel} from the package"
            continue
        fi

        if [[ "$kind" == "envfile" ]]; then
            log_error "  ${rel} is named by env_file in $(basename "$dir")/docker-compose.yaml but does not exist."
            log_error "    compose refuses to start at all without it. It is generated per box"
            log_error "    (never shipped in a package -- CI's secret scan rejects secrets/)."
            missing=1
        else
            log_warn "  ${rel} is bind-mounted by $(basename "$dir")/docker-compose.yaml but does not exist."
            log_warn "    Docker will fabricate an empty DIRECTORY there, and a container that"
            log_warn "    execs it exits 126."
        fi
        # sort -u: a file named by several services (portainer's agent.env is
        # in both) is one fact, not three lines of the same warning.
    done < <(_u_compose_sources "$compose" | sort -u)

    (( missing == 0 ))
}

# docker compose in a module directory, output tee'd into the run log.
_u_compose() {
    local dir="$1"
    # Only on the way UP. `down`, `ps` and `stop` neither need these files nor
    # should be blocked by them -- refusing to stop a module because a secret
    # is missing is how a half-upgraded box becomes unrecoverable.
    case " $* " in
        *" up "*) _u_precheck_compose_sources "$dir" || return 1 ;;
    esac
    shift
    ( cd "$dir" || exit 2
      "${DOCKER_BIN:-docker}" compose "$@" >>"${LOG_FILE:-/dev/null}" 2>&1 )
}

# The coarse "put it back the way it was" undo. Registered FIRST by every
# module so it unwinds LAST -- after the .env and any other files are already
# restored, because it is what reads them.
#
# "The way it was" is NOTHING when the module was not installed before this
# run. Bringing up the old stack then means starting containers from a .env
# that was just deleted and images that were never pulled, so the undo fails,
# and a failed undo is reported as "ROLLBACK FAILED -- this module needs manual
# repair". Observed 2026-08-11: a fresh iris install failed on a missing
# rabbitmq image and told the operator to hand-repair a box on which iris had
# never existed and nothing was broken.
#
# So for an install the undo is the opposite operation: remove what the failed
# attempt created. `down` WITHOUT -v -- named volumes stay. They are empty on a
# failed first install, but "empty" is this function's guess, not its
# knowledge, and no undo path should be the thing that deletes a volume.
_u_compose_up_old() {
    local m="$1"
    local dir; dir="$(_u_module_dir "$m")"
    if [[ "${PLAN_ACTION[$m]:-}" == install ]]; then
        log_info "  ${m} was not installed before this run — removing what the failed install created"
        _u_compose "$dir" down --remove-orphans
        return 0
    fi
    _u_compose "$dir" up -d --no-build --pull never
}

_u_image_present() {
    "${DOCKER_BIN:-docker}" image inspect "$1" >/dev/null 2>&1
}

# Emits "<rendered image ref>\t<rendered tar filename>" per line for a
# module's PRIMARY_IMAGES entries at the given version, or nothing for a
# module PRIMARY_IMAGES does not cover (intact, velociraptor, aws_sigma --
# built or ruleset-only, not pulled).
#
# Reads modules/backend/services/image_map.py by EXEC, not `import
# services.image_map`: importing it as a package member runs
# services/__init__.py first regardless of which submodule was asked for,
# and that file eagerly imports the whole backend service graph including
# grpc. exec()ing the source directly never touches the package machinery at
# all -- same fix scripts/ci/packager/order.py applies to the exact same
# problem on the CI side. Single source of truth either way: this is the
# SAME file app.py's boot-time image reclaim and the CI packager both read,
# so a repo/tar-name change here cannot silently disagree between what
# prunes an old image and what the box actually shipped it as.
# Which image_map.py to read: the PACKAGE's, falling back to the box's.
#
# The map must describe the release being INSTALLED, not the one being replaced.
# Reading the box's copy made sidecar selection depend on what the old box
# happened to ship -- and image_map.py does not exist at all before 0811. On a
# real 0615 -> 0813 run that meant "no image map entry for timesketch", a
# fallback to the caller's literal prefixes ("timesketch-"), and so ONLY the
# primary tar was loaded: opensearch-2.19.5.tar sat unread in the package while
# compose died on "No such image: opensearchproject/opensearch:2.19.5".
#
# Taking it from the package also decouples this from whether `intact` ran: the
# box's copy is only refreshed when intact mirrors the backend tree, so with the
# old order a failed/skipped intact silently degraded every later module, and
# `--only timesketch` could never repair itself.
#
# source/intact/ first: that is where the packager puts the backend tree, so the
# old path alone never matched a real package and the box's copy always won.
_u_image_map_file() {
    local pkg
    for pkg in "${UPKG_DIR:-}/source/intact/modules/backend/services/image_map.py" \
               "${UPKG_DIR:-}/modules/backend/services/image_map.py"; do
        [[ -n "${UPKG_DIR:-}" && -f "$pkg" ]] && { printf '%s\n' "$pkg"; return 0; }
    done
    local box="${SCRIPT_DIR}/modules/backend/services/image_map.py"
    [[ -f "$box" ]] && { printf '%s\n' "$box"; return 0; }
    return 1
}

_u_primary_image_refs() {
    local module="$1" version="$2"
    local f; f="$(_u_image_map_file)" || return 1
    python3 -c "
import sys
ns = {}
exec(open(sys.argv[1], encoding='utf-8').read(), ns)
for img, tar in ns.get('PRIMARY_IMAGES', {}).get(sys.argv[2], []):
    print(img.format(version=sys.argv[3]) + '\t' + tar.format(version=sys.argv[3]))
" "$f" "$module" "$version" 2>/dev/null
}

# Remove the old image for ONE sidecar whose pin just moved.
#
# The primary-image prune below cannot cover these: it renders <repo>:<module
# version>, and a sidecar carries its own pin. timesketch stayed at 20260630
# across a release while its opensearch went 2.11.0 -> 2.19.5, so the prune
# returned early on old == new and 1.22 GB of opensearch:2.11.0 survived every
# upgrade. Measured on an appliance after a clean 9-module run: 3.64 GB of
# reclaimable images, of which this was the largest single item.
#
# Reads the SAME image_map.py the packager and the boot-time reclaim use, so
# repo names cannot drift between what ships an image and what removes it.
#
# Leans on the identical safety net as the primary prune: several of these
# repos are SHARED between modules (image_map.py says so), and `docker image
# rm` refuses while any container still references the tag. That refusal is
# what makes calling this unconditionally correct rather than risky.
_u_prune_sidecar_image() {
    local module="$1" dep="$2" old="$3"
    [[ -n "$old" && "$old" != "None" ]] || return 0
    local f; f="$(_u_image_map_file)" || return 0

    local old_ref
    old_ref="$(python3 -c "
import sys
ns = {}
exec(open(sys.argv[1], encoding='utf-8').read(), ns)
want = sys.argv[3].lower()
for entry in ns.get('TRANSITIVE_IMAGES', {}).get(sys.argv[2], []):
    dep, img = entry[0], entry[1]
    if dep.lower() == want or want.startswith(dep.lower()):
        print(img.format(tag=sys.argv[4]))
        break
" "$f" "$module" "$dep" "$old" 2>/dev/null)"
    [[ -n "$old_ref" ]] || return 0

    if "${DOCKER_BIN:-docker}" image inspect "$old_ref" >/dev/null 2>&1; then
        "${DOCKER_BIN:-docker}" image rm "$old_ref" >/dev/null 2>&1 \
            && log_info "  cleaned up old sidecar image: ${old_ref}"
    fi
    return 0
}

# Remove <repo>:<old> for every primary image a module owns, once the module
# has genuinely committed to <new>. Never fatal, never even logged as a
# warning on failure: `docker image rm` refuses on its own when the tag is
# still in use or was never pulled locally, and that refusal is exactly the
# safety net that makes calling this unconditionally fine. User-requested
# 2026-06-09 after several GB of obsolete module images piling up on the
# host post-upgrade; the Python engine this replaced had it
# (base.py:remove_old_module_image), the bash rewrite initially did not.
_u_prune_old_module_images() {
    local module="$1" old="$2" new="$3"
    [[ -n "$old" && "$old" != "not installed" && "$old" != "$new" ]] || return 0
    local ref tar old_ref
    while IFS=$'\t' read -r ref tar; do
        [[ -n "$ref" ]] || continue
        old_ref="${ref%:*}:${old}"
        [[ "$old_ref" == "$ref" ]] && continue   # same tag rendered differently; nothing to prune
        if "${DOCKER_BIN:-docker}" image inspect "$old_ref" >/dev/null 2>&1; then
            "${DOCKER_BIN:-docker}" image rm "$old_ref" >/dev/null 2>&1 \
                && log_info "  cleaned up old image: ${old_ref}"
        fi
    done < <(_u_primary_image_refs "$module" "$new")
    return 0
}

# Preflight, called once before the module loop: with no network access, a
# missing image used to surface only when THAT module's own turn came --
# after however many earlier modules had already swapped. Checks every
# module about to upgrade/install against what is already local and what
# the package bundles; a real gap is refused up front, before anything is
# touched, rather than three modules in.
_u_preflight_images() {
    [[ "${INTACT_UPGRADE_OFFLINE:-0}" == "1" ]] || return 0
    local missing=() m ref tar
    for m in "${UPGRADE_ORDER[@]}"; do
        case "${PLAN_ACTION[$m]:-}" in upgrade|install) ;; *) continue ;; esac
        # Still compressed (INTACT_UPGRADE_LAZY_EXTRACT): its images cannot be
        # on disk yet by definition. The whole asset's sha256 was checked before
        # anything was extracted, so its contents are already accounted for --
        # asserting they are unpacked would just defeat the deferral.
        case " ${UPKG_DEFERRED:-} " in *" ${m}="*) continue ;; esac
        while IFS=$'\t' read -r ref tar; do
            [[ -n "$ref" ]] || continue
            _u_image_present "$ref" && continue
            [[ -n "$tar" && -f "${UPKG_DIR}/images/${tar}" ]] && continue
            missing+=("${m}: ${ref} (not present, and ${tar:-no tar} not in the package)")
        done < <(_u_primary_image_refs "$m" "${PLAN_TARGET[$m]}")
    done
    if (( ${#missing[@]} )); then
        log_error "Offline, and this package is missing image(s) it needs:"
        local x; for x in "${missing[@]}"; do log_error "  - ${x}"; done
        return 1
    fi
    return 0
}

# Make an image available, in this order: already local -> load the tar the
# package carries -> pull. A MISSING IMAGE IS FATAL, never a warning: stamping
# a pin for an image that exists nowhere reports "upgraded" and only surfaces
# later when the container will not start. That exact failure is why
# plaso.py:109-131 exists.
_u_ensure_image() {
    local ref="$1" tarname="${2:-}"
    if _u_image_present "$ref"; then
        log_info "  image present: ${ref}"
        return 0
    fi
    if [[ -n "$tarname" && -f "${UPKG_DIR}/images/${tarname}" ]]; then
        log_info "  loading ${tarname} from the package"
        if RUN_HEARTBEAT_QUIET=1 run_with_heartbeat "loading ${tarname}" 1800 \
             bash -c '"$1" load -i "$2" >>"$3" 2>&1' _ "${DOCKER_BIN:-docker}" \
             "${UPKG_DIR}/images/${tarname}" "${LOG_FILE:-/dev/null}"; then
            if _u_image_present "$ref"; then
                # Only now: the layers are in the store, so the tar is dead
                # weight. A failed load falls through and keeps its tar --
                # offline, it is the only copy of this image in existence.
                _U_TAR_FREED["$tarname"]=1
                upkg_release_loaded_tar "${UPKG_DIR}/images/${tarname}"
                return 0
            fi
            log_error "  ${tarname} loaded but ${ref} is still not present"
            u_mark_keep_scratch
            return 1
        fi
        log_error "  could not load ${tarname}"
        u_mark_keep_scratch
        return 1
    fi
    # Loaded and freed earlier in this run, yet the ref is still missing: the
    # package's tar does not contain the image its manifest names. Say so,
    # rather than falling through to a pull that hides a broken package (and
    # cannot work at all offline).
    if [[ -n "$tarname" && -n "${_U_TAR_FREED[$tarname]:-}" ]]; then
        log_error "  ${tarname} was loaded earlier in this run, but ${ref} is still absent"
        log_error "  — the package's tar does not contain the image its manifest names."
        return 1
    fi
    if [[ "${INTACT_UPGRADE_OFFLINE:-0}" == "1" ]]; then
        log_error "  ${ref} is not installed and the package does not carry it"
        return 1
    fi
    log_info "  pulling ${ref}"
    RUN_HEARTBEAT_QUIET=1 run_with_heartbeat "pulling ${ref}" 1800 \
        bash -c '"$1" pull "$2" >>"$3" 2>&1' _ "${DOCKER_BIN:-docker}" "$ref" "${LOG_FILE:-/dev/null}"
}

# Load every image tar in the package whose filename starts with one of the
# given prefixes. Used by modules with several images behind one pin.
# The image-tar filename prefixes a module owns: its PRIMARY_IMAGES *and* its
# TRANSITIVE_IMAGES, read from image_map.py -- the same file the pruner, the
# CI packager and app.py's boot reclaim all read.
#
# WHY THIS EXISTS. Each module used to name its own prefixes by hand, and they
# only covered the module's own images. Every transitive dependency was
# packaged and then never loaded: `iris` loaded "iris-" and left
# rabbitmq-3-management-alpine.tar sitting in the package, `timesketch` loaded
# "timesketch-" and left postgres, opensearch, redis and nginx. Offline, that
# is fatal and it is fatal LATE -- the images load, the pins stamp, the
# certificates generate, and then compose up dies with "No such image:
# rabbitmq:3-management-alpine" (observed 2026-08-11 installing iris from a
# per-module package). It hid for so long because it only bites when the image
# is not already in the local store: any box that had ever run the module
# online had it cached, and CI's dry-run stops before compose up.
#
# volweb was never affected, purely because its deps were renamed
# volweb-postgres-*.tar to avoid colliding with timesketch's postgres-*.tar --
# so the one module whose transitive tars happened to share its own prefix is
# the one that worked. That is luck, not design, and it is why this reads the
# table instead of trusting names.
#
# Prefix, not exact filename: a transitive tar is named for its own version
# ("rabbitmq-3-management-alpine.tar"), which lives in the sidecar pins rather
# than anywhere this function can cheaply resolve. The literal text before the
# first {placeholder} is unambiguous enough -- "nginx-" for timesketch does not
# match "iris-nginx-v2.4.27.tar", because that one starts with "iris-".
_u_module_tar_prefixes() {
    local module="$1"
    local f; f="$(_u_image_map_file)" || return 1
    python3 -c "
import sys
ns = {}
exec(open(sys.argv[1], encoding='utf-8').read(), ns)
mod = sys.argv[2]
tars = [t for _img, t in (ns.get('PRIMARY_IMAGES', {}).get(mod) or [])]
tars += [t for _dep, _pat, t in (ns.get('TRANSITIVE_IMAGES', {}).get(mod) or [])]
seen = []
for t in tars:
    p = t.split('{')[0]
    if p and p not in seen:
        seen.append(p)
print('\n'.join(seen))
" "$f" "$module" 2>/dev/null
}

# Load every image tar the package carries for <module>, primary and
# transitive. Falls back to the caller's literal prefixes when image_map.py
# cannot be read, so a module with no table entry still behaves as before.
_u_load_module_images() {
    local module="$1"; shift
    local prefixes=()
    local p
    while IFS= read -r p; do
        [[ -n "$p" ]] && prefixes+=("$p")
    done < <(_u_module_tar_prefixes "$module")
    if (( ${#prefixes[@]} == 0 )); then
        log_warn "  no image map entry for ${module}; falling back to built-in prefixes"
        prefixes=("$@")
    fi
    _u_load_tars_matching "${prefixes[@]}" || return 1
    # Everything the package had for this module is now loaded. Prove the set is
    # actually complete before the module tries to start on it.
    _u_verify_sidecar_images "$module"
}

# ---------------------------------------------------------------------------
# _u_verify_sidecar_images <module>
#
# Every sidecar version stamped into the module's .env must have its image in
# the local store BEFORE compose runs. Every module brings itself up with
# `--pull never`, so a missing image is fatal online exactly as it is offline --
# the only difference is whether the operator gets a clear sentence here or the
# bare `Error response from daemon: No such image: …` from compose after the
# stack is already down.
#
# This is the apply-side half of the 0615 -> 0813 timesketch failure: the pin
# OPENSEARCH_VERSION 2.11.0 -> 2.19.5 was stamped, opensearch-2.19.5.tar WAS in
# the package, and it still never loaded because the tar-prefix selection had
# fallen back to "timesketch-" only. Nothing checked the two agreed.
_u_verify_sidecar_images() {
    local module="$1"
    local mapf; mapf="$(_u_image_map_file)" || return 0

    local envf
    [[ "$module" == "intact" ]] && envf="${SCRIPT_DIR}/modules/backend/.env" \
                                || envf="$(_u_env_file "$module")"
    [[ -f "$envf" ]] || return 0

    local pairs; pairs="$(_u_sidecar_pairs "$module")"
    [[ -n "$pairs" ]] || return 0

    local missing=() pair env_var rest man_key tag ref
    for pair in $pairs; do
        env_var="${pair%%:*}"
        rest="${pair#*:}"
        man_key="${rest%%:*}"

        tag="$(read_env_var "$envf" "$env_var" 2>/dev/null || echo '')"
        [[ -n "$tag" && "$tag" != "None" ]] || continue

        # The repo:tag pattern for this dep, straight from image_map.py.
        ref="$(python3 -c "
import sys
ns = {}
exec(open(sys.argv[1], encoding='utf-8').read(), ns)
for dep, pat, _tar in (ns.get('TRANSITIVE_IMAGES', {}).get(sys.argv[2]) or []):
    if dep == sys.argv[3]:
        print(pat.replace('{tag}', sys.argv[4]))
        break
" "$mapf" "$module" "$man_key" "$tag" 2>/dev/null)"
        [[ -n "$ref" ]] || continue

        "${DOCKER_BIN:-docker}" image inspect "$ref" >/dev/null 2>&1 \
            || missing+=("${ref} (${env_var}=${tag})")
    done

    (( ${#missing[@]} )) || return 0
    log_error "  ${module}: sidecar image(s) pinned but not present:"
    local m
    for m in "${missing[@]}"; do log_error "    - ${m}"; done
    log_error "  The package did not carry these, or they were not selected for"
    log_error "  loading. compose runs with --pull never, so it would fail on the"
    log_error "  first of them with a bare 'No such image' after the stack is down."
    return 1
}

_u_load_tars_matching() {
    local prefix f n=0
    for prefix in "$@"; do
        for f in "${UPKG_DIR}"/images/${prefix}*.tar; do
            [[ -f "$f" ]] || continue
            log_info "  loading $(basename "$f")"
            if RUN_HEARTBEAT_QUIET=1 run_with_heartbeat "loading $(basename "$f")" 1800 \
                bash -c '"$1" load -i "$2" >>"$3" 2>&1' _ "${DOCKER_BIN:-docker}" \
                "$f" "${LOG_FILE:-/dev/null}"; then
                n=$((n + 1))
                # Free as we go. This is the bulk loader -- a module's primary
                # AND transitive images (postgres, opensearch, redis, rabbitmq,
                # nginx) -- so it is where the tars pile up fastest.
                _U_TAR_FREED["$(basename "$f")"]=1
                upkg_release_loaded_tar "$f"
            else
                # Keep it: a retry re-runs only the load, and offline this tar
                # is the only copy of the image.
                u_mark_keep_scratch
            fi
        done
    done
    log_info "  loaded ${n} image tar(s) from the package"
    return 0
}

# ---------------------------------------------------------------------------
# _u_stamp_transitive <module>
#
# Sidecar pins: OpenSearch, Postgres, Redis, RabbitMQ, nginx, tusd. These are
# NOT the module's own version -- they are the versions of the containers it
# runs alongside, and every one of them is interpolated by the module's
# compose file as ${VAR:?...}.
#
# Without this an upgrade moves the application image and leaves its sidecars
# on the old pins, silently: the compose file still resolves, the stack still
# comes up, and Timesketch 20261201 ends up talking to the OpenSearch 2.19.5
# it was never tested against. Nothing errors. That is why the Python did this
# before every compose-up (base.py:stamp_transitive_env_from_manifest) and why
# its absence here was a real gap rather than a missing nicety.
#
# The MANIFEST wins over config.yaml. config.yaml only carries the new sidecar
# pins after the `intact` module has merged them in, and intact can be skipped
# (--only elk) or can fail -- in either case config.yaml still holds the OLD
# values while the package plainly states the new ones.
# The one sidecar table: "<ENV_VAR>:<image_map dep>:<config.yaml versions key>".
# Read by _u_stamp_transitive (writes .env) and _u_verify_sidecar_images (checks
# the image is present). One table so the stamper and the verifier can never
# drift into disagreeing about what a module's sidecars even are.
_u_sidecar_pairs() {
    case "$1" in
        timesketch) printf '%s\n' "OPENSEARCH_VERSION:opensearch:timesketch_opensearch" \
                                  "POSTGRES_VERSION:postgres:timesketch_postgres" \
                                  "REDIS_VERSION:redis:timesketch_redis" \
                                  "NGINX_VERSION:nginx:timesketch_nginx" ;;
        iris)       printf '%s\n' "RABBITMQ_VERSION:rabbitmq:iris_rabbitmq" ;;
        volweb)     printf '%s\n' "VOLWEB_POSTGRES_VERSION:postgres:volweb_postgres" \
                                  "VOLWEB_REDIS_VERSION:redis:volweb_redis" ;;
        intact)     printf '%s\n' "TUSD_VERSION:tusd:backend_tusd" ;;
        *)          return 0 ;;
    esac
}

_u_stamp_transitive() {
    local module="$1"
    local pairs=() pair env_var cfg_key value src
    while IFS= read -r pair; do
        [[ -n "$pair" ]] && pairs+=("$pair")
    done < <(_u_sidecar_pairs "$module")
    (( ${#pairs[@]} )) || return 0

    local envf
    [[ "$module" == "intact" ]] && envf="${SCRIPT_DIR}/modules/backend/.env" \
                                || envf="$(_u_env_file "$module")"
    [[ -f "$envf" ]] || { log_warn "  no ${envf} to stamp sidecar pins into"; return 0; }

    local n=0
    for pair in "${pairs[@]}"; do
        env_var="${pair%%:*}"
        local rest="${pair#*:}"
        local man_key="${rest%%:*}"
        cfg_key="${rest#*:}"

        value="$(_u_manifest_transitive "$module" "$man_key" "$env_var")"
        src="package manifest"
        if [[ -z "$value" ]]; then
            value="$(read_config "['versions']['${cfg_key}']" 2>/dev/null || echo '')"
            [[ "$value" == "None" ]] && value=""
            src="config.yaml"
        fi
        if [[ -z "$value" ]]; then
            # Loud, because the compose file's ${VAR:?...} will fail the very
            # next step and the reason would otherwise be a bare compose error.
            log_warn "  no value for ${env_var} (manifest or versions.${cfg_key}); leaving it as-is"
            continue
        fi
        local current; current="$(read_env_var "$envf" "$env_var" 2>/dev/null || echo '')"
        if [[ "$current" != "$value" ]]; then
            update_env_var "$envf" "$env_var" "$value" || return 1
            log_info "  sidecar pin ${env_var}: ${current:-unset} -> ${value} (from ${src})"
            n=$((n + 1))
            # A sidecar that moved leaves its old image behind. This is the only
            # place that knows the transition: _u_prune_old_module_images keys
            # off the MODULE's version, and a sidecar has its own pin. So
            # timesketch could go 20260630 -> 20260630 (module unchanged, prune
            # returns early) while opensearch went 2.11.0 -> 2.19.5, and the
            # 1.22 GB 2.11.0 image stayed on the box forever.
            _u_prune_sidecar_image "$module" "$man_key" "$current"
        fi
    done
    (( n == 0 )) && log_info "  sidecar pins already current"
    return 0
}

# contents.transitive_versions.<module>.<dep> from the package manifest.
# _u_manifest_transitive <module> <dep> [env var]: the packager keys volweb's by
# env var (VOLWEB_POSTGRES_VERSION), which a prefix match on 'postgres' misses.
_u_manifest_transitive() {
    [[ -f "${UPKG_MANIFEST:-}" ]] || return 0
    python3 - "$UPKG_MANIFEST" "$1" "$2" "${3:-}" <<'PY' 2>/dev/null
import json, sys
try:
    m = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
tv = ((m.get("contents") or {}).get("transitive_versions") or {}).get(sys.argv[2]) or {}
# Accept either the dep name ('postgres') or the env var ('POSTGRES_VERSION')
# as the key: the CI packager has emitted both shapes over time.
v = tv.get(sys.argv[3])
if v is None and sys.argv[4]:
    v = tv.get(sys.argv[4])
if v is None:
    for k, val in tv.items():
        if k.lower().startswith(sys.argv[3].lower()):
            v = val
            break
print(v if v is not None else "")
PY
}

# Stamp one or more KEY=value pins, failing if any write fails.
_u_stamp() {
    local envf="$1"; shift
    local pair
    for pair in "$@"; do
        update_env_var "$envf" "${pair%%=*}" "${pair#*=}" || return 1
    done
    return 0
}

# Take an ordinary named-volume pg_dump. Best-effort by contract: the caller
# decides whether a failed dump is fatal (it is for Timesketch, where the
# next step may wipe the volume; it is not for IRIS, whose volume is never
# touched). Empty output is treated as failure -- a 0-byte .sql is worse than
# no dump, because it looks like one.
#
# No `exec -t`: a TTY merges the container's stderr into the dump and turns
# every newline into CRLF, so the "backup" did not restore.
_u_pg_dump() {
    local container="$1" user="$2" db="$3" out="$4"
    mkdir -p "$(dirname "$out")" 2>/dev/null
    if ! RUN_HEARTBEAT_QUIET=1 run_with_heartbeat "pg_dump ${db}" 900 \
            bash -c '"$1" exec "$2" pg_dump -U "$3" -d "$4" > "$5" 2>>"$6"' \
            _ "${DOCKER_BIN:-docker}" "$container" "$user" "$db" "$out" "${LOG_FILE:-/dev/null}"; then
        rm -f "$out"
        log_warn "  pg_dump of ${db} failed"
        return 1
    fi
    if [[ ! -s "$out" ]]; then
        rm -f "$out"
        log_warn "  pg_dump of ${db} produced an empty file"
        return 1
    fi
    log_info "  database backup: ${out} ($(_human_size "$(stat -c%s "$out")"))"
    return 0
}

_u_backup_dir() {
    echo "${SCRIPT_DIR}/backups/$1"
}
