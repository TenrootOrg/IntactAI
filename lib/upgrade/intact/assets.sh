#!/bin/bash
# Intact.AI upgrade — sidecar compose files and the files they bind-mount.
#
# THE MOUNT ASSET RULE: if a compose file arrives referencing a bind-mounted
# file that is not on disk, Docker fabricates an empty DIRECTORY at the mount
# path and the container dies with exit 126. So the compose file and its
# assets have to land together.
# Whether config.yaml has this module switched on. `backend` and `nginx` are
# the platform itself and have no entry, so they always count as enabled.
_intact_module_is_enabled() {
    local m="$1"
    case "$m" in backend|nginx) return 0 ;; esac
    local v
    v="$(read_config "['modules']['${m}']['enabled']" 2>/dev/null || echo "")"
    case "$v" in True|true|1|yes) return 0 ;; *) return 1 ;; esac
}

# Timesketch's compose REQUIRES secrets/sso.env (lib/modules/timesketch.sh
# _ts_write_sso_env): its absence is how the planner re-applies timesketch to
# switch header SSO on. A run that leaves timesketch out (--skip timesketch, or
# --only without it) never writes it, and the refreshed compose then refused to
# start Timesketch at all (upgrade review, 2026-11-30). Write the "off" marker
# then: Timesketch starts as before, SSO off; `--only timesketch` turns it on.
_intact_ts_sso_marker() {
    local f="${SCRIPT_DIR}/modules/timesketch/secrets/sso.env"
    [[ -e "$f" ]] && return 0
    _intact_module_is_enabled timesketch || return 0
    local in_run=1
    [[ ",${UPGRADE_SKIP:-}," == *",timesketch,"* ]] && in_run=0
    [[ -n "${UPGRADE_ONLY:-}" && ",${UPGRADE_ONLY}," != *",timesketch,"* ]] && in_run=0
    (( in_run )) && return 0
    mkdir -p "$(dirname "$f")" && ( umask 077; printf 'INTACT_SSO_HEADER=off\n' > "$f" ) \
        && log_info "  timesketch is not in this run: wrote secrets/sso.env (SSO off) so it still starts"
}

# THE SIDECAR REFRESH IS PART OF INTACT'S TRANSACTION. Compose files, their
# mount assets (nginx.conf is copied in place) and module code files it
# replaced or created used to stay new after an intact rollback, beside the old
# backend. data/upgrade-backups/ cannot undo that: it holds replaced files from
# every run ever, and nothing for files a run created. So each one is recorded
# under the rollback snapshot before it is touched -- the original under
# sidecars/files/<path>, or a marker under sidecars/new/<path> when there was
# none. Files, not a variable: the refresh runs under --timeout, a subshell.
# First touch wins, so a second write in the same run keeps the true original.
_INTACT_SIDECAR_SNAP=""
_intact_keep_for_rollback() {
    local d="$1" root="${_INTACT_SIDECAR_SNAP:-}" rel
    [[ -n "$root" ]] || return 0
    rel="${d#"${SCRIPT_DIR}/"}"
    [[ "$rel" == /* ]] && return 0
    [[ -e "${root}/files/${rel}" || -e "${root}/new/${rel}" ]] && return 0
    if [[ -f "$d" ]]; then
        mkdir -p "$(dirname "${root}/files/${rel}")" && cp -p "$d" "${root}/files/${rel}"
    else
        mkdir -p "$(dirname "${root}/new/${rel}")" && : > "${root}/new/${rel}"
    fi
}

# Called from _intact_restore. Restores in place (restore_file_from_backup keeps
# the inode, which bind mounts and env_file sources need) and removes what the
# run created.
_intact_restore_sidecars() {
    local root="$1/sidecars" rel rc=0
    [[ -d "$root" ]] || return 0
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        restore_file_from_backup "${SCRIPT_DIR}/${rel}" "${root}/files/${rel}" || rc=1
    done < <(cd "${root}/files" 2>/dev/null && find . -type f -printf '%P\n')
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        rm -f "${SCRIPT_DIR}/${rel}" || rc=1
    done < <(cd "${root}/new" 2>/dev/null && find . -type f -printf '%P\n')
    (( rc )) && log_warn "  could not restore every sidecar file from ${root}"
    log_info "  restored the sidecar compose files, assets and .env files"
    return $rc
}

_intact_refresh_sidecars() {
    local src="$1" m n=0
    # Derived from the package, not a hand-kept list. The eight names that used
    # to be spelled out here happened to equal the set of modules with a
    # compose file, so it was correct and silently fragile: a module added in a
    # later release would ship its compose and none of the files that compose
    # bind-mounts, which is the exact shape of the elk failure this function
    # exists to prevent. Sorted so the log reads the same way twice.
    for m in $(cd "${src}/modules" 2>/dev/null && \
               find . -maxdepth 1 -mindepth 1 -type d -printf '%P\n' 2>/dev/null | sort); do
        local s="${src}/modules/${m}/docker-compose.yaml"
        local d="${SCRIPT_DIR}/modules/${m}/docker-compose.yaml"
        [[ -f "$s" ]] || continue
        if ! cmp -s "$s" "$d"; then
            mkdir -p "$(dirname "$d")"
            _intact_keep_for_rollback "$d" || return 1
            cp -p "$s" "$d" || return 1
            n=$((n + 1))
            log_info "    refreshed modules/${m}/docker-compose.yaml"
            _intact_note_refreshed "$m"
        fi
        _intact_deliver_mount_assets "${src}/modules/${m}" "${SCRIPT_DIR}/modules/${m}" "$d" || return 1
        _intact_refresh_module_code "${src}/modules/${m}" "${SCRIPT_DIR}/modules/${m}" "$m" || return 1
    done
    log_info "  refreshed ${n} sidecar compose file(s)"
    return 0
}

# ---------------------------------------------------------------------------
# _intact_refresh_module_code <package module dir> <box module dir> <name>
#
# The module's BUILD INPUTS -- Dockerfile, entrypoint.sh and the helper scripts
# beside them. An upgrade replaces the platform's own code (modules/backend,
# nginx/html, lib/, scripts/, install.sh) but used to leave these untouched,
# and lib/upgrade/velociraptor/image.sh runs `docker compose build` in this
# very directory. So a release that fixed modules/velociraptor/Dockerfile or
# entrypoint.sh rebuilt the image on the box FROM THE OLD ONES, and the fix
# never arrived -- the same silent staleness as the logstash pipeline, one
# level up.
#
# DEPTH 1 ONLY, and that is the safety property, not a shortcut. Everything
# that carries per-box state lives in a SUBdirectory:
#
#   config/             velociraptor's server config and its CA, timesketch's
#                       runtime LLM settings   (the mount-asset path above
#                       handles what the package legitimately ships there,
#                       with backups)
#   secrets/            generated passwords
#   clients/            the MSI/deb installers generated for this box
#   bundled_artifacts/  baked into the velociraptor image, which arrives as
#                       its package tar (plan.sh always re-applies velociraptor)
#
# Staying at depth 1 means none of those can be touched here. No deletion
# either: only files the package actually ships are considered, so anything
# local simply stays.
# ---------------------------------------------------------------------------
_intact_refresh_module_code() {
    local psrc="$1" pdst="$2" name="$3" f base d n=0
    [[ -d "$psrc" ]] || return 0

    while IFS= read -r f; do
        base="$(basename "$f")"
        # docker-compose.yaml is refreshed by the caller; .env is the
        # operator's and is never shipped over.
        case "$base" in
            docker-compose.yaml|.env|.env.*) continue ;;
        esac
        d="${pdst}/${base}"
        if [[ ! -f "$d" ]] || ! cmp -s "$f" "$d"; then
            mkdir -p "$pdst" 2>/dev/null
            if [[ -f "$d" ]]; then
                local keep="${SCRIPT_DIR}/data/upgrade-backups/${name}/${base}"
                mkdir -p "$(dirname "$keep")" 2>/dev/null
                cp -p "$d" "$keep" 2>/dev/null
            fi
            _intact_keep_for_rollback "$d" || return 1
            cp -p "$f" "$d" || return 1
            n=$((n + 1))
            log_info "    refreshed modules/${name}/${base}"
        fi
    done < <(find "$psrc" -maxdepth 1 -type f 2>/dev/null | sort)

    (( n )) && { log_info "    modules/${name}: ${n} code file(s) refreshed"; _intact_note_refreshed "$name"; }
    return 0
}

# A module whose compose or code files were just replaced runs on the OLD ones
# until it is recreated, and a module that is not moving this run never is: on
# 2026-11-16 a 20261021 -> 20261116 upgrade wrote IRIS's and Timesketch's
# 127.0.0.1-only port bindings to disk while both kept publishing 0.0.0.0
# (8443 and 5000, past nginx's login), because their versions had not changed.
# The refresh runs under u_do --timeout, a subshell, so it can only write the
# names down (_INTACT_REFRESHED, a file); _intact_reapply_refreshed reads them
# in the main shell once intact has committed -- a rollback puts the old files
# back, and then there is nothing to re-apply.
_intact_note_refreshed() {
    [[ -n "${_INTACT_REFRESHED:-}" ]] && echo "$1" >>"$_INTACT_REFRESHED"
    return 0
}

# Turn the refreshed modules that this run would leave alone back into
# upgrades: same version, so the module's own code just re-applies it (its
# health checks, rollback and passwords included) -- the path the GUI's
# "reinstall" tick takes. Not one excluded by --skip or disabled in config.yaml.
# "excluded by --only" IS re-applied: its files are already replaced either way,
# and the dashboard's --only is only the list of what its plan saw moving --
# but only a module that is enabled, installed and staying at its version:
# plan_build labels --only BEFORE it looks at any of that, so the label also
# covers a switched-off tool, an unticked install and a version change the
# operator left out (one that never went through the downgrade or disk checks).
# velociraptor: plan.sh re-applies it whenever --only does not leave it out.
# The 20261116 dashboard's Import modal does leave it out -- it ticks only rows
# whose version changes -- so here it is taken back in when the package really
# carries its image (offline / Import). An online --only run did not download
# that asset, and a re-apply without it is only a restart onto the old image.

# True when every SIDECAR image a re-apply of <module> would need is available
# -- already in the local store, or carried as a tar in this package. A
# re-apply recreates containers with `--pull never` (modules/*.sh), so an image
# that is neither present nor packaged is a guaranteed "No such image" at
# container-create, after which the module rolls back. Only sidecars are
# checked: a re-apply keeps the module at its OWN version (its primary images
# are already present), while a release can move a sidecar pin under it.
#
# Inert (ready) with no package manifest: that is the pre-package legacy path
# and every planner unit test that drives this without one, and the modern
# crash this guards always has a manifest. Resolves each sidecar's TARGET tag
# exactly as _u_stamp_transitive does (manifest, then versions.<cfg_key>),
# renders its image ref/tar via image_map.py, then checks the store and the
# package. Any resolution gap errs toward ready, never toward a false skip.
_intact_reapply_images_ready() {
    local module="$1"
    [[ -f "${UPKG_MANIFEST:-}" ]] || return 0
    # Still compressed until its own turn (INTACT_UPGRADE_LAZY_EXTRACT): the
    # tars are in the package, just not on disk yet.
    [[ " ${UPKG_DEFERRED:-} " == *" ${module}="* ]] && return 0
    local mapf; mapf="$(_u_image_map_file)" || return 0
    local pair env_var rest dep cfg_key tag out ref tar
    while IFS= read -r pair; do
        [[ -n "$pair" ]] || continue
        env_var="${pair%%:*}"; rest="${pair#*:}"; dep="${rest%%:*}"; cfg_key="${rest#*:}"
        tag="$(_u_manifest_transitive "$module" "$dep" "$env_var")"
        if [[ -z "$tag" ]]; then
            tag="$(read_config "['versions']['${cfg_key}']" 2>/dev/null || echo '')"
            [[ "$tag" == "None" ]] && tag=""
        fi
        [[ -n "$tag" ]] || continue
        out="$(python3 -c "
import sys
ns = {}
exec(open(sys.argv[1], encoding='utf-8').read(), ns)
for d, pat, tarpat in (ns.get('TRANSITIVE_IMAGES', {}).get(sys.argv[2]) or []):
    if d == sys.argv[3]:
        print(pat.replace('{tag}', sys.argv[4]), tarpat.replace('{tag}', sys.argv[4]))
        break
" "$mapf" "$module" "$dep" "$tag" 2>/dev/null)"
        ref="${out%% *}"; tar="${out##* }"
        [[ -n "$ref" ]] || continue
        _u_image_present "$ref" && continue
        [[ -n "$tar" && -f "${UPKG_DIR:-/nonexistent}/images/${tar}" ]] && continue
        return 1
    done < <(_u_sidecar_pairs "$module")
    return 0
}

_intact_reapply_refreshed() {
    local f="$1" m why
    for m in $(printf '%s\n' "${!PLAN_ACTION[@]}" | sort); do
        case "${PLAN_ACTION[$m]:-}" in
            noop:*) ;;
            "skip:excluded by --only")
                _plan_module_enabled "$m" || continue
                [[ -n "${PLAN_CURRENT[$m]:-}" && "${PLAN_CURRENT[$m]}" == "${PLAN_TARGET[$m]:-}" ]] || continue ;;
            *) continue ;;
        esac
        declare -F "upgrade_module_${m}" >/dev/null || continue
        if [[ "$m" == velociraptor ]]; then
            [[ "${PLAN_ACTION[$m]}" == "skip:excluded by --only" ]] || continue
            [[ -f "${UPKG_DIR:-/nonexistent}/images/velociraptor-${PLAN_TARGET[$m]}.tar" \
               || " ${UPKG_DEFERRED:-} " == *" velociraptor="* ]] || continue
            why="its image bakes Intact's artifacts"
        elif [[ -s "$f" ]] && grep -qx "$m" "$f"; then
            why="this release changed its files"
        elif _intact_compose_drifted "$m"; then
            why="its containers no longer match its compose file"
        else
            continue
        fi
        # A re-apply recreates the module's containers under `--pull never`, so
        # a sidecar pin this release moves under the module (volweb's redis,
        # timesketch's opensearch/postgres/redis/nginx, iris's rabbitmq) needs
        # that sidecar's NEW image on the box. An online `--only` run that left
        # this module out never downloaded its image asset, so the new image is
        # nowhere and compose would die with a bare "No such image". The
        # velociraptor branch above already refuses for its own image; this is
        # the same refusal for the sidecars. Observed: an online `--only`
        # upgrade re-applied volweb for changed files and bumped redis 7 ->
        # 7.4.9 with no redis:7.4.9 anywhere (2026-12-21).
        if ! _intact_reapply_images_ready "$m"; then
            log_info "  ${m}: ${why}, but an image its sidecar pins now need is not in this package — not re-applying (a full or air-gapped upgrade carries it)"
            continue
        fi
        PLAN_ACTION[$m]="upgrade"
        PLAN_NOTE[$m]="${why}, re-applied"
        U_STEP_TOTAL=$(( ${U_STEP_TOTAL:-0} + 1 ))
        log_info "  ${m}: ${why} — re-applying it so its containers use them"
    done
    return 0
}

# A box upgraded by an engine without the re-apply above already has the new
# compose files on disk, so "this run changed them" never fires again there:
# 20261116 boxes kept IRIS's and Timesketch's 0.0.0.0 ports after a second
# upgrade. Compare the running containers with the compose file instead --
# only published ports and mount targets. Not compose's config-hash label: it
# also differed on every untouched ELK container of that box (env/compose
# version noise), which would restart every module on every upgrade.
# 0 = drifted. Any error (no compose, a missing secret file) = not drifted.
_intact_compose_drifted() {
    local dir="${SCRIPT_DIR}/modules/$1"
    [[ -f "$dir/docker-compose.yaml" ]] || return 1
    ( cd "$dir" && INTACT_DOCKER="${DOCKER_BIN:-docker}" timeout 120 python3 -c '
import json, os, subprocess, sys
d = os.environ["INTACT_DOCKER"]
def run(*a):
    r = subprocess.run([d, *a], capture_output=True, text=True)
    return r.stdout if r.returncode == 0 else ""
try:
    services = json.loads(run("compose", "config", "--format", "json")).get("services") or {}
except ValueError:
    sys.exit(1)
for name, svc in services.items():
    want = {"%s:%s->%s/%s" % (p.get("host_ip") or "0.0.0.0", p["published"], p["target"], p.get("protocol") or "tcp")
            for p in svc.get("ports") or [] if p.get("published")}
    for cid in run("compose", "ps", "-a", "-q", name).split():
        try:
            c = json.loads(run("inspect", cid))[0]
        except (ValueError, IndexError):
            continue
        have = {"%s:%s->%s" % (b.get("HostIp") or "0.0.0.0", b.get("HostPort"), k)
                for k, bs in ((c.get("HostConfig") or {}).get("PortBindings") or {}).items() for b in bs or []}
        mounts = {m.get("Destination") for m in c.get("Mounts") or []}
        if have != want or any(v.get("target") not in mounts for v in svc.get("volumes") or []):
            sys.exit(0)
sys.exit(1)
' )
}

# Deliver every host-side bind-mount source the compose file names, when the
# package carries one and the destination is missing or is the empty directory
# Docker fabricated last time.
_intact_deliver_mount_assets() {
    local psrc="$1" pdst="$2" compose="$3"
    local rel
    while IFS= read -r rel; do
        [[ -n "$rel" ]] || continue
        local s="${psrc}/${rel}" d="${pdst}/${rel}"

        # A bind-mounted DIRECTORY of config, e.g. elk's ./config/pipeline.
        #
        # This used to fall straight into the "nothing to deliver" branch
        # below, which only ever accepted a regular file -- so the contents of
        # any mounted directory were frozen at whatever the box first
        # installed, and a config fix shipped in a later release never
        # arrived. Found on a real 0726 -> current upgrade: `main` had added
        # `user`/`password` to logstash's elasticsearch output, the box kept
        # 0726's credential-less main.conf, and logstash crash-looped on 401
        # "missing authentication credentials for REST request" after an
        # upgrade that otherwise reported success.
        #
        # Same policy as a single file, applied per file inside: keep a copy
        # under data/upgrade-backups, then overwrite. That is a real judgement
        # call, because some of these directories also hold state written at
        # runtime (modules/timesketch/config is mounted rw for LLM settings),
        # so this can overwrite an operator's edit to a file the package also
        # ships. Leaving them stale is the worse failure: it silently withholds
        # every config fix a release makes, and it surfaces later as an
        # unrelated container crash-looping. The backup is what makes it
        # recoverable.
        if [[ -d "$s" ]]; then
            local sub
            while IFS= read -r sub; do
                [[ -n "$sub" ]] || continue
                local ss="${s}/${sub}" dd="${d}/${sub}"
                if [[ ! -f "$dd" ]] || ! cmp -s "$ss" "$dd"; then
                    mkdir -p "$(dirname "$dd")" 2>/dev/null
                    if [[ -f "$dd" ]]; then
                        local dkeep="${SCRIPT_DIR}/data/upgrade-backups/$(basename "$pdst")/${rel}/${sub}"
                        mkdir -p "$(dirname "$dkeep")" 2>/dev/null
                        cp -p "$dd" "$dkeep" 2>/dev/null
                    fi
                    _intact_keep_for_rollback "$dd" || return 1
                    cp -p "$ss" "$dd" || return 1
                    log_info "    delivered ${rel}/${sub}"
                fi
            done < <(cd "$s" && find . -type f -printf '%P\n' 2>/dev/null)
            continue
        fi

        if [[ ! -e "$s" || ! -f "$s" ]]; then
            # The package has nothing to deliver here. If the box has
            # nothing either, `docker compose up` will fabricate an EMPTY
            # DIRECTORY at this path -- and if the container expects a FILE
            # there, that is the exact exit-126 crash loop the cleanup
            # branch below exists to recover FROM on a later run. Naming it
            # now, before compose ever runs, turns that into a warning
            # instead of a mystery.
            # Only worth saying for a module that actually runs here. The
            # refresh walks every module's compose so a later-enabled one is
            # current, which means on a box with (say) only portainer up it was
            # warning about timesketch's llm_providers mount -- a module with
            # no containers, no data and nothing to break. Noise in an upgrade
            # log is not free: it trains people to skim past the line that
            # matters.
            if [[ -e "$d" ]] || ! _intact_module_is_enabled "$(basename "$pdst")"; then
                continue
            fi
            log_warn "    ${rel} is referenced by ${compose} but neither the package nor this box has it -- compose may fabricate an empty directory there"
            continue
        fi
        if [[ -d "$d" ]]; then
            if [[ -z "$(ls -A "$d" 2>/dev/null)" ]]; then
                # Docker's fabricated empty directory. Removing it is what
                # turns an exit-126 crash loop back into a working container.
                rmdir "$d" 2>/dev/null && log_info "    removed the empty directory Docker created at ${rel}"
            else
                log_warn "    ${rel} is a non-empty directory but the package ships a file; leaving it"
                continue
            fi
        fi
        if [[ ! -f "$d" ]] || ! cmp -s "$s" "$d"; then
            mkdir -p "$(dirname "$d")" 2>/dev/null
            # Keep what was there, under data/upgrade-backups, never beside
            # the original where it would be picked up as config.
            if [[ -f "$d" ]]; then
                local keep="${SCRIPT_DIR}/data/upgrade-backups/$(basename "$pdst")/${rel}"
                mkdir -p "$(dirname "$keep")" 2>/dev/null
                cp -p "$d" "$keep" 2>/dev/null
            fi
            _intact_keep_for_rollback "$d" || return 1
            cp -p "$s" "$d" || return 1
            log_info "    delivered ${rel}"
        fi
        # Verify what was just written is actually there and matches --
        # `cp`'s own exit code already covers most of this, but a race with
        # something else touching ${d} between the copy and now (a
        # concurrent recreate, a symlink resolving unexpectedly) would
        # otherwise go unnoticed until the container fails to start.
        if [[ ! -f "$d" ]] || ! cmp -s "$s" "$d"; then
            log_error "    ${rel} does not match the package after delivery"
            return 1
        fi
    done < <(grep -oE '^\s*-\s*\./[^:]+:' "$compose" 2>/dev/null | sed 's/^[[:space:]]*-[[:space:]]*\.\///; s/:$//')
    return 0
}
