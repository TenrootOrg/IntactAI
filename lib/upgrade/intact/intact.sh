#!/bin/bash
# Intact.AI upgrade — the platform itself (backend + frontend + sidecar files).
#
# This module is the reason the whole engine moved to the host. Inside the
# container it was replacing, swapping the backend needed a two-phase
# awaiting_restart handoff, an upgrade_state table that survived the restart,
# a detached helper container spawned from the outgoing image, a 120s x2
# watchdog, a boot-time self-heal and a source fingerprint -- about 1,475
# lines whose entire job was surviving its own suicide.
#
# From the host the backend is just another container. Mirror the new tree in,
# check it compiles, `compose up -d backend`, poll /api/health. What is kept is
# the part that protected the OPERATOR rather than the upgrader: a snapshot of
# the tree, a compile gate before anything restarts, and a restore on failure.
#
# Runs FIRST in UPGRADE_ORDER, always: it carries the new sidecar compose
# files and the versions merge that every later module reads its pins from.
#
# Sibling files: config.sh (the version-pin merge, schema migration, and
# post-merge validation), tree.sh (snapshot/restore/mirror of the backend,
# frontend, and the upgrade engine itself -- lib/, scripts/, install.sh),
# assets.sh (sidecar compose files and their bind-mount assets), image.sh (the
# backend image, the compile gate, and the actual swap).

upgrade_module_intact() {
    local target="$1"
    local src=""
    local snap="${SCRIPT_DIR}/data/tmp/intact-rollback-$(date +%Y%m%d_%H%M%S)"
    local envf="${SCRIPT_DIR}/modules/backend/.env"
    local bak=""

    u_begin intact

    # Before anything else touches the tree: per-box state moves into
    # data/state/ with symlinks left behind, so the files an upgrade must never
    # lose stop living among the files an upgrade replaces. Registered in
    # lib/state_registry.sh. First step of the first module, so every later
    # compose up in this run sees the migrated layout.
    u_do "persist per-box state" -- _u_state_migrate
    u_undo "_u_state_unmigrate"

    # New layout first, legacy second. Packages cut before the tarball change
    # carry source/backend + source/frontend instead of source/intact.
    if [[ -d "${UPKG_DIR}/source/intact" ]]; then
        src="${UPKG_DIR}/source/intact"
    elif [[ -d "${UPKG_DIR}/source/backend" ]]; then
        src="${UPKG_DIR}/source"
        log_info "  package uses the legacy source/{backend,frontend} layout"
    else
        log_error "  package carries no source tree; cannot upgrade the platform"
        UPGRADE_FAILED+=("intact — no source tree in the package")
        # Not u_end: nothing was ever u_do'd, so there is no undo stack to
        # unwind and no container state worth health-probing. But U_MODULE
        # must not stay "intact" past this return -- every OTHER exit from a
        # module function goes through u_end, which is what clears it, and
        # skipping that here left it dangling for whatever ran next to
        # potentially see.
        U_MODULE=""
        U_UNDO=()
        return 1
    fi

    # 1. Merge the release's pins into the versions record, then run the
    #    config.yaml schema migrations that are safe under the OLD backend (the
    #    rest run after the swap, below). The undo is registered first and so
    #    runs LAST, after the tree and .env restores, which leaves the record
    #    agreeing with the restored .env.
    u_undo "_intact_unmerge_versions"
    u_do "merge version pins into the versions record" -- _intact_merge_versions "$src"
    u_do "apply config.yaml schema migrations" -- _intact_config_migrations
    # Seed BEFORE validating. The merge above only carries module-primary pins;
    # a box older than a sidecar pin (0615 has no versions.backend_tusd) would
    # otherwise fail validation on a key nothing on this path ever adds.
    u_do "seed sidecar pins this release expects" -- _intact_seed_missing_pins "$src"
    # Same reasoning one level up: nothing on the forward path has ever carried
    # an options: key onto an existing box, so a 0615 box reached 0818 with no
    # options.github_token at all and every GitHub call anonymous at 60/hr.
    u_do "seed options this release expects" -- _intact_seed_missing_options
    u_do "validate config.yaml pins" -- _intact_validate_config_pins

    # 2. Snapshot before touching anything, and register the undos coarsest
    #    first so the tree is back before the container that runs it restarts.
    u_do "snapshot the platform tree" -- _intact_snapshot "$snap"
    _INTACT_SIDECAR_SNAP="${snap}/sidecars"
    # The .env backup goes NEXT TO THE SNAPSHOT, not beside the file. Every
    # other module can back up in place, but this one then mirrors a new tree
    # over modules/backend with rsync --delete -- and `--exclude='.env'` does
    # not match `.env.upgrade-bak-*`, so the backup is deleted a second before
    # it is needed. That is exactly what happened on the first live run: the
    # restore reported "no backup to restore" and the module landed in
    # NEEDS MANUAL REPAIR.
    bak=""
    if [[ -f "$envf" ]]; then
        bak="${snap}/backend.env.bak"
        cp -p "$envf" "$bak" 2>/dev/null || bak=""
    fi
    u_undo "_intact_bring_up"
    # Order matters: the .env restore must run AFTER the tree restore, because
    # the snapshot's tree also carries a copy of .env.
    [[ -n "$bak" ]] && u_undo "restore_file_from_backup '${envf}' '${bak}'"
    u_undo "_intact_restore '${snap}'"

    # Every module's passwords into its private store, copied unchanged from
    # where this box keeps them today. Here, not in each module: the new
    # backend recreated below reads ../elk and ../timesketch stores, and a
    # module that does not move this run is never visited again. BEFORE the
    # mirrors and the sidecar refresh, which deliver composes that read the
    # stores: a step failing after them left store-reading composes and no
    # store, and the next `compose up` (a reboot) started every tool with an
    # empty password. Copy only -- the old places are cleared after the commit
    # below, so a rollback finds them intact.
    u_do "module passwords into their stores" -- _u_creds_migrate_all

    # 3. Mirror the new code in. Backend is mandatory -- every package
    #    layout carries it. The frontend and the upgrade engine itself
    #    (lib/, scripts/, install.sh) are best-effort: a package built
    #    before the full-repo source/intact/ layout existed (legacy
    #    source/{backend,frontend} shape) genuinely does not carry them, and
    #    a missing frontend/engine mirror must not brick an otherwise-good
    #    backend upgrade. Skipping them silently was the actual bug: without
    #    this, an upgraded box never gets a UI update (the restored Actions
    #    UI cards would only ever appear after a fresh install.sh) and never
    #    regains scripts/upgrade.sh + lib/upgrade/ -- so it could not
    #    self-upgrade again even though the box it upgraded FROM could.
    u_do --timeout 600 "mirror the backend tree" -- _intact_mirror "${src}/modules/backend" "${SCRIPT_DIR}/modules/backend"
    if [[ -d "${src}/modules/nginx/html" ]]; then
        u_do --timeout 300 "mirror the frontend" -- _intact_mirror "${src}/modules/nginx/html" "${SCRIPT_DIR}/modules/nginx/html" "index.html"
    else
        log_warn "  package has no modules/nginx/html — the dashboard UI will not be updated"
    fi
    if [[ -d "${src}/lib" ]]; then
        u_do --timeout 120 "mirror lib/" -- _intact_mirror "${src}/lib" "${SCRIPT_DIR}/lib" "common.sh"
    else
        log_warn "  package has no lib/ — this box's upgrade engine will not be updated"
    fi
    if [[ -d "${src}/scripts" ]]; then
        u_do --timeout 120 "mirror scripts/" -- _intact_mirror "${src}/scripts" "${SCRIPT_DIR}/scripts" "upgrade.sh"
    else
        log_warn "  package has no scripts/ — this box's upgrade engine will not be updated"
    fi
    u_do "mirror install.sh" -- _intact_mirror_install_sh "$src"
    u_do "mirror .gitignore" -- _intact_mirror_gitignore "$src"
    u_do "mirror data/ release content" -- _intact_mirror_data "$src"
    u_do "mirror versions.yaml" -- _intact_mirror_versions_yaml "$src"
    _INTACT_REFRESHED="$(mktemp -p "${SCRIPT_DIR}/data/tmp" intact-refreshed-XXXXXX 2>/dev/null || mktemp)"
    u_do --timeout 600 "refresh sidecar compose files and assets" -- _intact_refresh_sidecars "$src"
    u_do "timesketch SSO marker when it is not in this run" -- _intact_ts_sso_marker
    # The shared Nginx TLS pair is PLATFORM state, not any one module's: three
    # modules bind-mount it as ../nginx/ssl/nginx-cert.{crt,key} and none of
    # them owns it. Leaving it to whichever of those happened to be upgrading
    # meant a run where all three were noops left the pair missing, and the
    # next `compose up` -- a reboot, not an upgrade -- hit Docker's fabricated
    # empty directory. Generated here, right after the composes that mount it
    # land, so it exists before any module is looked at. Idempotent: an
    # existing pair is never replaced.
    u_do "shared TLS cert" -- _u_ensure_nginx_cert
    # Keys a newer release expects that this box has never had. update_env_files
    # runs from install.sh only, so without this an upgraded box never gains
    # them -- see _intact_add_missing_env_keys.
    u_do "add .env keys this release expects" -- _intact_add_missing_env_keys

    # 4. The image, then the compile gate BEFORE anything restarts. A backend
    #    that cannot import is a bricked appliance, and the gate is what turns
    #    that into a clean rollback instead.
    u_undo "$(printf '_intact_put_back_image %q' "$target")"
    u_do --timeout 1800 "ensure intact-backend:${target}" -- _intact_ensure_image "$target"
    u_do --timeout 300 "verify the new backend compiles" -- _intact_compile_gate "$target"

    # 5. Swap.
    u_do "stamp BACKEND_VERSION and VERSION" -- _intact_stamp "$envf" "$target"
    u_do "stamp backend sidecar pins" -- _u_stamp_transitive intact
    u_do --timeout 600 "recreate the backend" -- _intact_bring_up

    u_end intact rollback 240
    local rc=$?
    if (( rc == 0 )); then
        discard_backup "$bak"
        rm -rf "$snap"
        _intact_drop_kept_image "$target"
        local sidecars_ok=1
        _intact_move_sidecars || { sidecars_ok=0; log_error "  a sidecar could not move to the package's version (see above)"; }
        # Sidecars that proxy the backend cache its IP; recreating them after
        # the swap is what stops a 502 that looks like the upgrade failed.
        _intact_recreate_sidecars || log_warn "  could not recreate tusd/nginx"
        _intact_sidecars_or_revert || sidecars_ok=0
        if (( ! sidecars_ok )); then
            # The backend moved and nginx/tusd did not: degraded, not "upgraded".
            # u_end already counted intact as OK, so take it back out of that list
            # rather than reporting it twice.
            local i
            for i in "${!UPGRADE_OK[@]}"; do
                [[ "${UPGRADE_OK[$i]}" == "intact "* ]] && unset 'UPGRADE_OK[$i]'
            done
            UPGRADE_DEGRADED+=("intact — nginx/tusd are still on their old versions (see the log)")
        fi
        _intact_clear_legacy_upgrade_state || true
        # Before the passwords: a module re-applied here counts as moving, so
        # its human-only defaults are rotated below too.
        _intact_reapply_refreshed "$_INTACT_REFRESHED"
        # The composes that read the stores are on disk now and cannot be
        # rolled back: rotate the public human-only passwords, clear the old
        # copies, refresh the default-password marker.
        _u_creds_after_all
        # The new backend is up and reads versions from the record, so the old
        # release's config.yaml fields (versions, ids, passwords) can go now and
        # not before: the old backend rewrote versions.backend there. After
        # _u_creds_after_all, which stores and blanks the passwords. Past the
        # commit, so a failure only leaves the fields for the next upgrade.
        _intact_config_migrations "$_CONFIG_SCHEMA_TARGET" \
            || log_warn "  config.yaml keeps its old fields until the next upgrade (see above)"
    else
        log_warn "  the pre-upgrade tree snapshot is kept at ${snap}"
    fi
    rm -f "$_INTACT_REFRESHED"; _INTACT_REFRESHED=""; _INTACT_SIDECAR_SNAP=""
    return $rc
}
