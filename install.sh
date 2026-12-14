#!/bin/bash
# Intact.AI Platform Installer
# For Ubuntu 24.04
#
# This script installs and configures the Intact.AI platform.
#
# Usage: sudo bash install.sh

set -o pipefail

# Every file this installer creates inherits this. Without it the operator's
# umask decides the mode: on a umask-000 host (common on Vagrant/dev VMs)
# install.sh was creating world-WRITABLE files — including its own
# install_*.log, which carries command output that has leaked credentials
# before. Must precede the LOG_FILE definition below, because the log is
# created by later redirects and would otherwise land 0666.
umask 022

# ============================================================================
# Script Configuration
# ============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CONFIG_FILE="${SCRIPT_DIR}/config.yaml"
LOG_FILE="${SCRIPT_DIR}/install_$(date +%Y%m%d_%H%M%S).log"

# Export the real install path so each module's docker-compose.yaml can bind
# mount from the correct host location even when the user extracts the
# project outside the default /home/tenroot/intact (the backend compose
# reads ${INTACT_HOST_PATH:-...}).
export INTACT_HOST_PATH="$SCRIPT_DIR"

# ============================================================================
# Harden the code we are about to source, BEFORE sourcing it
# ============================================================================
# This installer runs as root, so a group/world-writable lib/*.sh is a local
# root-escalation path: anyone who can write there between extraction and
# `sudo bash install.sh` gets their code executed as root.
#
# It is reachable in practice. actions/upload-artifact strips every Unix mode
# bit from the release zip, so the extracted tree's modes come from the target
# box's umask — on a umask-000 host that is 0777 dirs / 0666 files.
#
# fix_source_permissions() does the full sweep, but it is called from main(),
# hundreds of lines AFTER the source statements below. This block is the only
# thing protecting the sourcing itself.
#
# Scoped deliberately to executable code. A blanket `chmod -R` over SCRIPT_DIR
# would also hit data/, client_installers/ and modules/timesketch/config/ —
# writable bind mounts holding live container-written files — and install.sh
# re-runs on every upgrade, so that would strip group-write from a populated
# appliance, not just a fresh extract.
#
# go-w only: removes group/other WRITE, preserves read and the execute bit, so
# sourcing here and the `chmod +x` in fix_source_permissions are unaffected.
chmod go-w "${SCRIPT_DIR}/install.sh" 2>/dev/null || true
while IFS= read -r -d '' _wf; do chmod go-w "$_wf" 2>/dev/null || true; done \
    < <(find "${SCRIPT_DIR}/lib" -name '*.sh' -print0 2>/dev/null)
chmod go-w "${SCRIPT_DIR}"/scripts/*.sh 2>/dev/null || true

# Best-effort by design — warn, never abort. On a VirtualBox vboxsf / 9p / NTFS
# mount chmod is a silent no-op and every file is forced 0777, so failing closed
# would refuse to install on exactly those test VMs. Be honest about the limit:
# this warning makes the exposure visible, it does not close it. chmod cannot
# fix a filesystem that ignores chmod.
# Not -maxdepth 1: lib/ has per-module subdirectories (lib/modules/*.sh),
# and a flat glob here would silently stop covering them.
_writable_libs="$(find "${SCRIPT_DIR}/lib" -name '*.sh' -perm /022 2>/dev/null)"
if [[ -n "$_writable_libs" ]]; then
    echo "" >&2
    echo "WARNING: these files are group/world-writable and are about to be sourced as root:" >&2
    while IFS= read -r _wl; do echo "    $_wl" >&2; done <<< "$_writable_libs"
    echo "         chmod could not fix them, which usually means a vboxsf/9p/NTFS mount." >&2
    echo "         Anyone who can write them can run code as root. Prefer a local ext4 path." >&2
    echo "" >&2
fi
unset _writable_libs _wl

# ============================================================================
# Load Library Modules
# ============================================================================

# Order matters only for the top-level VARIABLE definitions each file makes
# (INTACT_HOST_DEPS, INTACT_MIN_DOCKER_VERSION, INTACT_MODULE_DISPLAY, ...);
# bash resolves function calls at call time, so cross-file calls between these
# are fine in any direction.
source "${SCRIPT_DIR}/lib/common.sh"
source "${SCRIPT_DIR}/lib/secrets.sh"
source "${SCRIPT_DIR}/lib/setup_token.sh"
source "${SCRIPT_DIR}/lib/config.sh"
# creds_apply / _creds_recreate: deploy_elk recreates a running Velociraptor so
# it picks up the Elasticsearch password; rotation at the end uses it too.
source "${SCRIPT_DIR}/lib/credentials_apply.sh"
source "${SCRIPT_DIR}/lib/deps.sh"
source "${SCRIPT_DIR}/lib/docker.sh"
for _lib in shared elk timesketch velociraptor iris portainer volweb backend nginx orchestrator; do
    # shellcheck source=/dev/null
    source "${SCRIPT_DIR}/lib/modules/${_lib}.sh" || { echo "Cannot source lib/modules/${_lib}.sh" >&2; exit 2; }
done
unset _lib
source "${SCRIPT_DIR}/lib/health.sh"
source "${SCRIPT_DIR}/lib/args.sh"
source "${SCRIPT_DIR}/lib/package.sh"
source "${SCRIPT_DIR}/lib/release.sh"
source "${SCRIPT_DIR}/lib/permissions.sh"
source "${SCRIPT_DIR}/lib/state_registry.sh"

# ============================================================================
# Command Line
# ============================================================================

parse_install_args "$@"

# ============================================================================
# Main Installation Flow
# ============================================================================

main() {
    echo ""
    echo "=============================================="
    echo "       Intact.AI Platform Installer"
    echo "=============================================="
    echo ""
    echo "Log file: $LOG_FILE"
    echo ""

    log_info "Starting Intact.AI installation..."

    # -------------------------------------------------------------------------
    # Prerequisites
    # -------------------------------------------------------------------------
    check_root
    check_initialization_marker
    check_ubuntu
    ensure_config_reader || exit 1
    check_config
    # The box's record of installed versions (data/state/versions.yaml), before
    # anything reads a version: an old box's config.yaml versions: block is
    # carried over, a new one starts from this release's versions.yaml.
    versions_seed_from_release || exit 1

    # Resolved as early as possible, before either load_images_from_package()
    # call site below (both run BEFORE the "Core Dependencies" section further
    # down installs/verifies docker for a genuinely fresh box) -- covers the
    # far more common case of docker already being present. That function
    # invokes docker again inside a nested `bash -c` (via run_with_heartbeat /
    # `timeout --foreground`); that child normally inherits the same PATH, but
    # on at least one real box (docker installed via snap, PATH set up only
    # for interactive shells, sudo's secure_path not including it, ...) the
    # nested shell's fresh PATH search failed to find it: every image load
    # exited 127 "docker: command not found" even though `docker` worked fine
    # everywhere else in this same script run. Passing the resolved absolute
    # path through removes the dependency on that lookup succeeding a second
    # time in a different shell. Empty here just means "not installed yet" --
    # the later re-resolution (after install_docker) covers that box.
    DOCKER_BIN="$(command -v docker 2>/dev/null || echo docker)"

    # Point this clone's git at scripts/git-hooks so the pre-commit secret
    # guard actually runs. core.hooksPath lives in .git/config, which is
    # per-clone and untracked — so the guard shipped in the repo was off by
    # default on every fresh clone. Best-effort: a tarball install has no .git
    # and the script exits cleanly, and a hook-install failure must never stop
    # a platform install.
    if [[ -f "${SCRIPT_DIR}/scripts/install-git-hooks.sh" ]]; then
        bash "${SCRIPT_DIR}/scripts/install-git-hooks.sh" >/dev/null 2>&1 \
            && log_info "Git pre-commit secret guard: installed" \
            || true
    fi
    # Authenticate this install's GitHub API calls (module-update polling,
    # quota pre-flights, release lookups) when the operator set
    # options.github_token in config.yaml — raises the shared anonymous
    # 60 req/hr per-IP cap to 5,000 req/hr. Read-only-public token; see the
    # comment on github_token in config.yaml. Env var (if already exported)
    # wins so CI can override.
    if [[ -z "${GITHUB_TOKEN:-}" ]]; then
        _cfg_gh_token=$(read_config "['options']['github_token']")
        if [[ -n "$_cfg_gh_token" && "$_cfg_gh_token" != "None" ]]; then
            export GITHUB_TOKEN="$_cfg_gh_token"
            log_info "GitHub API: authenticated via options.github_token (5,000 req/hr)"
        fi
    fi
    print_installation_config_summary

    # -------------------------------------------------------------------------
    # Core Dependencies — network check, the release's Docker/dependency
    # bundle if it has one, and Docker itself. Runs BEFORE any image loading
    # below: this used to run after load_images_from_package(), so on a
    # genuinely fresh box (docker never installed), the early DOCKER_BIN
    # resolution above found nothing, "docker load" failed with "docker:
    # command not found", and the code that would have INSTALLED docker never
    # even ran yet. Extracted to lib/deps.sh so it can be driven by a test
    # across every online/air-gap/bundle-present/bundle-missing branch.
    # -------------------------------------------------------------------------
    ensure_core_dependencies

    # -------------------------------------------------------------------------
    # Data location -- config.yaml `data_path` (empty = the system disk).
    # Applied here, BEFORE the release images load: on a fresh box there is next
    # to nothing to copy and everything lands on the chosen drive from the
    # start. On a box with data it is the same move Settings → General → Data
    # location runs (scripts/move-data.sh): copy, switch, keep the old copy.
    # -------------------------------------------------------------------------
    local _data_path
    _data_path="$(read_config "['data_path']" 2>/dev/null)"
    [[ "$_data_path" == "None" ]] && _data_path=""
    if ! storage_apply_data_path "$SCRIPT_DIR" "$_data_path"; then
        log_error "Could not put the data on ${_data_path:-the system disk} -- see ${SCRIPT_DIR}/data-move.log"
        log_error "Fix it (or clear data_path in config.yaml) and run the installer again."
        exit 1
    fi

    # -------------------------------------------------------------------------
    # Module passwords -- generated (or an old box's carried over) and stored
    # privately, then blanked in config.yaml. Here, not next to
    # update_env_files: a refusal (a weak value left in an old config.yaml, a
    # tool with data and no stored password) must stop the install before the
    # long downloads below, not twenty minutes in. It needs docker (an existing Elasticsearch/Portainer volume
    # means "keep the old password"), which ensure_core_dependencies provides.
    # It also has to finish before the backend image build in start_services.
    # First re-link any password store that is gone from modules/ but kept in
    # data/state (an upgraded box keeps the only copy there): otherwise a tool
    # with data reads as "password not stored anywhere".
    # -------------------------------------------------------------------------
    state_restore_missing "$SCRIPT_DIR"
    ensure_module_credentials || exit 1

    # -------------------------------------------------------------------------
    # Release Assets — Docker is guaranteed present and verified above.
    # -------------------------------------------------------------------------
    if [[ "$INTACT_AIRGAP" == "1" ]]; then
        if ! load_images_from_package "${INTACT_PACKAGES[@]}"; then
            log_error "Could not load the release assets - aborting installation"
            exit 1
        fi
        # Copies we made while unwrapping a single-file package; the images are
        # in the docker store now. The operator's own file is left alone.
        if (( ${#INTACT_UNWRAP_DIRS[@]} > 0 )); then
            rm -rf "${INTACT_UNWRAP_DIRS[@]}" 2>/dev/null || true
        fi
    else
        # ONLINE — and STILL installing from the release package. This is the
        # only way a box gets its images now; there is deliberately no
        # per-image registry fallback.
        #
        # The point is not the download, it is that install and upgrade run ONE
        # implementation: the same asset, the same loader, the same compose
        # files. Two ways to "get this box running" is precisely what let the
        # installer and the upgrade engine drift -- secrets generated in both
        # bash and Python, chmod policies that disagree, an ELK script one of
        # them shipped and the other did not. A fallback would quietly restore
        # that second path and with it the second test matrix, which is the
        # entire cost this change exists to remove.
        #
        # So a package that cannot be fetched or loaded is a FAILED INSTALL,
        # stated plainly, rather than a silent downgrade to a different code
        # path that nobody tested this release.
        local _rel_tag; _rel_tag="$(cat "${SCRIPT_DIR}/VERSION" 2>/dev/null || true)"
        if [[ -z "$_rel_tag" ]]; then
            log_error "=============================================="
            log_error "No VERSION file in ${SCRIPT_DIR}, so there is no way to tell"
            log_error "which release package to install."
            log_error ""
            log_error "Use a release checkout, or install offline with:"
            log_error "    sudo bash install.sh --package <release-assets-dir>/"
            log_error "=============================================="
            exit 1
        fi
        # Only what this box will run (see install_release_modules in lib/args.sh).
        local _only; _only="$(install_release_modules "$CONFIG_FILE" "${SCRIPT_DIR}/lib/upgrade/plan.sh")"
        [[ -n "$_only" ]] && log_info "Fetching only the enabled modules: ${_only}"
        if ! INTACT_RELEASE_ONLY_MODULES="$_only" download_release_assets "$_rel_tag" "${SCRIPT_DIR}/data/tmp/install-pkg"; then
            log_error "=============================================="
            log_error "Could not obtain the release assets for ${_rel_tag}."
            log_error ""
            log_error "Images come only from those assets now, so the install"
            log_error "cannot continue. Either fix connectivity to GitHub, or"
            log_error "fetch them on another machine and run:"
            log_error "    sudo bash install.sh --package <release-assets-dir>/"
            log_error "=============================================="
            exit 1
        fi
        if ! load_images_from_package "${INTACT_PACKAGES[@]}"; then
            log_error "The release assets could not be loaded - aborting installation"
            exit 1
        fi
        # Reclaim the downloads; their contents are in the docker store now.
        rm -f "${INTACT_PACKAGES[@]}" 2>/dev/null || true
    fi

    # -------------------------------------------------------------------------
    # Timeline Processing (Plaso/Timesketch) - Air-gap Support
    # -------------------------------------------------------------------------
    # Plaso follows its OWN flag. It used to be pulled whenever TimeSketch was on,
    # so `modules.plaso.enabled: false` still downloaded it (QA 2026-11-08). The
    # upgrade plan and --package installs already honoured the flag.
    local timesketch_enabled plaso_enabled
    timesketch_enabled=$(read_config "['modules']['timesketch']['enabled']")
    plaso_enabled=$(read_config "['modules']['plaso']['enabled']")
    # A config from before modules.plaso existed has no key: keep the old rule.
    [[ -z "$plaso_enabled" ]] && plaso_enabled="$timesketch_enabled"
    if is_enabled "$plaso_enabled"; then
        pull_plaso_image
        pull_python_alpine_image        # only Plaso's decompression step uses it
    else
        log_info "Plaso pre-download: SKIPPED (Plaso disabled)"
        if is_enabled "$timesketch_enabled"; then
            log_warn "TimeSketch is enabled but Plaso is not: timeline imports need Plaso. Set modules.plaso.enabled: true to install it."
        fi
    fi
    if is_enabled "$timesketch_enabled"; then
        download_timesketch_packages
    else
        log_info "TimeSketch pre-downloads: SKIPPED (TimeSketch disabled)"
    fi

    # -------------------------------------------------------------------------
    # Forensic Collection (Velociraptor/Offline Collector) - Air-gap Support
    # -------------------------------------------------------------------------
    local velociraptor_enabled
    velociraptor_enabled=$(read_config "['modules']['velociraptor']['enabled']")
    if is_enabled "$velociraptor_enabled"; then
        download_offline_collector_binaries
        download_legacy_velociraptor_binaries
        create_velociraptor_collector
        pull_velociraptor_base_image
    else
        log_info "Velociraptor/offline-collector pre-downloads: SKIPPED (Velociraptor disabled)"
    fi

    # -------------------------------------------------------------------------
    # IRIS — pre-pull all runtime images so compose up doesn't depend on the
    # registry being reachable mid-deploy.
    # -------------------------------------------------------------------------
    local iris_enabled
    iris_enabled=$(read_config "['modules']['iris']['enabled']")
    if is_enabled "$iris_enabled"; then
        pull_iris_images
    else
        log_info "IRIS image pre-pull: SKIPPED (IRIS disabled)"
    fi

    # -------------------------------------------------------------------------
    # Azure Security Tools (SIGMA Rules + DFIR-O365RC)
    # -------------------------------------------------------------------------
    # SigmaHQ rules come with the backend image (see lib/docker.sh above
    # pull_dfir_o365rc_image); nothing to download or unpack here.
    pull_dfir_o365rc_image
    generate_azure_certificate

    # -------------------------------------------------------------------------
    # AWS DFIR (CloudTrail + SIGMA) — native, no image to pull. boto3 is
    # installed into the backend by install_deps.py; its SIGMA rules are the
    # SigmaHQ release baked into the backend image (SIGMA_RULES_DIR).

    # -------------------------------------------------------------------------
    # Backend base image — always built, so always pre-pull. Keeps the
    # ~46 MB python:3.11-slim out of the build's wall-clock budget on
    # slow-uplink VMs.
    # -------------------------------------------------------------------------
    pull_backend_base_image

    # -------------------------------------------------------------------------
    # Configuration
    # -------------------------------------------------------------------------
    update_env_files
    # Only now: the passwords are stored and every username is in its .env, so
    # config.yaml can lose the fields that moved out of it.
    config_strip_moved_fields || true
    create_data_directory

    # -------------------------------------------------------------------------
    # Services
    # -------------------------------------------------------------------------
    start_services

    # -------------------------------------------------------------------------
    # Verification & Reports
    # -------------------------------------------------------------------------
    # Refresh per-module nginx DNS caches BEFORE the health probes — fixes
    # the stale-upstream race where nginx cached an upstream container's
    # IP at startup and never noticed the upstream was recreated. Caught
    # us with TimeSketch on a fresh install (intact_timesketch_nginx
    # was returning 502 for a perfectly-healthy backend). Restart is
    # idempotent so this is also a no-op on already-healthy nginxes.
    refresh_nginx_upstreams

    verify_installation
    # Runs after verify_installation so the backend is known to be up and can be
    # asked whether a credential exists, and before the report so a repair shows
    # up in the final ATTENTION block instead of scrolling past.
    ensure_dashboard_login_is_reachable
    # Re-install of an old box: human-only logins still on a publicly known
    # password (Velociraptor GUI + api, Portainer, IRIS, Timesketch SECRET_KEY)
    # are rotated, here because it talks to the running tools. The new values
    # are in the stores, so the one-time display below shows them.
    _rotate_known_defaults
    print_installation_report
    create_initialization_marker

    # -------------------------------------------------------------------------
    # Fix Permissions (for development/upgrades)
    # -------------------------------------------------------------------------
    fix_source_permissions

    print_summary
    # Neutral "this is expected" notes recorded during the install. Kept
    # separate from — and printed before — the ATTENTION block so that
    # deliberate behaviour is never mistaken for something that went wrong.
    print_install_notes
    # Final ATTENTION block listing every warning/error tracked anywhere
    # during the install. Operators currently miss yellow [WARN] lines
    # that scrolled past — this surfaces them right after the success
    # banner so they can't be missed. Pure formatter, no side effects.
    print_final_issues_report
}

# creds_rotate_known_defaults lives in lib/credentials_apply.sh (shared with
# the upgrade and scripts/apply-passwords.sh), and a tree without that file
# just skips it. Called on a lab box too (allow_weak_passwords: true): it
# rotates nothing there itself, but still refreshes the marker, which is what
# clears a stale "default password in use" warning on a box just switched to lab.
_rotate_known_defaults() {
    if ! declare -F creds_rotate_known_defaults >/dev/null; then
        [[ -f "${SCRIPT_DIR}/lib/credentials_apply.sh" ]] || return 0
        # shellcheck source=/dev/null
        source "${SCRIPT_DIR}/lib/credentials_apply.sh" || return 0
        declare -F creds_rotate_known_defaults >/dev/null || return 0
    fi
    creds_rotate_known_defaults \
        || log_warn "Some publicly known default passwords could not be rotated — see the lines above; sudo scripts/apply-passwords.sh changes them"
}

# Every human login this install set up, shown ONCE, on the terminal only
# (secret_show_once) -- never stdout or the install log. The LAST thing the
# install prints, the dashboard setup token at the very bottom: the reports
# above it used to scroll it out of sight (2026-11-18).
# The dashboard setup token only while setup is open (first_login: true): a
# re-install of a claimed box needs none.
_show_credentials_once() {
    local tok="" url
    if is_enabled "$(read_config "['first_login']")"; then
        tok="$(ensure_setup_token 604800)" || tok=""
    fi
    # risx_to_intact.sh shows them itself after its last steps (the token made
    # above): printed here too, they were on screen twice (mssp-demo, 2026-11-18).
    [[ "${INTACT_LOGINS_LATER:-}" == 1 ]] && return 0
    credential_lines --enabled | secret_show_once
    [[ -n "$tok" ]] || return 0
    url="https://$(read_config "['domain']")/setup.html"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] [INFO] Dashboard setup: ${url} (setup token shown on the terminal only)" >> "$LOG_FILE"
    if { : > /dev/tty; } 2>/dev/null; then
        printf '  Dashboard setup: %s\n  Setup token:     %s\n\n' "$url" "$tok" > /dev/tty
    else
        log_info "Dashboard setup: ${url} — the setup token: sudo scripts/show-credentials.sh"
    fi
}

# ============================================================================
# Entry Point
# ============================================================================

# Initialize log file
touch "$LOG_FILE"

# Run main installation
main "$@"

# Exit with appropriate code. Non-zero on either:
#   - any module's deploy step failed (FAILED_MODULES) — same as before, OR
#   - any deployed module didn't pass its end-to-end health probe
#     (UNHEALTHY_MODULES). Previously the script exited 0 in that case,
#     which lied about the actual state of the platform.
#
# When we DO exit non-zero, list which modules tripped the gate so the
# operator doesn't have to re-grep the install log. Previously this was
# a silent `exit 1` which is unfriendly for both humans and CI logs.
if [[ ${#FAILED_MODULES[@]} -gt 0 ]] || [[ ${#UNHEALTHY_MODULES[@]} -gt 0 ]]; then
    log_error "=============================================="
    log_error "Installation finished with critical failures"
    log_error "=============================================="
    if [[ ${#FAILED_MODULES[@]} -gt 0 ]]; then
        log_error "Failed to deploy (${#FAILED_MODULES[@]} module(s)):"
        for m in "${FAILED_MODULES[@]}"; do
            log_error "  - $m"
        done
    fi
    if [[ ${#UNHEALTHY_MODULES[@]} -gt 0 ]]; then
        log_error "Deployed but unhealthy (${#UNHEALTHY_MODULES[@]} module(s)):"
        for m in "${UNHEALTHY_MODULES[@]}"; do
            log_error "  - $m"
        done
    fi
    log_error "Fix the underlying issue and re-run install.sh."
    log_error "Install log: $LOG_FILE"
    _show_credentials_once      # last, even here: the tools that did come up need them
    exit 1
fi
_show_credentials_once
exit 0
