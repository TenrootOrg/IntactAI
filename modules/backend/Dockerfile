# Stage 1: the config.yaml this image may carry, SANITIZED.
#
# The build context is the repo root, and on an installed box that root's
# config.yaml is the operator's live file -- whatever passwords they typed
# (until the installer blanks them) and their GitHub PAT. `COPY config.yaml`
# straight into the image baked that into a layer, recoverable with `docker run
# --entrypoint cat <image> /app/config.yaml` and shipped by every `docker save`.
# The comment below always said "the TEMPLATE"; the COPY never was one.
#
# So the raw file only ever enters THIS throwaway stage, and the repo's own
# pre-commit sanitizer (the one definition of "shipping defaults") writes the
# copy the final image takes. Same base image as below: nothing new to pull,
# which matters offline. The sanitizer leaves `enabled:` alone, so
# install_deps.py reads exactly what it read before.
FROM python:3.11-slim AS config-template
COPY scripts/git-hooks/sanitize_config.py /tmp/sanitize_config.py
COPY config.yaml /tmp/config.raw.yaml
RUN python3 /tmp/sanitize_config.py config.yaml /tmp/config.raw.yaml /tmp/config.yaml

# Stage 2: Case Analysis in Rust (services/fusion/fusion_rs), built once for every Python
# from 3.11 on. Debian 13 like the image below: an older system would miss its C library.
FROM rust:1.100-slim-trixie AS fusion-rs
COPY modules/backend/rust/fusion_rs /src
WORKDIR /src
RUN PYO3_NO_PYTHON=1 cargo build --release --locked && cp target/release/libfusion_rs.so /fusion_rs.abi3.so

FROM python:3.11-slim

WORKDIR /app

# Install Docker CLI, compose plugin, and the font the evidence pictures are
# drawn with (services/fusion/evidence_image.py).
# Pinned docker-compose release + its published checksum. Kept together so a
# version bump that forgets the hash fails the build loudly instead of silently
# verifying the wrong artifact. From the official
# docker-compose-linux-x86_64.sha256 asset for this tag.
ARG DOCKER_COMPOSE_SHA256=f3ba3bf1e4ab18e96c2d36526a075a02a78fb5f8e80d3e3ca9c5bf256d81d0a0

# apt-get with retries — a transient network blip mid-install used to
# kill the whole build (2026-06-16: a fresh install died here with
# "curl: (56) Recv failure: Connection reset by peer", exit 56, while
# pulling docker-compose; the operator had to re-run install.sh). The
# apt::Retries option + the curl --retry flags below make this step
# ride out short network interruptions instead of aborting the install.
RUN apt-get -o Acquire::Retries=5 update && \
    apt-get -o Acquire::Retries=5 install -y \
        docker.io curl ca-certificates \
        libffi8 fonts-dejavu && \
    mkdir -p /usr/local/lib/docker/cli-plugins && \
    curl -fSL --retry 5 --retry-delay 5 --retry-max-time 600 \
        --connect-timeout 30 --retry-connrefused \
        https://github.com/docker/compose/releases/download/v2.27.0/docker-compose-linux-x86_64 \
        -o /usr/local/lib/docker/cli-plugins/docker-compose && \
    # Verify before making it executable. This binary is fetched over the
    # network and then run by a container that holds the Docker socket, so a
    # compromised release or a broken TLS path would be root on the host. The
    # URL is already version-pinned, which makes the artifact immutable and the
    # checksum meaningful — keep the two on adjacent lines so they are updated
    # together. Value is the published .sha256 asset for v2.27.0, confirmed
    # against the binary in the current image.
    echo "${DOCKER_COMPOSE_SHA256}  /usr/local/lib/docker/cli-plugins/docker-compose" \
        | sha256sum -c - && \
    chmod +x /usr/local/lib/docker/cli-plugins/docker-compose && \
    rm -rf /var/lib/apt/lists/*

# Upgrade pip and wheel first to fix security vulnerabilities (CVE-2025-8869, CVE-2026-1703, CVE-2026-24049)
# Quoted, because the shell reads `pip>=26.0` as a REDIRECT: it installed an
# unpinned pip and wheel and left two files named `=26.0` and `=0.46.2` in
# /app. The version floors were never actually enforced.
RUN pip install --no-cache-dir --upgrade "pip>=26.0" "wheel>=0.46.2"

# Copy the TEMPLATE, never the operator's live config.yaml.
#
# This used to be `COPY config.yaml`, which baked whatever the build host had
# into an image layer (now it takes the sanitized stage above). On a real install that file holds the operator's GitHub
# PAT (options.github_token) and every module password in plaintext — verified
# recoverable with a plain `docker run --entrypoint sh <image> -c 'cat
# /app/config.yaml'`. Image layers get saved, pushed and shared, so that is a
# credential leak with no audit trail. Nothing is lost by using the template:
# at runtime modules/backend/docker-compose.yaml bind-mounts the operator's real
# config.yaml over this exact path, so the baked copy is only ever a build-time
# input and a fallback for contexts with no mount (CI test runs).
#
# install_deps.py below reads it to decide which module dependencies to install.
# Release builds (scripts/ci/packager) pass a template with every module
# `enabled: true`, so this installs a superset; a box build takes the box's own
# enabled set. Either way it is the sanitized copy from the stage above.
COPY --from=config-template /tmp/config.yaml /app/config.yaml

# Copy all requirements files and install script
COPY modules/backend/requirements*.txt /app/
COPY modules/backend/install_deps.py /app/

# Install core dependencies, then conditionally install module dependencies
RUN pip install --no-cache-dir -r /app/requirements.txt && \
    python3 /app/install_deps.py /app/config.yaml /app && \
    python3 -c "from timesketch_import_client import importer"  # loaded only during an import

# SigmaHQ's detection rules, baked in at the release pin (versions.yaml
# sigma_rules; it was config.yaml's versions block until the release pins left
# config.yaml, 2026-11-30). They used to arrive two other ways: the installer's
# git clone into /opt/sigma-rules (no internet, or both cloud modules off, meant
# no rules at all) and the aws_sigma release asset (the AWS subset only).
# Inside the image they come with every fresh install, offline package and
# upgrade, and every box runs the rules its release was tested with.
# Only the rule folders (~33 MB, 3,100+ rules), not the repo's tests and tooling.
# ponytail: pinned by tag, not by checksum (GitHub archives are not byte-stable).
COPY versions.yaml /app/versions.yaml
RUN ref=$(python3 -c "import yaml; print((yaml.safe_load(open('/app/versions.yaml')) or {}).get('sigma_rules') or '')") && \
    test -n "$ref" && mkdir -p /app/sigma-rules && \
    curl -fsSL --retry 5 --retry-delay 5 --connect-timeout 30 \
        "https://github.com/SigmaHQ/sigma/archive/refs/tags/${ref}.tar.gz" \
        | tar -xz -C /app/sigma-rules --strip-components=1 --wildcards '*/rules/*' '*/rules-emerging-threats/*' && \
    echo "$ref" > /app/sigma-rules/VERSION && \
    test "$(find /app/sigma-rules/rules -name '*.yml' | wc -l)" -gt 1000
# Every SigmaHQ reader takes this: the AWS / Azure cloud modules
# (services/azure/sigma_runner.py) and log data (services/fusion/sigma_eval.py).
# This replaced the aws_sigma release asset and the installer's clone.
ENV SIGMA_RULES_DIR=/app/sigma-rules

# Sysmon for Linux (MIT) and its eBPF library (LGPL-2.1, source beside it), for
# Settings -> Velociraptor -> Sysmon
# (services/nextron.py). Baked in like the Sigma rules, so an air-gapped box has
# them too. Every binary is checked against the sha256 pinned in sources.txt.
COPY modules/backend/config/sysmon-linux/sources.txt /tmp/sysmon-linux-sources.txt
RUN mkdir -p /app/vendor/sysmon-linux && cd /app/vendor/sysmon-linux && \
    grep -v '^#' /tmp/sysmon-linux-sources.txt | grep -v '^$' | while read -r url sha; do \
        name="$(basename "$url")"; \
        case "$url" in */archive/refs/tags/*) name="SysinternalsEBPF-source-$name" ;; \
                       */SysinternalsEBPF/*/LICENSE) name="SysinternalsEBPF-LICENSE" ;; \
                       */Sysmon-Linux/*/LICENSE.txt) name="Sysmon-Linux-LICENSE.txt" ;; esac; \
        curl -fsSL --retry 5 --retry-delay 5 --connect-timeout 30 -o "$name" "$url" || exit 1; \
        if [ "$sha" != "-" ]; then echo "$sha  $name" | sha256sum -c - || exit 1; fi; \
    done && \
    test "$(ls *.deb *.rpm | wc -l)" -eq 8 && rm /tmp/sysmon-linux-sources.txt

# Copy application files
COPY modules/backend/config.py /app/
COPY modules/backend/app.py /app/
COPY modules/backend/services/ /app/services/
COPY --from=fusion-rs /fusion_rs.abi3.so /app/services/fusion/
COPY modules/backend/routes/ /app/routes/
COPY modules/backend/scripts/ /app/scripts/

# Copy bundled config files (default blueprints, etc.)
# These are NOT volume-mounted, so they persist in the container image
COPY modules/backend/config/ /app/config/

# THE HOST-SIDE UPGRADE ENGINE, carried as a bootstrap copy.
#
# Not for this container to run against itself -- upgrades normally execute
# the appliance's own /scripts/upgrade.sh, mounted into the helper container.
# This copy exists for the one box that has not got that file yet.
#
# An intact-20260726 appliance has no scripts/upgrade.sh and no lib/upgrade/ at
# all. Its only way to take a new release is its own Import Package UI, whose
# Phase 1 swaps in THIS image and then hands over to a Phase 2 that no longer
# exists. The box comes back running new backend code, showing the upgrade UI,
# with nothing on disk for that UI to call -- so it would sit there
# half-upgraded and unable to finish itself.
#
# scripts/upgrade.sh already separates _CODE_DIR (where the engine lives) from
# --root (the appliance it acts on); that is the same split the in-package
# stage-0 hop uses. So the helper can run THIS copy against the host and the
# first thing it does is mirror lib/ and scripts/ onto the appliance, after
# which the box is self-sufficient and this copy is never used again.
#
# Deliberately at /app/host-engine, not /app/lib + /app/scripts:
# /app/scripts is already the backend's own, and shadowing it would be a
# genuinely confusing way to break the backend.
# The WHOLE of scripts/, not just upgrade.sh. A rescued 0726 box keeps its
# year-old scripts/ -- and prepare_package.sh, which the Prepare Package button
# shells out to, did not exist at 0726 at all, so that feature 500s on a box
# that otherwise looks fully upgraded. Same for the rest of the tree.
COPY lib/ /app/host-engine/lib/
COPY scripts/ /app/host-engine/scripts/

# Re-copy the template after the source layers (see the note above — the
# operator's real config.yaml is bind-mounted over this at runtime).
COPY --from=config-template /tmp/config.yaml /app/config.yaml

# Create logs directory
RUN mkdir -p /app/logs

# Expose port
EXPOSE 5001

# Run the application
CMD ["python", "app.py"]
