# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

**Read [AGENTS.md](AGENTS.md) before deleting or "scrubbing" any file.** The tracked `modules/*/.env` files are needed by compose; purging one once broke every fresh install. Their password values (and `config.yaml`'s) ship empty: real ones are per box in `modules/<module>/secrets/` (see `docs/SECRETS.md`).

## What this is

Intact.AI is a DFIR appliance for Ubuntu 24.04. It wires together Velociraptor, Timesketch/Plaso, ELK, IRIS, VolWeb and Portainer as Docker Compose stacks, with a Flask backend and a static dashboard in front of them. The repo holds the platform source and its installer/upgrade engine. The installed appliance is a separate, non-git tree (on this box: `/home/tenroot/intact`), and this worktree is `main`.

## Commands

```bash
bash tests/run_tests.sh                    # whole suite: plain bash + stdlib python3, nothing to install
python3 tests/test_case_fuse_races.py -v   # one Python suite (or python3 -m pytest <file> -q)
bash tests/test_upgrade_plan.sh            # one shell suite (each file is its own subprocess)
bash scripts/install-git-hooks.sh          # enables the pre-commit hooks (config sanitizer + secret guard)
bash scripts/scan-secrets.sh               # secrets audit before any force-push or release tag
```

- Run targeted suites for a change. Ask before running the full suite.
- `run_tests.sh` runs each Python file as `python3 <file> -v`, so a file without `unittest.main()` runs nothing and still counts as passing. Run those with `python3 -m pytest tests/<file> -q`. Use one pytest process per file: under `pytest tests/` a few suites leave stubbed `sys.modules` entries and env vars behind, and about 30 tests then fail together that pass alone. `ci-next.yml` (dispatch-only) is the pytest-based CI.
- Case Analysis runs on a Rust library that git does not hold: run `bash modules/backend/rust/fusion_rs/build.sh` once in a new checkout and after each change under `modules/backend/rust/fusion_rs` (Docker only, nothing is installed). Without it every fusion test and every fuse stops with an error that says so. The tests are the ordinary `tests/test_fusion_*.py` files; `tests/_engine.py` gives them single steps of the library. Calibration (precision/recall on the committed fixtures) runs in the container: `docker exec -w /app intact_backend python3 -m services.fusion.calibrate --sweep`.
- `tests/*.js` are jsdom drivers for the real pages. Their `test_*_live_page.py` wrappers need a live appliance and skip everywhere else.
- `tests/_optional_deps.py` stubs `grpc` and similar imports so `services.*` imports without the container's dependencies. New Python tests that import backend services need it.
- `qa/run_qa.py` is the end-to-end harness (install → drive → assert → tear down). It takes `--only` and `--skip` phase lists. CI runs it through `.github/workflows/e2e.yml`, which is `workflow_dispatch`-only.
- CI: `test.yml` (`bash -n`, shellcheck, `tests/run_tests.sh`) and `secret-scan.yml` (betterleaks over the history, TruffleHog over the new commits) run on every push to `main` and on PRs. `ci-next.yml` and `e2e.yml` are dispatch-only. Release assets are built by `build-release-assets.yml` (dispatch-only) using `scripts/ci/build_release_package.py`.

## Architecture

**Install.** `install.sh` sources `lib/*.sh` (`config.sh`, `docker.sh`, `package.sh`, …). `lib/modules/orchestrator.sh` then runs one `lib/modules/<module>.sh` per enabled module, and each of those drives `modules/<module>/docker-compose.yaml`. `config.yaml` is the single operator-facing config: no versions, admin names or passwords since 2026-11-30. Release pins are in the tracked `versions.yaml`; what a box has installed is in `data/state/versions.yaml` (read through `read_config "['versions'][...]"`, written by `_pin_module_version`). `lib/config.sh:update_env_files` renders both into each module's `.env`. `--package <tar>` makes the whole install run offline.

**Backend (`modules/backend/`).** A Flask app (`app.py`) with one blueprint per area in `routes/` and the logic in `services/`. The large subsystems are `services/fusion/` (Case Analysis: correlation, identities, reports, chat; see its README and `CASE_BUNDLE_CONTRACT.md`), `services/agentic/`, `services/memory/`, `services/aws/`, `services/azure/` and `services/scheduler/`. Runtime state lives in SQLite at `data/intact.db`. Real secrets (LLM keys, Azure creds) go into the DB through the Settings page and never into tracked files. Default blueprints come from `config/default_blueprints.yaml` and are re-seeded on every restart, so edit the YAML, not the DB. `ARCHITECTURE.md` in that directory predates most of these subsystems.

**Auth gate.** Every route goes through `app.py`'s `before_request`, a thin wrapper over `services/auth_service.py`. That module holds the allowlist and the decision. Requests from `127.0.0.1`/`::1` skip the gate. Port 5001 is published only on host loopback, and nginx arrives from a 172.x address, so the exemption can't be reached off-box. To exercise a gated route in a test, `docker exec intact_backend` and curl `localhost:5001` rather than logging in.

**Fusion engine.** Reading logs, mapping module results, the detection rules and the correlation are Rust (`modules/backend/rust/fusion_rs`), called only through `services/fusion/native.py`; there is no Python copy to fall back to. Python keeps the storage, the AI calls, the reports and the views of a finished graph. The reasons behind older rules are in the deleted Python files; the top of `rust/fusion_rs/src/lib.rs` says how to read them.

**Fusion behaviour.** Case Analysis must work with no LLM configured. The AI layers only add on top when a model is configured and reachable. How much a detection is worth comes from `modules/backend/config/fusion_weighting.yaml`, read on every fuse. A box can override it in `<data>/fusion_weighting.local.yaml`. Rules match on generic patterns, never on a vendor name. Each rule needs `examples`, which `tests/test_fusion_weighting_catalogue.py` runs. A rule can lower a finding but must not hide it. The fuse mapping cache (`store.py:_cached_map`) is keyed on a hash of every `.py` file under `services/fusion/`, the compiled engine and `memory/analyzers.py`, so any fusion code edit or new build makes the next fuse of every case a full, slow re-map.

**The code is baked into the image, not bind-mounted.** `intact-backend:<release>` contains the backend source. A Python edit does nothing until the image is rebuilt or `scripts/dev/push_backend.sh` copies it into the running container; that copy survives `docker restart` but not a recreate. When deploying a built image to the appliance, pin the tag in both `modules/backend/.env` (`BACKEND_VERSION`, which compose reads) and the box's versions record `data/state/versions.yaml` (`_pin_module_version backend <tag>` from `lib/config.sh`, which the next install or upgrade uses to regenerate `.env`). Also pass `docker compose up --no-build`, or compose rebuilds the tag from the appliance's old source. On every start, `services/upgrade_launcher.py:ensure_host_engine()` rewrites the appliance's `lib/` and `scripts/` from the copy baked into the image, so rebuild the image before restarting after engine edits.

**Frontend (`modules/nginx/html/`).** Static HTML and JS served by nginx through a bind mount, so edits go live on refresh. Cache busting uses `?v=N` query strings maintained by hand, and they are nested. The chain is `index.html` → `js/bootstrap/partial-loader.js?v=` (one version for every partial) → `partials/*.html?v=` → for Case Analysis, an iframe `cases.html?...&v=`. Bump every version on the path from `index.html` down to the changed file, or the change stays invisible. Tailwind is prebuilt into the committed `css/tailwind.css`, so a utility class not already in that file does nothing. Grep for it first, or re-run `bash modules/nginx/build-tailwind.sh`.

**Upgrade engine.** `scripts/upgrade.sh` drives the modules in `lib/upgrade/` (`plan.sh`, `core.sh`, and one module file per stack under `modules/`). An upgrade runs the target release's own code against the live tree. The old release's frozen `scripts/bootstrap_upgrade.sh` fetches and sha256-verifies the target's engine asset, then `exec`s its `scripts/upgrade.sh`. A dashboard run goes through a sibling helper container, because the `intact` module (which runs first) recreates `intact_backend` with the new image. Anything the old code runs is a backward-compatibility surface: the bootstrap contract, the dashboard launcher's run files, package layout, container names, `BACKEND_VERSION` and `INTACT_HOST_PATH` in `.env`, and state kept outside the container. Read `docs/UPGRADE_CONTRACT.md` before changing any of it. Never add a `./services` bind mount back to the backend compose, because `backend_full_mode()` uses its absence to detect the release type. Upgrades must preserve evidence and data. The Velociraptor CA (`data/velociraptor/`) and the search-engine volumes are the known traps. Rolling ELK back to an older `ELASTIC_VERSION` leaves Elasticsearch unable to start.

**Per-box state.** `lib/state_registry.sh` moves secrets and certs under `data/state/` and leaves symlinks at the old paths. Everything under `data/` except `.gitkeep` placeholders is local state.

## Repo conventions

- `config.yaml` is tracked. The pre-commit hook (`scripts/git-hooks/sanitize-config-yaml.sh`) rewrites the staged blob back to defaults (token cleared, every module password empty; staged `modules/*/.env` get their `*PASSWORD*` values blanked too) and leaves the working file untouched. It also resets `domain:` to `CHANGE-ME`. A release does not ship `config.yaml`. The backend mounts the file by inode, so writers must truncate in place (reuse `_pin_module_version` in `lib/config.sh`); never write a temp file and `mv` it.
- Older installs wrote live credentials into `modules/*/.env` (a box keeps them until its upgrade moves them into `modules/<module>/secrets/`), and VolWeb's `.env` is rendered with secrets. Never run `git add -A modules/`.
- Comments in this codebase explain *why* (the incident, the trap). Keep that style when editing nearby code.
- `.claude/notes/known-bugs.md` lists known, not-yet-fixed bugs.
