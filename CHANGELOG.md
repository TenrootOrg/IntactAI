# Changelog / Release Notes

Operator-facing notes for IntactAI platform releases. Newest first. Pull the
relevant section into the GitHub release body when tagging.

## intact-20261130

### What changes for operators
- **Multi-user accounts.** Super-admin / Admin / Operator / Read-only roles, two-step
  login for admins, and one sign-in into every tool (Velociraptor, Timesketch,
  Kibana, VolWeb) with a per-user account in each. Case Analysis works for several
  analysts at once: one chat per analyst, and every verdict, identity and
  evidence change shows who made it and when.
- **config.yaml is shorter.** Module versions, admin usernames and passwords are
  no longer in it. Passwords are always generated (`sudo scripts/show-credentials.sh`
  prints them, `sudo scripts/apply-passwords.sh` sets one by hand); installed
  versions live in `data/state/versions.yaml`. An upgraded box keeps its admin
  names and passwords; the upgrade moves them and then removes the old lines.
- **THOR results.** An adopted `Generic.Scanner.ThorZIP` hunt or collection, an
  offline collection that ran it, or a THOR log attached in Case Analysis (the
  default `.txt` log or `--jsonfile` JSON) becomes findings per host and rule,
  with their ATT&CK tactic. Intact does not ship THOR: bring your own.
- **Versions.** Elasticsearch / Kibana / Logstash 9.5.7, nginx 1.31.10, tusd v2.10.4.

### Upgrading from intact-20261118
- **Prefer the CLI** (`sudo bash scripts/upgrade.sh --package <file>`). The 20261118
  dashboard's Import preview runs a full dry run on the whole package and can time
  out on slow disks, leaving several GB in `data/tmp/upgrade-pkg-*`; clear that
  folder before Apply if a preview timed out.
- **Do not leave an old `*-engine.tar.gz` next to the package**: the 20261118
  bootstrap uses one found beside the package before the one inside it.
- **A dashboard-started upgrade signs you out mid-run**: the new backend does not
  accept the old session. Sign in again (admins set up two-step login on first
  sign-in) to follow the progress.
- Elasticsearch cannot be rolled back after it moves to 9.5.7.

## Unreleased

### Timesketch `20260617` — OpenSearch must be upgraded first

Bumped `versions.timesketch` `20260611` → `20260617`
(ref: <https://github.com/google/timesketch/releases>).

**OpenSearch dependency.** Timesketch **20260611+** requires **OpenSearch
≥ 2.19.5** (native wildcard field mapping; the base image also moved to Ubuntu
26.04). **20260617** additionally notes that hosts already on **OpenSearch 3.x**
must be on **≥ 3.7.0**. Our pin stays at `versions.timesketch_opensearch:
2.19.5`, which satisfies `20260617` on the 2.x line — no OpenSearch tag change
is needed for this bump.

**Upgrade ordering — OpenSearch first, then Timesketch.** OpenSearch is brought
up and made healthy **before** the Timesketch `web` / `worker` containers, and
this is enforced automatically — `modules/timesketch/docker-compose.yaml`
declares:

```yaml
timesketch-web:
  depends_on:
    timesketch-opensearch:
      condition: service_healthy   # + a 5-minute OpenSearch start grace
```

So Timesketch never starts against an un-upgraded / not-yet-ready OpenSearch,
and **no manual step is required**. This holds identically on **all three
paths**, because each runs the same `docker compose up -d` against the
timesketch stack:

- **Online upgrade** (dashboard / `services/upgrade/timesketch.py:upgrade_timesketch`)
- **Offline / air-gap upgrade** (`upgrade_timesketch_offline`) — the new
  OpenSearch image is loaded from the package before compose up
- **Offline fresh install** (`install_timesketch_offline`) — if no existing
  stack is detected, OpenSearch is created + health-gated ahead of Timesketch
  the same way

**When bumping Timesketch in `config.yaml`,** bump `timesketch_opensearch` to the
matching minimum in the *same* change. A **2.x → 3.x** OpenSearch move is a
**MAJOR** upgrade (reindex / rolling upgrade) — plan it deliberately; do not
just swap the tag.
