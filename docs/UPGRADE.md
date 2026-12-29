# Upgrading Intact.AI

Upgrades run from the shell on the appliance, as root:

```bash
sudo bash scripts/upgrade.sh --list                    # what can I upgrade to?
bash scripts/upgrade.sh --plan intact-20261229         # what would that change?
sudo bash scripts/upgrade.sh intact-20261229           # online
sudo bash scripts/upgrade.sh --package /media/usb/pkg.tar   # air-gapped
```

`--list` and `--plan` are read-only and do not need root.

The dashboard can also drive all three of these, from **Settings → Actions**
(Online upgrade, Download upgrade package, Import upgrade package). It does not
reimplement any of the above: the backend runs *this* script and streams its
log into the run history, so there is one engine and one set of decisions no
matter which way an upgrade is started. The shell remains the path that works
when the platform does not — see the next section.

## It does not need the platform to be working

This is the point of running it from the shell. `upgrade.sh` talks to docker
and to this checkout — never to the backend, the dashboard or any API. So it
works when the platform is broken, which is when you most need it:

- the backend is stopped, crash-looping, or was never installed
- nginx is down and the dashboard does not load
- you are on SSH with no browser

Upgrading the backend while the backend is *down* is a supported path and is
tested: the run loads the new image, checks it compiles, starts the container
and brings nginx back with it.

Run it however you like — from any directory, by relative or absolute path,
with `bash` or `sh`, or through a symlink:

```bash
sudo ln -s /home/tenroot/intact/scripts/upgrade.sh /usr/local/bin/intact-upgrade
sudo intact-upgrade --list
```

`--list` and `--help` do not need root. Everything else does, and says so with
the exact command to re-run.

The one thing that will not work is copying `upgrade.sh` somewhere on its own
— it reads `lib/`, `modules/` and `config.yaml` from the checkout. It tells
you that, and prints the path it looked in, rather than failing on a missing
library later.

## Before you start

- Upgrade **one release at a time**. Only N→N+1 is ever QA'd, and the module
  upgraders assume they are moving one release, not four. `--list` tells you
  the next one.
- Nothing needs stopping first. `scripts/upgrade.sh` stops and starts what it needs.
- The run takes 5–20 minutes depending on how many modules moved and whether
  images have to be downloaded.
- **Upgrading from intact-20261118 or older:** the dashboard login keeps its
  username and password, but admins now need two-factor authentication. The
  first sign-in after the upgrade opens the 2FA setup straight away, and the
  rest of the dashboard waits until it is done. Have an authenticator app ready.

## What it does

```
verify the package   sha256, gzip integrity, unsafe-path refusal,
                     per-file checksums, format gate
plan                 what is installed vs what the package carries,
                     downgrade refusal, disk check
upgrade each module  intact first, then presidio, elk, plaso, timesketch, iris,
                     velociraptor, aws_sigma, o365rc, volweb, portainer
refresh              Velociraptor artifacts/tools/downloads
report               what upgraded, what was skipped, what rolled back
```

Each module is a transaction. If a step fails, that module is rolled back to
the version it was on and the run continues to the next one — a single broken
module never leaves the other ten half-upgraded.

## Exit codes

| Code | Meaning |
|---|---|
| `0` | Everything upgraded cleanly, or there was nothing to do |
| `1` | At least one module was rolled back, or needs manual repair |
| `2` | Refused before touching anything (bad package, downgrade, no disk) |
| `3` | Everything applied, but at least one module is degraded |

`3` is worth reading rather than ignoring: the platform is running and the
upgrade did apply, but something is not fully right — a sidecar that did not
come back, a cluster that went from green to yellow.

## Useful flags

```
--dry-run              verify the package and print the plan, change nothing
--only elk,iris        upgrade just these
--skip velociraptor    upgrade everything except these
--expect-sha256 <hex>  refuse the package unless the archive matches
--velo-refresh         re-run only the Velociraptor refresh step
--yes                  never prompt
```

`--dry-run` is the safe way to see what a package would do. It runs every
verification and prints the full version table, then stops.

`--only` names what *moves*; it is not a promise that nothing else is touched.
An installed, enabled module left out of it that stays at its version is still
re-applied when this release changed its compose or code files, or when its
running containers no longer match its compose file (published ports, mounts) —
and its human-only default passwords are still rotated. Velociraptor left out
by `--only` is re-applied only when the package carries its image (an offline
or Import package; an online `--only` run never downloaded it). `--skip` is
hands-off: a skipped module is never touched.

## The tools move to port 443

Kibana, Portainer, IRIS, Timesketch and VolWeb open at `https://YOUR_IP/kibana/`,
`/portainer/`, `/iris/`, `/timesketch/` and `/volweb/`. The upgrade does this by
itself. The ports they had before close, so:

* change the bookmarks. The buttons in the dashboard are correct after you reload the
  page: a dashboard tab that was open before the upgrade still opens the old ports;
* the firewall needs only `443` for people and `8000` for the Velociraptor agents;
* `modules.elk.kibana_port` and `modules.<tool>.port` in `config.yaml` have no
  effect, also when you had set your own number. They can stay in the file.

If the upgrade of `intact` rolls back, the old ports come back with it.

## Reading the report

```
Upgraded (3):
  ✔ elk 9.4.2 -> 9.4.4
  ✔ iris v2.4.29 -> v2.4.29
Skipped (2):
  · volweb — already at 3.16.0
Applied but degraded (1):
  ! portainer — degraded: agent is not running
Rolled back (1) — these are back on their previous version:
  ↩ iris — health gate (rc=1); restored to v2.4.26
NEEDS MANUAL REPAIR (1):
  ✘ timesketch — pg_dump failed (rc=1) AND ROLLBACK FAILED
```

A line like `iris v2.4.29 -> v2.4.29` is a re-apply at the same version: the
release changed that module's files, or its containers had drifted from its
compose file, so it was recreated. Velociraptor is re-applied on every upgrade
whose package carries it, because its image bakes Intact's own artifacts
(about 300 MB and a one-minute restart; agents reconnect by themselves).

The last two are different situations and are deliberately not merged.
**Rolled back** means the module is back on its old version and working —
nothing to do beyond finding out why it failed. **Needs manual repair** means
the rollback itself also failed; that module needs a human.

## What protects your data

Upgrades are not supposed to be able to lose evidence, and the mechanisms
below exist to make that true rather than hoped-for.

| Module | Protection |
|---|---|
| Timesketch | `pg_dump` before anything, kept afterwards under `backups/timesketch/`. Row and OpenSearch document counts compared across the upgrade; a drop fails the module. A Postgres major-version change requires wiping the data volume, and that is **refused outright** if the dump failed. |
| IRIS | `pg_dump` before the swap, kept under `backups/iris/`. |
| VolWeb | `pg_dump` before the swap, kept under `backups/volweb/`. |
| Velociraptor | The CA fingerprint is captured before and verified after. A changed CA fails the upgrade and restores the original config. The running image is kept as `velociraptor-server:<version>-pre-upgrade` until the module succeeds, and a rollback puts it back. |
| Elasticsearch | Downgrades refused. Credentials are never rotated. |
| All | `.env` snapshotted and restored on failure. Named volumes are never removed except by Timesketch's Postgres-major path, which requires a dump. |

Two limits worth knowing:

- **OpenSearch is not backed up.** Timesketch's `pg_dump` covers sketches,
  timelines, users and ACLs — the *metadata*. The timeline **events** live in
  OpenSearch. A lost index is detected (the document count drops) but cannot
  be restored from anything the upgrade takes.
- **There is no whole-platform undo.** Rollback is per module and forward-only.

## Downgrades are refused

There is no `--force`. This is not caution, it is that a downgrade does not
work: Elasticsearch will not open a data directory written by a newer version,
and Postgres and OpenSearch forward-migrate their volumes on first boot with
no way back. Attempting one does not restore the old state, it destroys the
current one. Genuinely reverting a module means wiping its volume and
restoring from a backup — a deliberate operation, not an upgrade.

## If something goes wrong

The full log is `upgrade_<timestamp>.log` in the repo root, and its path is
printed at the end of every run.

- **A module rolled back.** It is on its old version and running. The log
  names the step that failed and the last few lines it produced.
- **A module needs manual repair.** Its snapshot is kept and its path is in
  the log — `data/tmp/intact-rollback-*` for the platform,
  `data/tmp/velo-upgrade-*` for Velociraptor, `modules/*/.env.upgrade-bak-*`
  for the rest. Database dumps are under `backups/<module>/`.
- **The Velociraptor refresh failed.** Velociraptor itself is fine; artifacts
  or tools may be stale. Re-run just that step:
  `sudo bash scripts/upgrade.sh --velo-refresh`. It takes no release tag and
  no `--package`; to refresh from an already-extracted package tree, add
  `--package-dir <dir>`.
- **Re-running is safe.** Modules already at the target version are skipped,
  except the re-applies described under *Reading the report*.
- **A download is slow or stalls.** Each release asset is fetched in 5-minute
  attempts that resume where the last one stopped, so a slow connection is
  replaced by a fresh one. It fails only after 3 attempts in a row add nothing,
  or after 6 hours. The server must support resume (GitHub does).

## Air-gapped upgrades

Build the package on a machine with internet access:

```bash
bash scripts/prepare_package.sh intact-20261229 /media/usb
```

Carry it across and point `--package` at the file or the directory:

```bash
sudo bash scripts/upgrade.sh --package /media/usb/intact-20261229-package.tar
```

Everything comes from the package; nothing is fetched. If the package is
missing something a module needs, that module fails loudly rather than
quietly reaching for a registry.

## Upgrading the Velociraptor clients

The upgrade moves the Velociraptor **server**. Its clients stay on their version until you
upgrade them from **Settings → Velociraptor**. Nothing is pushed to an endpoint
without you.

1. **After a server upgrade** the tab shows "Server X — N clients behind". The client packages
   for the new version are rebuilt automatically within about 10 minutes. The switch for this
   is *Rebuild automatically after a server upgrade*, which is on by default. You can also press
   **Prepare packages**. Each package (the Windows MSI, the Linux .deb and .rpm) has this server's
   client config inside it. That config is read back and must point at this server's address
   and CA, or the package is not used.
2. **Refresh client info** if versions show as unknown. Every client then reports its version.
3. **Upgrade pilot** upgrades one online client. It is followed every 20 s for 15 minutes in
   **Settings → Actions**.
4. **Upgrade the rest** is available once a pilot with the same packages succeeded. This run
   is followed for 24 hours and checked once an hour, logging *"Hour N: X of M upgraded, P
   pending, F failed"*. Offline clients upgrade when they are next seen, for up to 7 days.
   **Stop** in Actions stops it, and nothing else is upgraded after that.

The rules it follows:

* Only clients reporting an **older** version are upgraded. It never downgrades, never
  re-pushes to a client already on the server's version, and never touches a client whose
  version is unknown.
* Only one upgrade runs at a time.
* A backend restart does not lose an upgrade in progress.
* **Windows** runs the MSI as a major upgrade, and the client ID is kept. There is no automatic
  rollback, so the pilot is the safety net.
* **Linux** uses Velociraptor's own artifacts: `Admin.Client.Upgrade.Debian` installs a .deb and
  `Admin.Client.Upgrade.RedHat` a .rpm, made on this server. One Linux client is enough to start
  both hunts, but each client is only in the hunt of its distribution, so one hunt can show
  0 clients. The first upgrade of a client from
  the Downloads page (one binary plus the systemd unit `velociraptor_client`) changes it to the
  package, and the client ID is kept. The old file `/usr/local/bin/velociraptor` stays and is not
  used. There is no automatic rollback here either.
  Start the agent as the service before the upgrade: the package starts the service, so an
  agent that runs in a terminal would run twice.
  An agent from a 0.7.x **.rpm** stays on its version, because that package has another name and
  `rpm` refuses the new one. Remove it by hand (`rpm -e velociraptor-client`), then install the
  new agent from the Downloads page.
* **Why Debian and Red Hat are separate hunts, and not one hunt with both artifacts.** Both
  artifacts check only for "linux", so both would run on every Linux client. Each one restarts the
  agent after its install step, also when that step failed. On a Debian client the Red Hat artifact
  finds no `rpm`, restarts the agent, and that ends the Debian upgrade before the package is
  installed. Tested with both artifacts on one client (Debian 12, 0.77.3, random delay of up to
  5 s): 0 of 3 upgraded. With a longer delay the correct one can run first, so the result is luck.
  In its own hunt a client runs one artifact: it installs the package, then restarts.
* These are **not upgraded from here** and must be upgraded by hand:
  * Windows older than 10 / Server 2016, which cannot run the current build (Go 1.21+) and
    keep the legacy agent;
  * Linux without systemd, for example CentOS 6, and processors other than amd64;
  * Linux that is not based on Debian or Red Hat, for example SUSE or Alpine;
  * macOS, because Velociraptor has no upgrade artifact for it.

## Why this runs on the host

The upgrade engine used to live inside the backend container, which meant it
had to replace the container it was running in. That needed a two-phase
handoff, a state table that survived the restart, a helper container spawned
from the outgoing image, a watchdog, a boot-time self-heal and resume
counters — thousands of lines whose only job was surviving their own suicide,
and a dashboard session that dropped mid-upgrade every time.

From the host, the backend is just another container.
