# Sysmon

**Settings → Velociraptor → Sysmon** installs Sysmon on Windows and Linux machines
(Install) and removes it (Remove). Velociraptor does the work: one hunt for each
operating system. Code: `services/nextron.py`, `routes/nextron_routes.py`, and the
artifacts `Custom.Intact.Windows.SysmonInstall` and `Custom.Intact.Linux.SysmonInstall`.

## Where the Sysmon file comes from

| System | Source | Internet needed |
|---|---|---|
| Windows 11 24H2 and later, Windows Server 2025 | Part of Windows (feature `Sysmon`), if that Windows build has it | No |
| Linux | Included in the backend image (`modules/backend/config/sysmon-linux/sources.txt`: fixed versions, sha256) | No |
| Windows 10, Windows Server 2022 and earlier, and a Windows 11 or Server 2025 build without the feature | `Sysmon.zip` from Microsoft | Only for the download |

The Microsoft licence does not let Intact include `Sysmon.zip`. Thus:

- A new installation with internet downloads it from Microsoft (`scripts/run_maintenance.py`).
- The card always shows **Sysmon file for Windows** with **Upload Sysmon.zip**, also if the file is on the
  server: an upload replaces it. With internet, it also has **Download from Microsoft**.
- On a system with no internet, download `Sysmon.zip` on a different computer and upload it in the card.

Intact examines each file: the signer of `sysmon64.exe` must be Microsoft.

## Select a scope

**Entire fleet** (default), **By label**, or **Specific machines**. The operating
system filter applies to each of them. **Entire fleet** also includes machines that
connect in the next 7 days. For labels and specific machines, Intact adds the exact
machines to the hunt when you click the button.

> `hunt(os=…, include_labels=…)` ignores the labels (Velociraptor 0.77.4). A hunt for
> one machine then runs on all machines of that system. Never use the two together.

## Configuration (Windows)

The default is the Neo configuration ([Neo23x0/sysmon-config](https://github.com/Neo23x0/sysmon-config),
CC BY 4.0), which is included in Intact. For an uploaded configuration, Intact:

1. examines the XML: schema version, options, events, fields and conditions
   (`config/nextron/sysmon-schema.json`, made from `sysmon -s`);
2. on the first Install, installs it on one online Windows machine;
3. continues with the other machines only if that installation is successful.

Linux machines use the default configuration of Sysmon for Linux.

## What Install does on a machine

- **Windows, standalone Sysmon installed:** the same version and configuration stay as they
  are. A different configuration is applied. For a different version, Intact saves the event
  log, removes the old version and installs the new one.
- **Windows with built-in Sysmon:** turns on the feature and installs Sysmon with the configuration.
- **Other Windows:** installs `sysmon64.exe`.
- **Linux:** installs the two packages (deb or rpm, amd64 or arm64) and starts Sysmon. A machine
  with no internet must already have the libraries libelf, glib and json-glib.

## What Remove does on a machine

- **Windows:** saves the event log to `C:\ProgramData\Intact-Sysmon-Operational-<time>.evtx`, then
  removes Sysmon. If the log cannot be saved, Sysmon stays. The feature stays on.
- **Linux:** removes Sysmon and its two packages. The events in syslog stay.

Remove also removes a Sysmon that a different team installed.

Install and Remove need no restart. If the Windows feature `Sysmon` already waits for a restart
(a different tool changed it), the machine shows as failed with the text "Restart the machine".

## THOR Lite: paused

THOR Lite support is commented out (service, routes, card row, blueprint).

**Why it's paused:**
- **Redistribution:** the THOR Lite EULA (clause 3.3) forbids distributing it or selling it as a service, so it can't be packaged in Intact's releases.
- **No air-gap path:** a licence upload alone doesn't help an air-gapped box.
- **Non-commercial use only:** THOR Lite prints at every scan that its licence permits non-commercial use only. Nextron requires THOR Enterprise for third-party networks and paid engagements.

**What already works**, from the code before it was commented out (commit `8bac028f`):
- **Package from a licence:** built from the licence, it ran a THOR Lite 10.7.34 scan on a Linux endpoint.
- **Offline collectors:** they embedded the package.
- **Remove:** it stopped serving the licence.

**What it would take to turn back on:** written permission from Nextron to ship THOR Lite, then uncommenting it.
