# Nextron tools: THOR Lite and Sysmon

Two optional blueprints run Nextron tools on endpoints through Velociraptor:

| Blueprint | What it does |
|---|---|
| **Velociraptor THOR Lite Scan (Nextron)** | Runs a normal THOR Lite scan on Windows and Linux endpoints. The findings go to Case Analysis. A scan takes from minutes to several hours per endpoint (timeout 8.5 h). |
| **Velociraptor Sysmon Install (Nextron config)** | Installs Sysmon on Windows endpoints with Nextron's config, or reinstalls it when the config changed. An unchanged install is left alone. |

Both work as a hunt, a collection and an offline collector. Neither shows up in
any list until its tool is ready on the box.

## Setting it up

Settings → Velociraptor → **Nextron: THOR Lite and Sysmon**.

**THOR Lite.** Upload the licence (`.lic`) from Nextron and click **Upload and set up**.

- **Online box:** the box downloads THOR Lite for Windows and Linux from Nextron, adds the licence and serves the package to clients. It takes about a minute. **Save and refresh THOR Lite** downloads the current version and signatures again.
- **Air-gapped box:** on a machine with internet, download the THOR Lite packages from Nextron (Windows and/or Linux, the `.zip` files as they come). Upload them together with the licence. Don't unpack or change them: the box builds the package itself.
- **Remove** deletes the licence and stops serving it to clients.

**Sysmon.** No licence is needed. Click **Turn on**.

- **Online box:** the box downloads `Sysmon.zip` from Microsoft.
- **Air-gapped box:** download `Sysmon.zip` from <https://learn.microsoft.com/sysinternals/downloads/sysmon> and upload it as it comes.
- The box checks that `sysmon64.exe` names Microsoft as its signer.
- **Turn off** hides the blueprint. Endpoints that already have Sysmon keep it.

To remove Sysmon from an endpoint, run `sysmon64.exe -u` on it.

## Licences: why the box downloads instead of Intact shipping them

- **THOR Lite** (Nextron's [EULA](https://update1.nextron-systems.com/eula-thor10lite.pdf), clause 3.3) may not be redistributed or sold as a service. THOR Lite itself prints, at every scan: *"This THOR Lite license permits non-commercial use only. It is strictly prohibited to sell THOR Lite or sell services that include the use of THOR Lite."* Nextron's site lists use on third-party networks and use in a paid engagement as needing **THOR Enterprise**. The licence must be the customer's own, for their own network.
- **Sysmon** (Microsoft Sysinternals licence terms) may be used on your own devices but not published for others to copy.
- **The Nextron Sysmon config** is CC BY 4.0 (attribution kept in the file). Intact ships it pinned in `modules/backend/config/nextron/`. The release build (`scripts/ci/check_nextron_versions.py`) warns when Nextron's copy has changed, and reports the THOR Lite version the boxes will download.

## What was tested (2026-12-15, THOR Lite 10.7.34, Sysmon 15.3)

- **Set up online from a test licence:** the box built a 77.5 MB package (Windows and Linux binaries, licence beside them) and registered it as the `ThorZIP` tool.
- **Scan on a Linux test endpoint (collection):**
  - The endpoint downloaded the package from the box, and the hash matched.
  - THOR accepted the licence and compiled about 9,500 YARA rules.
  - It ran the Autoruns, ProcessCheck and Filescan modules and sent its JSON log back.
- **Offline collectors:** the Windows and Linux collectors each embed the licensed package and contain only `Generic.Scanner.ThorZIP`. The Sysmon collector embeds `sysmon64.exe` and the Nextron config.
- **Remove:** clients are now served an empty placeholder, Velociraptor's copy of the licensed package is gone, and the blueprint is hidden.
- **A second upload during a build** is refused.
- **Not tested here (no Windows endpoint on the test box):** the Sysmon install itself and THOR on Windows.
