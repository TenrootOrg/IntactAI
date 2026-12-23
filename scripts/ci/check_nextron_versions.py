#!/usr/bin/env python3
"""Pre-release heads-up on the Nextron tools (services/nextron.py).

Intact ships no Sysmon (its licence forbids redistribution): each box downloads
it, or the operator uploads it. The one thing Intact does ship, the Nextron
Sysmon config (CC BY 4.0, pinned in modules/backend/config/nextron/), must be
compared with Nextron's current one. THOR Lite is paused (its EULA forbids
shipping it); its version check is commented out below.

Never fails a build: exit 0 up to date, 10 the pinned config is behind,
20 could not check. --github prints ::notice / ::warning lines for the run page.
"""
import hashlib
import json
import os
import re  # noqa: F401 -- the THOR Lite check (paused) parses versions
import sys
import urllib.request

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PINNED = os.path.join(ROOT, "modules/backend/config/nextron/sysmonconfig-export.xml")
LINUX_SOURCES = os.path.join(ROOT, "modules/backend/config/sysmon-linux/sources.txt")
CONFIG_URL = "https://raw.githubusercontent.com/Nextron-Labs/sysmon-config/master/sysmonconfig-export.xml"
# THOR_URL = "https://update1.nextron-systems.com/getupdate.php?product={}"   # THOR Lite paused
SYSMON_URL = "https://download.sysinternals.com/files/Sysmon.zip"


def _head(url):
    """Response headers only. Nextron's update server answers HEAD with 404, so
    this is a GET closed before the body is read."""
    req = urllib.request.Request(url, headers={"User-Agent": "Intact-CI"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.headers


def main():
    gh = "--github" in sys.argv
    say = (lambda kind, m: print(f"::{kind}::{m}")) if gh else (lambda kind, m: print(f"{kind}: {m}"))
    code = 0
    try:
        # THOR Lite is paused (services/nextron.py): no box downloads it now.
        # for product in ("thor10lite-win", "thor10lite-linux"):
        #     cd = _head(THOR_URL.format(product)).get("Content-Disposition", "")
        #     m = re.search(r"_(\d+(?:\.\d+)+)\.zip", cd)
        #     say("notice", f"THOR Lite current at Nextron ({product}): {m.group(1) if m else 'unknown'}"
        #                   " -- boxes download it when the licence is uploaded or refreshed")
        say("notice", f"Sysmon.zip at Microsoft last changed: {_head(SYSMON_URL).get('Last-Modified', 'unknown')}")
        # Sysmon for Linux and its eBPF library ARE shipped (MIT / LGPL), pinned in sources.txt.
        with open(LINUX_SOURCES) as f:
            pinned_urls = f.read()
        for repo in ("Sysmon-Linux", "SysinternalsEBPF"):
            req = urllib.request.Request(f"https://api.github.com/repos/microsoft/{repo}/releases/latest",
                                         headers={"User-Agent": "Intact-CI"})
            with urllib.request.urlopen(req, timeout=60) as r:
                tag = json.load(r).get("tag_name", "")
            if f"/{repo}/releases/download/{tag}/" in pinned_urls:
                say("notice", f"{repo}: the pinned release {tag} is the latest")
            else:
                say("warning", f"{repo} {tag} is out: update modules/backend/config/sysmon-linux/sources.txt "
                               "(versions and sha256 sums)")
                code = 10
        with urllib.request.urlopen(CONFIG_URL, timeout=60) as r:
            upstream = hashlib.sha256(r.read()).hexdigest()
        with open(PINNED, "rb") as f:
            pinned = hashlib.sha256(f.read()).hexdigest()
        if upstream != pinned:
            say("warning", "Nextron's sysmonconfig-export.xml changed upstream: review it and replace "
                           "modules/backend/config/nextron/sysmonconfig-export.xml")
            code = 10
        else:
            say("notice", "Nextron Sysmon config: the pinned copy is current")
    except Exception as e:                                  # noqa: BLE001
        say("warning", f"Could not check the Nextron tools: {e}")
        return 20
    return code


if __name__ == "__main__":
    sys.exit(main())
