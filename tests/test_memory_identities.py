"""Memory contributes people, not just things.

A memory-only case had a Risk table, a Timeline and an EMPTY Identities tab:
"1 hosts, 362 entities, 146 links, 3 findings — 0 identities". Every entity the
memory mapper emitted was a thing (process, service, connection, asset) and
nothing was an account, so identity resolution had nothing to resolve.

`windows.sessions.Sessions` is the one plugin that names people: it lists the
user of every running process. Measured on a real 5 GB image: 6 seconds, 177
rows, three distinct principals.

Keyed through the Velociraptor mapper's own `_account_eid`, deliberately, so
`DESKTOP-566AT85/vagrant` out of a memory image and `vagrant` out of SAM are
ONE person in the Identities tab rather than two entries for the same account.

Row shapes below are copied from that extraction.
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path[:0] = [os.path.dirname(os.path.abspath(__file__)), os.path.join(ROOT, "modules/backend")]

import _optional_deps  # noqa: F401,E402
from services.fusion.mappers import map_agentic, map_memory  # noqa: E402
from test_fusion_rules_identity import WIN, win  # noqa: E402


def _read(rel):
    with open(os.path.join(ROOT, rel), encoding="utf-8") as fh:
        return fh.read()


# Verbatim from evidence 14 (DESKTOP-566AT85, 5 GB), one row per shape seen.
REAL_ROWS = [
    {"Process": "System", "User Name": "N/A", "Process ID": 4,
     "Session ID": "N/A", "Session Type": "N/A", "Create Time": "2026-09-23T10:00:29+00:00"},
    {"Process": "explorer.exe", "User Name": "DESKTOP-566AT85/vagrant", "Process ID": 1944,
     "Session ID": 1, "Session Type": "Interactive", "Create Time": "2026-09-23T10:01:02+00:00"},
    {"Process": "svchost.exe", "User Name": "NT AUTHORITY/LOCAL SERVICE", "Process ID": 1120,
     "Session ID": 0, "Session Type": "Service", "Create Time": "2026-09-23T10:00:31+00:00"},
    {"Process": "lsass.exe", "User Name": "/SYSTEM", "Process ID": 700,
     "Session ID": 0, "Session Type": "Service", "Create Time": "2026-09-23T10:00:30+00:00"},
    {"Process": "MsMpEng.exe", "User Name": "WORKGROUP/DESKTOP-566AT85$", "Process ID": 2460,
     "Session ID": 0, "Session Type": "Service", "Create Time": "2026-09-23T10:00:33+00:00"},
]


ASSET = "asset:endpoint:C.1"


def mapped(sessions):
    """({account id: account}, relationships) of a memory image with these sessions and a process for each."""
    procs = [{"PID": r["Process ID"], "PPID": 0, "ImageFileName": r["Process"], "CreateTime": r["Create Time"]}
             for r in REAL_ROWS]
    ents, rels = map_memory({"plugins": {"windows.sessions.Sessions": sessions, "windows.pslist.PsList": procs}},
                            run_id="r", asset=ASSET, hostname="DESKTOP-566AT85")
    return {e.id: e for e in ents if e.type == "account"}, rels


class TestTheMapperEmitsAccounts(unittest.TestCase):

    def test_sessions_rows_are_read(self):
        accounts, _ = mapped(REAL_ROWS)
        self.assertEqual({"vagrant", "local service", "system"}, {e.attrs["user"] for e in accounts.values()})

    def test_it_reuses_the_velociraptor_account_key(self):
        """A separate keying scheme would give one person two identities — the
        whole point of the Identities tab is that it is one list."""
        row = dict(win("vagrant", "DESKTOP-566AT85", 4624, 2, domain="DESKTOP-566AT85"), _client_id="C.1")
        ents, _ = map_agentic({WIN: [row]}, run_id="r1")
        (collected,) = [e.id for e in ents if e.type == "account"]
        self.assertIn(collected, mapped(REAL_ROWS)[0])

    def test_the_account_is_linked_to_what_it_ran(self):
        _, rels = mapped(REAL_ROWS)
        ran = [r for r in rels if r.kind == "executed" and r.src == f"account:{ASSET}:vagrant"]
        self.assertEqual([f"process:{ASSET}:1944:2026-09-23T10:01:02"], [r.dst for r in ran])
        self.assertEqual("2026-09-23T10:01:02+00:00", ran[0].ts)

    def test_na_is_rejected_before_the_separator_is_rewritten(self):
        """Sessions writes DOMAIN/user and the graph speaks DOMAIN\\user, so
        rewriting first turns the literal "N/A" into the DOMAIN ACCOUNT "n\\a"
        — 38 processes' worth of a person who does not exist. Caught by
        driving the real mapper over the real rows."""
        self.assertEqual({}, mapped([r for r in REAL_ROWS if r["User Name"] == "N/A"])[0])

    def test_an_unqualified_account_loses_its_separator(self):
        """"/SYSTEM" would otherwise arrive as the user "\\system" — the same
        principal under a second name."""
        self.assertEqual([f"account:{ASSET}:system"], list(mapped([r for r in REAL_ROWS if r["User Name"] == "/SYSTEM"])[0]))

    def test_the_machine_account_is_not_a_person(self):
        self.assertEqual({}, mapped([r for r in REAL_ROWS if r["User Name"].endswith("$")])[0])


class TestTheDefaultRunProducesIdentities(unittest.TestCase):
    """The mapper only helps if the plugin runs. Without sessions in the
    curated set a default memory run still shows an empty Identities tab."""

    def test_sessions_is_in_the_curated_set(self):
        src = _read("modules/backend/services/memory/defaults.py")
        start = src.index("CURATED_PLUGINS")
        blk = src[start:src.index("\n)", start)]
        self.assertIn("sessions.Sessions", blk)

    def test_every_shipped_blueprint_that_runs_plugins_collects_it(self):
        """CURATED_PLUGINS is only the FALLBACK — a blueprint with its own
        plugin_set overrides it entirely, and every run from the UI picks one.
        Adding it to the curated set alone changed nothing: a real run after
        that still queued 11 plugins and produced no identities."""
        import yaml
        with open(os.path.join(ROOT, "modules/backend/config/default_blueprints.yaml"),
                  encoding="utf-8") as fh:
            doc = yaml.safe_load(fh)
        missing = []
        for bp in doc.get("memory", []):
            ps = (bp.get("settings") or {}).get("plugin_set") or []
            if not ps or ps == ["*"]:
                continue                       # yara-only, or everything already
            if not any("sessions" in p.lower() for p in ps):
                missing.append(bp["id"])
        self.assertEqual(missing, [], f"these ship without identity data: {missing}")

    def test_it_is_in_the_catalog_volweb_can_actually_run(self):
        """A plugin VolWeb does not register silently produces nothing."""
        src = _read("modules/backend/services/memory/defaults.py")
        self.assertIn('"volatility3.plugins.windows.sessions.Sessions"', src)


class TestTheRowShapesThisWasBuiltAgainst(unittest.TestCase):
    """Guards the field names. If `User Name` or `Process ID` are renamed by a
    volatility upgrade the mapper goes quiet rather than wrong, and a quiet
    Identities tab is exactly the bug this fixes."""

    def test_the_fields_the_mapper_reads_are_the_ones_volatility_writes(self):
        row = REAL_ROWS[1]
        accounts, rels = mapped([row])
        (account,) = accounts.values()
        self.assertEqual(("vagrant", row["Session Type"]), (account.attrs["user"], account.attrs["session_type"]))
        self.assertIn((f"process:{ASSET}:1944:2026-09-23T10:01:02", row["Create Time"]),
                      [(r.dst, r.ts) for r in rels if r.kind == "executed"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
