"""Analyst decisions survive a keying change; an ambiguous old id applies to nothing.

2026-12-15: the rules hardening moved ids. `corp.local\\u` and the UPN `u@corp.local`
now key as `corp\\u`; `.\\x` is a local account per host; a time with an offset is
converted to UTC (so a process id built from it moves); a pipe row titled by its C2
profile list entry is now one row per pipe and holder; a sideloaded DLL is keyed by
its path. A verdict, merge, split or account verdict saved against the old id must
still apply (correlate._legacy_aliases, store._carry_decisions) -- and when two new
objects claim one old id it must apply to NEITHER and be marked "needs review".

Synthetic hosts, users and paths only.
"""
import copy
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from _engine import C as correlate, lib  # noqa: E402
from services.fusion import keys, schema, store  # noqa: E402
from services.fusion.mappers import map_agentic  # noqa: E402

WINDOW = {"start": "2026-03-01T00:00:00Z", "end": "2026-06-01T00:00:00Z"}
PIPES = "DetectRaptor.Windows.Detection.NamedPipes"
A1 = "asset:endpoint:C.1"


def _host(i):
    return {"_client_id": f"C.{i}", "_hostname": f"PC{i}"}


def _pipe(name, pid, host=1, detn="C2 profile: sample.profile"):
    return dict({"PipeName": name, "Detection": detn, "ProcPid": pid, "ProcName": "agent.exe",
                 "Exe": r"C:\Users\Public\agent.exe", "CreateTime": "2026-05-01T08:00:00Z"}, **_host(host))


def _logon(user, domain, host):
    return {"UserName": user, "DomainName": domain, "IpAddress": "-", "ClientName": "-",
            "Computer": f"PC{host}", "EventID": 4624, "LogonType": 2, "AuthenticationPackageName": "Kerberos",
            "EventTime": "2026-05-01T09:00:00Z", "Count": 1, **_host(host)}


def _fuse(data, dispositions=None):
    ents, rels = map_agentic(store._filter_supported(data), run_id="r1")
    return correlate.assemble("c", [(ents, rels)], ["r1"], min_severity="medium",
                              window=WINDOW, dispositions=dispositions)


def legacy_aliases(g, *made_from):
    """The step of `assemble` that carries old ids; `made_from`: what each finding's id was made from."""
    why, _, _ = lib._corr_pass("_legacy_aliases", g, (), {correlate._fid(*parts): parts for parts in made_from})
    if why:
        raise RuntimeError(why)


def _benign(target):
    return {"target": target, "verdict": "benign", "attribution": "it_admin", "reason": "expected"}


class OldIdsAreNoted(unittest.TestCase):
    def test_offset_time_keeps_its_old_process_id(self):
        new = keys.process_id(A1, 4321, "2026-05-01T10:00:00+05:00", "x.exe")
        self.assertEqual(f"process:{A1}:4321:2026-05-01T05:00:00", new)
        self.assertEqual([f"process:{A1}:4321:2026-05-01T10:00:00"], keys.legacy_of(new))

    def test_utc_time_notes_nothing(self):
        self.assertIsNone(keys.legacy_of(keys.process_id(A1, 4322, "2026-05-01T10:00:00Z", "x.exe")))

    def test_account_name_forms(self):
        def account(domain, user):
            ents, _ = map_agentic({"Windows.EventLogs.CondensedAccountUsage": [_logon(user, domain, 1)]}, run_id="r1")
            return next(e.id for e in ents if e.type == "account")
        new = account("corp.local", "jdoe1")
        self.assertEqual("account:domain:corp\\jdoe1", new)
        self.assertIn("account:domain:corp.local\\jdoe1", keys.legacy_of(new))
        upn = account(None, "jdoe2@corp.local")
        self.assertEqual("account:domain:corp\\jdoe2", upn)
        self.assertIn(f"account:{A1}:jdoe2@corp.local", keys.legacy_of(upn))


class FindingVerdictsFollow(unittest.TestCase):
    def test_verdict_on_old_pipe_row_applies_after_refuse(self):
        old = correlate._fid("det", f"{A1}:C2 profile: sample.profile")
        g = _fuse({PIPES: [_pipe("evilpipe", 5100)]}, dispositions=[_benign(old)])
        (f,) = [f for f in g.findings if f.title.startswith("Named pipe")]
        self.assertIn(old, f.aliases)
        self.assertEqual("dispositioned", f.kind)
        self.assertEqual("informational", f.severity)

    def test_old_row_split_in_two_applies_to_neither(self):
        old = correlate._fid("det", f"{A1}:C2 profile: sample.profile")
        g = _fuse({PIPES: [_pipe("pipe_a", 5100), _pipe("pipe_b", 5200)]}, dispositions=[_benign(old)])
        rows = [f for f in g.findings if f.title.startswith("Named pipe")]
        # one row per pipe -- here the two land in the same second, so they are the two
        # parts of one "+1 related" row; either way both claim the old id
        pipe_ids = sorted(i for f in rows for i in (correlate._part_ids(f) or [f.id]))
        self.assertEqual(2, len(pipe_ids))
        for f in rows:
            self.assertNotIn(old, f.ids() + correlate._part_ids(f))
            self.assertNotEqual("dispositioned", f.kind)
            self.assertNotIn("operator", f.summary)
        self.assertEqual(sorted(pipe_ids), g.alias_conflicts[old])
        d = store._carry_decisions(g, {"timeline_validations": [{"finding_id": old, "status": "false_positive"}],
                                       "dispositions": [_benign(old)]})
        for r in d["timeline_validations"] + d["dispositions"]:
            self.assertEqual({old: sorted(pipe_ids)}, r["needs_review"])
            self.assertNotIn("was", r)

    def test_pipes_on_two_hosts_each_keep_their_own_old_row(self):
        olds = [correlate._fid("det", f"asset:endpoint:C.{h}:C2 profile: sample.profile") for h in (1, 2)]
        g = _fuse({PIPES: [_pipe("pipe_a", 5100, host=1), _pipe("pipe_a", 5100, host=2)]},
                  dispositions=[_benign(olds[0])])
        rows = {f.asset_ids[0]: f for f in g.findings if f.title.startswith("Named pipe")}
        self.assertIn(olds[0], rows["asset:endpoint:C.1"].aliases)
        self.assertIn(olds[1], rows["asset:endpoint:C.2"].aliases)
        self.assertEqual("dispositioned", rows["asset:endpoint:C.1"].kind)
        self.assertNotEqual("dispositioned", rows["asset:endpoint:C.2"].kind)   # the verdict was host 1's

    def test_finding_rebuilt_from_an_old_entity_id(self):
        g = correlate.FusionGraph(case_id="c")
        new_acct, old_acct = "account:domain:corp\\jdoe", "account:domain:corp.local\\jdoe"
        g.upsert(schema.Entity(id=new_acct, type="account", label="corp\\jdoe", attrs={"legacy_ids": [old_acct]}))
        g.add_finding(schema.Finding(id=correlate._fid("xhost", new_acct), title="t", severity="high",
                                     confidence="high", summary="s", entity_ids=[new_acct]))
        legacy_aliases(g, ("xhost", new_acct))
        self.assertIn(correlate._fid("xhost", old_acct), g.findings[0].aliases)
        self.assertEqual({old_acct: new_acct}, g.entity_aliases)

    def test_an_old_id_that_still_names_another_object_applies_to_neither(self):
        # Night review: the current owner of an old id is not provably the object the
        # verdict was given on -- both claim it, so it is a conflict, never moved.
        g = correlate.FusionGraph(case_id="c")
        for eid, legacy in (("account:domain:corp\\a", ["account:domain:corp.local\\a"]),
                            ("account:domain:corp.local\\a", None)):
            g.upsert(schema.Entity(id=eid, type="account", label=eid, attrs={"legacy_ids": legacy} if legacy else {}))
        legacy_aliases(g)
        self.assertFalse(getattr(g, "entity_aliases", None))
        self.assertEqual({"account:domain:corp.local\\a": ["account:domain:corp.local\\a", "account:domain:corp\\a"]},
                         g.alias_conflicts)

    def test_an_id_only_its_own_object_claims_stays_with_it(self):
        g = correlate.FusionGraph(case_id="c")
        g.upsert(schema.Entity(id="account:domain:corp\\b", type="account", label="b", attrs={}))
        legacy_aliases(g)
        self.assertFalse(getattr(g, "entity_aliases", None) or getattr(g, "alias_conflicts", None))


class AccountDecisionsFollow(unittest.TestCase):
    def test_saved_decisions_on_old_account_id_move_to_the_new_one(self):
        g = _fuse({"Windows.EventLogs.CondensedAccountUsage": [_logon("jdoe3", "corp.local", 1)]})
        old, new = "account:domain:corp.local\\jdoe3", "account:domain:corp\\jdoe3"
        self.assertEqual(new, g.entity_aliases[old])
        d = {"identity_verdicts": [{"accounts": [old], "verdict": "compromised"}],
             "identity_links": [{"id": "split:" + old, "kind": "split", "account_id": old, "decision": "split"},
                                {"id": "idl_x", "a_id": old, "b_id": "account:aws:x", "kind": "same_identity",
                                 "decision": "confirmed"}],
             "dispositions": [_benign(old)]}
        before = copy.deepcopy(d)
        out = store._carry_decisions(g, d)
        self.assertEqual(before, d)                               # the caller's dict is untouched
        self.assertEqual([new], out["identity_verdicts"][0]["accounts"])
        split, link = out["identity_links"]
        self.assertEqual(("split:" + new, new), (split["id"], split["account_id"]))
        from services.fusion import identities
        self.assertEqual(identities.link_id(new, "account:aws:x", "same_identity"), link["id"])
        self.assertEqual(new, out["dispositions"][0]["target"])
        self.assertEqual({"target": old}, out["dispositions"][0]["was"])

    def test_old_dot_account_now_local_on_two_hosts_is_flagged(self):
        g = _fuse({"Windows.EventLogs.CondensedAccountUsage": [_logon("admin7", ".", 1), _logon("admin7", ".", 2)]})
        old = "account:domain:.\\admin7"
        self.assertEqual(2, len(g.alias_conflicts[old]))
        self.assertNotIn(old, getattr(g, "entity_aliases", {}))
        out = store._carry_decisions(g, {"identity_verdicts": [{"accounts": [old], "verdict": "compromised"}]})
        rec = out["identity_verdicts"][0]
        self.assertEqual([old], rec["accounts"])                  # applied to neither host's account
        self.assertEqual(sorted(g.alias_conflicts[old]), rec["needs_review"][old])

    def test_review_mark_goes_when_the_conflict_does(self):
        g = correlate.FusionGraph(case_id="c")
        g.entity_aliases, g.alias_conflicts = {}, {}
        out = store._carry_decisions(g, {"identity_verdicts": [{"accounts": ["x"], "needs_review": {"x": ["a", "b"]}}]})
        self.assertNotIn("needs_review", out["identity_verdicts"][0])


class OffsetTimeVerdictFollows(unittest.TestCase):
    def test_verdict_on_process_finding_keyed_by_local_time(self):
        row = dict({"Pid": 4400, "Ppid": 4, "Name": "svchost.exe", "Exe": r"C:\Users\Public\svchost.exe",
                    "CommandLine": r"C:\Users\Public\svchost.exe", "CreateTime": "2026-05-01T10:00:00+05:00"},
                   **_host(3))
        new_p, old_p = (f"process:asset:endpoint:C.3:4400:2026-05-01T{t}" for t in ("05:00:00", "10:00:00"))
        g0 = _fuse({"Windows.System.Pslist": [row]})
        (f0,) = [f for f in g0.findings if f.id == correlate._fid("osname", new_p)]   # system name outside System32
        old_fid = correlate._fid("osname", old_p)
        self.assertIn(old_fid, f0.aliases)
        self.assertEqual(new_p, g0.entity_aliases[old_p])
        g = _fuse({"Windows.System.Pslist": [row]}, dispositions=[_benign(old_fid)])
        (f,) = [f for f in g.findings if f.id == f0.id]
        self.assertEqual("dispositioned", f.kind)


if __name__ == "__main__":
    unittest.main()
