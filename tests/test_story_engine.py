"""The attacker's story: chains of steps linked by evidence (services/fusion/story.py).

2026-12-02: time windows put routine noise first on a 69-host case and the planted
intrusion and insider in no window at all. story.py builds chains instead; these tests
pin the behaviours that made it work on the planted clone and on the lab attacks:
a rare account links hosts, background stays out, a push is one step, a noisy host
alone is not a story while hunting, and analyst verdicts move the stories.
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
for _p in (os.path.join(ROOT, "tests"), os.path.join(ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import schema, story  # noqa: E402
from services.fusion.story_report import _step_line  # noqa: E402


def sr_step_lines(steps):
    return [_step_line(s) for s in steps]

T0 = datetime(2026, 1, 1, 10, tzinfo=timezone.utc)


def iso(t):
    return t.strftime("%Y-%m-%dT%H:%M:%SZ")


class Case:
    def __init__(self, n_hosts):
        self.g = schema.FusionGraph(case_id="t")
        self.hosts = [f"asset:h{i}" for i in range(n_hosts)]
        for h in self.hosts:
            self.g.upsert(schema.Entity(id=h, type="asset", label=h.split(":")[1].upper()))
        self.n = 0

    def hit(self, title, host, t, severity="high", ents=()):
        self.n += 1
        for e in ents:
            if e not in self.g.entities:
                self.g.upsert(schema.Entity(id=e, type=e.split(":")[0], label=e.split(":")[1]))
        fid = f"f{self.n}"
        self.g.findings.append(schema.Finding(
            id=fid, title=f"{title} on {host.split(':')[1].upper()}", severity=severity,
            confidence="medium", summary=title, ts=iso(t), mitre=[], entity_ids=list(ents),
            asset_ids=[host], kind="single"))
        return fid


def hunt_case():
    """30 hosts, 120 days. Background: one rule on every host every 3 days. Noise: a
    loud host with daily-ish unrelated alerts. Attack: a rare account on h1 -> h2 -> h3,
    days 60-70, one step per host. Push: one rule on 12 hosts in the same minute."""
    c = Case(30)
    for d in range(0, 120, 3):
        for h in c.hosts:
            c.hit("BG Service Path", h, T0 + timedelta(days=d), severity="medium")
    for d in (20, 22, 24):
        c.hit(f"Noise rule {d}", "asset:h9", T0 + timedelta(days=d), severity="high")
    atk = [c.hit("Encoded PowerShell", "asset:h1", T0 + timedelta(days=60), ents=("account:corp\\intruder",)),
           c.hit("Credential dump", "asset:h2", T0 + timedelta(days=64), ents=("account:corp\\intruder",)),
           c.hit("Remote service", "asset:h3", T0 + timedelta(days=70), ents=("account:corp\\intruder",))]
    for h in c.hosts[10:22]:
        c.hit("Agent rollout", h, T0 + timedelta(days=90, seconds=5), severity="high")
    return c, atk


def story_ids(res):
    return [set(i for s in st["steps"] for i in s["ids"]) for st in res["stories"]]


class Stories(unittest.TestCase):
    def test_rare_account_links_the_attack_across_hosts(self):
        c, atk = hunt_case()
        res = story.stories(c.g, mode="threat_hunting")
        self.assertTrue(res["stories"], "no story found")
        self.assertEqual(story_ids(res)[0], set(atk))
        self.assertIn("shares", res["stories"][0]["links"][0]["why"])

    def test_background_never_joins_a_story(self):
        c, _ = hunt_case()
        res = story.stories(c.g, mode="threat_hunting")
        bg = {f.id for f in c.g.findings if f.title.startswith("BG ")}
        for ids in story_ids(res):
            self.assertFalse(ids & bg)
        self.assertGreater(res["accounting"]["routine"], 1000)

    def test_every_routine_detection_is_listed_with_its_reason(self):
        # The report lists each rule set aside and why, so nothing real disappears into a
        # count (2026-12-17). The table must add up to the accounting, exactly.
        c, atk = hunt_case()
        for d in range(0, 60, 9):            # one host's own habit: same rule on 7 days
            c.hit("Nightly script", "asset:h7", T0 + timedelta(days=d, hours=3), severity="medium")
        res = story.stories(c.g, mode="threat_hunting")
        rows = story.payload(c.g, res)["routine_rules"]
        self.assertEqual(sum(r["rows"] for r in rows), res["accounting"]["routine"])
        by = {r["rule"]: r for r in rows}
        self.assertTrue(by["BG Service Path"]["why"][0].startswith("fleet background: on 30 of"))
        self.assertEqual(by["BG Service Path"]["hosts"], 30)
        self.assertIn("same host on up to 7 days", by["Nightly script"]["why"][0])
        self.assertFalse({"Encoded PowerShell", "Credential dump", "Remote service"} & set(by))
        self.assertNotIn("_routine_rules", res["accounting"])

    def test_repeating_alone_is_not_fleet_background(self):
        # A credential dump on ONE server, folded as "(recurring daily ...)", was set aside as
        # fleet background (2026-12-17). Two days of it on one host is not routine at all; a
        # folded 40-day job is that host's habit, and says so.
        c, _ = hunt_case()
        short = [c.hit("Password Dumped (recurring daily ~01:39)", "asset:h8", T0 + timedelta(days=d, hours=15))
                 for d in (30, 31)]
        for f in c.g.findings:
            if f.id in short:
                f.recurring = {"period": "daily", "days": 1, "tod": "01:39", "per_day_max": 1}
        steps, *_ = story.build_steps(c.g)
        mine = [s for s in steps if set(s["ids"]) & set(short)]
        self.assertTrue(mine and not any(s["routine"] for s in mine))
        c2, _ = hunt_case()
        job = c2.hit("Password Dumped (recurring daily ~01:39)", "asset:h8", T0 + timedelta(days=30, hours=15))
        next(f for f in c2.g.findings if f.id == job).recurring = {"period": "daily", "days": 40,
                                                                   "tod": "01:39", "per_day_max": 1}
        rows = {r["rule"]: r for r in story.payload(c2.g, story.stories(c2.g))["routine_rules"]}
        r = next(v for k, v in rows.items() if k.startswith("Password Dumped"))
        self.assertEqual(r["why"], ["a host's habit: fires on the same host on up to 40 days"])

    def test_a_lead_zooms_to_all_its_hosts(self):
        c, _ = hunt_case()
        steps, *_ = story.build_steps(c.g)
        push = next(s for s in steps if s.get("push") and s["rule"] == "Agent rollout")
        z = story._step_out(c.g, push)["zoom"]
        self.assertEqual(len(z["host_labels"]), 12)          # the shown list stops at five
        self.assertLess(z["window"]["start"], push["start"])
        self.assertGreater(z["window"]["end"], push["end"].rstrip("Z"))

    def test_a_push_is_one_step(self):
        c, _ = hunt_case()
        steps, *_ = story.build_steps(c.g)
        push = [s for s in steps if s.get("push") and s["rule"] == "Agent rollout"]
        self.assertEqual(len(push), 1)
        self.assertEqual(len(push[0]["hosts"]), 12)
        self.assertIn("on 12 hosts at ", push[0]["title"])          # "at once", or "at the same second" (#64)

    def test_a_noisy_host_alone_is_not_a_hunt_story(self):
        c, _ = hunt_case()
        res = story.stories(c.g, mode="threat_hunting")
        for st in res["stories"]:
            self.assertNotEqual({h for s in st["steps"] for h in s["hosts"]}, {"asset:h9"})

    def test_benign_verdict_breaks_the_chain(self):
        c, atk = hunt_case()
        res = story.stories(c.g, mode="threat_hunting",
                            dispositions=[{"target": atk[1], "verdict": "benign"}])
        self.assertTrue(all(atk[1] not in ids for ids in story_ids(res)))
        self.assertEqual(res["accounting"]["you_marked_benign"], 1)

    def test_timeline_true_positive_anchors_an_incident(self):
        c, _ = hunt_case()
        fid = c.hit("Odd task", "asset:h21", T0 + timedelta(days=110), severity="medium")
        res = story.stories(c.g, mode="ir",
                            validations=[{"finding_id": fid, "status": "true_positive"}])
        self.assertIn(fid, story_ids(res)[0])
        # The narrator is told which step the analyst confirmed, to start from it.
        steps = story.payload(c.g, res)["stories"][0]["steps"]
        self.assertEqual([s["confirmed_by_you"] for s in steps if fid in s["finding_ids"]], [True])
        self.assertIn("confirmed by an analyst", "\n".join(sr_step_lines(steps)))   # who, not "you" (2026-12-21)

    def test_not_compromised_keeps_the_chain_linked(self):
        # An insider uses their real account: clearing the person lowers suspicion,
        # it must not hide what they did.
        c, atk = hunt_case()
        res = story.stories(c.g, mode="ir",
                            identity_verdicts=[{"accounts": ["account:corp\\intruder"],
                                                "verdict": "not_compromised"}])
        self.assertTrue(any(set(atk) <= ids for ids in story_ids(res)))

    def test_compromised_person_seeds_first_in_an_incident(self):
        c, _ = hunt_case()
        fid = c.hit("Odd logon", "asset:h20", T0 + timedelta(days=100), severity="medium",
                    ents=("account:corp\\helpdesk",))
        res = story.stories(c.g, mode="ir",
                            identity_verdicts=[{"accounts": ["account:corp\\helpdesk"], "verdict": "compromised"}])
        self.assertIn(fid, story_ids(res)[0])

    def test_a_compromised_host_is_evidence_around_its_attack_not_for_all_time(self):
        # KESTREL evaluation, 2026-12-20: approving "compromised" on 7 hosts pulled 2024 rows,
        # daily jobs and fleet pushes on them into the stories (17 attack rows + 294 others)
        c, atk = hunt_case()
        old = c.hit("Odd registry change", "asset:h1", T0 + timedelta(days=5), severity="medium")
        near = c.hit("Odd firewall rule", "asset:h1", T0 + timedelta(days=61), severity="medium")
        c.g.host_status_ids = {"asset:h1": "compromised"}
        conf = [{"finding_id": atk[0], "status": "true_positive"}]
        steps = {s["ids"][0]: s for s in story.build_steps(c.g, validations=conf)[0]}
        self.assertFalse(steps[old]["anchor"])                # 55 days before the attack on h1
        self.assertNotIn("asset:h1", steps[old]["links"])
        self.assertTrue(steps[near]["anchor"])                # the day after: in scope
        # with nothing confirmed on it, the mark still counts whenever (unchanged)
        steps = {s["ids"][0]: s for s in story.build_steps(c.g)[0]}
        self.assertTrue(steps[old]["anchor"])

    def test_one_compromised_host_does_not_pull_a_push_into_the_story(self):
        c, atk = hunt_case()
        push = [c.hit("Fleet service path", f"asset:h{i}", T0 + timedelta(days=61, seconds=i), severity="medium")
                for i in range(10, 16)] + [c.hit("Fleet service path", "asset:h1", T0 + timedelta(days=61, seconds=9),
                                                 severity="medium")]
        c.g.host_status_ids = {"asset:h1": "compromised"}
        steps = story.build_steps(c.g, validations=[{"finding_id": atk[0], "status": "true_positive"}])[0]
        folded = next(s for s in steps if set(push) <= set(s["ids"]))
        self.assertFalse(folded["anchor"])
        self.assertNotIn("asset:h1", folded["links"])

    def test_decision_model_estimates_move_belief(self):
        # The store hands {"label", "p"} dicts; a number used to be assumed (TypeError).
        c, atk = hunt_case()
        base = {s["ids"][0]: s["belief"] for s in story.build_steps(c.g)[0]}
        est = {atk[0]: {"label": "false_positive", "p": 0.95}, atk[1]: {"label": "true_positive", "p": 0.95}}
        moved = {s["ids"][0]: s["belief"] for s in story.build_steps(c.g, estimates=est)[0]}
        self.assertLess(moved[atk[0]], base[atk[0]])
        self.assertGreater(moved[atk[1]], base[atk[1]])

    def test_an_unconfirmed_incident_needs_evidence_like_a_hunt(self):
        # IR's lower bar is for scope around a confirmed step: unanchored, proximity alone
        # (close in time on two hosts) is not a story -- it let noise outrank the attack.
        c = Case(4)
        a = c.hit("Odd A", "asset:h1", T0 + timedelta(days=1))
        b = c.hit("Odd B", "asset:h2", T0 + timedelta(days=1, minutes=30))
        self.assertEqual(story.stories(c.g, mode="ir")["stories"], [])
        res = story.stories(c.g, mode="ir", validations=[{"finding_id": a, "status": "true_positive"}])
        self.assertEqual(story_ids(res)[0], {a, b})

    def test_each_step_names_the_step_it_hangs_on(self):
        c, atk = hunt_case()
        p = story.payload(c.g, story.stories(c.g, mode="threat_hunting"))
        why = [s["linked_because"] for s in p["stories"][0]["steps"]]
        self.assertEqual(why[0], "")
        self.assertTrue(all("(with H" in w for w in why[1:]), why)

    def test_cloud_findings_are_not_one_host(self):
        # No asset used to be one shared "?" host: every cloud finding "same host" as all others.
        c = Case(2)
        for i in range(3):
            c.g.findings.append(schema.Finding(id=f"aws{i}", title=f"AWS odd {i}", severity="high",
                                               confidence="medium", summary="", ts=iso(T0 + timedelta(hours=i * 20)),
                                               asset_ids=[], kind="single"))
        steps, *_ = story.build_steps(c.g)
        self.assertTrue(all(s["hosts"] == set() for s in steps))
        self.assertEqual(story.stories(c.g)["stories"], [])

    def test_a_cleared_person_still_links_across_hosts(self):
        # bob is not rare (seen since day 0): his link is "the same account", which a
        # not-compromised verdict must keep (review 2026-12-02).
        c = Case(8)
        c.g.relationships = []
        def ran(fid, acc):
            c.g.relationships.append(schema.Relationship(src=acc, dst=f"event:{fid}", kind="executed"))
            c.g.findings[-1].entity_ids = [f"event:{fid}"]
        for d in range(0, 60, 5):
            fid = c.hit("Login script", "asset:h0", T0 + timedelta(days=d), severity="low"); ran(fid, "account:corp\\bob")
        a = c.hit("Archive", "asset:h5", T0 + timedelta(days=70)); ran(a, "account:corp\\bob")
        b = c.hit("Upload", "asset:h6", T0 + timedelta(days=70, hours=3)); ran(b, "account:corp\\bob")
        iv = [{"accounts": ["account:corp\\bob"], "verdict": "not_compromised"}]
        for v in (None, iv):
            res = story.stories(c.g, mode="threat_hunting", identity_verdicts=v)
            self.assertTrue(any({a, b} <= ids for ids in story_ids(res)), v)

    def test_a_hash_is_never_rare(self):
        c = Case(4)
        h = "ioc:sha256:" + "ab" * 32
        c.hit("Dropper", "asset:h1", T0, ents=(h,))
        c.hit("Dropper", "asset:h2", T0 + timedelta(days=9), ents=(h,))
        steps, *_ = story.build_steps(c.g)
        self.assertTrue(all(not s["rare"] for s in steps))

    def test_bad_verdict_entries_do_not_crash(self):
        c, _ = hunt_case()
        story.stories(c.g, validations=[None, {}, {"status": "known"}], dispositions=[None, {}])

    def test_a_benign_verdict_reopens_on_new_activity(self):
        # The Timeline's re-open rule: "known" covers the activity it saw, not what came after.
        c, atk = hunt_case()
        f = next(x for x in c.g.findings if x.id == atk[1])
        stale = {"target": atk[1], "verdict": "benign", "attribution": "it_admin", "watermark": "1|2020-01-01T00:00:00Z"}
        res = story.stories(c.g, dispositions=[stale])
        self.assertNotIn("you_marked_benign", res["accounting"], f.watermark())

    def test_payload_is_json_and_has_questions(self):
        import json
        c, _ = hunt_case()
        p = story.payload(c.g, story.stories(c.g, mode="threat_hunting"))
        json.dumps(p, default=str)
        st = p["stories"][0]
        self.assertEqual(st["hosts"], ["H1", "H2", "H3"])
        self.assertTrue(st["questions"])
        self.assertTrue(all(q["kind"] in ("finding", "identity") for q in st["questions"]))

    def test_a_long_push_is_one_step_and_a_story_when_it_brings_something_new(self):
        # Simulation 2026-12-02: a coinminer pushed to 95 hosts over two hours fell apart
        # into a dozen pushes measured from the first host, and was in no story at all.
        c = Case(40)
        for d in range(0, 40, 4):                  # earlier activity: the pool is new on day 50
            c.hit("BG Service Path", c.hosts[d % 40], T0 + timedelta(days=d), severity="medium")
        ids = [c.hit("Cryptominer Service Installed", h, T0 + timedelta(days=50, minutes=4 * i),
                     ents=("ioc:pool.example",)) for i, h in enumerate(c.hosts[:30])]
        steps, *_ = story.build_steps(c.g)
        push = [s for s in steps if s.get("push")]
        self.assertEqual([len(push[0]["hosts"])], [30])
        self.assertEqual(story.belief_word(push[0]["belief"]), "likely")    # was "possible"
        res = story.stories(c.g, mode="threat_hunting")
        self.assertEqual(story_ids(res)[0], set(ids))

    def test_three_servers_in_a_maintenance_window_get_no_mass_bonus(self):
        c = Case(30)
        for h in c.hosts:
            c.hit("BG Service Path", h, T0, severity="medium")
        for h in c.hosts[:3]:
            c.hit("PsExec Service Installed", h, T0 + timedelta(days=9), ents=("account:corp\\it-admin",))
        push = [s for s in story.build_steps(c.g)[0] if s.get("push") and s["rule"] == "PsExec Service Installed"]
        self.assertEqual(len(push), 1)
        self.assertLessEqual(push[0]["belief"], 0.8)

    def test_a_push_with_only_new_hosts_is_not_a_story(self):
        # Early in a case every host is new: renamed-binary bursts on 3 hosts became a
        # 39-finding story on the planted clone.
        c = Case(5)
        for h in c.hosts[:3]:
            c.hit("Renamed binary copied", h, T0 + timedelta(seconds=2))
        self.assertEqual(story.stories(c.g, mode="threat_hunting")["stories"], [])

    def test_a_takeover_and_its_push_are_one_story(self):
        # The pushing account is on every host it reached, so it is never rare; the same
        # account taking the DC and pushing ransomware an hour later is one attack.
        c = Case(20)
        da = ("account:corp\\helpdesk07",)
        a = c.hit("Domain Admin Group Membership Added", "asset:h0", T0 + timedelta(days=9), "critical", da)
        b = c.hit("GPO Modified to Run Startup Script", "asset:h0", T0 + timedelta(days=9, hours=1), "critical", da)
        pushed = [c.hit("Ransomware File Encryption Burst", h, T0 + timedelta(days=9, hours=7, minutes=i), "critical", da)
                  for i, h in enumerate(c.hosts[:15])]
        res = story.stories(c.g, mode="threat_hunting")
        self.assertEqual(len(res["stories"]), 1)
        self.assertEqual(story_ids(res)[0], {a, b, *pushed})
        out = story.payload(c.g, res)["stories"][0]["stands_out"]
        self.assertFalse([x for x in out if x.startswith("host")], out)   # not the pushed-to hosts

    def test_a_story_says_what_is_new_in_it(self):
        # The narrative listed alerts and never said the account was new (2026-12-02).
        c, _ = hunt_case()
        out = story.payload(c.g, story.stories(c.g))["stories"][0]["stands_out"]
        self.assertIn("account corp\\intruder first appears in the case in this story", out)

    def test_a_slow_spread_is_said_as_a_rhythm(self):
        # Ten workstations nine days apart, listed date by date, read as noise (2026-12-02).
        c = Case(80)                 # rare = on at most 10% of the hosts that have findings
        for i, h in enumerate(c.hosts):
            c.hit("BG Service Path", h, T0 + timedelta(days=i % 40), severity="medium")
        for k, h in enumerate(c.hosts[:6]):
            c.hit("Beacon to Rare Domain", h, T0 + timedelta(days=50 + 9 * k), ents=("ioc:static-img.example",))
        out = story.payload(c.g, story.stories(c.g))["stories"][0]["stands_out"]
        self.assertIn("it reached a new host about every 9 days (6 hosts over 45 days)", out)

    def test_a_known_admin_at_night_is_a_story_and_the_verdict_keeps_daytime_routine(self):
        # Simulation 2026-12-02: an intruder used a known admin at 02:00. The RDP looked
        # like every other day of that admin's work; "compromised" then made months of
        # daytime work three stories.
        c = Case(20)
        adm = ("account:corp\\adm-jlee",)
        for d in range(0, 60, 2):
            for h in c.hosts[10:13]:
                c.hit("RDP Logon by Admin", h, T0 + timedelta(days=d, hours=4), severity="medium", ents=adm)
        night = T0 + timedelta(days=62, hours=16)          # T0 is 10:00, so 02:00
        atk = [c.hit("RDP Logon by Admin", "asset:h1", night, severity="medium", ents=adm),
               c.hit("RDP Logon by Admin", "asset:h2", night + timedelta(minutes=20), severity="medium", ents=adm),
               c.hit("NTDS Copied via ntdsutil", "asset:h2", night + timedelta(minutes=30), severity="critical", ents=adm)]
        for mode, iv in (("threat_hunting", None),
                         ("ir", [{"accounts": ["account:corp\\adm-jlee"], "verdict": "compromised"}])):
            res = story.stories(c.g, mode=mode, identity_verdicts=iv)
            self.assertEqual(story_ids(res), [set(atk)], mode)
        p = story.payload(c.g, story.stories(c.g))["stories"][0]
        self.assertTrue(any("hours it otherwise never works" in x for x in p["stands_out"]), p["stands_out"])
        # The question for a well-known admin is whether its owner was working then.
        self.assertTrue(any(q["text"].startswith("Was anyone working as adm-jlee at") for q in p["questions"]),
                        p["questions"])

    def test_two_actors_on_one_server_days_apart_are_two_stories(self):
        c = Case(30)
        a = [c.hit("Mimikatz", "asset:h1", T0, "critical", ("account:corp\\svc-b",)),
             c.hit("Encryption", "asset:h5", T0 + timedelta(days=1), "critical", ("account:corp\\svc-b",))]
        b = [c.hit("Web shell", "asset:h9", T0 + timedelta(days=2, hours=12), "critical", ("account:corp\\iusr",)),
             c.hit("xp_cmdshell", "asset:h5", T0 + timedelta(days=2, hours=16), "high", ("account:corp\\iusr",))]
        self.assertEqual(sorted(map(sorted, story_ids(story.stories(c.g)))), sorted([sorted(a), sorted(b)]))

    def test_a_patch_night_cadence_is_routine_but_a_new_account_in_it_is_not(self):
        c = Case(30)
        it = ("account:corp\\it-admin",)
        for night in (10, 50, 95):
            for h in c.hosts[:4]:
                c.hit("PsExec Service Installed", h, T0 + timedelta(days=night, minutes=2), ents=it)
        steps = story.build_steps(c.g)[0]
        self.assertTrue(all(s["routine"] for s in steps if s["rule"] == "PsExec Service Installed"))
        odd = c.hit("PsExec Service Installed", "asset:h0", T0 + timedelta(days=96), ents=("account:corp\\x9",))
        steps = story.build_steps(c.g)[0]
        self.assertFalse(next(s for s in steps if odd in s["ids"])["routine"])

    def test_a_medium_rollout_with_a_new_vendor_domain_is_not_a_story(self):
        c = Case(60)
        for i, h in enumerate(c.hosts):
            c.hit("BG Service Path", h, T0 + timedelta(days=i % 30), severity="medium")
        for i, h in enumerate(c.hosts[:40]):
            c.hit("New Service Installed", h, T0 + timedelta(days=40, seconds=30 * i), severity="medium",
                  ents=("ioc:update.vendor.example",))
        self.assertEqual(story.stories(c.g)["stories"], [])

    def test_a_new_domain_on_12_of_300_hosts_with_24_findings_is_still_rare(self):
        # A fixed cap of 20 findings lost a slow C2 in a 600-host case (2 findings on each
        # of 12 hosts) that the same pattern on 10 hosts of 150 kept.
        c = Case(300)
        for i, h in enumerate(c.hosts):
            c.hit("BG Service Path", h, T0 + timedelta(days=i % 60), severity="medium")
        ids = []
        for k, h in enumerate(c.hosts[:12]):
            t = T0 + timedelta(days=80 + 11 * k)
            ids += [c.hit("Task by unusual parent", h, t, ents=("ioc:slow-c2.example",)),
                    c.hit("Beacon to rare domain", h, t + timedelta(minutes=10), severity="medium",
                          ents=("ioc:slow-c2.example",))]
        steps = story.build_steps(c.g)[0]
        self.assertTrue(all("ioc:slow-c2.example" in s["rare"] for s in steps if s["ids"][0] in ids))

    def test_a_routine_alert_and_an_intruders_one_on_the_same_day_are_two_steps(self):
        # The routine 06:00 AnyDesk alert shared the intruder's 01:00 session's step: the
        # report said the session "ran until 06:00" (simulation, 2026-12-02).
        c = Case(4)
        bad = c.hit("AnyDesk Session", "asset:h1", T0 + timedelta(hours=15), ents=("ioc:anydesk-id-1",))
        ok = c.hit("AnyDesk Session", "asset:h1", T0 + timedelta(hours=20))
        steps = [s for s in story.build_steps(c.g)[0] if s["rule"] == "AnyDesk Session"]
        self.assertEqual(sorted(s["ids"] for s in steps), sorted([[bad], [ok]]))

    def test_unchanged_story_keeps_its_id(self):
        c, _ = hunt_case()
        a = story.payload(c.g, story.stories(c.g))["stories"][0]["id"]
        c.hit("Unrelated", "asset:h25", T0 + timedelta(days=5), severity="low")
        c.g._story_cache = None
        b = story.payload(c.g, story.stories(c.g))["stories"][0]["id"]
        self.assertEqual(a, b)


class RealDomainLinks(unittest.TestCase):
    """2026-12-03, a real domain: two months of routine admin work became "chains"."""

    def _step(self, host, t, people=()):
        return {"t": t, "t_end": t, "hosts": {host}, "links": set(), "people": set(people), "odd": [],
                "push": False, "users": list(people), "routine": False, "rare": [], "new": [],
                "quiet": False, "hours": {t.hour}, "calm": False, "tactic": "Execution"}

    def test_a_logon_links_two_steps_only_days_apart(self):
        a = self._step("asset:h1", T0, ["user:alice"])
        logons = {"user:alice": {"asset:h2": [(T0 + timedelta(hours=5), "asset:h1")]}}
        near = story._link(a, self._step("asset:h2", T0 + timedelta(days=1)), logons, set())
        far = story._link(a, self._step("asset:h2", T0 + timedelta(days=20)), logons, set())
        self.assertGreater(near[0], 0)
        self.assertIn("logged on to the next host", near[1])
        self.assertEqual(far[0], 0.0)

    def test_a_logon_links_only_from_the_earlier_steps_host(self):
        # A user's routine logon to the DC from their own laptop, not from step a's host.
        a = self._step("asset:h1", T0, ["user:alice"])
        for src in ("asset:h9", None):
            logons = {"user:alice": {"asset:h2": [(T0 + timedelta(hours=5), src)]}}
            self.assertEqual(story._link(a, self._step("asset:h2", T0 + timedelta(days=1)), logons, set())[0], 0.0)

    def test_confidence_is_the_best_step_times_the_weakest_link(self):
        # 1 - prod(1 - belief) grew with every step: benign chains read 0.93-0.99.
        c, _ = hunt_case()
        for s in story.stories(c.g)["stories"]:
            best = max(x["belief"] for x in s["steps"])
            weakest = min((l["strength"] for l in s["links"]), default=1.0)
            self.assertAlmostEqual(s["confidence"], round(best * weakest, 2), places=2)

    def test_failed_logons_and_logoffs_are_not_logons(self):
        c = Case(2)
        for eid in (4625, 4634, 4624):
            c.g.relate(schema.Relationship("account:domain:corp\\alice", "asset:h2", "authenticated",
                                           sources=["velociraptor"], ts="2026-03-01T10:00:00Z",
                                           attrs={"logon_type": "3", "event_id": eid, "workstation": "H1"}))
        logons = story._relations(c.g)[1]
        self.assertEqual(len(logons["user:alice"]["asset:h2"]), 1)          # the 4624, "3" as a string

    def test_local_accounts_of_two_hosts_are_two_users(self):
        self.assertNotEqual(story._user("account:asset:asset:h1:administrator"),
                            story._user("account:asset:asset:h2:administrator"))
        self.assertEqual(story._uname(story._user("account:asset:asset:h1:administrator")), "administrator")
        self.assertEqual(story._user("account:domain:corp\\alice"), "user:alice")

    def test_a_push_links_only_through_its_actor(self):
        hosts = {f"asset:h{i}" for i in range(4)}
        push = {**self._step("asset:h0", T0 + timedelta(hours=1), ["user:bob"]), "hosts": hosts, "push": True,
                "users": ["user:bob", "user:eve"],
                "users_by_host": {h: {"user:bob"} for h in hosts} | {"asset:h0": {"user:bob", "user:eve"}}}
        for who, linked in (("user:bob", True), ("user:eve", False)):
            a = {**self._step("asset:h9", T0, [who]), "users": [who]}
            self.assertEqual(story._link(a, push, {}, set())[0] > 0, linked, who)

    def test_an_account_seen_on_two_hosts_is_spread_not_an_attack(self):
        c = Case(4)
        c.g.findings.append(schema.Finding(
            id="x1", title="Account 'corp\\bob' used across 2 hosts", severity="high", confidence="high",
            summary="", ts=iso(T0), mitre=[], entity_ids=["account:corp\\bob"],
            asset_ids=["asset:h1", "asset:h2"], kind="cross_host"))
        steps = story.build_steps(c.g)[0]
        spread = [s for s in steps if "x1" in s["ids"]]
        self.assertTrue(spread and spread[0]["spread"])
        self.assertLessEqual(spread[0]["belief"], story.CROSS_HOST_MAX)

    def test_a_weekly_burst_is_one_rule_whatever_its_counts(self):
        c = Case(2)
        for k, extra in enumerate(("Rule X, Rule Y +2 more", "Rule Z", "Rule Y, Rule Q +1 more")):
            c.hit(f"Burst of {5 + k} detections in {3 + k} h — Shadow Copies Creation, {extra}", "asset:h0",
                  T0 + timedelta(days=7 * k, hours=4))
        rules = {s["rule"] for s in story.build_steps(c.g)[0] if "Shadow" in s["rule"]}
        self.assertEqual(rules, {"Burst — Shadow Copies Creation"})


class BlendsIn(unittest.TestCase):
    """An intruder who blends in (D18, 2026-12-21): a security scanner runs the credential-theft
    rule every week on most hosts under its own account, and the intruder runs the same rule,
    under a known admin, on a host the scanner never touches. The scanner's runs stay routine;
    the intruder's is not -- it was set aside with them, and no story formed."""
    def build(self):
        c = Case(20)
        scan, adm = "account:sec-scan", "account:it-admin"
        for d in range(0, 120, 7):
            for h in c.hosts[:14]:
                c.hit("Mimikatz Execution via PowerShell", h, T0 + timedelta(days=d, hours=10), ents=[scan])
        for d in range(0, 120, 3):                                 # the admin's daily work, so it is no rare account
            c.hit("RDP Logon by Admin Account", c.hosts[d % 5], T0 + timedelta(days=d, hours=11), "medium", ents=[adm])
        for d in range(0, 90, 10):                                 # the target is no new host either
            c.hit("Defender Signature Update", c.hosts[17], T0 + timedelta(days=d, hours=9), "medium")
        own = c.hit("Mimikatz Execution via PowerShell", c.hosts[17], T0 + timedelta(days=100, hours=10, minutes=40), ents=[adm])
        return c, own

    def test_the_scanner_does_not_fold_with_the_intruder_and_the_dual_use_step_rejoins(self):
        """The scanner's Mimikatz (sec-scan, many hosts) must not fold into one push with the
        intruder's Mimikatz (it-admin, host 17) at the same hour; and the intruder's dual-use
        Base64 just before it, set aside as routine, rejoins the story as one session (2026-12-21)."""
        c = Case(20)
        scan, adm = "account:sec-scan", "account:it-admin"
        for d in range(0, 120, 7):                                 # scanner Mimikatz, fleet-wide, weekly
            for h in c.hosts[:14]:
                c.hit("Mimikatz Execution via PowerShell", h, T0 + timedelta(days=d, hours=10), ents=[scan])
        for d in range(0, 120, 10):                                # SCCM Base64 fleet-wide -> Base64 is routine
            for h in c.hosts[:12]:
                c.hit("Use of Base64 Commands", h, T0 + timedelta(days=d, hours=8), ents=["account:sccm-svc"])
        # the intruder on host 17 (the scanner never touches it): Base64 then Mimikatz, same admin, 28 min apart
        base = c.hit("Use of Base64 Commands", c.hosts[17], T0 + timedelta(days=100, hours=10, minutes=12), ents=[adm])
        mimi = c.hit("Mimikatz Execution via PowerShell", c.hosts[17], T0 + timedelta(days=100, hours=10, minutes=40), ents=[adm])
        sp = story.payload(c.g, story.stories(c.g, mode="threat_hunting"))
        in_story = {i for st in sp["stories"] for x in st["steps"] for i in x["finding_ids"]}
        self.assertIn(mimi, in_story)                              # the intruder's attacker-only step
        self.assertIn(base, in_story)                             # the dual-use step rejoined the session
        hosts = {h for st in sp["stories"] for x in st["steps"] for h in x["hosts"]}
        self.assertNotIn("H0", hosts)                             # no scanner host folded into the story

    def test_the_scanners_runs_stay_routine_the_intruders_does_not(self):
        c, own = self.build()
        steps = story.build_steps(c.g)[0]
        mine = next(s for s in steps if own in s["ids"])
        self.assertFalse(mine["routine"])
        scanner = [s for s in steps if s["rule"].startswith("Mimikatz") and own not in s["ids"]]
        self.assertTrue(scanner and all(s["routine"] for s in scanner))

    def test_a_dual_use_rule_on_a_new_host_stays_routine(self):
        c = Case(20)
        for d in range(0, 120, 7):
            for h in c.hosts[:14]:
                c.hit("Use of Base64 Commands", h, T0 + timedelta(days=d, hours=10), ents=["account:sccm-svc"])
        for d in range(0, 90, 10):                                 # no new host: only the rule is new there
            c.hit("Defender Signature Update", c.hosts[17], T0 + timedelta(days=d, hours=9), "medium")
        late = c.hit("Use of Base64 Commands", c.hosts[17], T0 + timedelta(days=100, hours=10), ents=["account:sccm-svc"])
        steps = story.build_steps(c.g)[0]
        self.assertTrue(next(s for s in steps if late in s["ids"])["routine"])     # IT does this too


class AttackTechniques(unittest.TestCase):
    """2026-12-03: by severity alone a credential-dumping detection weighed 0.52."""

    def _case(self, title, mitre, sev="high"):
        c = Case(3)
        fid = c.hit(title, "asset:h1", T0, severity=sev)
        c.g.findings[-1].mitre = list(mitre)
        return c, fid

    def _belief(self, c, fid):
        return next(s["belief"] for s in story.build_steps(c.g)[0] if fid in s["ids"])

    def test_an_attack_technique_weighs_more_than_severity_alone(self):
        dump, d = self._case("Credential dump via LSASS", ["T1003.001"])
        plain, p = self._case("Odd service path", ["T1543.003"])
        self.assertAlmostEqual(self._belief(dump, d) - self._belief(plain, p), story.ATTACK_BONUS, places=3)

    def test_a_burst_bundle_does_not_get_it(self):
        c, fid = self._case("Burst of 5 detections in 1 h — Credential dump, Odd service path", ["T1003.001"])
        plain, p = self._case("Odd service path", ["T1543.003"])
        self.assertAlmostEqual(self._belief(c, fid), self._belief(plain, p), places=3)

    def test_a_lone_critical_attack_alert_stays_a_lead(self):
        c, fid = self._case("Credential dump via LSASS", ["T1003.001"], sev="critical")
        res = story.stories(c.g, mode="threat_hunting")
        self.assertFalse([st for st in res["stories"] if any(fid in s["ids"] for s in st["steps"])])
        self.assertTrue([s for s in res["leads"] if fid in s["ids"]])


FOE, OFFICE = "ioc:ip:45.83.10.7", "ioc:ip:81.2.69.142"


class UploadedLogs(unittest.TestCase):
    """2026-12-28: a finding of an uploaded log names address and account on its event only, and two logs
    often record one act. A web attack, its commands on the next server and the cloud stayed apart."""

    def _case(self):
        self.c = Case(6)
        self.log = "asset:log_source:web"
        self.c.g.upsert(schema.Entity(id=self.log, type="asset", label="web.log", attrs={"kind": "log_source"}))

    def _hit(self, title, host, minutes, ip=None, mitre=(), severity="high", who=None):
        fid = self.c.hit(title, host, T0 + timedelta(minutes=minutes), severity=severity, ents=(f"event:{self.c.n}",))
        self.c.g.findings[-1].mitre = list(mitre)
        ev = self.c.g.findings[-1].entity_ids[0]
        if ip:
            self.c.g.upsert(schema.Entity(id=ip, type="ioc", label=ip))
            self.c.g.relate(schema.Relationship(src=ev, dst=ip, kind="event_about"))
        if who:
            self.c.g.upsert(schema.Entity(id=who, type="account", label=who))
            self.c.g.relate(schema.Relationship(src=who, dst=ev, kind="executed"))
        return fid

    def _linked(self, *ids):
        return any(set(ids) <= s for s in story_ids(story.stories(self.c.g, mode="ir")))

    def _web(self, ip, extra=()):
        return [self._hit("Proxy / DNS: SQL Injection", "asset:h1", 0, ip, ["T1190"]),
                self._hit("Proxy / DNS: Shell Command in a Web Request", "asset:h1", 5, ip, ["T1190"]),
                self._hit("Proxy / DNS: Webshell Strings", "asset:h1", 9, ip, ["T1505.003"])] + list(extra)

    def test_the_attacking_address_links_the_logs(self):
        self._case()
        web = self._web(FOE)
        cloud = self._hit("Cloud audit log: Vault Secrets Read", self.log, 300, FOE, ["T1555.006"])
        self.assertTrue(self._linked(*web, cloud))

    def test_a_step_starts_when_the_attacker_comes(self):
        """A rule's hits of one day are one finding. The owner's commands of the morning set the start of the attack."""
        for came, want in ((None, -480), (-470, -480), (30, 30)):
            with self.subTest(came=came):
                self._case()
                web = self._web(FOE)
                cmd = self._hit("Cloud audit log: Command Run", "asset:h2", -480, FOE, ["T1651"])
                if came is not None:
                    self.c.g.relationships[-1].ts = (T0 + timedelta(minutes=came)).isoformat()
                res = story.stories(self.c.g, mode="ir")
                st = next(s for s in res["stories"] if set(web) <= {i for x in s["steps"] for i in x["ids"]})
                got = [x["start"] for x in st["steps"] if cmd in x["ids"]]
                self.assertEqual([story._hour(t)[2] for t in got], [story._hour((T0 + timedelta(minutes=want)).isoformat())[2]])

    def test_the_address_of_an_office_does_not(self):
        self._case()
        test = self._hit("Proxy / DNS: SQL Injection", "asset:h1", 0, OFFICE, ["T1190"])
        for i, x in enumerate(("Role Assigned", "Consent Granted", "Sign-in Policy Changed")):
            work = self._hit(f"EDR: {x}", self.log, 60 + i * 60, OFFICE, ["T1098"])
            self.assertFalse(self._linked(test, work), x)

    def test_commands_behind_the_attacked_web_site(self):
        for ip, minutes, want in ((FOE, 12, True), (FOE, 200, False), (OFFICE, 12, False)):
            with self.subTest(ip=ip, minutes=minutes):
                self._case()
                web = self._web(ip) if ip == FOE else [self._hit("Proxy / DNS: SQL Injection", "asset:h1", 0, ip, ["T1190"])]
                run = self._hit("EDR: Commands Started by a Database", "asset:h2", minutes, mitre=["T1190"])
                self.assertEqual(self._linked(web[0], run), want)

    def test_one_act_in_two_logs_is_one_step(self):
        self._case()
        a = self._hit("Logs: Credential Dump", "asset:h1", 0, mitre=["T1003"])
        b = self._hit("Credential dumping — EDR: Credential Dump", "asset:h1", 1, mitre=["T1003"])
        later = self._hit("EDR: Credential Dump", "asset:h1", 60, mitre=["T1003"])
        other = self._hit("EDR: Credential Dump", "asset:h2", 1, mitre=["T1003"])
        ids = [set(s["ids"]) for s in story.build_steps(self.c.g)[0]]
        self.assertIn({a, b}, ids)
        self.assertTrue(all({x} in ids or {b, x} not in ids for x in (later, other)))

    def test_a_log_file_is_no_machine(self):
        self._case()
        a = self._hit("EDR: Role Assigned", self.log, 0, mitre=["T1098"])
        b = self._hit("EDR: Consent Granted", self.log, 30, mitre=["T1098"])
        self.assertFalse(self._linked(a, b))
        who = "account:domain:corp\\ann"
        a, b = self._hit("EDR: Secret Added", self.log, 60, who=who, mitre=["T1098"]), self._hit("EDR: Files Sent Out", "asset:h3", 90, who=who, mitre=["T1041"])
        self.assertTrue(self._linked(a, b))

    def test_a_second_address_that_read_the_same_secrets(self):
        for other_reads, want in ((True, True), (False, False)):
            with self.subTest(other_reads=other_reads):
                self._case()
                web = self._web(FOE)
                vault = self._hit("Cloud audit log: Vault Secrets Read", self.log, 60, FOE, ["T1555.006"])
                ev = self.c.g.findings[-1].entity_ids[0]
                self.c.g.upsert(schema.Entity(id=OFFICE, type="ioc", label=OFFICE))
                if other_reads:
                    self.c.g.relate(schema.Relationship(src=ev, dst=OFFICE, kind="event_about"))
                admin = self._hit("EDR: Users Added to Admin Roles", self.log, 300, OFFICE, ["T1098.003"])
                self.assertTrue(self._linked(*web, vault))
                self.assertEqual(self._linked(web[0], admin), want)

    def test_the_same_unusual_technique_or_tool_on_the_next_machine(self):
        dump, scan = ["T1003.001"], ["T1613"]
        for title2, mitre1, mitre2, minutes, want in (
                ("EDR: Cluster Account Asks What It May Do", scan, scan, 1, True),
                ("EDR: Cluster Account Asks What It May Do", scan, scan, 60, False),        # not together
                ("EDR: Script Started", ["T1059"], ["T1059"], 1, False),                    # any command has it
                ("Logs: Memory Dump Tool", dump, dump, 300, True)):
            with self.subTest(title2=title2, minutes=minutes, mitre=mitre2):
                self._case()
                # The other machines keep the case from being "calm", where nearness alone links.
                for i in range(20):
                    self._hit(f"EDR: Noise {i}", f"asset:h{2 + i % 4}", 20 + i, mitre=["T1078"])
                a = self._hit("EDR: Memory Dump Tool", "asset:h0", 0, mitre=mitre1, severity="critical")
                b = self._hit(title2, "asset:h1", minutes, mitre=mitre2, severity="critical")
                self.assertEqual(self._linked(a, b), want)

    def test_smaller_findings_beside_an_attack_step(self):
        self._case()
        web = self._web(FOE)
        beside = self._hit("EDR: Tables Listed", "asset:h1", 20, mitre=["T1213.006"], severity="medium")
        unusual = self._hit("EDR: Pod Created", "asset:h1", 240, mitre=["T1610"], severity="medium")
        before = self._hit("EDR: Image Built", "asset:h1", -240, mitre=["T1525"], severity="medium")
        late = self._hit("EDR: Script Made", "asset:h1", 300, mitre=["T1059"], severity="medium")
        elsewhere = self._hit("EDR: Tables Read", "asset:h2", 20, mitre=["T1213.006"], severity="medium")
        for i, h in enumerate(self.c.hosts):
            fleet = self._hit("EDR: Update Script", h, 18 + i * 40, mitre=["T1059"], severity="medium")
        ids = next(s for s in story_ids(story.stories(self.c.g, mode="ir")) if web[0] in s)
        self.assertLessEqual({beside, unusual}, ids)
        self.assertFalse(ids & {late, before, elsewhere, fleet})

    def test_a_long_chain_reaches_the_writer_to_its_end(self):
        from services.fusion import render
        steps = [{"start": f"2026-01-01T{i // 60:02}:{i % 60:02}:00Z", "title": f"step {i}", "belief": 0.9 if i % 9 == 0 else 0.3,
                  "accounts": ["ann"]} for i in range(120)]
        brief = render._story_brief({"steps": steps})
        self.assertEqual(len(brief["steps"]), render.BRIEF_STEPS)
        self.assertEqual(len(brief["steps"]) + len(brief["smaller_steps"]), 120)
        self.assertIn("step 119", brief["smaller_steps"][-1])
        self.assertNotIn("smaller_steps", render._story_brief({"steps": steps[:5]}))

    def test_parts_of_a_registry_path_are_no_person(self):
        self.assertEqual([story._user(f"account:domain:{x}") for x in ("hklm\\sam", "authority\\network", "hkex\\bob")], ["", "", "user:bob"])


if __name__ == "__main__":
    unittest.main()
