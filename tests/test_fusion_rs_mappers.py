"""mappers/external.py, cloud.py, memory.py, identities.py and the cloud and memory parts of store.py, and their Rust
copies (map_other/) give the same: in every call the existing tests make, for made-up values, and for real ones with

    FUSION_RS_TEXTS=<folder of logs, .gz or not>     FUSION_RS_ROWS: how many rows of each
    FUSION_RS_GRAPHS=<folder of stored case graphs>"""
import collections
import contextlib
import copy
import glob
import gzip
import importlib
import io
import json
import os
import random
import re
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "modules", "backend"))
from services import raw_results  # noqa: E402
from services.fusion import correlate, external_logs, identities, keys, rules_detections, rules_process, schema, store  # noqa: E402
from services.fusion.mappers import cloud, external, memory  # noqa: E402
from services.fusion.schema import Entity, EvidenceRef, Finding, FusionGraph, Relationship  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(11)
SUITES = ("test_actions_identity", "test_aws_baseline", "test_cloud_mapper_identities", "test_decision_identity", "test_decision_report", "test_decision_compromise",
          "test_external_bare_accounts", "test_external_log_providers", "test_external_logs", "test_external_thor", "test_fusion_behavioral", "test_fusion_c2_indicators",
          "test_fusion_identity_rules", "test_fusion_legacy_aliases", "test_fusion_night_review_x", "test_fusion_one_bad_row", "test_fusion_review_b7",
          "test_fusion_rules_process", "test_identity_audit_fixes", "test_identity_decisions_everywhere", "test_identity_verdict", "test_identity_view_speed",
          "test_investigate_v2", "test_linux_triage_alignment", "test_memory_host_identity", "test_memory_identities", "test_report_altitude", "test_scope_views",
          "test_sigma_account_by_sid", "test_excluded_hosts_everywhere", "test_workflow_annotations")
P = {k: getattr(m, k) for m, l in ((external, ("map_external",)), (cloud, ("map_cloud",)), (memory, ("map_memory",)),
                                   (store, ("_flatten_cloud_findings", "_cloud_account", "_cloud_contribution", "_memory_contribution")),
                                   (identities, ("compute_candidates", "resolve_identities", "analyst_inputs", "case_buckets", "person_findings", "person_reach"))) for k in l}
INNER = [(m, k, v) for m in (external, cloud, memory, keys) for k, v in vars(m).items() if callable(v) and k not in P]
NAMES = ["bob", "Bob", "CORP\\bob", "CORP\\Bob.Smith", "bob.smith", "bsmith", "b.smith@corp.com", "bob@corp.com", "adm_bob", "bob-test", "svc_sql", "sqlsvc", "admin", "root",
         "Administrator", "Guest", "HOST$", "", "-", "n/a", "NT AUTHORITY\\SYSTEM", "alonm", "alonn", "alonmizrahi", "alonmizrahy", "Élodie", "élodie", "İbo", "test1", "a" * 70,
         "dwm-1", "S-1-5-18", "s-1-5-21-1-2-3-500", "%{x}", "arn:aws:iam::123456789012:user/bob", "azuread\\bob@corp.com", "jo", "x y z", "WS01\\bob", ".\\bob"]
HOSTS = ["WS01", "ws01.corp.local", "BOB-PC", "bobs-laptop", "alonm.corp", "10.0.0.1", "", "  ", "srv\u00a0x", "h" * 256, "LAP_bob_1", "bsmithlaptop"]
TIMES = ["2026-05-01T10:00:00Z", "2026-05-01T10:00:00.5Z", "2026-05-01T12:00:00+02:00", "2026-05-01T09:00:00Z", "2026-05-01T18:00:00Z", "2026-05-03T00:00:00Z", None, "", "x"]
IPS = ["198.51.100.7", "203.0.113.9", "10.0.0.5", "::1", "::ffff:10.0.0.1", "0.0.0.0", "*", "-", "2001:db8::1", "evil.example", "Evil.Example.", "d41d8cd98f00b204e9800998ecf8427e"]


def pick(*l):
    return RND.choice(l)


def odd():
    return pick(None, "", 0, 7, True, 1.5, "é😀", [], ["a", 1], {}, {"a": 1}, "x" * 600, float("nan"), 10 ** 20, "\u00a0", "a\nb\u2028c")


def some(l, p=.03):
    return odd() if RND.random() < p else RND.choice(l)


def flat(x):
    return json.dumps(x, default=str)


def shape(c, order=True):
    """Entities and links as the graph takes them. order=False: the links in any order (Python takes them out of a set)"""
    ents = [flat(e.to_dict()) for e in map(schema.sanitize_entity, c[0]) if e]
    rels = [flat(r.to_dict()) for r in map(schema.sanitize_relationship, c[1]) if r]
    return ents, rels if order else sorted(rels)


def outcome(f, *a, order=True, **k):
    """(what f gives, the old ids it noted, the rows it skipped), or the name of what it raised"""
    keep, box = dict(keys._LEGACY), {}
    keys._LEGACY.clear()
    token = schema._MAP_SKIPS.set(box)
    try:
        got = f(*a, **k)
        got = None if got is None else shape(got, order)
    except Exception as e:                                 # noqa: BLE001
        got = f"raised {type(e).__name__}"
    schema._MAP_SKIPS.reset(token)
    old = {a: sorted(b) for a, b in keys._LEGACY.items()}
    keys._LEGACY.clear()
    keys._LEGACY.update(keep)
    # What an error says differs between Python versions: its name does not.
    return got, old, {k: (n, str(e).split(":")[0]) for k, (n, e) in box.items()}


def kinds(x):
    """The types in a value"""
    inner = dict.values(x) if isinstance(x, dict) else x if isinstance(x, (list, tuple)) else ()
    return {type(x).__name__}.union(*map(kinds, inner))


def first_difference(a, b):
    if a == b:
        return None
    for x, y, what in zip(a, b, ("result", "old ids", "skipped")):
        if x != y and what == "result" and isinstance(x, tuple) and isinstance(y, tuple):
            for p, q, kind in zip(x, y, ("entity", "link")):
                for i, (s, t) in enumerate(zip(p, q)):
                    if s != t:
                        return f"{kind} {i}\n  python {s[:700]}\n  rust   {t[:700]}"
                if len(p) != len(q):
                    return f"{kind}: {len(p)} and {len(q)}; first more: {(p + q)[min(len(p), len(q))][:300]}"
        if x != y:
            return f"{what}\n  python {flat(x)[:700]}\n  rust   {flat(y)[:700]}"


def plain(c):
    """What two hosts or addresses a link names, Python takes out of a set."""
    t = lambda s: re.sub(r"shares (host|IP) .*?(?=; shares |$)", r"shares \1", s)  # noqa: E731
    return {**c, "reason": t(c["reason"]), "evidence": [t(x) for x in c["evidence"]]}


def compare_people(g, decisions=None, hold=True):
    """The first difference of identities.py on one graph; None: all the same"""
    clean = FusionGraph.from_dict(g.to_dict())
    if getattr(g, "identity_decisions", None) is not None:
        clean.identity_decisions = g.identity_decisions
    g, mine, t = clean, rs.People(clean), [time.perf_counter()]

    def lap(x):
        t.append(time.perf_counter())
        return x
    cands = lap(P["compute_candidates"](g))
    got, t1 = mine.candidates()
    for what, a, b in [("case_buckets", P["case_buckets"](g), mine.case_buckets())] + [("candidate", plain(a), plain(b)) for a, b in zip(cands, got)] \
            + [("candidates", len(cands), len(got))]:
        if flat(a) != flat(b):
            return f"{what}\n  python {flat(a)[:600]}\n  rust   {flat(b)[:600]}"
    lists = {k: decisions[k] if decisions else {} for k in decisions or {}}
    for c in cands:
        if hold and RND.random() < .3:
            lists[c["id"]] = {"decision": pick("confirmed", "declined", None)}
    want = P["analyst_inputs"](g, lists, cands)
    merges, splits, hosts, fuzzy = mine.inputs(lists)
    for what, a, b in (("merges", [tuple(m) for m in want["merges"]], merges), ("splits", sorted(want["splits"]), sorted(splits)),
                       ("hosts", sorted(want["host_excludes"]), sorted(hosts)), ("fuzzy", [c["id"] for c in want["fuzzy"]], fuzzy)):
        if a != b:
            return f"{what} {flat(a)[:500]} {flat(b)[:500]}"
    lap(0)
    people = lap(P["resolve_identities"](g, want["merges"], want["splits"], want["host_excludes"]))
    got, t2 = mine.resolve((merges, splits, hosts))
    for a, b in [*zip(people, got), (len(people), len(got)), *zip(P["resolve_identities"](g), mine.resolve(None)[0])]:
        if flat(a) != flat(b):
            return f"identity\n  python {flat(a)[:900]}\n  rust   {flat(b)[:900]}"
    index = identities.reach_index(g)
    for p in people[:300]:
        ids = [a["id"] for a in p["accounts"]]
        a = (P["person_reach"](g, ids, index), [f.id for f in P["person_findings"](g, ids, index)])
        b = mine.person(ids)
        if (a[0], a[1]) != (set(b[0]), b[1]):
            return f"reach {ids[:3]}: {len(a[0])} {a[1][:5]} and {len(b[0])} {b[1][:5]}"
    notes = [(e.id, identities.listed_only(e), identities._local_host(e)) for e in g.by_type("account")]
    if notes != mine.account_notes():
        return f"notes {[x for x in zip(notes, mine.account_notes()) if x[0] != x[1]][:3]}"
    if len(cands) + len(people) > 300:
        print(f"  {len(g.entities)} entities, {len(people)} people, {len(cands)} links: Python {t[1] - t[0]:.2f}s + {t[3] - t[2]:.2f}s, Rust {t1:.3f}s + {t2:.3f}s")


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Mappers(unittest.TestCase):
    maxDiff = 3000

    def none_differ(self, bad, n):
        bad = [b for b in bad if b]
        print(f"{self._testMethodName}: {n} compared, {len(bad)} differ")
        self.assertFalse(bad, "\n".join(str(b)[:1700] for b in bad[:6]))

    def test_words(self):
        from services import data_anonymizer
        from services.fusion import llm_sim
        w = {k: v for k, v in rs._mapper_words()}
        self.assertEqual(dict(zip(w["DATA_TYPES"][::2], w["DATA_TYPES"][1::2])), external_logs.DATA_TYPES)
        self.assertEqual(rs._mem_row_cap(), rules_process._MEM_ROW_CAP)
        for k, v in (("SHARED_NAMES", external._SHARED_NAMES), ("STOP", llm_sim._MASK_STOPWORDS), ("SYSTEM", data_anonymizer.SYSTEM_ACCOUNTS),
                     ("NON_PERSON", identities._NON_PERSON), ("BUILTIN", identities.BUILTIN_ACCOUNTS),
                     ("STARTERS", correlate._OFFICE_APPS | correlate._BROWSERS), ("SCRIPT_HOSTS", correlate._CHAIN_CHILDREN)):
            self.assertEqual(sorted(set(w[k])), sorted({x.upper() for x in v} if k == "SYSTEM" else set(v)), k)

    # ---- external ----------------------------------------------------------------------------
    def external_file(self, rows, dt, art=None):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "raw_results.json")
            raw_results.write(p, {art or external_logs.artifact_name(dt): rows})
            payload = raw_results.open_payload(p)
            return first_difference(outcome(P["map_external"], payload, run_id="r1", data_type=dt, label="a.log", order=False),
                                    outcome(rs._map_external_file, p, "r1", dt, "a.log", order=False))

    def rows(self, n):
        def row():
            r = {"ts": some(TIMES), "host": some(HOSTS), "user": some(NAMES), "src_ip": some(IPS), "dst_ip": some(IPS), "severity": some(["high", "medium", "critical", "low", None]),
                 "rule": some(["Scan from address", "C2 beacon to host", "logon", None, "ß" * 201]), "action": some(["deny", None]), "domain": some(IPS), "hash": some(IPS),
                 "url": some(["http://evil.example:80/x", "evil.example/x://y", None]), "ips": some([IPS[:2], None, []]), "users": some([NAMES[:4], None]),
                 "domains": some([None, ["a.example"]]), "hashes": some([None, IPS[-1:]]), "message": some(["m\u2028\t\"\\", None, "x" * 501]), "mitre": some([["T1003", "T1003"], None]),
                 "detected_by": some([["r2", "r1"], None]), "process": some(["a.exe", None]), "cmdline": some(["a \\ /b", None])}
            r = {k: v for k, v in r.items() if RND.random() < .5 or k in ("ts", "severity")}
            return some([{"n": r, "raw": {"n": {"host": "no"}}}], .02) if RND.random() > .02 else {"n": some([None, {}])}
        return [row() for _ in range(n)]

    def test_external_made_up(self):
        bad, n = [], 0
        for i in range(260):
            rows, dt = self.rows(pick(0, 1, 3, 40, 200)), pick(*external_logs.DATA_TYPES, "nothing")
            bad.append(self.external_file(rows, dt, pick(None, None, None, None, "External.x")))
            c = {pick(external_logs.artifact_name(dt), "other"): rows}
            bad.append(first_difference(outcome(P["map_external"], c, run_id="r1", data_type=dt, label="x", order=False),
                                        outcome(rs._map_external, c, run_id="r1", data_type=dt, label="x", order=False)))
            n += 2 * len(rows)
        for rows in (self.rows(30_000), [{"n": {"ts": f"2026-05-01T{h % 24:02}:00:00Z", "src_ip": f"198.51.{h % 250}.{h % 91}", "severity": "high", "rule": f"r{h % 7}"}}
                                         for h in range(20_000)]):
            bad.append(self.external_file(rows, "firewall"))
            n += len(rows)
        self.none_differ(bad, n)

    def test_a_file_that_is_not_streamed(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "x.json")
            for text in ("", "{", '{"External.other": []}', '{\n"External.other": [\n{"n": {}}\n', '{\n"External.other"\n}\n', "[\n]\n"):
                with open(p, "w") as f:
                    f.write(text)
                a = raw_results.open_payload(p)
                self.assertEqual(a and outcome(P["map_external"], a, run_id="r", data_type="other", label="x"), a and outcome(rs._map_external_file, p, "r", "other", "x"), text)
                self.assertEqual(a is None, rs._map_external_file(p, "r", "other", "x") is None, text)
            with open(p, "w") as f:
                f.write('{\n"External.other": [\n{"n": {"src_ip": "198.51.100.7"}},\n{"n": \n]\n}\n')
            self.assertEqual(outcome(P["map_external"], raw_results.open_payload(p), run_id="r", data_type="other", label="x")[0][:6], "raised")
            self.assertEqual(outcome(rs._map_external_file, p, "r", "other", "x")[0][:6], "raised")
            self.assertIsNone(rs._map_external_file(os.path.join(d, "none"), "r", "other", "x"))

    @unittest.skipUnless(os.environ.get("FUSION_RS_TEXTS"), "FUSION_RS_TEXTS: a folder of logs")
    def test_external_real(self):
        bad, n, most = [], 0, int(os.environ.get("FUSION_RS_ROWS") or 60_000)
        for f in sorted(glob.glob(os.path.join(os.environ["FUSION_RS_TEXTS"], "*"))):
            with open(f, "rb") as h:
                raw = h.read(24_000_000)
            if raw[:2] == b"\x1f\x8b":
                with gzip.open(f) as h:
                    raw = h.read(24_000_000)
            text = raw[:raw.rfind(b"\n") + 1 or None].decode("utf-8", "replace")     # one line: all of it
            del raw
            with contextlib.redirect_stdout(io.StringIO()):
                rows, s = external_logs._read_piece("", "", text, lambda *a: None, use_model=False)
            rows = (rows if isinstance(rows, list) else rows.rows())[:most]
            dt = s.get("data_type") or "other"
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "raw_results.json")
                raw_results.write(p, {external_logs.artifact_name(dt): rows})
                count, size = len(rows), os.path.getsize(p)
                del rows, text
                t = time.perf_counter()
                want = outcome(P["map_external"], raw_results.open_payload(p), run_id="r1", data_type=dt, label="a.log", order=False)
                t = time.perf_counter() - t
                bad.append(first_difference(want, outcome(rs._map_external_file, p, "r1", dt, "a.log", order=False)))
                e, r, t1 = rs._external_speed(p)
                print(f"  {count} rows, {size / 1e6:.0f} MB, {e} entities, {r} links: Python {t:.2f}s Rust {t1:.3f}s")
            n += count
        self.none_differ(bad, n)

    # ---- cloud -------------------------------------------------------------------------------
    def record(self):
        ident = some([{"type": "IAMUser", "userName": some(NAMES), "arn": some(NAMES), "accountId": "123456789012", "accessKeyId": "AKIAX"}, {"type": "Root", "accountId": "123456789012"},
                      {"type": "AssumedRole", "arn": "arn:aws:sts::123456789012:assumed-role/Role/sess", "sessionContext": some([{"sessionIssuer": {"userName": "Role"}}, None])},
                      {"type": "AWSService", "invokedBy": "ec2.amazonaws.com"}, None], .05)
        r = {"eventTime": some(TIMES), "eventName": some(["CreateAccessKey", "ConsoleLogin", "AuthorizeSecurityGroupIngress", "RunInstances", "DeleteTrail", "AssumeRole", None]),
             "eventSource": some(["iam.amazonaws.com", "ec2.amazonaws.com"]), "sourceIPAddress": some([*IPS, "AWS Internal"]), "userIdentity": ident, "awsRegion": some(["us-east-1", None]),
             "recipientAccountId": some(["123456789012", None]), "userAgent": some(["aws-cli/2", None]), "errorCode": some([None, "AccessDenied"]), "errorMessage": some([None, "no"]),
             "requestParameters": some([{"userName": some(NAMES), "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess", "roleArn": "arn:aws:iam::1:role/R", "bucketName": "b"},
                                        {"instancesSet": {"items": [{"instanceId": "i-0123456789abcdef0"}, odd()]}, "ipPermissions": {"items": [
                                            {"ipProtocol": "tcp", "fromPort": 22, "toPort": 22, "ipRanges": {"items": [{"cidrIp": "0.0.0.0/0"}]}}, odd()]}}, None], .05),
             "responseElements": some([None, {"ConsoleLogin": "Failure"}, {"instancesSet": {"items": [{"instanceId": "i-0a"}]}}, {"accessKey": {"accessKeyId": "AKIA1", "userName": "bob"}}]),
             "resources": some([None, [{"ARN": "arn:aws:s3:::b", "type": "AWS::S3::Bucket", "accountId": "1"}, odd()]]), "eventID": some(["e1", "e2", "e3", None]),
             "identity": some([None, "bob@corp.com"]), "callerIpAddress": some([None, "203.0.113.9"]), "userPrincipalName": some([None, "Bob@corp.com"]), "ipAddress": some([None, *IPS]),
             "instance_id": some([None, "i-0123456789abcdef0"]), "user": some([None, *NAMES]), "UserName": some([None, *NAMES]), "createdDateTime": some(TIMES), "CreateDate": some(TIMES),
             "last_used": some([None, *TIMES]), "age_days": some([None, 3, "12", 400.5]), "arn": some([None, "arn:aws:iam::1:user/bob"]), "additionalEventData": some([None, {"MFAUsed": "No"}])}
        return {k: v for k, v in r.items() if RND.random() < .7}

    def finding(self):
        r = {"title": some(["Root used", "Key created", "MFA off", None]), "rule_title": some(["Root used", None]), "rule_id": some(["a", "b", None]), "id": some(["a", None]),
             "severity": some(["high", "medium", "critical", "LOW", "informational", None]), "level": some(["high", None]), "matched_record": some([self.record()], .05),
             "mitre": some([["T1003", "attack.t1078.004"], "T1003, TA0001", {"technique": "T1"}, None, [{"id": "T1098"}]]), "tags": some([["attack.t1078"], None]),
             "description": some(["d", None]), "timestamp": some(TIMES), "source": some(["AWS.CloudTrail", "AWS.IAM.Users", None]), "synthetic": some([None, None, None, True])}
        f = {k: v for k, v in r.items() if RND.random() < .8}
        return {**f, **self.record()} if RND.random() < .15 else f

    def test_cloud_made_up(self):
        bad, n = [], 0
        for i in range(700):
            fs = [self.finding() for _ in range(pick(0, 1, 2, 5, 30 if i % 10 == 0 else 3))]
            if RND.random() < .3:
                fs += copy.deepcopy(fs[:2])
            if RND.random() < .1:
                fs.append(odd())
            given = dict(run_id="r1", provider=pick("aws", "aws", "aws", "azure", "cloud"), account=some(["123456789012", None, "tenant"], .05),
                         context=pick(None, [self.record() for _ in range(6)], [odd(), self.record()]), alias=some([None, "prod"], .05))
            bad.append(first_difference(outcome(P["map_cloud"], copy.deepcopy(fs), **given),
                                        outcome(lambda: rs._map_cloud(fs, given["run_id"], given["provider"], given["account"], given["context"], given["alias"])[0])))
            n += len(fs)
        self.none_differ(bad, n)

    def test_store_parts(self):
        bad, n = [], 0
        self.assertEqual([p for p in map(str, ("/app/data/aws_runs/r_none.json", "/data/aws_runs/r_none.json", "/app/data/downloads/r_none", "/data/downloads/r_none")) if os.path.exists(p)], [])
        for i in range(700):
            fs = pick([self.finding(), odd()], {"a": [self.finding(), odd()], "b": self.finding(), "c": odd()}, odd(), None)
            det = {k: v for k, v in {"account": some([None, "1", ""]), "tenant_id": some([None, "t"]), "aws_account": some([None, 5]), "aws_account_alias": some([None, "prod"]),
                                     "findings": pick(None, fs), "sigma_findings": pick(None, fs), "findings_by_severity": pick(None, fs), "synthetic": pick(None, None, None, 1)}.items() if v is not None}
            got = rs._flatten_cloud_findings(fs)
            want = P["_flatten_cloud_findings"](fs)
            if flat(want) != flat(got) or flat(P["_cloud_account"](det, want)) != flat(rs._cloud_account(det, want)):
                bad.append(("account", flat(fs)[:300]))
            provider, kept, n = pick("aws", "azure"), pick({"findings": fs, "synthetic": pick(None, False, True), "aws_account_alias": pick(None, "x"),
                                                           "collected_data": pick(None, {"AWS.CloudTrail": [self.record() for _ in range(3)]}, {"AWS.CloudTrail": 3})}, [], [1], None), n + 1
            text = pick(json.dumps(kept), json.dumps(kept), json.dumps(kept), "{")
            with tempfile.TemporaryDirectory() as d:
                p = os.path.join(d, "r.json")
                if RND.random() < .8:
                    with open(p, "w") as f:
                        f.write(text)
                keep = open
                real = {"/app/data/aws_runs/r_none.json": p, "/app/data/downloads/r_none/memory_payload.json": p}
                exists = os.path.exists
                with mock.patch("builtins.open", lambda f, *a, **k: keep(real.get(f, f), *a, **k)), mock.patch("os.path.exists", lambda f: exists(real.get(f, f))):
                    want = outcome(P["_cloud_contribution"], "r_none", det, provider)
                bad.append(first_difference(want, outcome(rs._cloud_contribution, "r_none", det, provider, [p, "/nowhere"])))
                det = {k: v for k, v in {"client_id": some([None, "C.1", " "], .02), "client_name": some([None, *HOSTS], .02)}.items() if v is not None}
                with open(p, "w") as f:
                    json.dump(pick({"plugins": self.plugins(), "yara": pick([{"rule": "r", "pid": 4}], None)}, {}, None, [1]), f)
                with mock.patch("builtins.open", lambda f, *a, **k: keep(real.get(f, f), *a, **k)), mock.patch("os.path.exists", lambda f: exists(real.get(f, f))):
                    want = outcome(P["_memory_contribution"], "r_none", det)
                bad.append(first_difference(want, outcome(rs._memory_contribution, "r_none", det, [p, "/nowhere"], rules_detections._expand)))
        self.assertIsNone(rs._memory_contribution("r_none", {"evidence_id": 3}, ["/nowhere"], rules_detections._expand))
        self.none_differ(bad, n)

    # ---- memory ------------------------------------------------------------------------------
    def plugins(self):
        pid = lambda: some([4, 8, "8", 100, 104, 108, 200, 204, None])  # noqa: E731
        name = lambda: some(["System", "lsass.exe", "svchost.exe", "powershell.exe", "cmd.exe", "evil.exe", "smss.exe", "a.exe", None, ""])  # noqa: E731
        proc = lambda: {pick("PID", "Pid"): pid(), "PPID": pid(), pick("ImageFileName", "Name"): name(), "CreateTime": some(TIMES), "ExitTime": some([None, None, TIMES[0]]),  # noqa: E731
                        "Offset(V)": 1}
        def many(f, most=6):
            l = [f() if RND.random() > .02 else odd() for _ in range(RND.randint(0, most))]
            return l if RND.random() > .01 else odd()
        p = {"windows.pslist": many(proc), "windows.psscan.PsScan": many(proc), "windows.pslist.PsList": many(proc, 12), "windows.pstree.PsTree": many(proc),
             "windows.cmdline.CmdLine": many(lambda: {"PID": pid(), "Args": some(["powershell -enc SQBFAFgA", "lsass.exe", None, "cmd /c whoami", "C:\\Users\\bob\\AppData\\Local\\Temp\\evil.exe"])}),
             "windows.malfind.Malfind": many(lambda: {"PID": pid(), "Process": name(), "Protection": some(["PAGE_EXECUTE_READWRITE", None]), "Notes": some(["MZ header", None, "N/A"]),
                                                      "Hexdump": some(["4d 5a 90 00", "00 00", None, "4D5A"])}),
             "windows.netscan.NetScan": many(lambda: {"PID": pid(), "ForeignAddr": some(IPS), "LocalAddr": some(IPS), "ForeignPort": some([443, "80", None]), "LocalPort": some([1, None]),
                                                      "State": some(["ESTABLISHED", "LISTENING", None]), "Created": some(TIMES), "Owner": name()}),
             "windows.netstat.NetStat": many(lambda: {"PID": pid(), "RemoteAddr": some(IPS), "LocalAddr": "10.0.0.1"}),
             "windows.svcscan.SvcScan": many(lambda: {"PID": pid(), "Name": some(["svc", "Évil", None]), "State": "RUNNING", "Binary": some(["C:\\Windows\\Temp\\x.exe", None])}),
             "windows.sessions.Sessions": many(lambda: {"Process ID": pid(), "User Name": some(["CORP/bob", "/SYSTEM", "WS01/bob", "CORP/WS01$", "N/A", "bob@corp.com", "a.b.c/x", None,
                                                                                                "NT AUTHORITY/LOCAL SERVICE", "./bob", "/", *NAMES]), "Create Time": some(TIMES), "Session Type": some(["Console", None])})}
        return {k: v for k, v in p.items() if RND.random() < .75}

    def test_memory_made_up(self):
        bad, n = [], 0
        for i in range(700):
            payload = {"plugins": some([self.plugins()], .02), "yara": some([None, [{"rule": some(["Mimikatz", None]), "pid": some([4, "8", None]), "tags": some([["a"], None])} for _ in range(3)]], .02),
                       "host": some([None, "WS01", "ws01.corp.local"], .02)}
            if i % 100 == 0:                               # a list that was cut
                payload["plugins"] = {"pslist": [{"PID": k, "ImageFileName": "a.exe"} for k in range(pick(249, 250, 251))], "psscan": [{"PID": 9999, "ImageFileName": "b.exe"}]}
            host = pick(None, None, "WS01.corp.local", "BOB-PC")
            bad.append(first_difference(outcome(P["map_memory"], copy.deepcopy(payload), run_id="r1", asset="asset:c.1", hostname=host),
                                        outcome(rs._map_memory, payload, "r1", "asset:c.1", host, rules_detections._expand)))
            n += 1
        self.none_differ(bad, n)

    # ---- identities --------------------------------------------------------------------------
    def people(self):
        g = FusionGraph("c")
        hosts = [(f"asset:h{i}", RND.choice(HOSTS)) for i in range(RND.randint(1, 8))]
        for i, h in hosts:
            g.upsert(Entity(id=i, type="asset", label=h, sources=[pick("agentic", "memory", "external")]))
        g.upsert(Entity(id="asset:cloud_account:aws:1", type="asset", label="aws 1", sources=["cloud"]))
        ids = []
        for k in range(RND.randint(0, 25)):
            u, (hid, h) = RND.choice(NAMES), RND.choice(hosts)
            i = pick(f"account:{hid}:{u}", f"account:{hid}:{u}", f"account:domain:corp\\{u}", f"account:cloud:{u}", f"account:x{k}")
            ids.append(i)
            g.upsert(Entity(id=i, type="account", label=u, sources=[pick("agentic", "cloud", "external", "memory")],
                            attrs={"_assets": pick([hid], [hid, hosts[0][0]], [], ["asset:cloud_account:aws:1"], ["asset:cloud_account:azure:t"], [""]), "provider": pick("aws", "azure", None, 3)},
                            evidence=[EvidenceRef("m", "r", pick("Windows.Sys.Users/row=1", "Windows.EventLogs.RDPAuth/row=2", "Windows.Forensics.SAM/x", "Pslist/row=1", "")) for _ in range(RND.randint(0, 3))]))
        for k in range(12):
            g.upsert(Entity(id=f"ioc:ip:{k % 4}", type="ioc", label=f"198.51.100.{k % 4}", attrs={"ioc_kind": pick("ip", "domain")}))
            g.upsert(Entity(id=f"n{k}", type=pick("process", "event"), label="n"))
            ends = [*ids, *(f"n{j}" for j in range(12)), "ioc:ip:0", "ioc:ip:1", hosts[0][0]]
            g.relate(Relationship(RND.choice(ends), RND.choice(ends), pick("executed", "event_about", "connected")))
        g.findings = [Finding(id=f"f{k}", title="t", severity="high", confidence="low", summary="", entity_ids=[RND.choice([*ids, "n1", "n2"]) for _ in range(2)]) for k in range(6)]
        decisions = {}
        if ids:
            decisions = {"s": {"kind": "split", "account_id": RND.choice(ids)}, "h": {"kind": "host_exclude", "name": "bob", "host_id": RND.choice(hosts)[0]}, "z": {"kind": pick("split", "x")}}
        if RND.random() < .5:
            g.identity_decisions = pick({}, decisions)
        return g, decisions

    def test_identities_made_up(self):
        bad = []
        for i in range(700):
            g, d = self.people()
            bad.append(compare_people(g, d if i % 2 else None))
        self.none_differ(bad, len(bad))

    def test_names(self):
        bad, n = [], 0
        parts = ["bob", "smith", "alon", "ana", "m", "1", ".", "_", "-", "@", "corp.com", "\\", "adm", "admin", "test", "svc", "$", "é", "İ", "ß", " ", "tst", "sql", "John", "%"]
        words = NAMES + ["".join(RND.choice(parts) for _ in range(RND.randint(1, 7))) for _ in range(3000)] + ["ab" * 150, "ab" * 149 + "ba", "abc" * 80 + "x"]
        for w in words:
            n += 1
            a = identities._norm_user(w)
            if (a, identities._is_person(w), identities.account_kind(w)) != rs._user_name(w):
                bad.append((w, a, identities._is_person(w), identities.account_kind(w), rs._user_name(w)))
        for i in range(30_000):
            a = RND.choice(words)
            b = RND.choice(words) if i % 3 else a[:RND.randint(0, len(a))] + RND.choice(parts) + a[RND.randint(0, len(a)):]
            n += 1
            if (identities._match(a, b) or (0, None))[:2] != (rs._alike(a, b) or (0, None)):
                bad.append((a, b, identities._match(a, b), rs._alike(a, b)))
            if identities.link_id(a, b, "operates") != rs._link_id(a, b, "operates"):
                bad.append((a, b, "link id"))
        self.none_differ(bad, n)

    @unittest.skipUnless(os.environ.get("FUSION_RS_GRAPHS"), "FUSION_RS_GRAPHS: a folder of stored case graphs")
    def test_identities_real(self):
        bad = []
        for f in sorted(glob.glob(os.path.join(os.environ["FUSION_RS_GRAPHS"], "*.json"))):
            with open(f, encoding="utf-8") as h:
                g = FusionGraph.from_dict(json.load(h))
            bad += [compare_people(g, None, False), compare_people(g)]
        self.none_differ(bad, len(bad))

    # ---- what the existing tests give --------------------------------------------------------
    def test_calls_of_the_suites(self):
        n, bad = collections.Counter(), []

        def both(name, mine, order=True):
            py = P[name]

            def f(*a, **k):
                kept = copy.deepcopy((a, k))
                out = py(*a, **k)
                # This test breaks a part of the Python mapper, or gives a row that raises on each read: no JSON row does.
                if any(getattr(m, x) is not v for m, x, v in INNER) or "Poison" in kinds(a):
                    return out
                n[name] += 1
                d = first_difference(outcome(py, *copy.deepcopy(kept[0]), order=order, **copy.deepcopy(kept[1])), outcome(mine, *kept[0], order=order, **kept[1]))
                if d:
                    bad.append(f"{name} {d}")
                return out
            return f

        def ext(collected, **k):
            return rs._map_external(dict(collected.items()) if isinstance(collected, dict) else {a: list(r) for a, r in collected.items()}, **k)

        def on_graph(name):
            py = P[name]

            def f(g, *a, **k):
                out = py(g, *a, **k)
                if isinstance(g, FusionGraph) and n[name] < 400:
                    n[name] += 1
                    d = compare_people(g)
                    if d:
                        bad.append(f"{name} {d}")
                return out
            return f

        swap = {P["map_external"]: both("map_external", ext, False),
                P["map_cloud"]: both("map_cloud", lambda f, *, run_id, provider="cloud", account=None, context=None, alias=None: rs._map_cloud(f, run_id, provider, account, context, alias)[0]),
                P["map_memory"]: both("map_memory", lambda p, *, run_id, asset, hostname=None: rs._map_memory(p, run_id, asset, hostname, rules_detections._expand)),
                P["compute_candidates"]: on_graph("compute_candidates"), P["resolve_identities"]: on_graph("resolve_identities")}
        suites = [importlib.import_module(s) for s in SUITES]
        done = []
        for m in [m for k, m in list(sys.modules.items()) if m and (k.startswith("services.fusion") or k in SUITES)]:
            for k, v in list(vars(m).items()):
                if callable(v) and getattr(v, "__hash__", None) and v in swap:
                    done.append((m, k, v))
                    setattr(m, k, swap[v])
        try:
            for m in suites:
                t0 = time.perf_counter()
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    unittest.TextTestRunner(stream=io.StringIO()).run(unittest.defaultTestLoader.loadTestsFromModule(m))
                if time.perf_counter() - t0 > 5:
                    print(f"  {m.__name__}: {time.perf_counter() - t0:.0f}s")
        finally:
            for m, k, v in done:
                setattr(m, k, v)
        print(dict(n))
        self.none_differ(bad, sum(n.values()))
        for k in ("map_external", "map_cloud", "map_memory", "compute_candidates", "resolve_identities"):
            self.assertGreater(n[k], 3, k)


if __name__ == "__main__":
    unittest.main()
