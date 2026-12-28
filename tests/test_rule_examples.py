"""The rules of the cloud and SaaS products each fire on their act and stay quiet on an everyday event of
the same product, with the Python reader and with the fast one.

fixtures/rule_examples.jsonl holds one line for each rule: an `attack` row (repeated `times` times with
another value in `vary` for a rule that counts) and an `everyday` row. Most rows are the made-up test
events of Panther's panther-analysis (Apache-2.0, see NOTICE); the others are made up here.
"""
import copy
import csv
import io
import json
import os
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")

import yaml  # noqa: E402
from services.fusion import external_logs as X, native, sigma_eval as S  # noqa: E402

CONFIG = os.path.join(os.path.dirname(S.SAAS_BUNDLED))
with open(os.path.join(_HERE, "fixtures", "rule_examples.jsonl"), encoding="utf-8") as _h:
    EXAMPLES = [json.loads(line) for line in _h]
FILES = sorted({e["file"] for e in EXAMPLES})
# Files with older rules, whose examples are in the tests of their products.
PARTLY = {"sigma-azure/intact_azure_audit.yml", "sigma-gcp/intact_workspace_audit.yml", "sigma-linux/intact_process.yml", "sigma-linux/intact_web.yml", "sigma-linux/intact_windows.yml", "sigma-saas/intact_m365_audit.yml"}


def rows_of(e) -> list:
    out = []
    for n in range(e.get("times", 1)):
        r = copy.deepcopy(e["attack"])
        if "vary" in e:
            *way, last = e["vary"].split(".")
            at = r
            for k in way:
                at = at.setdefault(k, {})
            at[last] = e["values"][n] if "values" in e else f"{at.get(last) or 'x'}-{n}"
        out.append(r)
    return out


class Python(unittest.TestCase):
    fast = False

    @classmethod
    def setUpClass(cls):
        if cls.fast and native.lib is None:
            raise unittest.SkipTest("the fast reader is not built")
        cls.docs, titles = {}, {e["title"] for e in EXAMPLES}
        for f in FILES:
            with open(os.path.join(CONFIG, f), encoding="utf-8") as h:
                cls.docs.update({d["title"]: d for d in yaml.safe_load_all(h) if d and (f not in PARTLY or d["title"] in titles)})
        cls.old = S.load, S.RULE_DIRS, native.lib
        dirs = tuple(sorted({os.path.dirname(os.path.join(CONFIG, f)) for f in FILES}))
        S._CACHE["key"] = None
        cls.loaded = dict(S.load(dirs=dirs))
        S.load, S.RULE_DIRS = (lambda *a, **k: cls.loaded), dirs
        cls.env = os.environ.pop("INTACT_FUSION_RUST", None)
        if not cls.fast:
            native.lib = None

    @classmethod
    def tearDownClass(cls):
        S.load, S.RULE_DIRS, native.lib = cls.old
        if cls.env is not None:
            os.environ["INTACT_FUSION_RUST"] = cls.env
        S._CACHE["key"] = None

    def found(self, *rows):
        self.assertEqual(native.on(), self.fast)
        text = "\n".join(json.dumps(r) for r in rows)
        read = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
        return {d.split(": ", 1)[1] for r in read for d in r["n"].get("detected_by") or [] if d.startswith("sigma")}

    def test_the_act_is_found_and_the_everyday_event_is_not(self):
        for e in EXAMPLES:
            with self.subTest(e["title"]):
                # Two lines at least: a lone object with a list in it can be an envelope of records
                self.assertIn(e["title"], self.found(*rows_of(e), e["everyday"]))
                self.assertNotIn(e["title"], self.found(e["everyday"], e["everyday"]))

    def test_each_rule_has_an_example_a_source_or_a_reason(self):
        shown = {t for t in self.docs if not t.endswith("(counted event)")}
        self.assertEqual(shown, {e["title"] for e in EXAMPLES})
        for t in shown:
            self.assertTrue(self.docs[t].get("falsepositives"), t)
            self.assertIn(self.docs[t]["level"], ("low", "medium", "high", "critical"), t)

    def test_an_aws_event_keeps_its_details_in_each_export(self):
        """Until 2026-12-28 an uploaded trail was made flat before its details were read: who may now use the
        role, which bucket is public. No rule that asks for them fired on an upload, in any of these forms."""
        doc = json.dumps({"Statement": [{"Effect": "Allow", "Principal": {"AWS": "arn:aws:iam::999999999999:root"}, "Action": "sts:AssumeRole"}]})
        e = {"eventVersion": "1.08", "eventTime": "2026-12-20T10:00:00Z", "eventSource": "iam.amazonaws.com", "eventName": "UpdateAssumeRolePolicy", "awsRegion": "us-east-1",
             "sourceIPAddress": "203.0.113.9", "userAgent": "aws-cli/2", "eventID": "1", "recipientAccountId": "123456789012",
             "userIdentity": {"type": "IAMUser", "arn": "arn:aws:iam::123456789012:user/bob", "accountId": "123456789012", "userName": "bob"},
             "requestParameters": {"roleName": "shop", "policyDocument": doc}}
        other = {**e, "eventID": "2", "eventName": "GetRole", "requestParameters": {"roleName": "shop"}}

        def table(row):
            return {k: json.dumps(v) if isinstance(v, dict) else v for k, v in row.items()}

        def lines(form):
            return "\n".join(json.dumps(form(x)) for x in (e, other))

        def sheet(form):
            rows, out = [form(x) for x in (e, other)], io.StringIO()
            w = csv.DictWriter(out, list(dict.fromkeys(k for r in rows for k in r)))
            w.writeheader()
            w.writerows(rows)
            return out.getvalue()
        user = e["userIdentity"]
        forms = {
            "trail": json.dumps({"Records": [e, other]}), "lines": lines(dict), "elasticdump": lines(lambda x: {"_index": "x", "_id": "1", "_source": x}),
            "Elastic, the event as text": lines(lambda x: {"@timestamp": x["eventTime"], "event": {"original": json.dumps(x), "action": x["eventName"]}, "aws": {"cloudtrail": {"event_type": "AwsApiCall"}},
                                                                   "source": {"ip": x["sourceIPAddress"]}}),
            "Filebeat": lines(lambda x: {"@timestamp": x["eventTime"], "event": {"action": x["eventName"], "provider": x["eventSource"], "outcome": "success"}, "source": {"address": x["sourceIPAddress"]},
                                         "aws": {"cloudtrail": {"recipient_account_id": x["recipientAccountId"], "user_identity": {"type": user["type"], "arn": user["arn"]},
                                                                "flattened": {"request_parameters": x["requestParameters"]}}}}),
            "Athena": sheet(lambda x: {k.lower(): v for k, v in table(x).items()}), "table": sheet(table), "a column for each field": sheet(X._flat),
            "Splunk": sheet(lambda x: {"_time": x["eventTime"], "sourcetype": "aws:cloudtrail", "_raw": json.dumps(x)}),
            "Sentinel": sheet(lambda x: {"TimeGenerated": x["eventTime"], "EventName": x["eventName"], "EventSource": x["eventSource"], "RequestParameters": json.dumps(x["requestParameters"]),
                                         "UserIdentityType": user["type"], "UserIdentityArn": user["arn"], "RecipientAccountId": x["recipientAccountId"], "SourceIpAddress": x["sourceIPAddress"], "Type": "AWSCloudTrail"}),
        }
        said_at = [("2026-12-20 10:00:00.000", json.dumps(x)) for x in (e, other)]
        forms |= {
            "CloudWatch, get-log-events": json.dumps({"events": [{"timestamp": 1797760800000, "message": m, "ingestionTime": 1797760800000} for _, m in said_at], "nextForwardToken": "f"}),
            "CloudWatch, a query": json.dumps({"results": [[{"field": "@timestamp", "value": t}, {"field": "@message", "value": m}] for t, m in said_at], "status": "Complete"}),
            "CloudWatch, a bucket": "\n".join(f"2026-12-20T10:00:00.000Z {m}" for _, m in said_at),
        }
        for name, text in forms.items():
            with self.subTest(name):
                read = X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]
                said = {d for r in read for d in r["n"].get("detected_by") or []}
                self.assertIn("sigma: AWS IAM Role Trusts Another Account Or Anyone", said)


class Fast(Python):
    fast = True


if __name__ == "__main__":
    unittest.main()
