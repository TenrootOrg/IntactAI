"""Real names must not reach the model through a side path: a hidden host, the Steering brief,
an error text, or a second pseudonym for a name the case already has (chat test, 2026-12-30)."""
import json
import os
import sys
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.data_anonymizer import DataAnonymizer  # noqa: E402
from services.fusion import actions, agents, decision_model, investigate, llm_sim, store  # noqa: E402
from services.fusion.schema import Entity, FusionGraph  # noqa: E402

D = {"masking": {"enabled": True}, "excluded_hosts": ["GONE-PC7.acme.local"]}


def _graph(*ents):
    g = FusionGraph(case_id="case_t")
    for t, label in ents:
        g.entities[f"{t}:{label}"] = Entity(id=f"{t}:{label}", type=t, label=label, attrs={}, flags=[])
    return g


WHOLE = _graph(("asset", "ACME-DC01.acme.local"), ("asset", "ACME-WS02.acme.local"), ("account", "ACME\\rsanders"))
SCOPED = _graph(("asset", "ACME-WS02.acme.local"))
TEXT = "ACME-DC01.acme.local and ACME-WS02 and GONE-PC7: rsanders logged on"


def _names_in(text):
    return [n for n in ("ACME-DC01", "ACME-WS02", "GONE-PC7", "rsanders") if n.lower() in text.lower()]


class AHiddenHostIsStillAName(unittest.TestCase):
    """The mapping came from the graph of the view: a host out of the scope, or excluded in
    Configuration, has its pseudonym in a story title and in the chat history."""
    def test_every_builder_knows_the_whole_case(self):
        with mock.patch.object(store, "load_graph", return_value=WHOLE), mock.patch.object(llm_sim, "_log_mask_audit"):
            chat = store._case_mask("case_t", D)
            llm_sim._build_mask_mapping(SCOPED, chat)
            for name, m in (("chat and report", chat), ("agents", investigate._mask_for_case(D, WHOLE, "case_t")),
                            ("decision model", decision_model.mask_for(D, SCOPED))):
                with self.subTest(name):
                    self.assertEqual([], _names_in(llm_sim._mask_human(TEXT, m)))

    def test_a_second_view_keeps_the_numbers(self):
        with mock.patch.object(store, "load_graph", return_value=WHOLE):
            m = store._case_mask("case_t", D)
        llm_sim._build_mask_mapping(WHOLE, m)
        first = llm_sim._mask_human(TEXT, m)
        llm_sim._build_mask_mapping(SCOPED, m)
        self.assertEqual(first, llm_sim._mask_human(TEXT, m))
        self.assertEqual(TEXT.lower(), llm_sim._revert_mask(first, m).lower())


class TheSteeringDraftIsMasked(unittest.TestCase):
    def test_the_chat_goes_out_masked_and_the_draft_comes_back_real(self):
        sent = []

        def model(user, system, *_a, **_k):
            sent.append(system + user)
            return "Host Hostname1 is the domain controller."
        case = {**D, "chat_messages": [{"role": "user", "content": TEXT, "author": "analyst.dana"}]}
        with mock.patch.object(store, "get_case", return_value=case), mock.patch.object(store, "load_graph", return_value=WHOLE), \
             mock.patch.object(llm_sim, "_log_mask_audit"), mock.patch("services.agentic.analyzers.call_llm", model), \
             mock.patch("services.memory.pipeline._llm_config_from_runtime", return_value={}):
            draft = store.synthesize_master_prompt("case_t")
        self.assertEqual([], _names_in(sent[0]))
        self.assertNotIn("analyst.dana", sent[0])
        self.assertIn("ACME-", draft)


class AnErrorTextIsProse(unittest.TestCase):
    def test_a_one_word_name_in_an_error_is_masked(self):
        m = DataAnonymizer()
        llm_sim._build_mask_mapping(_graph(("account", "sanders")), m)
        for tool, res in (("propose", {"error": "WS1 is not among sanders's operated hosts"}),
                          ("identities", {"error": "nothing for sanders here"})):
            out = agents._tool_step("case_t", tool, {}, [tool], {tool: (lambda c, a, r=res: r, "")}, m, [], lambda n: None, 4000)
            self.assertNotIn("sanders", out, tool)
        self.assertIn("propose", actions.PROSE_READS)


class OneNameOnePseudonym(unittest.TestCase):
    """The full name of a known machine in a raw row got a second pseudonym, and the chat
    reported a "host mapping conflict" that did not exist."""
    def setUp(self):
        self.m = DataAnonymizer()
        llm_sim._build_mask_mapping(WHOLE, self.m)

    def seen(self, row):
        investigate._enrich_mask_from_result(self.m, row)
        return llm_sim._apply_mask(json.dumps(row), self.m)

    def test_known_host_and_account(self):
        out = self.seen({"Fqdn": "ACME-DC01.acme.local", "Computer": "acme-dc01.acme.local", "User": "ACME-DC01\\rsanders"})
        self.assertEqual([], _names_in(out))
        self.assertEqual(1, len(set(__import__("re").findall(r"Hostname\d+", out))), out)
        self.assertNotIn("Username", out)

    def test_a_new_host_of_the_known_domain(self):
        out = self.seen({"Computer": "NEWBOX9.acme.local", "Workstation": "NEWBOX9"})
        self.assertNotIn("newbox9", out.lower())
        self.assertEqual(1, len(set(__import__("re").findall(r"Hostname\d+", out))), out)

    def test_an_unknown_name_and_a_placeholder(self):
        out = self.seen({"Computer": "www.example-partner.net", "User": "(no account)"})
        self.assertNotIn("example-partner", out)
        self.assertIn("(no account)", out)

    def test_a_builtin_group_stays_and_a_machine_account_is_the_machine(self):
        out = self.seen({"Group": "x", "TargetUserName": "Domain Admins", "User": "ACME\\Domain Admins",
                         "SubjectUserName": "ACME-DC01$", "AccountName": "NEWBOX7$", "Host": "NEWBOX7"})
        self.assertEqual(2, out.count("Domain Admins"), out)
        self.assertEqual([], _names_in(out) + [n for n in ("newbox7",) if n in out.lower()])
        self.assertEqual(2, len(set(__import__("re").findall(r"Hostname\d+", out))), out)
        self.assertNotIn("Username", out)

    def test_the_model_learns_what_a_hidden_name_says(self):
        m = DataAnonymizer()
        llm_sim._build_mask_mapping(_graph(("account", "pentest-svc"), ("account", "latest.jones"), ("asset", "BACKUP-01")), m)
        out = llm_sim._mask_legend(m)
        self.assertIn(f'{m.mapping["pentest-svc"]} has "pentest"', out)
        self.assertIn(f'{m.mapping["BACKUP-01"]} has "backup"', out)
        self.assertNotIn(m.mapping["latest.jones"] + " has", out)
        self.assertNotIn("pentest-svc", out)
        self.assertEqual(llm_sim._MASK_IDENTITY_LEGEND, llm_sim._mask_legend(DataAnonymizer()))

    def test_a_file_extension_is_no_domain(self):
        m = DataAnonymizer()
        llm_sim._build_mask_mapping(_graph(("asset", "Collected files log: shop.zip")), m)
        self.assertEqual("C:/b/backup.zip", llm_sim._mask_human("C:/b/backup.zip", m))

    def test_a_pseudonym_after_a_hyphen_comes_back(self):
        sam = next(p for p in self.m.reverse_mapping if p.startswith("SAM"))
        self.assertEqual("it-admin-to-rsanders", llm_sim._revert_mask(f"it-admin-to-{sam}", self.m))


if __name__ == "__main__":
    unittest.main()
