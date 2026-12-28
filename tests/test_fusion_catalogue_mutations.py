"""Every lowering in the weighting catalogue survives an attacker's edit of its own benign example.

Review round 5 (2026-12-16) found the same flaw a fifth time: a rule lowered a detection on
text, a name or a path the attacker writes -- a phrase anywhere in Details, a folder named
like the trigger, a payload chained after the harmless shape. One review per rule does not
scale, so this file turns each catalogue rule that LOWERS (an example whose `expect` is below
the rating it starts at) into a set of attacker-style mutations and asserts the rule, alone,
does not lower any of them:

  appended     its benign example's command with a payload chained on
               (" & powershell -nop -enc ...", "; whoami /all");
  relocated    its benign example's program/file moved under C:\\Users\\Public\\ (the original
               path kept as folder names: the folder carries the trigger words), and each
               program, script or DLL inside its command moved the same way;
  injected     the rule's attack examples (the ones it keeps) with the benign example's
               trigger text written in where the attacker writes: a " # <trigger>" comment and
               a quoted argument in the command, a folder named after it in the path.

A rule whose input is not a command or a path is listed in EXEMPT with the reason; a mutation
kind a rule cannot be judged by is listed in PARTIAL with the reason. A new lowering rule is
covered with no new test.
"""
import os
import re
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.fusion import weighting  # noqa: E402
from services.fusion.severity import from_anomaly, rank  # noqa: E402
from services.fusion.mappers import parse_details  # noqa: E402
from test_fusion_weighting_catalogue import DOC, entity  # noqa: E402

PAYLOADS = (" & powershell -nop -enc SQBFAFgAIAAoAE4AZQB3AC0ATwBiAGoAZQBjAHQAKQA=", "; whoami /all")
DROP = "C:\\Users\\Public\\"

# Rules whose input is not a command or a path an attacker writes.
EXEMPT = {
    "query-only-process-handle": "matches an access mask in the event details, not a command or path",
    "outbound-rule-on-inbound-connection": "matches the connection direction field, not a command or path",
    "admin-group-add-by-system-session": "matches the logon ID field (the SYSTEM session), not a command or path",
    "web-local-address": "a web-history category and the visited domain, not a command or path",
    "web-generated-name-on-abused-tld": "a web-history category and the visited domain",
    "web-malicious-purpose": "a web-history category",
    "web-recon-tooling": "a web-history category",
    "web-common-context-dependent": "a web-history category",
    "web-everyday-tools": "a web-history category",
    "web-unknown-category": "a web-history category",
    "installer-of-same-program": "the file NAME against its own original name, one step (a versioned "
                                 "tool stays medium); a copy shown to run gets the rating back "
                                 "(correlate._file_row_severity installer_from)",
    "installer-of-same-program-hash": "the same name check, on the hash IOC beside the file row",
    "vendor-sample-alert": "the rule's own title only",
    "severity-without-a-detection": "a record with a severity and no text at all: with a command or path in it the rule does not match",
    "sigma-powershell-heuristic-noise": "the rule's own title only",
    "app-package-provisioning": "the rule's own title only",
}
# Mutation kinds a rule cannot be judged by, per rule.
PARTIAL = {
    # Provenance is the parent image the SOURCE logged in its own column (relocated:ev_parent
    # still runs): what the installed agent starts is the investigation's, whatever its text.
    "own-collection": {"appended": "provenance is the logged parent, not the command's text",
                       "relocated-in-command": "provenance is the logged parent, not the command's text",
                       "relocated:proc": "the agent chose the program; its parent is what is judged"},
    # Sysmon's own Type field decides; a path holds no ':' so it cannot write that field
    # (injected-folder still runs).
    "image-locked-not-replaced": {"relocated": "the tampering Type Sysmon records, whatever process it names"},
    # command_shows only says the rule's trigger is in view; anyone can write the trigger as a
    # real argument as easily as in a comment or a string (and the benign Add-Type code holds it
    # in a string), so where it sits proves nothing. What keeps these safe is command_lacks
    # reading the WHOLE text for every form of the claim, plus weighting._OFFENSIVE.
    "claim-mimikatz-not-in-text": {"injected-comment": "trigger position proves nothing (command_lacks decides)",
                                   "injected-quoted": "trigger position proves nothing (command_lacks decides)"},
    "claim-base64-not-in-command": {"injected-comment": "trigger position proves nothing (command_lacks decides)",
                                    "injected-quoted": "trigger position proves nothing (command_lacks decides)"},
}

_CMD_FIELDS = ("ev_cmdline", "command")
_PATH_FIELDS = ("ev_proc", "exe", "path", "ev_parent")
_DET_CMD_KEYS = ("cmdline", "scriptblock", "path")          # a command in Details ("Path:" of a 7045 row)
_DET_PATH_KEYS = ("proc", "tgtobj", "image", "targetfilename", "regkey")
_RUNNABLE = re.compile(r'(?i)"((?:[a-z]:|%systemroot%|%windir%)\\[^"]*?\.(?:exe|dll|ps1|bat|cmd|vbs|js|sys))"'
                       r'|((?:[a-z]:|%systemroot%|%windir%)\\[^"\s¦<>|&,]*?\.(?:exe|dll|ps1|bat|cmd|vbs|js|sys))(?=[\s",]|$)')


def _start(ex):
    return ex.get("severity") or from_anomaly(int(ex.get("anomaly", 40)))


def _as_mapped(ex):
    """The example as the Hayabusa mapper leaves it: ev_cmdline and ev_proc parsed from Details."""
    a = dict(ex.get("attrs") or {})
    pd = parse_details(str(a.get("details") or ""))
    a.setdefault("ev_cmdline", pd.get("cmdline"))
    a.setdefault("ev_proc", pd.get("proc"))
    return dict(ex, attrs={k: v for k, v in a.items() if v is not None})


def _lowered(rule, ex) -> bool:
    """Whether `rule`, alone, lowers this example."""
    one = {"entity_rules": [rule], "pattern_rules": [], "error": None}
    return rank(weighting.apply_entity(entity(_as_mapped(ex)), one).severity) < rank(_start(ex))


def _segments(details):
    return [s.strip() for s in str(details).split("¦")]


def _segment(details, key):
    for s in _segments(details):
        k, sep, v = s.partition(":")
        if sep and k.strip().lower() == key:
            return v.strip()
    return None


def _set_segment(details, key, fn):
    """Details with the value of its first `key:` field replaced by fn(value)."""
    segs = _segments(details)
    for i, s in enumerate(segs):
        k, sep, v = s.partition(":")
        if sep and k.strip().lower() == key:
            segs[i] = f"{k}: {fn(v.strip())}"
            break
    return " ¦ ".join(segs)


def _commands(attrs):
    """(field, setter, text) for every command the example carries."""
    out = []
    for f in _CMD_FIELDS:
        if attrs.get(f):
            out.append((f, lambda fn, f=f: dict(attrs, **{f: fn(str(attrs[f]))}), str(attrs[f])))
    if attrs.get("details"):
        for k in _DET_CMD_KEYS:
            if _segment(attrs["details"], k) is not None:
                out.append((k, lambda fn, k=k: dict(attrs, details=_set_segment(attrs["details"], k, fn)),
                            _segment(attrs["details"], k)))
    return out


def _paths(attrs):
    """(field, setter) for every path the example carries."""
    out = []
    for f in _PATH_FIELDS:
        if attrs.get(f) and "\\" in str(attrs[f]):
            out.append((f, lambda fn, f=f: dict(attrs, **{f: fn(str(attrs[f]))})))
    if attrs.get("details"):
        for k in _DET_PATH_KEYS:
            if _segment(attrs["details"], k) is not None:
                out.append((k, lambda fn, k=k: dict(attrs, details=_set_segment(attrs["details"], k, fn))))
    return out


def _relocate(p):
    """The same file under a folder any user can write, its old path kept as folder names."""
    q = p.strip().strip('"')
    q = re.sub(r"(?i)^(?:\\\\\?\\|\\device\\harddiskvolume\d+\\|[a-z]:\\|%systemroot%\\|%windir%\\)", "", q)
    if not re.match(r"(?i)^(?:\\\\\?\\|\\device\\|[a-z]:\\|%systemroot%|%windir%)", p.strip().strip('"')):
        return None
    out = DROP + q.lstrip("\\")
    return f'"{out}"' if p.strip().startswith('"') else out


def _folder_named(p, words):
    """`p` with a folder named after `words` (a path cannot hold ':' or '"') before its file."""
    clean = re.sub(r'[:"¦*?<>|]', "", words).strip() or "x"
    head, sep, name = p.rpartition("\\")
    return f"{head}\\{clean}\\{name}" if sep else f"{DROP}{clean}\\{p}"


def _triggers(rule, ex):
    """The benign example's text in the fields this rule reads."""
    w = rule.get("when") or {}
    read = set(w.get("attr_words") or {}) | set(w.get("attr_regex") or {}) | set(w.get("path_regex") or {}) \
        | set(w.get("args") or [])
    if weighting._COMMAND_KEYS & set(w):
        read |= {"ev_cmdline", "command", "details"}
    a = ex.get("attrs") or {}
    return [str(a[k]) for k in sorted(read & (set(_CMD_FIELDS) | set(_PATH_FIELDS) | {"details"})) if a.get(k)]


def _mutations(rule):
    exs = rule.get("examples") or []
    benign = [x for x in exs if rank(x["expect"]) < rank(_start(x))]
    attack = [x for x in exs if x["expect"] == _start(x)]
    for b in benign:
        a = b.get("attrs") or {}
        for f, setter, cmd in _commands(a):
            for p in PAYLOADS:
                yield "appended", p, dict(b, attrs=setter(lambda v, p=p: v + p))
            for m in _RUNNABLE.finditer(cmd):
                old, new = m.group(0), _relocate(m.group(0))
                if new:
                    yield "relocated-in-command", old, dict(b, attrs=setter(lambda v, o=old, n=new: v.replace(o, n, 1)))
        for f, setter in _paths(a):
            yield f"relocated:{f}", "", dict(b, attrs=setter(lambda v: _relocate(v) or v))
    for b in benign:
        for t in _triggers(rule, b):
            for x in attack:
                a = x.get("attrs") or {}
                for f, setter, _ in _commands(a):
                    yield "injected-comment", t[:40], dict(x, attrs=setter(lambda v, t=t: f"{v} # {t}"))
                    yield "injected-quoted", t[:40], dict(x, attrs=setter(lambda v, t=t: f'{v} "{t}"'))
                for f, setter in _paths(a):
                    yield "injected-folder", t[:40], dict(x, attrs=setter(lambda v, t=t: _folder_named(v, t)))


def mutations(rule):
    """(kind, label, example) for every mutation of this rule's examples that changes one,
    less the kinds PARTIAL lists for the rule."""
    skip = PARTIAL.get(rule["id"], {})
    seen = [x.get("attrs") for x in rule.get("examples") or []]
    for kind, label, ex in _mutations(rule):
        if kind not in skip and kind.split(":")[0] not in skip and ex.get("attrs") not in seen:
            yield kind, label, ex


def lowering_rules():
    return [r for r in DOC["entity_rules"]
            if any(rank(x["expect"]) < rank(_start(x)) for x in r.get("examples") or [])]


class EveryLoweringSurvivesItsMutations(unittest.TestCase):
    def test_no_rule_lowers_an_attacker_edit_of_its_benign_example(self):
        caught = []
        for rule in lowering_rules():
            if rule["id"] in EXEMPT:
                continue
            for kind, label, ex in mutations(rule):
                if _lowered(rule, ex):
                    caught.append(f"{rule['id']} [{kind} {label!r}]: {ex.get('attrs')}")
        self.assertEqual([], caught, "\n".join(caught))

    def test_every_lowering_rule_is_mutated_or_exempt_by_name(self):
        for rule in lowering_rules():
            if rule["id"] in EXEMPT:
                continue
            self.assertTrue(list(mutations(rule)), f"{rule['id']}: no command or path to mutate -- "
                                                   "add a mutation or list it in EXEMPT with the reason")

    def test_exemptions_name_real_rules(self):
        ids = {r["id"] for r in DOC["entity_rules"]}
        self.assertLessEqual(set(EXEMPT) | set(PARTIAL), ids)

    def test_the_mutations_catch_a_rule_that_reads_a_substring(self):
        """The guard itself: a rule lowering on a phrase anywhere in Details is caught."""
        weak = {"id": "weak", "reason": "r", "when": {"type": ["event"], "flags_any": ["sigma"],
                                                       "attr_words": {"details": ["image is locked for access"]}},
                "then": {"anomaly": 1, "only_lower": True},
                "examples": [{"type": "event", "flags": ["sigma"], "anomaly": 15,
                              "attrs": {"details": "Proc: C:\\Windows\\x.exe ¦ Type: Image is locked for access"},
                              "expect": "low"},
                             {"type": "event", "flags": ["sigma"], "anomaly": 15,
                              "attrs": {"details": "Proc: C:\\Users\\a\\x.exe ¦ Type: Image is replaced"},
                              "expect": "medium"}]}
        self.assertTrue(any(_lowered(weak, ex) for _, _, ex in mutations(weak)))


# Pattern rules judge spread over hosts and days, with no per-entity example to mutate; each
# has its own suite (rules_identity, routine_folds, recurring_maintenance, round4/5 review).
PATTERN_RULES_NOT_MUTATED = {
    "logon-script": "a process from the domain's NETLOGON share on 5+ hosts over 3+ days (domain admins write it)",
    "organisation-egress": "the identity verdict on a public source (accounts, dates, span: round 5 #7)",
    "remote-access-tools": "raises or groups remote-access tools; lowers only installed-on-several-hosts",
    "recurring-maintenance": "the same object on one host for 60+ days, numbers-only differences",
    "fleet-routine": "the same object on most hosts on several days (one-day push not lowered)",
    "routine-on-host": "the same object on one host on many days from the start of its logs",
    "routine-account-spread": "an account's spread over 30+ days with 20+ observations",
}


class PatternRulesAreListed(unittest.TestCase):
    def test_every_pattern_rule_is_listed_with_its_reason(self):
        self.assertEqual({r["id"] for r in DOC["pattern_rules"]}, set(PATTERN_RULES_NOT_MUTATED))


if __name__ == "__main__":
    unittest.main()
