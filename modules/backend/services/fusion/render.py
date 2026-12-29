"""Render the case graph at three altitudes (macro / infrastructural attack
timeline / per-asset) and produce the compact distilled payload. All
DETERMINISTIC — the graph already holds the findings + timestamps, so this
is templating, not analysis. The LLM (real or simulated) only narrates over
``distilled()``.
"""

from __future__ import annotations

import contextlib
import contextvars
from datetime import timedelta as _timedelta
import json
from types import SimpleNamespace as _SimpleNS

from . import severity as sev, keys
from .correlate import (in_window, finding_in_window, _assets_of, _host_label, _detection_name,
                        _wm_new_activity)


def _scope_count(assets, affected=None) -> str:
    """"2 of 3 host(s) and 4 external log file(s)": a file that the analyst added is no host."""
    def machines(xs):
        return sum(not a.id.startswith("asset:log_source:") for a in xs)
    n = machines(assets)
    files = len(assets) - n
    said = [f"{f'{machines(affected)} of ' if affected is not None else ''}{n} host(s)"] if n or not files else []
    return " and ".join(said + ([f"{files} external log file(s)"] if files else []))


def fmt_ts(v) -> str:
    """One display format for every timestamp: 'YYYY-MM-DDTHH:MM:SSZ' (second
    precision, trailing Z). Strips fractional/nanosecond tails so the timeline
    reads uniformly regardless of which artifact produced the row."""
    t = keys.norm_ts(v)            # -> 'YYYY-MM-DDTHH:MM:SS' (or None)
    return (t + "Z") if t else ""


def scope(graph, *, window=None, min_severity="informational"):
    """Return (assets, findings) filtered to the time window + severity."""
    findings = [f for f in graph.findings
                if sev.at_least(f.severity, min_severity) and finding_in_window(f, window)]
    assets = [e for e in graph.by_type("asset")]
    return assets, findings


def _artifacts_of(graph, f) -> list:
    """The collection artifact(s) that produced a finding — so the analyst can ask
    the IT team 'do you recognise what <artifact> flagged at <time>?'. Derived from
    the finding's (and its cited entities') evidence locators, which look like
    'Windows.Hayabusa.Rules/row=5'. Falls back to the source module label."""
    arts = []
    seen = set()

    def add_from(evlist):
        for ev in (evlist or []):
            loc = getattr(ev, "locator", "") or ""
            name = loc.split("/row=")[0].split("/")[0].strip()
            if name and name not in ("asset", "") and name not in seen:
                seen.add(name)
                arts.append(name)

    add_from(getattr(f, "evidence", None))
    if not arts:
        for eid in (f.entity_ids or []):
            e = graph.entities.get(eid)
            if e:
                add_from(getattr(e, "evidence", None))
    if not arts and f.sources:
        arts = list(dict.fromkeys(f.sources))
    return arts


def timeline(graph, *, window=None, initial_access=None):
    rows = []
    for f in graph.findings:
        if not finding_in_window(f, window):
            continue
        rows.append({"finding_id": f.id,            # stable key for real/not-real validation
                     "ts": fmt_ts(f.ts), "host": ", ".join(_host_label(graph, a) for a in f.asset_ids) or "-",
                     "phase": _phase(f), "title": f.title, "severity": f.shown_severity(),
                     "mitre": f.mitre, "artifacts": _artifacts_of(graph, f),
                     # the episode's last hit and hit count, so the row shows the
                     # range it covers instead of only where it started
                     "last": fmt_ts(f.occ_latest) if f.occ_latest else None,
                     "hits": int(f.occ_count or 1),
                     # cross-host group LABEL (the verdict stays on this row)
                     "group": f.group or None,
                     "source": "fusion"})
    rows.sort(key=lambda r: (r["ts"] or "9999"))
    return rows


# The Timeline's phase tag: the ATT&CK TACTIC a row belongs to. It used to be a
# 5-branch keyword cascade that ignored almost every technique id and fell back to
# "Execution / Injection" — 200 of 281 rows on jev_test, including Defender
# Disabled (T1562) and Eventlog Cleared (T1070) — and matched "c2" as a substring,
# so ProcessHacker rows were Command & Control because their HASH contained "c2".
_PHASES = ["Initial Access", "Execution", "Persistence", "Privilege Escalation",
           "Defense Evasion", "Credential Access", "Discovery", "Lateral Movement",
           "Command & Control", "Exfiltration", "Impact", "Exposure", "Unclassified"]

# technique id (prefix) -> tactic. Techniques that span tactics are filed under the
# one an analyst reading a timeline would expect.
_TECH_TACTIC = {
    **{t: "Initial Access" for t in ("T1566", "T1190", "T1133", "T1189", "T1195", "T1199")},
    **{t: "Execution" for t in ("T1059", "T1204", "T1047", "T1106", "T1569", "T1203", "T1129", "T1648")},
    **{t: "Persistence" for t in ("T1543", "T1547", "T1546", "T1053", "T1136", "T1098", "T1505",
                                  "T1574", "T1037", "T1197", "T1525")},
    **{t: "Privilege Escalation" for t in ("T1068", "T1548", "T1134", "T1484", "T1611")},
    **{t: "Defense Evasion" for t in ("T1562", "T1070", "T1036", "T1027", "T1112", "T1140", "T1218",
                                      "T1564", "T1497", "T1202", "T1055", "T1620", "T1553", "T1222", "T1666",
                                      "T1685", "T1686", "T1535")},  # ATT&CK v18 ids for disabling tools / cloud firewalls,
    **{t: "Credential Access" for t in ("T1003", "T1558", "T1110", "T1555", "T1552", "T1557",
                                        "T1212", "T1528", "T1539", "T1556", "T1040",
                                        "T1621", "T1185")},  # MFA fatigue; a hijacked session,
    **{t: "Discovery" for t in ("T1087", "T1018", "T1082", "T1016", "T1049", "T1057", "T1069",
                                "T1482", "T1083", "T1135", "T1046", "T1033", "T1007", "T1012",
                                "T1518", "T1615", "T1526", "T1580")},
    **{t: "Lateral Movement" for t in ("T1021", "T1570", "T1210", "T1550", "T1563", "T1534", "T1078")},
    **{t: "Command & Control" for t in ("T1071", "T1105", "T1219", "T1572", "T1090", "T1095",
                                        "T1102", "T1573", "T1571", "T1132", "T1568")},
    **{t: "Exfiltration" for t in ("T1041", "T1048", "T1567", "T1052", "T1537", "T1020", "T1030",
                                   "T1530")},  # T1530: data taken from cloud storage
    **{t: "Impact" for t in ("T1486", "T1490", "T1489", "T1485", "T1491", "T1529", "T1496",
                                  "T1565", "T1531")},
    # Sub-techniques whose tactic differs from their parent's entry above (exact id first).
    # T1078 is "Lateral Movement" for a domain account reused host to host; T1078.004 is a
    # CLOUD account -- the way into an AWS/Azure/GCP tenant (2026-10-26: root console
    # sign-ins read "[Lateral Movement]").
    "T1078.004": "Initial Access",
}
# Asked only when no technique of the row is in the table above, so a row that also has a clearer one
# keeps its phase. There is no phase for collection: data that is gathered stands with data that leaves.
# (2026-12-28: a public calendar, mail forwarding and a container attach read "[Unclassified]".)
_TECH_TACTIC_2 = {
    **{t: "Initial Access" for t in ("T1200", "T1091", "T1598", "T1584")},
    **{t: "Execution" for t in ("T1072", "T1559", "T1609", "T1610", "T1651", "T1673")},
    **{t: "Persistence" for t in ("T1137", "T1176", "T1542", "T1554", "T1671", "T1653")},
    **{t: "Defense Evasion" for t in ("T1127", "T1216", "T1220", "T1221", "T1211", "T1014", "T1006", "T1207", "T1578", "T1599",
                                      "T1601", "T1622", "T1626", "T1480", "T1656", "T1688", "T1689", "T1690")},
    **{t: "Credential Access" for t in ("T1056", "T1187", "T1606", "T1649")},
    **{t: "Discovery" for t in ("T1010", "T1120", "T1124", "T1201", "T1217", "T1613", "T1614", "T1619", "T1654",
                                "T1589", "T1590", "T1591", "T1592", "T1593", "T1595")},
    **{t: "Lateral Movement" for t in ("T1080",)},
    **{t: "Command & Control" for t in ("T1001", "T1008", "T1205")},
    **{t: "Exfiltration" for t in ("T1005", "T1039", "T1074", "T1113", "T1114", "T1115", "T1119", "T1123", "T1125", "T1213",
                                   "T1560", "T1602")},
    **{t: "Impact" for t in ("T1495", "T1498", "T1499", "T1561", "T1657")},
}
# Fallback keywords, matched as WHOLE words on the detection name only.
_KW_TACTIC = (
    ("Exposure", r"^vulnerability"),
    ("Defense Evasion", r"\b(log(s)? cleared|eventlog clear|wevtutil|defender|antivirus|tamper|"
                        r"disable[ds]?|renamed binary|masquerad|obfuscat|inject(ion|ed)?)\b"),
    ("Credential Access", r"\b(mimikatz|lsass|credential|cred dump\w*|kerberos|rubeus|password|kerberoast|"
                          r"dcsync|ntds|sam dump|hash dump|wsass|procdump)\b"),
    ("Privilege Escalation", r"\b(system user|privilege|elevat\w*|uac bypass|token)\b"),
    ("Lateral Movement", r"\b(rdp|psexec|lateral|remote (desktop|service|execution)|wmiexec|"
                         r"netexec|crackmapexec|smb|winrm|epmap|rpc|used across \d+ hosts|"
                         r"active on \d+ hosts)\b"),
    ("Command & Control", r"\b(c2|beacon|cobalt strike|anydesk|remote access tool|tunnel|"
                          r"reverse shell|callback|download\w*|file sharing)\b"),
    ("Discovery", r"\b(discovery|recon(naissance)?|adfind|bloodhound|sharphound|whoami|"
                  r"net (group|user|view)|scan(ner|ning)?|enumerat\w*)\b"),
    ("Persistence", r"\b(service|autorun|scheduled task|persist\w*|run key|startup|"
                    r"wmi (event|subscription)|new user|added to)\b"),
    ("Exfiltration", r"\b(exfil\w*|upload|rclone|mega\.nz)\b"),
    ("Execution", r"\b(powershell|script|command line|cmd|encoded|execution|executed|bits|"
                  r"process|spawn\w*)\b"),
)


def _phase(f) -> str:
    import re as _re
    from .correlate import _techniques_for_title
    name = _re.sub(r"\s*\((sha256 [^)]*|\+\d+ related|recurring (?:daily|weekly)[^)]*|logged as [^)]*)\)", "",
                   (f.title or "").rsplit(" on ", 1)[0]).lower()
    # Not ids regex-read from the title: "T1567.002-Use of 32-bit LOLBINs" is a rule
    # name, and made every 32-bit process start "Exfiltration" (FIX D4). f.mitre holds
    # a title's id only when the row is high (correlate._maps_technique).
    techs = list(f.mitre or []) + _techniques_for_title(f.title or "")
    for table in (_TECH_TACTIC, _TECH_TACTIC_2):
        for t in techs:
            tactic = table.get(str(t).upper()) or table.get(str(t).upper().split(".")[0])
            if tactic:
                return tactic
    for tactic, pat in _KW_TACTIC:
        if _re.search(pat, name):
            return tactic
    return "Unclassified"


# ---- report_detail: per-case explicitness control --------------------------
# Auto resolves to EXPLICIT (per-event evidence: real cmdline / path / user / full
# hash) for small, specific cases and SUMMARY (abstracted findings only) for big /
# cross-org cases. EXPLICIT_MAX_HOSTS mirrors correlate.FLEET_RELATIVE_MIN (the
# fleet-relative threshold) — below it a case is "specific", above it "at scale".
# At macro altitude the flat timeline was ~half the whole report, mostly the same
# detection repeating. Collapse to recurring groups and cap them; the count + span
# preserve the information a raw repeat list carried.
TIMELINE_MAX_GROUPS = 40
# Per-event evidence ("explicit") is for a timeline a reader can go through: past this
# many events it is summarised (grouped), and the Timeline tab keeps every line. adatum's
# 727 findings made a 111k-char timeline, TEST C's outside-phases list 1 MB (2026-12-03).
EXPLICIT_MAX_EVENTS = 100
# Below this share of findings carrying an ATT&CK technique, a technique matrix
# implies coverage the data does not have — state the coverage instead.
MITRE_MIN_COVERAGE_PCT = 25
# Host table at scale: show the hosts that matter, count the rest.
RISK_TABLE_MAX_ROWS = 15

EXPLICIT_MAX_HOSTS = 12
EXPLICIT_MAX_FINDINGS = 150
EXPLICIT_EVENTS_PER_FINDING = 6            # evidence lines surfaced per finding
MEMBER_EVENTS = 2                          # ... per member of a burst / related group
MEMBER_EVIDENCE_CHARS = 600                # ... and per member line
# Per evidence line in the LLM payload. 200 truncated the one thing the deep/focused
# view exists to show: the exact command line and the full -EncodedCommand blob (so the
# base64 could not be decoded past its prefix). Applies ONLY to explicit detail
# (focused/narrow cases), so macro summary payloads are unaffected; the budget
# stepdown still bounds the total if a narrow case turns out large.
EXPLICIT_EVIDENCE_CHARS = 32000           # per evidence line, LLM payload — full cmd + full -EncodedCommand (so it decodes completely)
# The SAME evidence, rendered for a human, gets far more room. 200 characters is
# a budget number: it exists because every one of these lines is also sent to the
# model, where five per finding across 150 findings is real money. The report is
# not on that budget, and truncating there was costing the operator the end of
# every Defender message -- the threat name, the URL, the path -- with an ellipsis
# baked into the markdown, so the Markdown and PDF exports carried the cut too.
#
# Still capped, because a single base64 PowerShell blob can run to tens of
# kilobytes and would swamp both the page and the PDF.
REPORT_EVIDENCE_CHARS = 32000   # deterministic timeline: full command / full encoded blob, not cut


def _resolve_detail(graph, detail, *, window=None, min_severity="informational"):
    """Resolve the per-case ``report_detail`` control to (effective_mode, reason).
    'explicit'/'summary' are honored verbatim; 'auto' picks explicit when the case
    is small AND specific (few hosts AND bounded finding volume), else summary."""
    d = (detail or "auto").lower()
    if d not in ("auto", "explicit", "summary"):
        d = "auto"
    if d != "auto":
        # The reason must SAY SOMETHING. Returning `d` twice rendered the footer as
        # "Report detail: **explicit** (explicit)", which tells the analyst nothing
        # about why the report is as deep as it is.
        return d, "set for this case"
    _, findings = scope(graph, window=window, min_severity=min_severity)
    # Hosts IN SCOPE and DISTINCT detections (2026-12-02), as the altitude counts: every
    # asset of the case kept a narrowed scope at "summary", and timeline rows (33,436
    # on a 69-host case) counted repeats of 2,827 detections.
    if episodes_on():
        hosts = len({a for f in findings for a in (f.asset_ids or [])}) or len(graph.by_type("asset"))
        nf = len(_distinct(findings))
    else:                                     # phases.engine: time -- exactly as before
        hosts = len(graph.by_type("asset"))
        nf = len(findings)
    if hosts <= EXPLICIT_MAX_HOSTS and nf <= EXPLICIT_MAX_FINDINGS:
        return "explicit", f"auto — {hosts} host{'' if hosts == 1 else 's'}, {nf} findings"
    return "summary", f"auto — {hosts} hosts, {nf} findings (at scale)"


# ---- report altitude: macro (triage map) vs focused (one explicit theory) ------
# A case with SEVERAL SUBSTANTIAL ACTIVITY WINDOWS ACROSS SEVERAL HOSTS reads as
# candidate scenarios to triage between, NOT one intrusion story — forcing one story
# there over-commits and bloats. Anything narrower wants a single explicit theory in
# depth. Validated in scratch_eval/: the macro prompt beats a forced single story
# 24-25 vs 13-14 at every broad scope (3->100 hosts), and the tightened focused
# prompt beats the verbose baseline 20 vs 17 on a narrow case, at 3.4-4.5x lower
# output cost throughout.
#
# SPAN IS NOT A TRIGGER, and used to be. It is driven by the OLDEST ARTIFACT
# TIMESTAMP in the data — a two-year-old registry or file time — not by how long the
# incident lasted, so it made macro reports out of cases with nothing to map: test5
# (one host, 31 findings) came back segmented and empty because its evidence happened
# to reach back 120 days. Substantial windows and host count are what actually say
# whether there is more than one story here.
MACRO_SPAN_DAYS = 90
# How many activity windows a macro report MAPS. One list feeds the zoom cards, the
# deterministic timeframe table AND the model's per-timeframe sections, so all three
# agree by construction. The cards used to take 4 and the table 6, so rows 5-6 of the
# table had no card to click.
MACRO_TIMEFRAMES = 6
# A phase carrying more than this is not a phase, it is a second case: split it at
# its widest internal seam. Measured on a live 757-day case, the 7-day gap rule
# produced one window of 78 findings over 75 days (half the case) next to one of 2.
SPLIT_MAX_FINDINGS = 25
SPLIT_MAX_SPAN_DAYS = 21
SPLIT_MIN_KEEP = 2
# A seam must stand out against the group's own rhythm, or it is not a seam.
SPLIT_SEAM_RATIO = 3.0
SPLIT_MIN_SEAM_SECONDS = 2 * 24 * 3600
# ACTIVITY mode clusters on when a behaviour is FIRST seen, so a wider gap is right:
# it is spacing between *new* techniques appearing, not between every repeat.
ACTIVITY_GAP_DAYS = 14
# A window is worth a section of its own -- and counts toward "this case has distinct
# phases" -- only when it holds real material: a few findings, or anything high or
# above. Two single-medium blips ten days apart are not a campaign map.
MIN_SUBSTANTIAL_FINDINGS = 3
# Below this many DISTINCT detections a case is one narrative, never a phase map.
MACRO_MIN_DETECTIONS = 40


def _evidence_span_days(findings) -> int:
    ts = [f.ts for f in findings if f.ts]
    if not ts:
        return 0
    lo, hi = keys.to_utc_dt(min(ts)), keys.to_utc_dt(max(ts))
    return (hi - lo).days if (lo and hi) else 0


def _title_normaliser(graph):
    """`SIGMA: X on ALDC02` -> `SIGMA: X`, so the same detection across hosts is ONE
    activity. The same rule the timeline collapse uses; hoisted here because the
    activity grouping needs it too."""
    labels = {a.label for a in graph.by_type("asset") if a.label}

    def norm(t):
        for lb in labels:
            if (t or "").endswith(f" on {lb}"):
                return t[: -(len(lb) + 4)]
        return t or ""
    return norm


def _split_oversized(cl, *, scale_free=False):
    """Recursively cut a cluster at its WIDEST internal gap until each part is a
    plausible phase. The widest gap is the most natural seam the data offers -- far
    better than a second fixed threshold, which just moves the arbitrariness.

    `scale_free` drops the ABSOLUTE size and seam floors and keeps only the relative
    seam test. Those floors are all calibrated in days, which is right for a case
    spanning months and meaningless inside a two-minute burst: on a 19-finding,
    2-minute window they returned one cluster, so forcing Macro produced a "map" of a
    single phase -- strictly worse than the focused report it replaced. The ratio test
    is the part that actually distinguishes a seam from a rhythm, and it works at any
    scale, so forced segmentation keeps it and discards the rest."""
    span = (cl[-1][0] - cl[0][0]).days
    if not scale_free and len(cl) <= SPLIT_MAX_FINDINGS and span <= SPLIT_MAX_SPAN_DAYS:
        return [cl]
    if len(cl) < 2 * SPLIT_MIN_KEEP:
        return [cl]
    gaps = [((cl[i + 1][0] - cl[i][0]).total_seconds(), i)
            for i in range(SPLIT_MIN_KEEP - 1, len(cl) - SPLIT_MIN_KEEP)]
    if not gaps:
        return [cl]
    widest, i = max(gaps)
    # ONLY SPLIT AT A REAL SEAM. On evenly-spaced activity -- a steady drip, one
    # finding every few days for months -- every gap is the same size, so "cut at
    # the widest" cuts at nothing: it just relocates the arbitrariness it was meant
    # to remove. That IS one continuous phase and must stay one. Require the seam
    # to stand out against the group's own rhythm before believing in it.
    allg = sorted(g for g, _ in gaps)
    median = allg[len(allg) // 2]
    floor = median * SPLIT_SEAM_RATIO
    if not scale_free:
        floor = max(SPLIT_MIN_SEAM_SECONDS, floor)
    if widest < floor or widest <= 0:
        return [cl]
    return (_split_oversized(cl[:i + 1], scale_free=scale_free)
            + _split_oversized(cl[i + 1:], scale_free=scale_free))


# ---- background vs episodes (2026-12-02) ---------------------------------------
# Splitting by time gaps put 80-98% of a big case into one phase (a 69-host case: 32,815 of
# 33,436): activity that never stops -- scheduled jobs, rules that fire on every
# host -- leaves no gap. The fix the research supports (GraphWeaver / Defender XDR,
# RITA, NoDoze): first set the routine aside by counting, then link what is left by
# shared hosts and RARE shared entities; time only orders an episode. Settings live
# in fusion_weighting.yaml `phases:` (engine: episodes | time).
PHASE_DEFAULTS = {"engine": "stories", "background_min_hosts": 10, "background_host_share": 0.5,
                  "background_min_days": 14, "background_day_share": 0.2, "host_link_days": 7,
                  "account_link_days": 7, "ioc_link_days": 14, "hub_min_hosts": 5,
                  "hub_host_share": 0.2, "episode_max_series": 30, "lone_join_days": 30,
                  # The AI report: episodes beyond the main phases go to the model in
                  # batches, each filled to this share of one call's budget, at most this
                  # many calls; the rest are listed as not reviewed, never dropped.
                  "batch_fill": 0.85, "further_max_batches": 8,
                  # "On most hosts" is routine only when spread over days; and one rule on
                  # burst_min_hosts+ hosts within burst_hours is one push -- an episode.
                  "background_min_spread_days": 3, "burst_hours": 3, "burst_min_hosts": 5,
                  # An account / indicator in this many findings of the WHOLE case or fewer
                  # is rare: it keeps a routine rule's finding in the episodes and links
                  # findings however far apart they are.
                  "rare_entity_max_findings": 5}


def phase_cfg() -> dict:
    """The phases settings, each checked: a value of the wrong kind ("5" for a number,
    a misspelt engine) falls back to its default instead of failing every report."""
    try:
        from . import weighting
        raw = weighting.load().get("phases") or {}
        raw = raw if isinstance(raw, dict) else {}
    except Exception:                                    # noqa: BLE001 -- never the report
        raw = {}
    out = dict(PHASE_DEFAULTS)
    for k, dflt in PHASE_DEFAULTS.items():
        if k not in raw:
            continue
        v = raw[k]
        try:
            if k == "engine":
                e = str(v).strip().lower()
                out[k] = e if e in ("time", "episodes", "stories") else dflt
            elif isinstance(dflt, float):
                out[k] = float(v)
            else:
                out[k] = int(v)
        except (TypeError, ValueError):
            pass
    return out


def episodes_on() -> bool:
    """phases.engine is "episodes". "time" is the old behaviour, all of it; so is
    "stories" (the default), but its phases are the attacker stories (story.py)."""
    return phase_cfg().get("engine") == "episodes"


def stories_engine() -> bool:
    """phases.engine "stories": the 2026-12-02 report and page, with the stories as its
    phases. The time windows put routine noise in every phase of a big case and the
    planted intrusion in none; the story report found every attack but its layout was
    not wanted (2026-12-03)."""
    return phase_cfg().get("engine") == "stories"


def _rule_key(norm, f):
    """One detection rule, whatever host or repeat: `X on HOST (recurring ...)` -> `X`."""
    return _tf_re.sub(r"\s*\(recurring[^)]*\)", "", norm(f.title or "")).strip()


def background(graph, findings) -> dict:
    """{rule: info} for the rules that are BACKGROUND in this set of findings: on at
    least `background_host_share` of the hosts (cases with `background_min_hosts`+), or
    active on `background_day_share` of the active days (`background_min_days`+). A
    rule with any CRITICAL finding is never background, and background is ranked
    lower, never hidden: it is listed as Ongoing activity. Both tests need a minimum
    size: on a 17-finding case a rule on 5 of 7 days is the incident, not routine."""
    cfg = phase_cfg()
    key = (id(graph), len(findings), findings[0].id if findings else None,
           findings[-1].id if findings else None, tuple(sorted(cfg.items())))
    cache = getattr(graph, "_bg_cache", None)
    if cache and cache[0] == key:
        return cache[1]
    norm = _title_normaliser(graph)
    rules: dict = {}
    hosts_all, days_all = set(), set()
    for f in findings:
        if f.kind == "dispositioned":
            continue
        r = _rule_key(norm, f)
        t = keys.to_utc_dt(f.ts) if f.ts else None
        i = rules.setdefault(r, {"hosts": set(), "days": set(), "rows": 0, "critical": False,
                                 "severity": "informational", "first": None, "last": None,
                                 "recurring": False, "day_hosts": {}})
        i["rows"] += 1
        i["hosts"].update(f.asset_ids or [])
        hosts_all.update(f.asset_ids or [])
        if t:
            i["days"].add(t.date())
            i["day_hosts"].setdefault(t.date(), set()).update(f.asset_ids or [])
            days_all.add(t.date())
            i["first"] = min(i["first"], t) if i["first"] else t
            i["last"] = max(i["last"], t) if i["last"] else t
        if sev.rank(f.severity) > sev.rank(i["severity"]):
            i["severity"] = f.severity
        i["critical"] |= f.severity == "critical"
        i["recurring"] |= bool(getattr(f, "recurring", None)) or "(recurring" in (f.title or "")
    H, D = len(hosts_all), len(days_all)
    out = {}
    for r, i in rules.items():
        if i["critical"]:
            continue
        why = []
        # On most hosts, counting only hosts where it came back on 2+ days: one afternoon
        # on 95 of 150 hosts is a push (a deployment or an attack), not routine -- even when
        # the same rule also fired on a few other days somewhere.
        host_days: dict = {}
        for d, hs in i["day_hosts"].items():
            for a in hs:
                host_days[a] = host_days.get(a, 0) + 1
        repeat_hosts = sum(1 for n_ in host_days.values() if n_ >= 2)
        if (H >= cfg["background_min_hosts"] and repeat_hosts >= cfg["background_host_share"] * H
                and len(i["days"]) >= cfg["background_min_spread_days"]):
            why.append(f"on {len(i['hosts'])} of {H} hosts")
        if D >= cfg["background_min_days"] and len(i["days"]) >= cfg["background_day_share"] * D:
            why.append(f"active on {len(i['days'])} of {D} days")
        if i["recurring"]:
            why.append("repeats on a schedule")
        if why:
            out[r] = {**i, "why": why, "host_total": H, "day_total": D}
    try:
        graph._bg_cache = (key, out)
    except Exception:                                    # noqa: BLE001
        pass
    return out


def _is_background(f, bg, norm) -> bool:
    return f.severity != "critical" and (_rule_key(norm, f) in bg)


def _episode_clusters(graph, dated, *, findings=None, force_phases=False):
    """[(t, f), ...] per episode: background set aside, the rest linked by union-find
    over (host within host_link_days) and (a RARE account / indicator within its own
    window). An account or indicator on more than max(hub_min_hosts, hub_host_share x
    hosts) hosts links nothing -- that is the shared admin account or fleet tool that
    glued everything into one. A group with one rule and no critical joins its host's
    nearest episode (no 1-finding slivers). A group bigger than episode_max_series is
    cut per host, then at its widest time gap (_split_oversized)."""
    cfg = phase_cfg()
    norm = _title_normaliser(graph)
    # The SAME set Ongoing activity lists (all scope findings, dated or not): a rule
    # must never leave the phases without being listed there.
    bg = background(graph, findings if findings is not None else [f for _, f in dated])
    # RARE ENTITIES: an account / indicator in only a handful of the case's findings. An
    # attacker hiding inside routine rules (Base64 PowerShell, a renamed 7-Zip) still
    # brings new accounts and new infrastructure: on an anonymised 33k-finding case all
    # 9 of 19,650 routine-rule findings carrying one were the planted intrusion.
    rare = _rare_entities(graph)
    ep = [(t, f) for t, f in dated
          if not _is_background(f, bg, norm) or rare.intersection(f.entity_ids or ())]
    if not ep:
        return []
    hosts_all = {a for _, f in ep for a in (f.asset_ids or [])}
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * len(hosts_all))
    ents = graph.entities
    ent_hosts: dict = {}
    for _, f in ep:
        for e in (f.entity_ids or []):
            ent_hosts.setdefault(e, set()).update(f.asset_ids or [])
    parent = list(range(len(ep)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    def union(i, j):
        a, b = find(i), find(j)
        if a != b:
            parent[b] = a

    def link_by(keys_of):
        """Consecutive findings under one key, close enough in time, are one episode."""
        by: dict = {}
        for idx, (t, f) in enumerate(ep):
            for k, days in keys_of(f):
                by.setdefault(k, []).append((t, idx, days))
        for rows in by.values():
            rows.sort()
            for (t1, i1, d1), (t2, i2, d2) in zip(rows, rows[1:]):
                if (t2 - t1).total_seconds() <= min(d1, d2) * 86400:
                    union(i1, i2)

    def host_keys(f):
        a = f.asset_ids or []
        # A burst finding joins its host's other activity only within the burst window:
        # with the usual week, 95 pushed hosts pulled in 95 hosts' routine noise.
        d = cfg["burst_hours"] / 24 if f.id in burst_fids else cfg["host_link_days"]
        return [] if len(a) > hub else [(("host", x), d) for x in a]

    def ent_keys(f):
        out = []
        for e in (f.entity_ids or []):
            ent = ents.get(e)
            if ent is None or len(ent_hosts.get(e, ())) > hub or len(ent_hosts.get(e, ())) < 2:
                continue                       # a hub links nothing; one host is the host link
            if e in rare:                      # a handful of sightings: linked whenever
                out.append((("ent", e), 3650))
            elif ent.type == "account":
                out.append((("ent", e), cfg["account_link_days"]))
            elif ent.type == "ioc":
                out.append((("ent", e), cfg["ioc_link_days"]))
        return out

    # A FLEET BURST: one rule on burst_min_hosts+ hosts within burst_hours is one push
    # (ransomware by GPO, a coinminer by a stolen deploy account) -- one episode, never
    # split per host. Its account is on every host, so the hub rule could not link it,
    # and 60 hosts came back as 60 slivers.
    burst_idx: set = set()
    win = cfg["burst_hours"] * 3600
    by_rule: dict = {}
    for idx, (t, f) in enumerate(ep):
        # One finding per host: a correlation row ("seen on 6 hosts") is not a push.
        if f.kind != "cross_host" and len(f.asset_ids or ()) == 1:
            by_rule.setdefault(_rule_key(norm, f), []).append((t, idx))
    from collections import Counter as _Counter
    for rows in by_rule.values():
        rows.sort()
        # Sliding window with a running host count: O(n) per rule. The first version
        # rebuilt the window's host set per row -- 23 s for 8,000 rows of one rule.
        hc, lo, done, segs = _Counter(), 0, 0, []
        for hi in range(len(rows)):
            hc[ep[rows[hi][1]][1].asset_ids[0]] += 1
            while (rows[hi][0] - rows[lo][0]).total_seconds() > win:
                a = ep[rows[lo][1]][1].asset_ids[0]
                hc[a] -= 1
                if not hc[a]:
                    del hc[a]
                lo += 1
            if len(hc) >= cfg["burst_min_hosts"]:
                segs.append((max(lo, done), hi, lo))
                done = hi + 1
        # A push happens on a day or two; bursts on several days are a fleet's routine
        # (hourly jobs glued into one giant episode). Counted on the BURSTS' days, so a
        # push plus the same rule on a few unrelated days is still a push.
        if not segs or len({rows[a][0].date() for a, _, _ in segs}) >= cfg["background_min_spread_days"]:
            continue
        for a, b, anchor in segs:
            for k in range(a, b + 1):
                union(rows[anchor][1], rows[k][1])
                burst_idx.add(rows[k][1])
    burst_fids = {ep[i][1].id for i in burst_idx}
    link_by(host_keys)
    link_by(ent_keys)
    groups: dict = {}
    for idx in range(len(ep)):
        groups.setdefault(find(idx), []).append(idx)

    def rules_of(ix):
        return {_rule_key(norm, ep[i][1]) for i in ix}

    # Diversity floor: one rule and no critical is not an episode of its own.
    def rare_tied(ix):                       # 2+ findings sharing a rare entity: one story
        seen: set = set()
        for i in ix:
            for e in rare.intersection(ep[i][1].entity_ids or ()):
                if e in seen:
                    return True
                seen.add(e)
        return False
    real = {r: ix for r, ix in groups.items()
            if len(rules_of(ix)) >= 2 or rare_tied(ix)
            or any(ep[i][1].severity == "critical" or i in burst_idx for i in ix)}
    big = {r: list(ix) for r, ix in real.items()}
    span_of = {r: (min(ep[i][0] for i in ix), max(ep[i][0] for i in ix)) for r, ix in real.items()}
    by_host: dict = {}
    for r, ix in real.items():
        if any(i in burst_idx for i in ix):
            continue           # a push takes no stray one-offs: they stretched it to 55 days
        for a in {a for i in ix for a in (ep[i][1].asset_ids or [])}:
            by_host.setdefault(a, []).append(r)
    near = cfg["lone_join_days"] * 86400
    for r, ix in groups.items():
        if r in real:
            continue
        # Joins a REAL episode on its host, and only one NEAR it in time: a one-off on
        # day 700 stretched a day-90 episode to 20 months (review, 2026-12-02). Two lone
        # rules never chain into each other.
        t0 = min(ep[i][0] for i in ix)
        best = None
        for a in {a for i in ix for a in (ep[i][1].asset_ids or [])}:
            for rr in by_host.get(a, ()):
                lo, hi = span_of[rr]
                gap = 0 if lo <= t0 <= hi else min(abs((t0 - lo).total_seconds()), abs((t0 - hi).total_seconds()))
                if gap <= near and (best is None or gap < best[0]):
                    best = (gap, rr)
        if best:
            big[best[1]] += ix
        else:
            big[r] = list(ix)                 # stands alone (the rollup / timeline carries it)
    # A BURST ON SEVERAL HOSTS AT ONCE is one episode: short groups (a day or less)
    # that overlap in time merge, up to the hub size and the series cap. Hundreds of
    # detections across 3 hosts in one afternoon read as three "phases" otherwise.
    # Long per-host episodes never merge this way, so a fleet cannot glue back up.
    groups_l = sorted((sorted((ep[i] for i in ix), key=lambda x: x[0]) for ix in big.values()),
                      key=lambda cl: cl[0][0])
    merged = []
    for cl in groups_l:
        short = (cl[-1][0] - cl[0][0]).total_seconds() <= 86400
        prev = merged[-1] if merged else None
        if (short and prev is not None and prev[1] and cl[0][0] <= prev[0][-1][0]
                and len({a for _, f in prev[0] + cl for a in (f.asset_ids or [])}) <= hub
                and len({(_rule_key(norm, f), tuple(f.asset_ids or [])) for _, f in prev[0] + cl})
                <= cfg["episode_max_series"]):
            prev[0] += cl
            prev[0].sort(key=lambda x: x[0])
            prev[1] = (prev[0][-1][0] - prev[0][0][0]).total_seconds() <= 86400
        else:
            merged.append([cl, short])
    clusters = []
    burst_ids = burst_fids
    for cl in (m[0] for m in merged):
        series = {(_rule_key(norm, f), tuple(f.asset_ids or [])) for _, f in cl}
        # A burst counts as one series per rule, not per host: a 60-host push is one story.
        bseries = {(_rule_key(norm, f), tuple(f.asset_ids or [])) for _, f in cl if f.id in burst_ids}
        if len(series) - len(bseries) + len({r for r, _ in bseries}) <= cfg["episode_max_series"]:
            clusters.append(cl)
            continue
        # ... but first carve out what RARE entities tie together: an intrusion that
        # touched two busy hosts was glued to their noise by host links, cut per host,
        # and came back as slivers on four hosts (anonymised-case simulation).
        core = [(t, f) for t, f in cl if rare.intersection(f.entity_ids or ())]
        if len(core) >= 2:
            cp = list(range(len(core)))

            def cfind(i):
                while cp[i] != i:
                    cp[i] = cp[cp[i]]
                    i = cp[i]
                return i
            first: dict = {}
            for i, (_, f) in enumerate(core):
                for e in rare.intersection(f.entity_ids or ()):
                    if e in first:
                        cp[cfind(i)] = cfind(first[e])
                    else:
                        first[e] = i
            comps: dict = {}
            for i in range(len(core)):
                comps.setdefault(cfind(i), []).append(core[i])
            carved = {id(f) for comp in comps.values() if len(comp) >= 2 for _, f in comp}
            clusters += [sorted(comp, key=lambda x: x[0]) for comp in comps.values() if len(comp) >= 2]
            cl = [(t, f) for t, f in cl if id(f) not in carved]
        per_host: dict = {}
        for t, f in cl:                       # too big: per host first ...
            per_host.setdefault((f.asset_ids or [""])[0], []).append((t, f))
        for part in per_host.values():        # ... then at the widest time gap
            clusters += _split_oversized(sorted(part, key=lambda x: x[0]), scale_free=force_phases)
    return clusters


def ongoing_md(graph, *, window=None, min_severity="informational", limit=15) -> str:
    """The background, said once: what runs all the time, where, since when, and why it
    is not a phase. Ranked lower, never hidden (2026-12-02)."""
    _, findings = scope(graph, window=window, min_severity=min_severity)
    bg = background(graph, findings)
    if not bg:
        return ""
    rows = sorted(bg.items(), key=lambda kv: (-sev.rank(kv[1]["severity"]), -len(kv[1]["hosts"]), -kv[1]["rows"]))
    out = ["## Ongoing activity\n",
           f"_{len(bg)} detection rule(s) fire all the time ({sum(i['rows'] for i in bg.values()):,} of "
           f"{len(findings):,} rows), so they are listed here once instead of being cut into phases. "
           "That does not make them harmless: something on every host can also be a tool "
           "pushed everywhere. Severities are as found._\n"]
    for r, i in rows[:limit]:
        first = i["first"].strftime("%Y-%m-%d") if i["first"] else "?"
        last = i["last"].strftime("%Y-%m-%d") if i["last"] else "?"
        out.append(f"- **{r[:100]}** ({i['severity']}) — {i['rows']:,} row(s) on {len(i['hosts'])} host(s), "
                   f"at least since {first}, last {last}. Background: {', '.join(i['why'])}.")
    if len(rows) > limit:
        out.append(f"- … and {len(rows) - limit} more, in the Timeline.")
    out.append("")
    return "\n".join(out)


PHASE_GROW_HOURS = 2      # how long after a chain's last step a high finding still joins it
PHASE_GROW_MAX = 30       # at most this many joined per chain (a fleet's copies stay a sample)


def _grow_story_phases(graph, sp, pairs, dated):
    """Each story's phase plus the high findings on its hosts or accounts from its start to
    PHASE_GROW_HOURS after its end that no story took. A phase of the story's own steps only
    lost Szechuan's getsystem and Defender-off and the Day-2 session on the next host, and the
    model told the case from the phase alone (round-3 reviews, #79/#84/#68). Rules set aside
    as routine stay out; the rows of a host's earlier name stay out."""
    import datetime as _dt
    try:
        from . import story as _st
        norm = _title_normaliser(graph)
        routine = {r.get("rule") for r in sp.get("routine_rules") or []}
        used = {f.id for _, c in pairs for _, f in c}
        out = []
        for st, c in pairs:
            hosts = {a for _, f in c for a in (f.asset_ids or [])}
            accs = {e for _, f in c for e in (f.entity_ids or []) if e.startswith("account:") and _st._user(e)}
            # From the real steps: a summary row ("account used on N hosts") carries the
            # account's first use, the lab build in Szechuan (#73).
            real = [t for t, f in c if f.kind != "cross_host"] or [t for t, _ in c]
            lo, hi = min(real), max(real) + _dt.timedelta(hours=PHASE_GROW_HOURS)
            extra = []
            for t, f in dated:
                if t < lo or t > hi or f.id in used or f.kind == "cross_host" \
                        or not sev.at_least(f.severity, "high"):
                    continue
                if not (hosts & set(f.asset_ids or []) or accs & set(f.entity_ids or [])):
                    continue
                if _st.rule_name(norm, f) in routine:
                    continue
                try:
                    if graph.before_current_name(f):
                        continue
                except Exception:                            # noqa: BLE001
                    pass
                extra.append((t, f))
            extra.sort(key=lambda x: (-sev.rank(x[1].severity), x[0]))
            extra = extra[:PHASE_GROW_MAX]
            used |= {f.id for _, f in extra}
            out.append((st, sorted(c + extra, key=lambda x: x[0])))
        return out
    except Exception as e:                                   # noqa: BLE001 -- never lose the phases
        print(f"[FUSION] phase growth skipped: {e}", flush=True)
        return pairs


def zoom_targets(graph, *, window=None, min_severity="informational",
                 n=MACRO_TIMEFRAMES, gap_days=7, mode=None, force_phases=False):
    """Deterministic phases of the case: contiguous groups of findings, each a
    {hosts, window} the operator can one-click re-scope to. No LLM — grounded
    straight from the finding timestamps, so the scope is always real.

    TWO GROUPINGS, same output shape, so the report, the cards, the table and the
    payload are untouched by the choice:

      mode="time"     — split wherever findings go quiet for `gap_days`, then split
                        any oversized result at its widest internal seam.
      mode="activity" — split on when a behaviour is FIRST seen. Later hits of the
                        same detection are that behaviour PERSISTING, not a new
                        event, so they no longer start a window of their own.

    Why the second mode exists: measured on a live 757-day case, 148 findings were
    only 63 distinct activities, and 32 recurring ones carried 114 of them (77%).
    Time-gap splitting scattered `Suspicious Service Path` -- 8 hits over 413 days
    across 8 hosts -- through six separate windows, so no window held anything
    coherent and none could be described. Grouping on first appearance instead
    yields phases that mean "new tooling entered the environment here".
    """
    _, findings = scope(graph, window=window, min_severity=min_severity)
    dated = []
    for f in findings:
        t = keys.to_utc_dt(f.ts) if f.ts else None
        if t is not None:
            dated.append((t, f))
    # In the window because it was still ACTIVE there (finding_in_window), but first
    # seen before it -- a cross-host link, a rule still firing. Placed at its first
    # hit it made a "phase" outside the scope: a 2025-09..12 scope got a May
    # sub-window from 5 cross-host findings, which flipped its report from focused to
    # macro (2026-10-20). It joins the scope at its earliest in-scope finding (not the
    # bound itself: a bound without a zone parses as local time, an hour off here).
    w_start = keys.to_utc_dt((window or {}).get("start"))
    if w_start:
        first_in = min((t for t, _ in dated if t >= w_start), default=w_start)
        dated = [(max(t, first_in) if t < w_start else t, f) for t, f in dated]
    dated.sort(key=lambda x: x[0])

    sp = _STORIES.get()
    if mode is None and sp is not None and stories_engine():
        mode = "story"
    if mode is None:            # the box's setting (fusion_weighting.yaml phases.engine)
        mode = "episode" if episodes_on() else "time"
    if mode == "story":
        # One phase per story, in the story's own order (strongest first), made of the
        # story's own findings -- never the routine rows of the same days.
        at = {f.id: (t, f) for t, f in dated}
        pairs = [(st, sorted((at[i] for s in st.get("steps") or [] for i in s.get("finding_ids") or [] if i in at),
                             key=lambda x: x[0]))
                 for st in sp.get("stories") or []]
        pairs = [(st, c) for st, c in pairs if c]
        pairs = _grow_story_phases(graph, sp, pairs, dated)
        clusters = [c for _, c in pairs]
        briefs = [_story_brief(st) for st, _ in pairs]
    elif mode == "episode":
        clusters = _episode_clusters(graph, dated, findings=findings, force_phases=force_phases)
    elif mode == "activity":
        # Cluster the FIRST sighting of each distinct activity; every later hit of
        # that activity is carried along with its own group.
        norm = _title_normaliser(graph)
        acts = {}
        for t, f in dated:
            acts.setdefault(norm(f.title), []).append((t, f))
        firsts = sorted(((v[0][0], k) for k, v in acts.items()), key=lambda r: r[0])
        buckets, cur, last = [], [], None
        for t, key in firsts:
            if last is not None and (t - last).days > ACTIVITY_GAP_DAYS and cur:
                buckets.append(cur); cur = []
            cur.append((t, key)); last = t
        if cur:
            buckets.append(cur)
        # A PHASE IS THE MOMENT OF APPEARANCE, not the whole life of what appeared.
        # Carrying every later recurrence into its phase made phase 1 span fourteen
        # months and swallow phases that started inside it -- overlapping windows,
        # which breaks "click this window to zoom" outright. Keep only the hits
        # inside the appearance period; the recurrences are stated once in
        # the "Activity outside the analysed phases" timeline, which is where
        # everything no phase covers is accounted for.
        clusters = []
        for b in buckets:
            lo, hi = b[0][0], b[-1][0]
            hits = [(t, f) for _, key in b for (t, f) in acts[key] if lo <= t <= hi]
            if hits:
                clusters.append(sorted(hits, key=lambda x: x[0]))
    else:
        clusters, cur, last = [], [], None
        for t, f in dated:
            if last is not None and (t - last).days > gap_days and cur:
                clusters.append(cur); cur = []
            cur.append((t, f)); last = t
        if cur:
            clusters.append(cur)
        # One 78-finding / 75-day window next to one of 2 findings is not a map.
        # Forcing Macro asks for the map at whatever scale the data actually has, so
        # the day-calibrated floors come off (see _split_oversized).
        clusters = [part for cl in clusters
                    for part in _split_oversized(cl, scale_free=force_phases)]

    out = []
    _znorm = None
    for cl in clusters:
        fs = [f for _, f in cl]
        # The window comes from real findings: an "account used on N hosts" summary row set
        # Szechuan's phase start on the lab build, two days before the intrusion (#73).
        times = [t for t, f in cl if f.kind != "cross_host"] or [t for t, _ in cl]
        hosts = {}
        for f in fs:
            for a in (f.asset_ids or []):
                hosts[a] = _host_label(graph, a)
        if not hosts and mode != "story":      # a cloud story has no host and is still a phase
            continue
        top_sev = max((f.severity for f in fs), key=lambda s: sev.rank(s))
        cross = sum(1 for f in fs if f.kind == "cross_host")
        mitre = sorted({m for f in fs for m in (f.mitre or [])})[:6]
        lo, hi = min(times), max(times)
        # Pad the window so re-scoping to it cannot clip its own boundary events --
        # but PROPORTIONALLY. A flat hour each side is nothing next to a phase
        # spanning days, and 3600x the span of one measured in seconds: on a
        # 2-minute burst split into five phases, every window grew to two hours and
        # they all overlapped, so "Analyze this scope" on any card pulled in all the
        # others. Quarter of the phase's own span, floored at 5s so a same-second
        # cluster still has a window, capped at the original hour.
        import datetime as _dt
        pad = _dt.timedelta(seconds=min(3600.0,
                                        max(5.0, (hi - lo).total_seconds() * 0.25)))
        start = (lo - pad).strftime("%Y-%m-%dT%H:%M:%S")
        end = (hi + pad).strftime("%Y-%m-%dT%H:%M:%S")
        # Machines first: six log files filled the "Hosts" line of a phase, and it named no machine.
        logs = {v for a, v in hosts.items() if a.startswith("asset:log_source:")}
        labels = sorted(set(hosts.values()), key=lambda v: (v in logs, v))
        span_h = round((hi - lo).total_seconds() / 3600, 1)
        # The distinct detections inside this window, highest severity first, with
        # the "on <host>" tail stripped so one rule across hosts is one title. This
        # is what the model narrates a window FROM: it gets the window as a fixed,
        # numbered anchor plus what is in it, and can describe but never invent one.
        def _bare(t):
            for h in labels:
                if t.endswith(f" on {h}"):
                    return t[: -(len(h) + 4)]
            return t
        seen_t, titles = set(), []
        for f in sorted(fs, key=lambda x: -sev.rank(x.severity)):
            t = _bare(f.title or "")
            if t and t not in seen_t:
                seen_t.add(t); titles.append(t)
            if len(titles) >= 10:
                break
        dets = _distinct(fs)                      # detections, not episode repeats
        crit_dets = sum(1 for f in dets if f.severity == "critical")
        _rl = _rare_lateral(graph, fs) if mode == "episode" else []
        if mode == "episode" and _znorm is None:
            _znorm = _title_normaliser(graph)      # once per call, not per episode
        title = (f"{lo.strftime('%Y-%m-%d')} — {len(labels)} host"
                 f"{'' if len(labels) == 1 else 's'}, {len(dets)} detection"
                 f"{'' if len(dets) == 1 else 's'}"
                 + (f", {top_sev}" if top_sev not in ("informational",) else ""))
        out.append({
            "title": title, "severity": top_sev, "finding_count": len(dets),
            "row_count": len(fs),
            # When the activity itself ran: `window` is padded (up to an hour each side) so a
            # zoom never clips its own edge, and printed as the phase's time it read "ends
            # 04:21:48" for a last step at 03:21:48 (2026-12-17). Shown times use this.
            "activity": {"start": lo.strftime("%Y-%m-%dT%H:%M:%S"), "end": hi.strftime("%Y-%m-%dT%H:%M:%S")},
            "cross_host": cross, "mitre": mitre,
            "hosts": sorted(hosts.keys()), "host_labels": labels, "log_count": len(logs),
            "window": {"start": start, "end": end}, "span_hours": span_h,
            "top_titles": titles,
            # Which findings the window holds — for a per-window question (the decision model's
            # scope estimate). Not part of the model payload (timeframes_for_payload
            # picks its own keys).
            "finding_ids": [f.id for f in fs],
            # WHY these hosts are one episode: the rare accounts / indicators they share.
            # No report said it, so a reader saw "3 hosts" and no reason they belong
            # together (2026-12-02 simulations).
            **({"links": _episode_link_labels(graph, fs)} if mode == "episode" else {}),
            **({"rare_links": _rl} if _rl else {}),
            **({"rare_repeat": _rr} if mode == "episode" and not _rl and (_rr := _rare_repeat(graph, fs)) else {}),
            # Hosts that first appear in the case with this episode (a laptop nobody
            # had seen before): said, because a reader cannot see absence.
            **({"new_hosts": _nh} if mode == "episode" and (_nh := [
                f"{_host_label(graph, a)} ({_new_since(graph, a, lo.strftime('%Y-%m-%dT%H:%M:%S'))})"
                for a in sorted(hosts) if _new_since(graph, a, lo.strftime('%Y-%m-%dT%H:%M:%S'))]) else {}),
            # Many hosts in a few hours is a PUSH (deployment or attack): say it, or the
            # model reads 95 hosts as 95 unrelated alerts (2026-12-02 simulations).
            **({"pattern": _pp} if mode == "episode" and (_pp := _push_pattern(graph, fs, _znorm)) else {}),
            "critical_count": crit_dets,
            # An episode is its hosts AND its window: zooming into it hides the other
            # hosts in that scope, or a busy fleet's other activity in the same days
            # pours back in (the time-only zoom of the old phases).
            "episode": mode in ("episode", "story"),
            **({"story": True, "story_brief": briefs[len(out)], "story_id": pairs[len(out)][0].get("id")} if mode == "story" else {}),
            # Rank on what DISCRIMINATES. `severity` is the max in the group, so on a
            # real case every group reads "critical" off a handful of criticals and
            # the column sorts nothing -- measured: all six windows identical. The
            # count of criticals, the cross-host links and the host spread do vary.
            "_risk": (crit_dets * 1000 + cross * 100 + len(labels) * 25 + len(dets)
                      # Episodes only: what a handful of findings share (a new account, new
                      # C2) outranks size -- a quiet intrusion inside routine rules sank
                      # below six noise episodes (anonymised-case simulation, 2026-12-02).
                      + (300 * len(_rl) if mode == "episode" else 0)
                      # Stories keep their own ranking.
                      - (10 ** 9 * len(out) if mode == "story" else 0)),
        })
    out.sort(key=lambda z: -z["_risk"])
    for z in out:
        z.pop("_risk", None)
    # COVERAGE. The tail used to be truncated away: 17 clusters existed and 6 were
    # shown, so 11 windows of evidence appeared in no window, no table and no
    # section -- invisible rather than deprioritised. Report the remainder as one
    # explicit rollup so every finding is accounted for somewhere.
    # A CRITICAL detection never sits only in the rollup: after episode rows split
    # the timeline into more windows, 5 critical rows landed in the unclickable
    # "further windows" line on jev_test. Windows holding one are kept as cards
    # beyond `n` (at most MAX_EXTRA_CRITICAL_WINDOWS more, to bound report cost).
    extra = [z for z in out[n:] if z.get("critical_count")][:MAX_EXTRA_CRITICAL_WINDOWS]
    rest = [z for z in out[n:] if z not in extra]
    out = out[:n] + extra
    if rest:
        rf = sum(z["finding_count"] for z in rest)
        rc = sum(z.get("critical_count", 0) for z in rest)
        rh = sorted({h for z in rest for h in (z.get("host_labels") or [])})
        rest.sort(key=lambda z: z["window"]["start"])
        lo = min(z["window"]["start"] for z in rest)
        hi = max(z["window"]["end"] for z in rest)
        out.append({"title": f"{len(rest)} further window(s) — {rf} detection(s)",
                    "severity": max((z["severity"] for z in rest),
                                    key=lambda x: sev.rank(x)),
                    "finding_count": rf, "critical_count": rc, "cross_host": 0,
                    "mitre": [], "hosts": [], "host_labels": rh,
                    "window": {"start": lo, "end": hi}, "span_hours": 0.0,
                    "top_titles": [], "rollup": True, "rollup_windows": len(rest),
                    # Each window it sums, oldest first, so the card can list them
                    # and zoom into any one: a bare total left the analyst nothing
                    # to do with it (2026-11-22). Not in the model payload
                    # (timeframes_for_payload reads analysable() only).
                    "windows": [{"window": z["window"], "host_labels": z.get("host_labels") or [],
                                 "finding_count": z["finding_count"], "severity": z["severity"],
                                 "critical_count": z.get("critical_count", 0)}
                                for z in rest[:MAX_ROLLUP_WINDOWS_LISTED]]})
    # Numbered AFTER ranking and truncation: "Timeframe 3" means the same window on
    # the card, in the table and in the narrative, or the analyst zooms into the
    # wrong one.
    i = 0
    for z in out:
        if z.get("rollup"):
            continue          # an accounting row, not a zoomable phase -- no number
        i += 1
        z["n"] = i
        if force_phases:
            z["forced_phase"] = True    # see _substantial(): relax the volume floor
    return out


def shown_window(z) -> dict:
    """The times to PRINT for a phase: when its activity ran, not the padded zoom window."""
    return z.get("activity") or z["window"]


def _substantial(z) -> bool:
    """Is this window worth a section of its own?

    Volume, or a CRITICAL. It used to be volume or "anything high or above", and
    on a real case that is no filter at all: high IS the norm -- 134 of 148
    findings on one live case -- so every single finding qualified as its own
    phase. Measured consequence: a 1-host, 31-finding case whose evidence happened
    to span 400 days was segmented into SIX phases of ONE finding each, instead of
    one focused narrative over the whole thing. That is the "small scope is very
    underwhelming" report.

    A lone critical still earns a section (criticals are rare -- 9 of 148 there --
    so it is a real signal); a lone high does not.
    """
    # An operator who forced Macro asked for the map regardless of volume; a window
    # they cannot see is not a map. zoom_targets stamps this, so the report, the
    # glance table and the console's zoom cards all relax together -- they read the
    # same list, which is the property that keeps them agreeing.
    if z.get("forced_phase") or z.get("story"):
        return True
    return (z.get("finding_count", 0) >= MIN_SUBSTANTIAL_FINDINGS
            or z.get("critical_count", 0) >= 1)


def analysable(zt):
    """The phases worth an analyst's time -- what the model narrates and what the
    console offers as a clickable scope.

    Excludes two things. The coverage rollup is a tally of what was NOT reported in
    its own right; it has no story to tell and must not be handed to the model as if
    it did. And a window below _substantial() is not a scope: measured on a narrowed
    graph, four of six offered cards were a SINGLE finding each, so "Analyze this
    scope" led almost nowhere. Both still have every finding accounted for in the
    rollup and in the timeline.

    Deliberately NOT applied inside zoom_targets(): that is the primitive the
    altitude rule counts substantial windows from, and filtering there would make it
    count its own filtered output -- which broke both the altitude and the
    cluster-splitting tests.
    """
    return [z for z in zt if not z.get("rollup") and _substantial(z)]


def _win_precision(zt) -> int:
    """How many characters of an ISO timestamp the phase table should show.

    Minutes are right for phases measured in days. They are useless for phases
    measured in seconds: a 2-minute burst split into five phases printed three rows
    reading "11:10 → 11:11", so the table could not tell them apart. Seconds when the
    tightest phase is under an hour; the whole table uses ONE precision so the rows
    stay comparable."""
    spans = [z.get("span_hours") or 0.0 for z in zt if not z.get("rollup")]
    return 19 if spans and min(spans) < 1.0 else 16


def _where(z, n) -> str:
    """The machines of a phase, then how many logs of no machine (cloud, identity) it holds."""
    hs, k = z.get("host_labels") or [], z.get("log_count") or 0
    if k >= len(hs):
        return ", ".join(hs[:n]) + ("…" if len(hs) > n else "")
    m = compact_hosts(hs[:len(hs) - k])
    return ", ".join(m[:n]) + (f" +{len(m) - n} more" if len(m) > n else "") + (f", and {k} cloud or service log(s)" if k else "")


def phases_at_a_glance_md(zt, names=None) -> str:
    """Every phase on one screen, so the reader can choose before reading any of them.

    Deterministic: the counts, hosts and windows are ours. The NAME column is the
    model's label for the phase when the report carried one -- the whole value of the
    table is being able to compare "what each phase IS" side by side, which a window
    and a count cannot express.
    """
    rows = analysable(zt)
    if not rows:
        return ""
    names = names or {}
    out = ["## Phases at a glance", "",
           "_Every phase, ranked by risk. The window and counts are deterministic; "
           "open a phase below, or set its window as the case's time window in "
           "Configuration to narrow the case to it._", "",
           "| # | Phase | Window (UTC) | Hosts | Findings | Crit | ATT&CK |",
           "|---|---|---|---|---|---|---|"]
    _p = _win_precision(rows)
    for z in rows:
        w, hosts = shown_window(z), _where(z, 4)
        nm = names.get(z["n"]) or (z.get("top_titles") or ["—"])[0][:48]
        mitre = ", ".join((z.get("mitre") or [])[:4]) or "—"
        out.append(f"| {z['n']} | {nm} | {w['start'][:_p]} → {w['end'][:_p]} | "
                   f"{hosts} | {z['finding_count']} | {z.get('critical_count', 0)} | "
                   f"{mitre} |")
    roll = [z for z in zt if z.get("rollup")]
    if roll:
        r = roll[0]
        out.append(f"| — | _{r['rollup_windows']} further window(s), not analysed "
                   f"individually_ | {r['window']['start'][:_p]} → "
                   f"{r['window']['end'][:_p]} | | {r['finding_count']} | "
                   f"{r.get('critical_count', 0)} | — |")
    return "\n".join(out) + "\n"


def report_mode_banner(altitude, zt, *, mode="time", total_findings=None,
                       altitude_mode="auto") -> str:
    """Say WHICH report this is, at the top, in the operator's words.

    Asked for directly: "we do need to know if its macro or segmented report".
    A segmented report covering six phases and a focused report on one scope read
    completely differently, and nothing distinguished them.
    """
    # WHY this altitude, when the operator chose it. The banner used to assert
    # "broad scope" unconditionally, which is a claim about the DATA -- and it is
    # plainly false on a one-host case someone deliberately asked to segment.
    forced = (altitude_mode or "auto").lower() in ("macro", "focused")
    if altitude != "macro":
        return ("_**Focused report** — one scope, analysed in depth. "
                "Every finding below is inside this window."
                + (" Report type is set to **Scope** for this case." if forced else "")
                + "_")
    phases = len(analysable(zt))
    roll = [z for z in zt if z.get("rollup")]
    extra = (f" A further {roll[0]['rollup_windows']} window(s) covering "
             f"{roll[0]['finding_count']} finding(s) are summarised in the phase "
             f"table but not analysed individually." if roll else "")
    grouped = ("grouped by when a behaviour FIRST appeared" if mode == "activity"
               else "grouped by periods of continuous activity")
    # ACTIVITY mode deliberately leaves later recurrences OUT of the phases -- a
    # phase is the moment something appeared. Those findings are not lost, they are
    # in "Activity outside the analysed phases", but the banner must say so instead
    # of implying the phases account for everything.
    if total_findings:
        inphase = sum(z["finding_count"] for z in zt)
        rec = total_findings - inphase
        if rec > 0:
            extra += (f" {rec} further finding(s) are later repeats of behaviours that "
                      f"first appeared in these phases — see **Activity outside the "
                      f"analysed phases**.")
    scope_note = ("report type is set to **Macro** for this case" if forced
                  else "broad scope")
    return (f"_**Segmented report** — {scope_note}, split into {phases} phase(s) "
            f"{grouped}. Each phase below is analysed on its own and carries its own "
            f"timeline; open one to go deeper.{extra}_")


def analyst_verdicts(dispositions=None, validations=None, graph=None) -> dict:
    """finding id -> {"status", "watermark"}: the analyst's verdict from chat /
    checklist dispositions and Timeline validations (the latter win). With `graph`,
    a benign verdict (known / false_positive) whose watermark shows new activity
    since is dropped -- the same re-open rule the Timeline and the fuse
    (correlate._apply_dispositions) apply. Without it the report still listed a
    re-opened finding as dismissed while the Timeline and risk had it active."""
    wm = {}
    for f in (graph.findings if graph is not None else []):
        for i in f.ids():
            wm[i] = f.watermark()
        for p in getattr(f, "parts", None) or []:
            for i in (p.get("ids") or [p["id"]]):
                wm[i] = p.get("wm") or ""
    out = {}
    # A verdict marked `needs_review` (store._carry_decisions: the id it names is now
    # claimed by several objects) is shown and counted for none of them.
    for x in dispositions or []:
        if x.get("target") and not x.get("needs_review"):
            v = (x.get("verdict") or "").lower()
            out[x["target"]] = {"status": ("true_positive" if v == "malicious" else
                                           "known" if x.get("attribution") == "it_admin"
                                           else "false_positive"),
                                "watermark": x.get("watermark"), "by": x.get("by"), "at": x.get("at")}
    for v in validations or []:
        if v.get("finding_id") and v.get("status") in ("true_positive", "false_positive", "known") \
                and not v.get("needs_review"):
            out[v["finding_id"]] = {"status": v["status"], "watermark": v.get("watermark"),
                                    "by": v.get("by"), "at": v.get("at")}
    if graph is not None:
        out = {k: r for k, r in out.items()
               if not (r["status"] in ("known", "false_positive")
                       and _wm_new_activity(r.get("watermark"), wm.get(k, "")))}
    return out


def analyst_verdict_map(dispositions=None, validations=None, graph=None) -> dict:
    """finding id -> the analyst's verdict ("true_positive" / "false_positive" /
    "known"); see analyst_verdicts."""
    return {k: r["status"] for k, r in analyst_verdicts(dispositions, validations, graph).items()}


def row_verdict(f, verdicts):
    """One row's analyst verdict: its own, else what its parts add up to
    (Finding.parts) — any part True positive makes the row real; it is benign
    only once every part is."""
    for i in f.ids():
        if i in verdicts:
            return verdicts[i]
    pv = [next((verdicts[i] for i in (p.get("ids") or [p["id"]]) if i in verdicts), None)
          for p in (getattr(f, "parts", None) or [])]
    if "true_positive" in pv:
        return "true_positive"
    if pv and None not in pv:
        return "known" if set(pv) == {"known"} else "false_positive"
    return None


def part_titles(graph) -> dict:
    """part id -> how the analyst sees it: "<rule> (part of <row>)"."""
    return {i: f"{p.get('title')} (part of {f.title})"
            for f in graph.findings for p in (getattr(f, "parts", None) or [])
            for i in (p.get("ids") or [p["id"]])}


def phase_name(pf) -> str:
    """A deterministic name for a phase: its leading ATT&CK stages and its reach —
    "Credential Access & Execution across 3 hosts". The model's name replaces it
    when there is one; without a model the phase still says what it is."""
    from collections import Counter
    weight = {"critical": 4, "high": 3, "medium": 2, "low": 1}
    c = Counter()
    for f in pf:
        t = _phase(f)
        if t not in ("Unclassified", "Exposure"):
            c[t] += weight.get(f.severity, 0) or 1
    stages = " & ".join(t for t, _ in c.most_common(2)) or "Suspicious activity"
    if _CALM.get():      # Threat Hunting: a pattern the detections match, not a stage reached
        stages = (stages + " patterns") if c else "Activity"
    hosts = {a for f in pf for a in (f.asset_ids or []) if not a.startswith("asset:log_source:")}
    return stages + (f" across {len(hosts)} hosts" if len(hosts) > 1 else "")


def phase_brief_md(graph, z, pf, *, verdicts=None, people=None) -> str:
    """What a phase shows, from the evidence alone — the body of a phase section
    when no model wrote one. `people`: [(name, finding_ids, compromised)]."""
    from collections import Counter, defaultdict
    from .correlate import _detection_name
    verdicts = verdicts or {}
    out = ["_From the evidence — no AI narrative._", ""]
    by_det = defaultdict(list)
    for f in pf:
        by_det[_detection_name(f)].append(f)
    rank = lambda fs: -max(sev.rank(f.severity) for f in fs)  # noqa: E731
    dets = sorted(by_det.items(), key=lambda kv: (rank(kv[1]), -len(kv[1]), kv[0]))
    if dets:
        lines = []
        for name, fs in dets[:8]:
            top = max(fs, key=lambda f: sev.rank(f.severity))
            hs = sorted({_host_label(graph, a) for f in fs for a in (f.asset_ids or [])})
            lines.append(f"  - **[{top.severity}]** {name}"
                         + (f" ×{len(fs)}" if len(fs) > 1 else "")
                         + (f" — {', '.join(hs[:3])}{'…' if len(hs) > 3 else ''}" if hs else ""))
        more = f"  - _… and {len(dets) - 8} more rule(s)_" if len(dets) > 8 else ""
        # By RULE across hosts (one line per rule) — a different count from the
        # "N distinct detections" above, which counts a rule once per host.
        if not z.get("story"):          # a story phase's own timeline lists the same steps
            out.append(f"- **Rules matched ({len(dets)}):**")
            out += lines + ([more] if more else [])
    stages = Counter(_phase(f) for f in pf if _phase(f) not in ("Unclassified",))
    if stages:
        out.append("- **Stages (ATT&CK):** " + " · ".join(f"{t} ({n})" for t, n in stages.most_common(5)))
    ids = {i for f in pf for i in f.ids()}
    ppl = [(n, c) for n, fids, c in (people or []) if fids & ids]
    if ppl:
        ppl.sort(key=lambda p: (not p[1], p[0]))
        out.append("- **Identities:** " + ", ".join(f"**{n}** (marked compromised)" if c else n for n, c in ppl[:8])
                   + (f" +{len(ppl) - 8}" if len(ppl) > 8 else ""))
    tri = Counter(row_verdict(f, verdicts) for f in pf)
    labels = {"true_positive": "True Positive", "false_positive": "False Positive", "known": "Known", None: "not reviewed"}
    out.append("- **Your triage here:** " + " · ".join(f"{tri[k]} {labels[k]}" for k in
                                                       ("true_positive", "false_positive", "known", None) if tri[k]))
    crit = [f for f in pf if f.severity == "critical"] or [f for f in pf if f.severity == "high"]
    if crit:
        hc = Counter(a for f in crit for a in (f.asset_ids or []))
        h, n = hc.most_common(1)[0]
        lead = max((f for f in crit if h in (f.asset_ids or [])), key=lambda f: sev.rank(f.severity))
        out.append(f"- **Start here:** {_host_label(graph, h)} — {n} {crit[0].severity} "
                   f"finding(s), led by \"{_detection_name(lead)}\"")
    return "\n".join(out) + "\n"


def phase_findings(graph, z, *, min_severity="informational"):
    """The phase's OWN findings — the ones its card was built from. Reading the
    whole window instead pulled in other hosts' findings from the same days, so
    one section said 15, 17 and 23."""
    ids = set(z.get("finding_ids") or [])
    if not ids:
        return scope(graph, window=z["window"], min_severity=min_severity)[1]
    return sorted((f for f in graph.findings if f.id in ids), key=lambda f: f.ts or "")


def phase_section_md(graph, z, body, *, name, min_severity="informational", eff_detail="summary") -> str:
    """One phase in the report: heading, the facts, the body (the model's narrative,
    or phase_brief_md without one) and THIS phase's own timeline."""
    from .attack_path import attack_steps_md, beliefs
    hs = _where(z, 12)
    pf = phase_findings(graph, z, min_severity=min_severity)
    rows = z.get("row_count") or len(pf)
    steps = attack_steps_md(graph, z)
    return "\n".join([
        f"### Phase {z['n']} — {name}\n",
        f"- **Window:** `{shown_window(z)['start']}` → `{shown_window(z)['end']}`\n"   # when it ran (#45)
        f"- **Hosts:** {hs or '—'}\n"
        f"- **Detections:** {z['finding_count']} distinct in {rows} timeline rows "
        f"({z.get('critical_count', 0)} critical)\n"
        + (f"- **Linked by:** {', '.join(z['links'])}\n" if z.get("links") else "")
        # A story phase says what ties it and what is new (domain, IP, new host or account,
        # hours) -- the offline chain line dropped them (#55).
        + (f"- **Linked by:** {'; '.join((z.get('story_brief') or {}).get('linked_by') or [])}\n"
           if not z.get("links") and (z.get("story_brief") or {}).get("linked_by") else "")
        + (f"- **Stands out:** {'; '.join(str(x) for x in ((z.get('story_brief') or {}).get('stands_out') or [])[:4])}\n"
           if (z.get("story_brief") or {}).get("stands_out") else "")
        + (f"- **Pattern:** {z['pattern']}\n" if z.get("pattern") else ""),   # blank line: the body is not a bullet
        (body or "").rstrip() + "\n",
        steps,
        timeline_md(graph, pf, window=z["window"], eff_detail=eff_detail, first=beliefs(z),
                    max_groups=TIMELINE_MAX_GROUPS // 2 if steps else TIMELINE_MAX_GROUPS, heading="**Timeline — this phase**",
                    note=f"{len(pf)} finding(s) in this phase, in order")])


def phases_md(graph, zt, *, min_severity="informational", eff_detail="summary",
              dispositions=None, validations=None, names=None, bodies=None) -> str:
    """Every analysed phase, written into the report: the glance table, then one
    section each. Without a model (the air-gapped default) each phase gets a
    deterministic name and brief; with one, `names` / `bodies` carry the model's."""
    rows = analysable(zt)
    if not rows:
        return ""
    names, bodies = dict(names or {}), dict(bodies or {})
    verdicts = analyst_verdict_map(dispositions, validations, graph)
    people = []
    try:
        from .identities import resolve_identities, person_findings, reach_index
        rix = reach_index(graph)                            # once, not per person
        owned = {a for r in (getattr(graph, "identity_verdicts", None) or [])
                 if r.get("verdict") == "compromised" for a in (r.get("accounts") or [])}
        for it in resolve_identities(graph):
            acc = [a["id"] for a in it["accounts"]]
            fids = {i for f in person_findings(graph, acc, rix) for i in f.ids()}
            if fids:
                people.append((it["name"], fids, bool(owned & set(acc))))
    except Exception:  # noqa: BLE001 — people are a detail, never a failure
        people = []
    parts, glance_names = [], {}
    for z in rows:
        pf = phase_findings(graph, z, min_severity=min_severity)
        nm = names.get(z["n"]) or phase_name(pf)
        glance_names[z["n"]] = nm
        body = bodies.get(z["n"]) or phase_brief_md(graph, z, pf, verdicts=verdicts, people=people)
        parts.append(phase_section_md(graph, z, body, name=nm, min_severity=min_severity, eff_detail=eff_detail))
    return phases_at_a_glance_md(zt, glance_names) + "\n" + "\n".join(parts)


def outside_phases(graph, zt, *, window=None, min_severity="informational"):
    """The in-scope findings that NO analysed phase covers.

    Measured on a live case: 61 findings across 15 windows fell into the coverage
    rollup, appearing as table rows and timeline bullets with no prose anywhere --
    40% of the case, including renamed-tool drops (AdFind, procdump, procdump64).
    The macro prompt used to carry an "Other severe findings" section for exactly
    this, noting that scenarios alone covered 95% of critical findings but only 57%
    of high ones. This is the set that section needs.
    """
    _, findings = scope(graph, window=window, min_severity=min_severity)
    phases = analysable(zt)
    if any(z.get("episode") for z in phases):
        # EPISODES OVERLAP IN TIME (one per host or entity group), so "inside some
        # phase's window" is not "covered": a finding on another host in those days,
        # the background, a small episode -- criticals included -- fell out of both
        # the phases and this timeline (review, 2026-12-02). Covered = in a phase.
        covered = {i for z in phases for i in (z.get("finding_ids") or [])}
        return [f for f in findings if f.id not in covered]
    wins = [(z["window"]["start"], z["window"]["end"]) for z in phases]
    out = []
    for f in findings:
        ts = f.ts or ""
        if not any(lo <= ts <= hi for lo, hi in wins):
            out.append(f)
    return out


def outside_phases_digest(graph, findings, limit=40):
    """Compact {title, severity, hosts, ts} rows for the synthesis payload -- enough
    to group and name them, without re-sending evidence the phases already carry."""
    norm = _title_normaliser(graph)
    seen, rows = {}, []
    for f in sorted(findings, key=lambda x: -sev.rank(x.severity)):
        if not sev.at_least(f.severity, "high"):
            continue
        t = norm(f.title)
        hosts = {_host_label(graph, a) for a in (f.asset_ids or [])}
        if t in seen:                                      # its machine and its time count too
            seen[t]["count"] += 1
            seen[t]["hosts"] = sorted(hosts.union(seen[t]["hosts"]))
            seen[t]["first"] = min(filter(None, (seen[t]["first"], f.ts)), default=None)
            continue
        if len(rows) >= limit:
            continue
        seen[t] = {"title": t, "severity": f.severity, "count": 1, "hosts": sorted(hosts), "first": f.ts}
        # The evidence, not only the title: APT3's DC takeover and APT29 Day 2 sat here
        # as one-liners, and the model wrote "domain-controller compromise is not
        # established" over them (2026-12-17 review).
        ev = _finding_evidence(graph, f, cap_events=1, cap_chars=SUMMARY_EVIDENCE_CHARS,
                               strongest_first=True)
        if ev:
            seen[t]["evidence"] = ev[0]
        rows.append(seen[t])
    return rows


def hosts_outside_phases(graph, findings, zt, limit=25) -> list:
    """The machines with severe findings that no phase names, the earliest first. The first machine of an
    intrusion had seven high findings and no critical one: no phase took it, and the report never named it."""
    told = {h for z in analysable(zt) for h in (z.get("host_labels") or [])}
    is_log = lambda a: (getattr(graph.entities.get(a), "attrs", None) or {}).get("kind") == "log_source"  # noqa: E731
    out: dict = {}
    for f in findings:
        for h in {_host_label(graph, a) for a in (f.asset_ids or []) if not is_log(a)} - told if sev.at_least(f.severity, "high") else ():
            out.setdefault(h, []).append(f)
    norm = _title_normaliser(graph)
    rows = [{"host": h, "high_or_critical": len(l), "first": min((f.ts for f in l if f.ts), default=None),
             "findings": list(dict.fromkeys(norm(f.title) for f in sorted(l, key=lambda f: (-sev.rank(f.severity), f.ts or ""))))[:5]}
            for h, l in out.items()]
    return sorted(rows, key=lambda r: (r["first"] or "9", r["host"]))[:limit]


def ongoing_payload(graph, *, window=None, min_severity="informational", limit=25) -> list:
    """The background for the model, with WHY each rule looks routine -- the overview call
    saw nightly vssadmin only as "high, outside the phases" and called it impact (2026-12-02
    simulations). [] under the time engine."""
    if not episodes_on():
        return []
    _, findings = scope(graph, window=window, min_severity=min_severity)
    bg = background(graph, findings)
    rows = sorted(bg.items(), key=lambda kv: (-sev.rank(kv[1]["severity"]), -len(kv[1]["hosts"])))
    return [{"rule": _cut(r, 120), "severity": i["severity"], "hosts": len(i["hosts"]), "rows": i["rows"],
             "first": i["first"].strftime("%Y-%m-%d") if i["first"] else None,
             "last": i["last"].strftime("%Y-%m-%d") if i["last"] else None, "why_routine": i["why"]}
            for r, i in rows[:limit]]


def timeframes_for_payload(zt):
    """The fixed, numbered anchors the macro model narrates from. Compact on purpose:
    the findings themselves are already in the payload; this is the index that says
    which of them belong to which window."""
    return [{"n": z["n"], "window": shown_window(z), "hosts": z.get("host_labels") or [],
             "critical_count": z.get("critical_count", 0),
             "finding_count": z["finding_count"], "cross_host": z.get("cross_host", 0),
             "severity": z["severity"], "mitre": z.get("mitre") or [],
             "findings": z.get("top_titles") or [],
             **({"story": {k: z["story_brief"][k] for k in ("note", "strength", "linked_by", "stands_out",
                                                             "confirmed_by_analyst") if k in z["story_brief"]}}
                if z.get("story_brief") else {})} for z in analysable(zt)]


# Sent with a story phase: without it the model read the phase's findings as unrelated
# ("the account is unidentified", "insufficient evidence to call this one campaign")
# while the engine had linked them by a new account, domain and address (2026-12-03).
STORY_NOTE = ("These steps are ONE chain the evidence links: each step says why it is "
              "linked (linked_because), and stands_out says which accounts and indicators "
              "are new to the case. Treat those links and accounts as established facts; "
              "name the account and indicator that tie the steps together. Judge only how "
              "likely the chain is attacker activity (strength).")


BRIEF_STEPS, BRIEF_MORE = 40, 200     # steps of a chain in full, and in one line each


def _story_brief(st) -> dict:
    """What the model needs to tell a story phase as one chain (compact)."""
    steps = st.get("steps") or []
    # The strongest in full, the others in one line. The first 40 by time hid the end of a long
    # chain: the report stopped where the attack reached the cloud (2026-12-28).
    full = {id(s) for s in sorted(steps, key=lambda s: -(s.get("belief") or 0))[:BRIEF_STEPS]}
    more = [f"{str(s.get('start'))[:16]} {s.get('title')}" + (f" ({', '.join(s['accounts'][:3])})" if s.get("accounts") else "")
            for s in steps if id(s) not in full][:BRIEF_MORE]
    confirmed = [f"{s.get('title')} at {s.get('start')}" for s in steps if s.get("confirmed_by_you")]
    return {"note": STORY_NOTE, "strength": st.get("strength"),
            "linked_by": st.get("evidence") or [], "stands_out": st.get("stands_out") or [],
            **({"confirmed_by_analyst": confirmed} if confirmed else {}),
            # The linking entities and "new" flags per step: the model wrote "no transfer
            # destination" for a step that carried the IP, and never said a host or account
            # was new to the case (KESTREL review, #55).
            "steps": [{"when": s.get("start"), "hosts": s.get("hosts"), "what": s.get("title"),
                       "accounts": s.get("accounts") or [], "how_likely": s.get("belief_word"),
                       "linked_because": s.get("linked_because") or "",
                       **({"rare": s["rare"]} if s.get("rare") else {}),
                       **({"new_to_case": s["new"]} if s.get("new") else {}),
                       **({"outside_usual_hours_for": s["odd_hours_for"]} if s.get("odd_hours_for") else {})}
                      for s in steps if id(s) in full],
            **({"smaller_steps": more} if more else {})}


def suspicious_timeframes_md(graph, *, window=None, min_severity="informational",
                             n=MACRO_TIMEFRAMES, zt=None):
    """Deterministic 'Suspicious Timeframes & Clusters' heat-map for a macro report,
    rendered from zoom_targets — so it is ALWAYS accurate and matches the clickable
    zoom cards exactly (the LLM no longer writes this section; feeding it the clusters
    made it confabulate — see scratch_eval S4). Returns '' for a focused case."""
    if zt is None:
        zt = zoom_targets(graph, window=window, min_severity=min_severity, n=n)
    if not zt:
        return ""
    rows = ["## Suspicious Timeframes & Clusters", "",
            "_The ranked activity hotspots (deterministic). Set one as the case's time "
            "window in Configuration to narrow the case to it._", "",
            "| # | Window (UTC) | Hosts | Findings | Severity | ATT&CK |",
            "|---|---|---|---|---|---|"]
    for i, z in enumerate(zt, 1):
        i = z.get("n", i)
        w = shown_window(z)
        labels = z.get("host_labels") or []
        hosts = ", ".join(labels[:6]) + ("…" if len(labels) > 6 else "")
        mitre = ", ".join((z.get("mitre") or [])[:4]) or "—"
        ch = f" ({z['cross_host']} cross-host)" if z.get("cross_host") else ""
        rows.append(f"| {i} | {w['start']} → {w['end']} | {hosts} | "
                    f"{z['finding_count']}{ch} | {z['severity']} | {mitre} |")
    return "\n".join(rows) + "\n"


import re
import re as _tf_re
# "Phase" is what the segmented report writes; "Timeframe" is kept so a report
# generated before the rename still yields its names instead of blank cards.
_TF_HEADING = _tf_re.compile(
    r"^###\s*(?:Phase|Timeframe)\s+(\d+)\s*[—–\-:]\s*(.+?)\s*$", _tf_re.M)


MAX_EXTRA_CRITICAL_WINDOWS = 4
# The further-windows card lists at most this many of the windows it sums.
MAX_ROLLUP_WINDOWS_LISTED = 200

_PHASE_WINDOW = __import__("re").compile(
    r"(?m)^### (?:Phase|Timeframe) (\d+)\s*[—–-]\s*([^\n]+)\n(?:[^\n]*\n){0,3}?"
    r"- \*\*Window:\*\* `([^`]+)` → `([^`]+)`")


def name_cards_from_report(cards, md) -> None:
    """Give each scope card the report's name for ITS window — matched by time, not
    by number. Matching by number put every name on the wrong card once a re-fuse
    reordered the windows (all six on jev_test: card 1, 2025-04-21, read "Phase 1 —
    …", a name the report gave to 2026-04-07). A card is named only when its window
    overlaps a report phase's window by at least half of the shorter of the two;
    otherwise it keeps its date title."""
    phases = []
    for n, name, a, b in _PHASE_WINDOW.findall(md or ""):
        t0, t1 = keys.to_utc_dt(a), keys.to_utc_dt(b)
        if t0 and t1:
            phases.append((name.strip().strip("*").strip(), t0, t1))
    for z in cards:
        z["name"] = None
        w = z.get("window") or {}
        c0, c1 = keys.to_utc_dt(w.get("start")), keys.to_utc_dt(w.get("end"))
        if z.get("rollup") or not (c0 and c1) or not phases:
            continue
        best, best_frac = None, 0.0
        for name, p0, p1 in phases:
            ov = (min(c1, p1) - max(c0, p0)).total_seconds()
            shorter = max(min((c1 - c0).total_seconds(), (p1 - p0).total_seconds()), 1.0)
            frac = ov / shorter
            if frac > best_frac:
                best, best_frac = name, frac
        if best_frac >= 0.5:
            z["name"] = best


def timeframe_names_from_report(md) -> dict:
    """{n: name} for every `### Timeframe N — name` heading the model wrote. The
    zoom cards use it so a card says what its window IS, not just when it was."""
    return {int(n): name.strip().strip("*").strip()
            for n, name in _TF_HEADING.findall(md or "")}


def merge_timeframes_section(narrative, table_md, valid_ns):
    """Put the deterministic timeframe table under the model's `## Timeframes`
    heading, and drop any `### Timeframe N` block whose N is not a real window.

    The windows are OURS (zoom_targets); only the words are the model's. Feeding a
    model the clusters and letting it write the table made it confabulate dates
    (scratch_eval S4), which is why the table stayed deterministic. Numbered
    anchors let it narrate each window without owning the facts -- and a number
    that matches nothing is exactly the confabulation this guards against.

    Returns (markdown, dropped_numbers, table_was_inserted)."""
    lines = (narrative or "").split("\n")
    kept, dropped, skipping = [], [], False
    for ln in lines:
        m = _TF_HEADING.match(ln)
        if m:
            n = int(m.group(1))
            if n not in valid_ns:
                skipping = True; dropped.append(n); continue
            skipping = False
        elif ln.startswith("## ") or ln.startswith("### "):
            skipping = False
        if not skipping:
            kept.append(ln)
    md = "\n".join(kept)
    inserted = False
    if table_md:
        h = _tf_re.search(r"^##\s*Timeframes\s*$", md, _tf_re.M)
        if h:
            body = table_md.split("\n", 1)[1] if table_md.startswith("## ") else table_md
            md = md[:h.end()] + "\n\n" + body.strip("\n") + "\n" + md[h.end():]
            inserted = True
    return md, dropped, inserted


# The operator's override of the altitude decision, as stored on the case.
# "auto" reads the shape of the data (below); the other two are a deliberate choice
# and must be obeyed even where the heuristic disagrees -- an analyst who asks for a
# phase map of a quiet week, or for one explicit narrative of a broad case, has a
# reason the graph cannot see.
ALTITUDE_MODES = ("auto", "macro", "focused")


def _forced_altitude(mode):
    """(altitude, reason) when the operator pinned one, else None."""
    m = (mode or "auto").lower()
    if m == "macro":
        return "macro", "Macro selected for this case (segmentation forced)"
    if m == "focused":
        return "focused", "Scope selected for this case (one explicit narrative)"
    return None


def _resolve_altitude(graph, *, window=None, min_severity="informational", mode="auto"):
    """(altitude, reason): 'macro' when the case splits into phases worth triaging
    between, else 'focused'. `mode` is the operator's override and wins outright.

    Threat Hunting (case_mode.py) reads a big case as one review: phases named after
    attack stages ("Exfiltration & Impact across 69 hosts") told a story of a campaign
    over four years of unrelated activity (test1, 2026-12-01). Its "Areas to review"
    and "Activity to look at closely" sections do the sorting instead. Forcing Macro
    still gives phases."""
    forced = _forced_altitude(mode)
    if forced:
        return forced
    sp = _STORIES.get()
    if sp is not None and stories_engine() and not _CALM.get():
        n = len(sp.get("stories") or [])
        return (("macro", f"{n} attacker stor{'y' if n == 1 else 'ies'}, one phase each") if n
                else ("focused", "no chain of linked steps: one narrative of the case"))
    alt, why = _natural_altitude(graph, window=window, min_severity=min_severity, mode=mode)
    if alt == "macro" and _CALM.get():
        return "focused", why + " — Threat Hunting reads it as one review, not phases"
    return alt, why


def hunt_flattened(graph, *, window=None, min_severity="informational", mode="auto") -> bool:
    """A Threat Hunting case that would have been phased: one review, but with the
    summary timeline a phased report uses (12k findings with per-event evidence would
    be a book)."""
    return (_CALM.get() and not _forced_altitude(mode)
            and _natural_altitude(graph, window=window, min_severity=min_severity, mode=mode)[0] == "macro")


def _natural_altitude(graph, *, window=None, min_severity="informational", mode="auto"):
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    # Count hosts that are actually IN SCOPE — i.e. that carry a finding inside the
    # window/severity filter — not every asset in the graph. scope() deliberately
    # returns ALL assets (they anchor the graph and must never be filtered out of the
    # report), but using that count here made the altitude ignore narrowing entirely:
    # measured on a 30-host case, narrowing to a 3-day window cut findings 1081 -> 25
    # and the span 199d -> 3d, yet it stayed MACRO because the host count never moved.
    # On any fleet above the host threshold, time-narrowing could therefore NEVER reach
    # a focused report — which is exactly what the zoom loop promises the analyst.
    in_scope = {a for f in findings for a in (f.asset_ids or [])}
    hosts = len(in_scope) if findings else len(assets)
    # Detections, not timeline rows (2026-12-02); "time" counts rows as it always did.
    nf = len(_distinct(findings)) if episodes_on() else len(findings)
    span = _evidence_span_days(findings)
    # The SHAPE of the activity in time, not just its length. A macro report is a
    # map of distinct phases; it is the right altitude when there ARE distinct
    # phases. Span alone got this wrong in both directions: a two-year case whose
    # findings form one continuous cluster was forced to macro (nothing to map, and
    # the operator had to override to explicit by hand), while two real phases 60
    # days apart stayed focused because 60 < 90. Clustering answers the actual
    # question -- and it is the same clustering the zoom cards use, so narrowing to
    # any one window yields one cluster and drops to focused: the loop closes.
    zt = zoom_targets(graph, window=window, min_severity=min_severity)
    windows = len(zt)
    substantial = sum(1 for z in zt if _substantial(z))
    if mode == "auto-scope" and episodes_on():
        # Inside a selected scope, episodes that OVERLAP in time are one phase (a burst
        # on 3 hosts splits per host past the series cap): zooming into one episode
        # must land on one focused report. Only time-separated episodes make a map.
        spans = sorted((z["window"]["start"], z["window"]["end"]) for z in zt
                       if not z.get("rollup") and _substantial(z))
        runs, end = 0, None
        for a, b in spans:
            if end is None or a > end:
                runs += 1
                end = b
            else:
                end = max(end, b)
        substantial = min(substantial, runs)
    reason = (f"{hosts} hosts, {nf} findings, {windows} activity window(s) "
              f"({substantial} substantial), {span}d span")
    if mode != "auto-scope" and (hosts > EXPLICIT_MAX_HOSTS or nf > EXPLICIT_MAX_FINDINGS):
        # Too big to narrate explicitly -- for the WHOLE case. Inside a selected scope
        # (report_altitude_mode "auto-scope") volume alone never splits it: one phase
        # zoomed into is one explicit report; the model's budget step-down bounds a
        # scope that is genuinely large. Distinct phases still segment it (below).
        return "macro", reason
    # ONE MACHINE IS ONE STORY. Segmentation exists because a case is too much to
    # read as a single narrative and the analyst must triage BETWEEN episodes --
    # which needs more than one host. A single host split into phases is the
    # focused report's step-by-step reconstruction, done worse: measured on a live
    # 1-host / 31-finding case, it produced three phases of 21/5/3 findings where
    # one explicit narrative was plainly the better document. Volume alone still
    # forces macro through the rule above.
    # A SMALL CASE IS ONE STORY. 17 findings on 3 hosts came back as five "phases"
    # of 1-8 findings (Default, 2026-12-02); below MACRO_MIN_DETECTIONS distinct
    # detections one explicit narrative reads better than any map. Forcing Macro
    # still segments it.
    if nf < MACRO_MIN_DETECTIONS and episodes_on():
        return "focused", reason + f" — under {MACRO_MIN_DETECTIONS} detections, one narrative"
    if substantial >= 2 and hosts > 1:
        return "macro", reason                      # distinct phases: map them
    # NO SPAN-ONLY CLAUSE. There used to be one -- "windows >= 2 and span > 90:
    # sparse but long, still a map" -- and it segmented cases that had nothing to
    # map. A 1-host, 31-finding case whose evidence happened to stretch 400 days
    # tripped it with seven windows of which ONE was substantial, and was split
    # into six one-finding sections instead of getting a single focused narrative.
    #
    # Span is the wrong signal on its own and has now been wrong twice: it is
    # driven by the oldest artifact timestamp in the data -- a two-year-old
    # registry or file time -- not by how long the incident lasted. Whether there
    # are DISTINCT PHASES worth mapping is the actual question, and `substantial`
    # above answers it.
    return "focused", reason


def _hash_name_map(graph):
    """{full_hash: filename} from the ioc entities' source_name (captured at fuse time).
    Cached on the graph so per-finding evidence lookups are O(1). Lets the narrative
    pair a hash with the file it came from -- generic, works for any/unknown binary."""
    m = getattr(graph, "_hash_name_cache", None)
    if m is None:
        m = {}
        for e in graph.entities.values():
            if e.type == "ioc" and (e.attrs or {}).get("ioc_kind") == "hash":
                sn = (e.attrs or {}).get("source_name")
                fh = (e.attrs or {}).get("full_hash") or e.label
                if sn and fh:
                    m[str(fh).lower()] = str(sn).replace("\\", "/").rsplit("/", 1)[-1]
        try:
            graph._hash_name_cache = m
        except Exception:
            pass
    return m


# The collector's Details field: " ¦ "-delimited "Key: value" (rust/fusion_rs/src/details.rs).
# Keys the analyst reads as words, not as field names.
_DETAIL_LABELS = {"user": "User", "proc": "Process", "cmdline": "Command", "pid": "PID",
                  "parentpid": "Parent PID", "parentcmdline": "Parent command",
                  "tgtip": "Target IP", "tgtport": "Target port", "srcip": "Source IP",
                  "proto": "Protocol", "hashes": "Hashes", "log": "Log", "time": "Time",
                  "service": "Service", "image": "Image", "path": "Path",
                  "svc": "Service", "acct": "Account", "starttype": "Start type",
                  "threat": "Threat", "eid": "Event ID", "logonid": "Logon ID",
                  "subject": "Subject", "domain": "Domain", "sha256": "SHA256",
                  "md5": "MD5", "imphash": "Imphash", "initiated": "Initiated",
                  "channel": "Channel", "record": "Record", "recordid": "Record ID",
                  # Measured on a real case: every key Hayabusa actually emitted that
                  # the fallback turned into a word nobody reads — "Lid", "Pguid",
                  # "Tgtsid", "Tgtmachineid", "Srcport".
                  "srcport": "Source port", "protocol": "Protocol", "lid": "Logon ID",
                  "pguid": "Process GUID", "tgtsid": "Target SID",
                  "tgtmachineid": "Target machine ID", "tgtuser": "Target user",
                  "srcuser": "Source user", "srchost": "Source host",
                  "srccomp": "Source host", "tgtcomp": "Target host",
                  "tgthost": "Target host", "logontype": "Logon type",
                  "sid": "SID", "guid": "GUID", "ruleauthor": "Rule author",
                  "severity": "Rule severity", "type": "Type"}

# One reading order for every evidence line, whatever the rule happened to emit:
# WHO, then WHAT RAN, then WHERE, then the hashes, then the rest. The fields
# arrived in the collector's own order, so two lines from the same detection could
# list the same facts in a different sequence and had to be read word by word.
# Anything not named here keeps its place at the end, in the order it arrived.
# "Recorded as" first: at the end of a long command it was cut off on the krbtgt rows (#80).
_FIELD_ORDER = ("Recorded as", "User", "Target user", "Source user", "Account", "Domain", "SID",
                "Target SID", "Logon ID", "Logon type", "Process", "Command",
                "Parent", "Parent command", "Parent PID", "PID", "Process GUID", "Image",
                # The service's short name before its (long) path: the path cut it off (round 4).
                "Service", "Path", "Start type", "Source host", "Source IP",
                "Source port", "Target host", "Target IP", "Target port", "Protocol",
                "Target machine ID", "SHA256", "MD5", "Imphash", "Hashes", "Threat",
                "Rule severity", "Type", "Log", "Channel", "Event ID", "Record ID",
                "Record", "Subject", "Time")
_FIELD_RANK = {lbl: i for i, lbl in enumerate(_FIELD_ORDER)}

# Carried even when the event already names a process: without them the line says
# who and what ran, but not what was FOUND — which is the whole point of a
# detection. Everything else is left out when a process is known, so the line
# stays readable.
# Parent command and the source/target host/IP are WHERE IT CAME FROM and WHERE IT WENT:
# without them every report said "the parent process is not identified" and "initial
# access undetermined" (APT29: explorer.exe -> the .scr / an ADS-reading PowerShell sat
# in ParentCmdline), and "no outbound destination" with the WebDAV host on the line.
_ALWAYS_FIELDS = ("Threat", "Path", "Service", "Start type", "Account", "Target IP",
                  "Target port", "SHA256", "MD5", "Hashes", "Rule severity",
                  "Parent command", "Source host", "Source IP", "Target host",
                  "Target user")


# Defender names what it found with its own resource syntax, and the raw string
# reached the report: "file:_C:\Temp\x.exe", or a whole behaviour record —
# "behavior:_process: C:\Users\srv\Desktop\mimikatz.exe, pid:9924:6894…;
# process:_pid:9924,ProcessStart:1340292790". The path is the one thing the
# analyst needs off that line.
_DEF_RES_PREFIX = _tf_re.compile(r"^[a-z]+:_\s*")


def _clean_resource(v) -> str:
    """Defender's resource string reduced to the path it is about. Anything that
    is not in that shape is returned unchanged."""
    v = str(v or "").strip()
    if ":_" not in v[:24]:
        return v
    v = v.split(";")[0].strip()              # drop the trailing process:_pid record
    v = _DEF_RES_PREFIX.sub("", v)
    if v.lower().startswith("process:"):     # behavior:_process: <path>, pid:N
        v = v.split(":", 1)[1].strip()
    return v.split(", pid:")[0].strip() or str(v)


def _detail_fields(text) -> list:
    """The collector's Details string as (Label, value) pairs, or [] when it is
    prose rather than fields."""
    if " ¦ " not in str(text):
        return []
    out = []
    try:
        from .mappers import parse_details
        for k, v in parse_details(text).items():
            v = str(v).strip()
            if k in ("path", "image", "file"):
                v = _clean_resource(v)
            if v and v.lower() not in ("-", "n/a", "none", "unknown"):
                out.append((_DETAIL_LABELS.get(k, k.replace("_", " ").capitalize()), v))
    except Exception:                                  # noqa: BLE001 — never break a report
        return []
    return out


_RLO_SHOWN = "[right-to-left override]"


def _readable(x: str) -> str:
    """An evidence value as a person should read it. Sysmon XML stores `&` as `&amp;`,
    and the exports escaped it again (`&amp;amp;` on the page). A U+202E right-to-left
    override hides an executable's real extension ("cod.3aka3.scr" shows as
    "rcs.3aka3.doc"); it arrived invisible, or decoded as cp1252 ("â€®"), and no report
    could say a program was dressed up as a document."""
    if "&" in x and _ENTITY.search(x):
        import html as _html
        x = _html.unescape(x)
    if "\u202e" in x or "â€®" in x:
        x = x.replace("â€®", _RLO_SHOWN).replace("\u202e", _RLO_SHOWN)
    return x


_ENTITY = re.compile(r"&(?:amp|lt|gt|quot|apos|#\d+|#x[0-9a-fA-F]+);")


_LAST_NUM = re.compile(r"^(.*?)(\d+)(\D*)$")
_LOGGED_AS = re.compile(r" \(logged as [^)]*\)$")
_LOGGED_AS_NAME = re.compile(r"\(logged as ([^)]*)\)$")


def compact_hosts(labels) -> list:
    """Host names that differ only in their last number, as one range: "ALClient022K01–K12
    (12)". A 108-host case of 12 identical copies listed every copy by name, 59% of the
    report (2026-12-17). Fewer than three in a run stay as names."""
    groups, out = {}, []
    for lb in labels:
        m = _LAST_NUM.match(lb or "")
        if m:
            groups.setdefault((m.group(1), m.group(3), len(m.group(2))), []).append((int(m.group(2)), lb))
        else:
            out.append(lb)
    for (pre, suf, width), items in groups.items():
        items.sort()
        # Consecutive numbers only: "WS-023–035 (4)" read as thirteen hosts (round 3).
        runs, cur = [], [items[0]]
        for it in items[1:]:
            if it[0] == cur[-1][0] + 1:
                cur.append(it)
            else:
                runs.append(cur)
                cur = [it]
        runs.append(cur)
        for r in runs:
            if len(r) < 3:
                out += [lb for _, lb in r]
            else:
                out.append(f"{pre}{r[0][0]:0{width}d}–{r[-1][0]:0{width}d}{suf} ({len(r)})")
    return out


_RECORD_KIND = {1: "process start (ran)", 4688: "process start (ran)",
                4103: "PowerShell pipeline run (ran)", 4104: "PowerShell script text",
                7045: "service installed", 4697: "service installed"}
SUMMARY_EVIDENCE_CHARS = 260       # the one evidence line a summary-detail group carries


# What the line must keep when it is cut: a "module::command" call, or a word of the rule's own
# title. The DCSync line was cut before "lsadump::dcsync" (#80).
_CALL = re.compile(r"\b\w+::\w+")
_TITLE_STOP = {"detected", "suspicious", "process", "execution", "possible", "potential", "windows",
               "command", "via", "with", "from", "using", "sigma", "hayabusa", "activity"}


def _excerpt(s, cap, f):
    """s cut to cap characters, keeping its start and the part that shows what the rule matched."""
    low = s.lower()
    at = -1
    m = _CALL.search(s)
    if m:
        at = m.start()
    else:
        words = [w for w in re.findall(r"[a-z][a-z0-9]{4,}", (getattr(f, "title", "") or "").lower())
                 if w not in _TITLE_STOP]
        hits = [low.find(w) for w in words if low.find(w) >= 0]
        at = min(hits) if hits else -1
    head = cap // 2
    if at < 0 or at + 40 < cap - 1:
        return s[:cap - 1] + "…"
    tail = cap - head - 3
    start = max(head, at - tail // 3)
    return s[:head].rstrip() + " … " + s[start:start + tail].strip() + "…"


def _finding_evidence(graph, f, *, cap_events=EXPLICIT_EVENTS_PER_FINDING,
                      cap_chars=EXPLICIT_EVIDENCE_CHARS, strongest_first=False) -> list:
    """Per-event explicit evidence for a finding — the real cmdline / path / user /
    target IP / full hash captured on its linked event entities (EXPLICIT mode only;
    the lossy ontology drops these from the summary view). Capped for budget safety."""
    def _v(x):                              # usable value, or "" for noise/placeholders
        x = ("" if x is None else str(x)).strip()
        return "" if x.lower() in ("", "unknown", "-", "n/a", "none") else _readable(x)

    lines, variants = [], []
    eids = list(f.entity_ids or [])
    if strongest_first:
        # One line for a burst: its strongest member, not the first listed -- that was often
        # a search indexer or WMI host under a credential-theft burst (#58).
        # A record of something that RAN before script text: the golden-ticket rows showed a
        # "New-Object System.String" block and the model called the commands strings (#80).
        def _ran(i):
            try:
                return int(((graph.entities.get(i) or _SimpleNS(attrs={})).attrs or {}).get("eid_num") or 0) \
                    in (1, 4688, 4103)
            except (TypeError, ValueError):
                return False
        eids.sort(key=lambda i: (not _ran(i), -float(getattr(graph.entities.get(i), "anomaly", 0) or 0)))
    for eid in eids:
        e = graph.entities.get(eid)
        if not e or e.type != "event":
            continue
        a = e.attrs or {}
        # ONE shape for every field: "Label: value", separated by " · ". It used to
        # mix its own `user=X` and `sha256=Y` with the collector's raw Details
        # string, which is ` ¦ `-delimited "Key: value" — one line carried three
        # punctuation styles and repeated the user (QA TASK-12671).
        parts, seen = [], set()      # (label, value) — ordered at the end

        def add(label, value):
            v = _v(value)
            if not v or (label.lower(), v.lower()) in seen:
                return
            seen.add((label.lower(), v.lower()))
            parts.append((label, v))

        add("User", a.get("ev_user"))
        has_proc = False
        if _v(a.get("ev_cmdline")):
            add("Command", a.get("ev_cmdline"))
            has_proc = True
        elif _v(a.get("ev_proc")):
            add("Process", a.get("ev_proc"))
            has_proc = True
        # The parent image the source logged: auditpol "launched from a Meterpreter
        # payload.exe" was in every raw row and in no report (2026-12-17).
        if has_proc:
            add("Parent", a.get("ev_parent"))
        # Ran, or only text? A process start and a PowerShell pipeline run are executions; a
        # script block is text that may only define a tool. The model called logged golden-
        # ticket and krbtgt commands "strings" and doubted they ran (#69).
        try:
            _eid = int(a.get("eid_num") or 0)
        except (TypeError, ValueError):
            _eid = 0
        add("Recorded as", _RECORD_KIND.get(_eid))
        add("Target IP", a.get("ev_tgtip"))
        add("SHA256", a.get("ev_sha256"))
        # THE DESCRIPTION, when nothing else says what happened.
        #
        # This used to be `if not parts` — a pure fallback — which meant an
        # event that captured a user but no process rendered as the bare word
        # `user=Administrator` and threw its description away. Having MORE
        # information made the output strictly worse: the same class of event
        # (a cleared event log) read "The Application log file was cleared."
        # when no user was attached, and told the reader nothing when one was.
        #
        # Measured on a real case of 694 events: 27 lines looked like that.
        # Gated on has_proc rather than on `not parts` so the 341 lines that DO
        # name a command line or a process are untouched — whether those should
        # also carry their description is a density judgement, not this bug.
        detail_txt = _v(a.get("details"))
        if detail_txt:
            # The collector's own "Key: value ¦ Key: value" is read into the same
            # shape, so nothing already shown is repeated and the separator is ours.
            fields = _detail_fields(detail_txt)
            if fields:
                # WHAT WAS DETECTED IS NOT OPTIONAL. These fields used to be read
                # only when the event named no process — so a Defender alert that
                # DID name one rendered as "User: NT AUTHORITY\SYSTEM · Process:
                # WmiPrvSE.exe" and dropped "Threat: Trojan:Win32/Bearfoos.B!ml"
                # and the file it found. An operator reading that line cannot tell
                # why a Windows service process is a severe alert.
                for k, v in fields:
                    if has_proc and k not in _ALWAYS_FIELDS:
                        continue          # with a process known, keep the line tight
                    add(k, v)
            elif not has_proc:
                parts.append(("", detail_txt))     # prose: no label, keeps its place
        if not parts:
            continue
        # One reading order, whatever the rule emitted (see _FIELD_ORDER). sorted()
        # is stable, so anything unnamed keeps the order it arrived in.
        parts.sort(key=lambda kv: _FIELD_RANK.get(kv[0], len(_FIELD_ORDER)))
        parts = [f"{k}: {v}" if k else v for k, v in parts]
        # Flatten to ONE clean line: raw details can carry newlines / tabs / backticks
        # (e.g. a multi-line Defender message + URL) which would break the markdown
        # inline-code span and corrupt the whole report. Collapse + neutralise.
        s = " · ".join(parts)
        s = " ".join(s.split()).replace("`", "'")
        # Mask BEFORE cutting: a key cut at the line's end no longer looks like a key, and a
        # 7-character piece of a krbtgt hash reached the report (#72).
        from .secret_args import hide as _hide
        s = _hide(s)[0]
        if len(s) > cap_chars:
            s = _excerpt(s, cap_chars, f)
        if s and s not in lines:
            lines.append(s)
        # The same rule firing again later with other arguments is folded into this
        # entity (rust map_agentic) -- APT29 Day 2's golden-ticket command at
        # 08:16 inside the 07:58 Mimikatz finding. Each later burst gets its own line,
        # but only for a high/critical rule (a named tool or technique; a routine medium
        # rule repeats for ordinary reasons) and AFTER every detection's own line: shown
        # inline they filled a burst's six slots with "Process Ran With High Privilege"
        # repeats and pushed its screen-capture and WebDAV lines out (APT29 Day 1).
        if sev.at_least(e.severity or "informational", "high"):
            for v in (a.get("variants") or []):
                t = _hide(" ".join(str(v.get("text") or "").split()).replace("`", "'"))[0]
                if t and t[:60] not in s:
                    vl = f"Also at {v.get('ts')} ({v.get('n', 1)} hit(s)): {t}"
                    variants.append(vl if len(vl) <= cap_chars else vl[:cap_chars - 1] + "…")
        if len(lines) >= cap_events:
            break
    return lines + [v for v in dict.fromkeys(variants) if v not in lines][:cap_events]


def _known_identities(graph, limit=5000):
    # No practical cap: the whole point of this function is that a real person
    # is never dropped merely because their accounts carry no anomaly score.
    # `limit` exists only as a defensive ceiling against a pathological graph —
    # at ~100 bytes/identity even a genuinely huge case (hundreds of identities)
    # adds a rounding error to what this payload already carries.
    """Cross-host identity clusters (Identities tab data) as a compact summary.

    top_entities below is ranked by ANOMALY SCORE, so a person who is simply
    present on several hosts with no attached finding — anomaly=0 on every one
    of their per-host account records — never survives the truncation, however
    many entities the case has. That is a real gap: the Identities tab already
    knows this person exists and which hosts they operate (exact-username
    clustering across hosts), but the chat/report LLM had no access to that
    clustering at all and would flatly deny the person existed (reported
    2026-07-26 — asked about a real, 5-host identity named in the Identities
    tab; the model correctly said it wasn't in the evidence it was given,
    because it genuinely wasn't). Feed the same clustering in here so the two
    views of one case agree on who exists.
    """
    try:
        from .identities import resolve_identities
        idents = resolve_identities(graph)
    except Exception:
        return []
    # RANK BY WHAT MATTERS TO THE INVESTIGATION before any truncation.
    # resolve_identities() sorts for the Identities TAB — by infrastructure
    # breadth, then account count — which is right for browsing but wrong for a
    # budget cut: it would keep a quiet admin who happens to span 5 systems and
    # drop the person actually named in a critical finding. Re-rank here, for
    # the LLM payload only, so whatever survives a cut is the part that matters.
    acct_sev = {}                      # account entity id -> worst finding severity rank
    for f in graph.findings:
        r = sev.rank(f.severity)
        for eid in (f.entity_ids or []):
            if r > acct_sev.get(eid, -1):
                acct_sev[eid] = r

    def _risk(ident):
        ids = [a["id"] for a in ident["accounts"]]
        worst = max((acct_sev.get(i, -1) for i in ids), default=-1)
        n_findings = sum(1 for i in ids if i in acct_sev)
        return (worst, n_findings, len(ident["accounts"]))

    idents = sorted(idents, key=_risk, reverse=True)

    out = []
    for i in idents:
        # `i["hosts"]` is the OPERATES-hosts heuristic (hostname textually implies
        # this person administers it) — often empty, as it was for the person this
        # bug was found on. What "who is X" actually needs is where the account was
        # SEEN, which is each account's own ctx (the endpoint it was observed on).
        seen_on = sorted({a["ctx"] for a in i["accounts"] if a.get("ctx")})
        out.append({"name": i["name"], "accounts": len(i["accounts"]),
                    "seen_on_hosts": seen_on,
                    "operates_hosts": [h["label"] for h in i["hosts"]]})
    return out[:limit]


# Default identity ceiling when the case leaves 'Identity limit' empty.
# NOT tied to max_entities: identities cost ~27 tokens each (two orders of
# magnitude cheaper than an entity row) and answer a different question ("who
# exists here"), so binding them to an entity budget sized for a different kind
# of content silently dropped real people — chat's budget is 60 entities, so a
# 61st person became invisible to the very path where "who is X" is asked.
# The real overflow guard is distilled()'s budget_chars stepdown, which shrinks
# identities alongside entities when the payload genuinely doesn't fit.
DEFAULT_MAX_IDENTITIES = 500

# Floor for the finding stepdown. Even a hard budget squeeze leaves this many —
# below it the report has no material to narrate, and >= high findings are exempt
# from trimming anyway (_trim_findings), so this only bounds the low-severity tail.
_MIN_FINDINGS = 20


def _trim_findings(findings, max_findings):
    """Keep the highest-severity findings, dropping only the low-severity tail.

    `findings` arrives severity-sorted (correlate.assemble sorts by -severity,
    then ts), so the tail IS the least important. Anything >= high is exempt and
    survives regardless of the cap: a budget squeeze may cost the operator some
    medium/low noise, never a critical detection.
    """
    if not max_findings or len(findings) <= max_findings:
        return findings
    must_keep = [f for f in findings if sev.at_least(f.severity, "high")]
    tail = [f for f in findings if not sev.at_least(f.severity, "high")]
    room = max(0, max_findings - len(must_keep))
    return must_keep + tail[:room]


def _distilled_at(graph, *, window, min_severity, max_entities, detail="summary",
                  max_identities=None, max_findings=None, include_ids=False,
                  include_timeframes=False, altitude_mode="auto"):
    """`max_findings` caps findings AND the timeline built from them (they are the
    same set — the timeline is one row per finding), keeping them consistent so
    the payload never cites a finding_id it did not send.

    `max_identities` (the case's 'Identity limit' setting) caps identity rows
    INDEPENDENTLY of max_entities — see DEFAULT_MAX_IDENTITIES for why. Unset =
    DEFAULT_MAX_IDENTITIES, which covers any realistic engagement (~1.5
    identities per host). Overflow is still bounded: distilled() shrinks this in
    lockstep with max_entities on each budget_chars stepdown."""
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    # Count BEFORE trimming: `scope` describes the case, not the payload. Reporting
    # the trimmed count here told the model "300 hosts, 40 findings" for a case where
    # all 300 hosts had one -- implying most machines were clean. The tool layer had
    # the same defect and made the loop answer "15 hosts" for a 42-host incident.
    total_findings = len(findings)
    findings = _trim_findings(findings, max_findings)
    kept_ids = {f.id for f in findings}
    eff_detail, _ = _resolve_detail(graph, detail, window=window, min_severity=min_severity)
    in_scope_ents = [e for e in graph.entities.values()
                     if e.type != "asset" and sev.at_least(e.severity, min_severity)
                     and in_window(e.first_seen, window)]
    total_entities = len(in_scope_ents)
    ents = sorted(in_scope_ents, key=lambda e: -e.anomaly)[:max_entities]

    # Resolve identities ONCE without a cap, then trim: the true count is then free.
    # Budget stepdowns shrink this list, and the model counted the list it received
    # as the population -- answering "323 distinct user accounts" for a case with
    # 400, citing the truncated name range as evidence.
    all_identities = _known_identities(graph)
    total_identities = len(all_identities)
    _id_cap = (DEFAULT_MAX_IDENTITIES if max_identities is None
               else max(0, int(max_identities)))
    identities_shown = all_identities[:_id_cap]

    def _fd(f):
        fd = {"title": f.title, "severity": f.severity, "confidence": f.confidence,
              "hosts": [_host_label(graph, x) for x in f.asset_ids],
              "summary": f.summary, "mitre": f.mitre, "kind": f.kind, "ts": f.ts}
        # OFF for the narrative, ON for the advisory. The advisory is REQUIRED to
        # cite finding_ids and entity_ids, and _ground() deletes anything citing an
        # id that is not in the graph -- but this payload carried no ids at all, so
        # the model had nothing to quote and every group and hypothesis it produced
        # was discarded. Measured: zero hypotheses on every advisory ever run on a
        # live box, across two different models. No model can pass that.
        #
        # The narrative must NOT get them: it writes prose for a customer, and an
        # id in the payload is an id it may print into the report.
        if include_ids:
            fd["id"] = f.id
        # Logged while the machine had an EARLIER name (image build, provisioning).
        # Only present when true, so every other finding's payload is unchanged.
        try:
            if graph.before_current_name(f):
                fd["before_current_name"] = True
        except Exception:                                     # noqa: BLE001
            pass
        # EXPLICIT: surface real per-event evidence so the narrative can cite specifics.
        # Medium too: the case floor is medium, so a medium finding IS a finding -- yet
        # it reached the model as a bare title (APT29 Day 2's entry point, "Rundll32
        # Spawned Via Explorer", and "WebDAV Temporary Local File Creation", both medium).
        if eff_detail == "explicit" and (sev.at_least(f.severity, "medium")
                                         or f.kind == "cross_host"):
            ev = _finding_evidence(graph, f)
            if ev:
                fd["evidence"] = ev
        # A burst / related group IS several detections, and the model only got its
        # title and the first 8 rule names alphabetically. Measured on APT29 Day 1: the
        # SCRANTON burst held screen capture, clipboard capture, a certificate export
        # and the WebDAV exfil to 192.168.0.4, and the report missed all four -- one
        # even said "no outbound destination is provided". Each member now comes with
        # its own lines (short: 2 per member, 600 chars, so a 25-member burst stays
        # small; the finding's own evidence above keeps full length).
        if eff_detail == "explicit" and f.parts:
            mem = []
            for p in f.parts:
                m = {"title": p.get("title"), "ts": p.get("ts"), "hits": p.get("hits"),
                     "severity": p.get("severity")}
                pev = _finding_evidence(graph, _SimpleNS(entity_ids=p.get("entity_ids") or []),
                                        cap_events=MEMBER_EVENTS, cap_chars=MEMBER_EVIDENCE_CHARS)
                if pev:
                    m["evidence"] = pev
                mem.append(m)
            fd["members"] = mem
        return fd

    # The payload TELLS THE MODEL its altitude, so a forced one has to reach here too
    # -- otherwise the operator picks Macro, gets the macro prompt, and the payload
    # inside it still says "focused".
    altitude = _resolve_altitude(graph, window=window, min_severity=min_severity,
                                 mode=altitude_mode)[0]
    out = {
        "case_id": graph.case_id,
        "report_detail": eff_detail,
        # Scope shape the model reads to know its ALTITUDE (macro triage map vs one
        # focused theory). Span is EVIDENCE-based (finding ts), not the window.
        "scope": {
            # A log file is no host: "34 hosts" was told of 15 machines (2026-12-28).
            "hosts": sum(not str(a.id).startswith("asset:log_source:") for a in assets),
            "external_log_files": sum(str(a.id).startswith("asset:log_source:") for a in assets),
            "findings": total_findings,
            # What actually fits in this payload. When findings_shown < findings the
            # model is reading a SAMPLE and must not state the sample as the total.
            "findings_shown": len(findings),
            # Same contract for the other trimmed collections: *_shown < * means the
            # payload carries a SAMPLE, and the sample must never be counted as the
            # population. top_entities is additionally ranked by anomaly, so it is a
            # selection even when nothing was dropped.
            "entities": total_entities,
            "entities_shown": len(ents),
            "identities": total_identities,
            "identities_shown": len(identities_shown),
            "cross_host": sum(1 for f in findings if f.kind == "cross_host"),
            "evidence_span_days": _evidence_span_days(findings),
            "altitude": altitude,
        },
        "assets": [{"id": a.id, "host": a.label, "severity": a.severity} for a in assets],
        "findings": [_fd(f) for f in findings],
        # Same set as `findings` above — filtered identically so a trimmed payload
        # never carries a timeline row for a finding it dropped.
        "timeline": [t for t in timeline(graph, window=window)
                     if max_findings is None or t.get("finding_id") in kept_ids],
        "top_entities": [dict({"type": e.type, "label": e.label, "severity": e.severity,
                               "anomaly": e.anomaly, "flags": e.flags,
                               "hosts": [_host_label(graph, x) for x in _assets_of(e)]},
                              **({"id": e.id} if include_ids else {}))
                         for e in ents],
        # Every identity the Identities tab shows, independent of anomaly score —
        # see _known_identities(). Cheap relative to the rest of this payload;
        # keeps "who is X" answerable for every real person in the case, not only
        # the ones a finding happens to be attached to.
        "identities": identities_shown,
        # Per-host coverage roll-up. Exists because a narrative written from
        # `findings` alone follows finding VOLUME, and volume lives on noisy
        # workstations: a domain controller with 7 findings (two of them severe)
        # got a passing mention while a workstation with 27 got the whole story.
        # This states every host once, with its weight, so no host can be skipped
        # silently and the model can see which are infrastructure.
        "host_coverage": _host_coverage(graph, assets, findings),
        # The deterministic verdict (case_verdict): the report's Risk is held to it in
        # code, and the model is told so it does not argue the other way.
        "assessment": {k: v for k, v in case_verdict(graph, findings).items() if k in ("level", "reasons")},
        # hash -> filename, so the narrative can cite any hash it sees WITH its file
        # (e.g. cross-host shared-binary hashes). Built from the source_name captured at
        # fuse time; generic, resolves custom/unknown binaries too. Keeps the report
        # actionable: a bare hash is not.
        "file_hashes": {fh: nm for fh, nm in _hash_name_map(graph).items()},
    }
    if include_timeframes and altitude == "macro":
        # Fixed, numbered windows -- the same list as the zoom cards -- so the
        # model writes one section per real window and cannot invent one.
        #
        # OPT-IN, because distilled() serves four callers. Adding this
        # unconditionally handed the advisory, chat and investigate a key their
        # prompts never describe -- payload a model has no instructions for is
        # exactly what makes one behave oddly. Only the macro REPORT prompt
        # documents `timeframes`, so only it asks for them.
        out["timeframes"] = timeframes_for_payload(
            zoom_targets(graph, window=window, min_severity=min_severity))
    return out


# Hosts whose ROLE matters more than their finding count. A CA or DC with a
# handful of findings outranks a workstation with dozens, and the narrative has
# to say so — certificate findings anywhere in a case become a different class
# of problem the moment they touch the CA.
_HOST_ROLE_HINTS = (
    ("dc", "domain controller"), ("ca", "certificate authority"),
    ("mecm", "config manager / software distribution"),
    ("sccm", "config manager / software distribution"),
    ("sql", "database server"), ("exch", "mail server"),
)


def _host_role(label: str) -> str:
    """Best-effort role from the hostname. Naming is a convention, not a fact, so
    this is a HINT for the narrative to verify — never asserted as ground truth."""
    # The SHORT name, and the token either glued to a number (ALDC02, ALCA01,
    # CITADEL-DC01, SQL01) or a word of its own between separators (SRV-CA, CA-01,
    # EXCH-01, DC). A plain substring test on the FQDN found 'ca' in '.local', so
    # every host of a .local domain was hinted to the model as a "certificate
    # authority" (a Szechuan test-case chat called a desktop the CA). A token that
    # merely ends a word is not a role either: the APT29 workstation UTICA, and
    # first-name machines like MONICA-LAPTOP or JESSICA-PC.
    short = (label or "").split(".", 1)[0].lower()
    for token, role in _HOST_ROLE_HINTS:
        if re.search(rf"{token}(?=\d)|(?:^|[-_]){token}(?=[-_\d]|$)", short):
            return role
    return ""


def _host_coverage(graph, assets, findings) -> list:
    """One row per host: weight, span and role hint — so every host is visible to
    the narrative even when its finding count is small."""
    rows = []
    for a in assets:
        label = a.label
        fs = [f for f in findings if a.id in (f.asset_ids or [])]
        ts = sorted([f.ts for f in fs if f.ts])
        row = {
            "host": label,
            "severity": a.severity,
            "finding_count": len(fs),
            "first_activity": ts[0] if ts else None,
            "last_activity": ts[-1] if ts else None,
            "cross_host_findings": sum(1 for f in fs if f.kind == "cross_host"),
        }
        # From the evidence when fusion found it (correlate._infer_host_roles), else
        # the naming hint; the evidence travels with it so the model can weigh it.
        role = (a.attrs or {}).get("role") or _host_role(label)
        if role:
            row["role_hint"] = role
            if (a.attrs or {}).get("role_evidence"):
                row["role_evidence"] = a.attrs["role_evidence"]
        hist = (a.attrs or {}).get("name_history")
        if hist:
            row["name_history"] = hist
        rows.append(row)
    # Severity first, then volume: the order the narrative should prioritise, not
    # the order finding counts alone would suggest.
    _sev = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4}
    rows.sort(key=lambda r: (_sev.get(r["severity"], 9), -r["finding_count"]))
    return rows


def distilled(graph, *, window=None, min_severity="informational", max_entities=60,
              budget_chars=None, detail="summary", max_identities=None,
              include_ids=False, include_timeframes=False, altitude_mode="auto"):
    """Compact, in-window, high-signal payload — what a real LLM would get.

    If ``budget_chars`` is set and the payload exceeds it, halve ``max_entities``
    up to ``budget.MAX_STEPDOWNS`` times. Findings/assets/timeline are always kept
    (they are the signal); only the ranked ``top_entities`` tail is trimmed.
    ``detail`` ('auto'/'explicit'/'summary') controls per-event evidence — explicit
    adds the real cmdline/path/hash to each high finding (see _resolve_detail)."""
    from . import budget as _b
    p = _distilled_at(graph, window=window, min_severity=min_severity,
                      max_entities=max_entities, detail=detail,
                      max_identities=max_identities, include_ids=include_ids,
                      include_timeframes=include_timeframes,
                      altitude_mode=altitude_mode)
    if not budget_chars:
        return p

    # The stepdown must shrink what the payload is actually MADE OF. Measured on a
    # real case: findings 51% + timeline 43% = 94% of the payload, entities 3.4%.
    # Halving only entities therefore reclaimed ~1.7k chars of a 99.7k payload that
    # was 3x over a 32k budget — it destroyed the cheapest, most useful context
    # (entities 60 -> 15), achieved nothing, then shipped over budget anyway.
    # So findings (and the timeline derived from them) shrink too, lowest-severity
    # first; _trim_findings never drops anything >= high.
    # Trim in order of COST PER UNIT OF VALUE — cut the bulk before the cheap,
    # high-value context. Entities are 3.4% of the payload and are what makes
    # "who/what is X" answerable, so they are the LAST thing to go, not the first
    # (the previous loop halved them immediately, which is the bug this fixes).
    steps = 0
    eff_ident = DEFAULT_MAX_IDENTITIES if max_identities is None else max_identities
    eff_findings = len(p.get("findings") or [])
    while _b.over_budget(p, budget_chars) and steps < _b.MAX_STEPDOWNS:
        before = (eff_findings, max_entities, eff_ident)
        if eff_findings > _MIN_FINDINGS:
            eff_findings = max(_MIN_FINDINGS, eff_findings // 2)   # the 94%
        else:
            # findings exhausted (or all remaining are >= high and exempt) — now
            # spend the cheap stuff
            max_entities = max(5, max_entities // 2)
            eff_ident = max(10, eff_ident // 2)
        if (eff_findings, max_entities, eff_ident) == before:
            break                                    # nothing left to give
        # include_ids must survive the stepdown too: a payload that goes over
        # budget rebuilds here, and dropping the flag would silently return the
        # advisory to citing ids it was never given.
        p = _distilled_at(graph, window=window, min_severity=min_severity,
                          max_entities=max_entities, detail=detail,
                          max_identities=eff_ident, max_findings=eff_findings,
                          include_ids=include_ids,
                          include_timeframes=include_timeframes,
                          altitude_mode=altitude_mode)
        steps += 1
    # LAST RESORT — still over budget after the stepdowns. Measured: a case with
    # thousands of findings blows through it (120 hosts / 4,321 findings produced a
    # 2.6 MB payload against a 708 KB budget, 3.7x over) because MAX_STEPDOWNS caps
    # the halving AND _trim_findings deliberately never drops anything >= high. So
    # the budget silently stopped binding exactly when it mattered most.
    #
    # Do NOT drop signal to fix that. COLLAPSE it instead: the same detection
    # repeating across many hosts is one fact, not N — state it once with its count,
    # host list and time span (the treatment the rendered timeline already uses).
    # Every distinct (title, severity) survives, so nothing an analyst could act on
    # is lost; only the repetition goes.
    if _b.over_budget(p, budget_chars) and (p.get("findings") or []):
        p["findings"] = _collapse_findings(p["findings"])
        p["findings_collapsed"] = True
    # The timeline is the real bulk once findings collapse — measured at 120 hosts it
    # was 90.8% of the payload (1.2 MB of 1.34 MB). Collapse it the same way: one row
    # per (detection, severity) with its count, hosts and span.
    if _b.over_budget(p, budget_chars) and (p.get("timeline") or []):
        p["timeline"] = _collapse_findings(p["timeline"])
        p["timeline_collapsed"] = True
    return p


def _collapse_findings(findings):
    """Group repeated findings by (title, severity): one row carrying the count, the
    hosts it spans and its first/last time. Severity-preserving by construction — no
    level is favoured or dropped, repetition is simply stated once."""
    from collections import OrderedDict

    def _hosts_of(f):
        """Findings carry `hosts` (list); timeline rows carry `host` (comma string)."""
        hs = f.get("hosts")
        if isinstance(hs, list):
            return [h for h in hs if h]
        h = f.get("host") or hs
        if isinstance(h, str) and h.strip() and h != "-":
            return [x.strip() for x in h.split(",") if x.strip()]
        return []

    def _norm(f):
        """Titles EMBED the host ("SIGMA: X on FLEET-042"), so grouping on the raw
        title collapses nothing — every title is unique and the pass is a no-op
        (measured: 4,321 titles -> 4,321 groups, 1.4 KB saved of 2.6 MB). Strip the
        row's OWN host off the tail so the same detection across hosts groups."""
        t = f.get("title") or ""
        for h in _hosts_of(f):
            if t.endswith(f" on {h}"):
                return t[: -(len(h) + 4)]
        return t

    groups: "OrderedDict[tuple, dict]" = OrderedDict()
    for f in findings:
        key = (_norm(f), f.get("severity"))
        g = groups.get(key)
        if g is None:
            groups[key] = {"title": _norm(f), "severity": f.get("severity"),
                           "confidence": f.get("confidence"), "kind": f.get("kind"),
                           "mitre": f.get("mitre"), "summary": f.get("summary"),
                           "hosts": list(_hosts_of(f)), "count": 1,
                           "first_ts": f.get("ts"), "last_ts": f.get("ts")}
            # Carry the collapsed rows' ids when the caller asked for them. Rebuilt
            # dicts otherwise drop them, and the advisory -- which MUST cite
            # finding_ids -- would silently go back to citing nothing on exactly the
            # large cases that trigger a collapse and most need grouping. A list,
            # because a collapsed row genuinely IS several findings. Absent when the
            # source rows carry no id (the narrative payload), so nothing is invented.
            if f.get("id"):
                groups[key]["ids"] = [f["id"]]
            continue
        g["count"] += 1
        if f.get("id"):
            g.setdefault("ids", []).append(f["id"])
        for h in _hosts_of(f):
            if h not in g["hosts"]:
                g["hosts"].append(h)
        ts = f.get("ts")
        if ts:
            if not g["first_ts"] or ts < g["first_ts"]:
                g["first_ts"] = ts
            if not g["last_ts"] or ts > g["last_ts"]:
                g["last_ts"] = ts
    out = []
    for g in groups.values():
        hosts = g["hosts"]
        if len(hosts) > 8:                       # host list itself can be the bulk
            g["hosts"] = hosts[:8]
            g["hosts_total"] = len(hosts)
        if g["count"] == 1:
            g.pop("count", None)
            g["ts"] = g.pop("first_ts", None)
            g.pop("last_ts", None)
            # A row that collapsed nothing is still one finding: give it back the
            # plain `id` the uncollapsed payload would have had, so a consumer
            # never has to special-case the shape.
            if len(g.get("ids") or []) == 1:
                g["id"] = g.pop("ids")[0]
        out.append(g)
    return out


def _finding_dict(graph, f):
    return {"title": f.title, "severity": f.severity, "confidence": f.confidence,
            "hosts": [_host_label(graph, x) for x in f.asset_ids],
            "summary": f.summary, "mitre": f.mitre, "kind": f.kind, "ts": f.ts}


# Evidence fields an analyst reads a finding by: what ran or was dropped, where, by
# whom, with what command. Internal keys (ids, row numbers, pids) are left out.
_DETAIL_KEYS = ("name", "original_name", "source_name", "path", "command", "cmdline",
                "ev_cmdline", "ev_user", "user", "detection", "proc_name", "domain", "ev_tgtip")


def _hash_events(graph) -> dict:
    """full_hash -> entities carrying that hash (the rows that name the file and its
    path). Built once per loaded graph."""
    idx = getattr(graph, "_hash_events", None)
    if idx is None:
        idx = {}
        for e in graph.entities.values():
            h = (e.attrs or {}).get("full_hash")
            if h and e.type != "ioc":
                idx.setdefault(h, []).append(e)
        graph._hash_events = idx
    return idx


def finding_detail(graph, f, verdict=None, max_details=6) -> dict:
    """A finding as the analyst would describe it: _finding_dict plus the concrete
    evidence -- the binary's file name and path, the user, the command line -- and
    the analyst's verdict on it. Live: asked about a validated "Shared binary seen on
    2 hosts", the model had only its hash, while the rows naming the file
    (peview.exe, C:\\Users\\kobia\\Downloads\\amd64\\peview.exe) sat in the graph."""
    out = _finding_dict(graph, f)
    details, seen = [], set()

    def add(e):
        item = {k: str(e.attrs[k])[:300] for k in _DETAIL_KEYS if (e.attrs or {}).get(k)}
        if not item:
            return                  # hosts alone are already on the finding: not a detail
        hosts = [_host_label(graph, x) for x in _assets_of(e)]
        if hosts:
            item["hosts"] = hosts
        key = repr(sorted(item.items()))
        if item and key not in seen and len(details) < max_details:
            seen.add(key)
            details.append(item)

    for eid in (f.entity_ids or [])[:10]:
        e = graph.entities.get(eid)
        if e is None:
            continue
        add(e)
        h = (e.attrs or {}).get("full_hash")
        for ev in (_hash_events(graph).get(h, []) if h else []):
            add(ev)
    if details:
        out["evidence_details"] = details
    if verdict:
        out["analyst_verdict"] = verdict
    return out


# A rule about exposure to the outside: its evidence (the source IP, the account)
# is what a report is asked first, at any severity.
_EXPOSURE_TITLE = _tf_re.compile(r"(?i)public ip|external|internet|remote (?:rdp|desktop|logon)|"
                                 r"\brdp\b|brute|password spray")
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2}


def critical_details(graph, findings, per_finding=2, width=150, also_ids=None, extra=20,
                     max_chars=30000) -> list:
    """File name, path, user and command for the CRITICAL (and analyst-confirmed)
    findings, plus ONE line each for up to `extra` high/medium findings -- exposure
    rules first, then high, then medium. Critical-only meant a medium finding's key
    detail never reached the model: the Szechuan report said the RDP logon from a
    public IP had no source IP, though its evidence read 'Source IP: 194.61.24.102'.
    Picked by title before any detail lookup, so a 12k-finding case stays cheap."""
    def details(f, n):
        det = finding_detail(graph, f, max_details=n).get("evidence_details") or []
        if not det:
            # finding_detail covers file/path/user/command findings only; a logon or
            # service finding's line ("Source IP: ... · Type: 10") is the evidence line
            # the finding view shows -- without it the RDP finding was picked and dropped.
            det = [{"evidence": line} for line in (_finding_evidence(graph, f) or [])[:n]]
        return [{k: (v[:width] if isinstance(v, str) else v) for k, v in x.items()} for x in det]

    out = []
    also = set(also_ids or [])
    rest = []
    for f in findings:
        if f.severity == "critical" or f.id in also:
            det = details(f, per_finding)
            if det:
                out.append({"finding": f.title, "time": f.ts, "evidence_details": det})
        elif f.severity in _SEV_RANK:
            rest.append(f)
    rest.sort(key=lambda f: (0 if _EXPOSURE_TITLE.search(f.title or "") else 1,
                             _SEV_RANK.get(f.severity, 3), str(f.ts or "")))
    for f in rest[:max(0, extra)]:
        det = details(f, 1)
        if det:
            out.append({"finding": f.title, "time": f.ts, "evidence_details": det})
    # A total ceiling, in this order (critical first): 108 critical findings on the
    # 108-host test case came to 74k characters once every finding had a line.
    kept, size = [], 0
    for o in out:
        size += len(json.dumps(o, default=str))
        if size > max_chars:
            break
        kept.append(o)
    return kept


def _entity_dict(graph, e):
    return {"type": e.type, "label": e.label, "severity": e.severity, "anomaly": e.anomaly,
            "flags": e.flags, "hosts": [_host_label(graph, x) for x in _assets_of(e)]}


_VERDICT_WORDS = _tf_re.compile(r"true.?positive|false.?positive|\bknown\b|validat|verdict|confirm|triag")


# Words that say what KIND of question it is, not what it is about. Anything else
# that is too common in the case is dropped by the frequency check below.
_QUESTION_STOPWORDS = frozenset("""
a an and any are as at be been by can could did do does for from had has have how i if in
into is it its it's me my no not of on or show tell than that the their them then there these
this those to was we were what when where which who whom why will with you your all also about
after before during between over under more most much many some other same such only just
happen happened happening activity activities event events finding findings host hosts machine
machines computer account accounts user users file files process processes binary binaries
command commands line lines full path paths run ran running used use using execute executed
case risk overall environment compromised compromise malicious suspicious detection detections
anything something everything mark marked verdict verdicts true false positive known pending
first last latest earliest please summary summarize summarise explain describe give list
connection connections connect connected network traffic communicate communicated contact
contacted reach reached access accessed login logins logon logons session sessions tool tools
know knew anyone someone see seen look find found related regarding info information details
hash hashes md5 sha1 sha256 address addresses domain domains eid mitre technique techniques
jan january feb february mar march apr april may jun june jul july aug august sep sept september
oct october nov november dec december today yesterday night morning date dates day days
""".split())

_TOKEN_RE = _tf_re.compile(r"[a-z0-9_$\\\-.:@]{3,}")      # @ keeps an email whole
_HEX_RE = _tf_re.compile(r"^[0-9a-f]{8,}$")
_MONTHS = {m: i + 1 for i, m in enumerate(("jan feb mar apr may jun jul aug sep oct nov dec").split())}


_DATE_TEXT_RE = _tf_re.compile(
    r"\b\d{4}[-/]\d{1,2}(?:[-/]\d{1,2})?\b|\b\d{1,2}[/.]\d{1,2}[/.]\d{4}\b"
    r"|\b\d{1,2}(?:st|nd|rd|th)?\s+[a-z]{3,9}\.?,?\s+\d{4}\b"
    r"|\b[a-z]{3,9}\.?\s+\d{1,2}(?:st|nd|rd|th)?,?\s+\d{4}\b|\b[a-z]{3,9}\s+\d{4}\b")


def _question_dates(q) -> set:
    """ISO dates/months named in a question, in the formats analysts type:
    2024-05-24, 2024/05/24, 2024-05, 24/05/2024 and 24.05.2024 (day first),
    24 May 2024, May 24 2024, May 2024."""
    out = set(_tf_re.findall(r"\b(\d{4}-\d{2}(?:-\d{2})?)\b", q))
    for y, m, d in _tf_re.findall(r"\b(\d{4})/(\d{1,2})/(\d{1,2})\b", q):
        out.add(f"{y}-{int(m):02d}-{int(d):02d}")
    for d, m, y in _tf_re.findall(r"\b(\d{1,2})[/.](\d{1,2})[/.](\d{4})\b", q):
        if 1 <= int(m) <= 12 and 1 <= int(d) <= 31:
            out.add(f"{y}-{int(m):02d}-{int(d):02d}")
    for d, mon, y in _tf_re.findall(r"\b(\d{1,2})\s+([a-z]{3})[a-z]*\.?,?\s+(\d{4})\b", q):
        if mon in _MONTHS:
            out.add(f"{y}-{_MONTHS[mon]:02d}-{int(d):02d}")
    for mon, d, y in _tf_re.findall(r"\b([a-z]{3})[a-z]*\.?\s+(\d{1,2})(?:st|nd|rd|th)?,?\s+(\d{4})\b", q):
        if mon in _MONTHS:
            out.add(f"{y}-{_MONTHS[mon]:02d}-{int(d):02d}")
    for mon, y in _tf_re.findall(r"(?<!\d )\b([a-z]{3})[a-z]*\s+(\d{4})\b", q):   # not "24 May 2024"
        if mon in _MONTHS:
            out.add(f"{y}-{_MONTHS[mon]:02d}")
    return out


def _finding_blobs(graph) -> dict:
    """finding id -> the lowercase text an analyst could ask about: title, summary,
    hosts, and every linked entity's name, path, user, command line, IP and hashes
    (including the rows that share its file hash). Built once per loaded graph."""
    blobs = getattr(graph, "_finding_blobs", None)
    if blobs is not None:
        return blobs
    hev = _hash_events(graph)
    blobs = {}
    for f in graph.findings:
        parts = ([f.title or "", f.summary or ""] + [_host_label(graph, a) for a in (f.asset_ids or [])]
                 + list(f.mitre or []))
        ents = [graph.entities[i] for i in (f.entity_ids or []) if i in graph.entities]
        for e in list(ents):
            h = (e.attrs or {}).get("full_hash")
            if h:
                ents += hev.get(h, [])
        for e in ents:
            # Every field is searched (a tool can be named only in an event's title or
            # details); only _DETAIL_KEYS are ever SENT.
            parts.append(str(e.label or ""))
            parts += [str(v)[:2000] for k, v in (e.attrs or {}).items() if v and not k.startswith("_")]
        blobs[f.id] = "\n".join(parts).lower()
    graph._finding_blobs = blobs
    return blobs


def _select_by_terms(findings, text, graph):
    """Findings the words in `text` point at. A host named in the text narrows the
    other terms to that host (AND); on its own it selects the host's findings."""
    blobs = _finding_blobs(graph)
    hosts = {str(a.label or "").lower(): a.id for a in graph.by_type("asset") if a.label}
    toks = {t.strip(".:-") for t in _TOKEN_RE.findall(text)}
    toks = {t for t in toks if len(t) >= 3 and t not in _QUESTION_STOPWORDS}
    host_ids = {hosts[t] for t in toks if t in hosts}
    terms = [t for t in toks if t not in hosts]
    n = max(1, len(findings))
    # Whole words only: "know" must not match "unknown", nor "srv" match "srvhost".
    # A hex term of 8+ characters may be the start of a hash the analyst pasted.
    rx = {t: _tf_re.compile(r"(?<![a-z0-9])" + _tf_re.escape(t)
                            + ("" if _HEX_RE.match(t) else r"(?![a-z0-9])")) for t in terms}
    has = {t: {f.id for f in findings if rx[t].search(blobs.get(f.id, ""))} for t in terms}
    # A term found in most of the case says nothing about which findings matter.
    df = {t: len(has[t]) for t in terms}
    selective = [t for t in terms if 0 < df[t] <= max(3, int(0.4 * n))]
    on_host = [f for f in findings if host_ids & set(f.asset_ids or [])]
    if selective:
        # Weight each term by how rare it is in the case (a rare tool name or IP says
        # far more than a user seen everywhere), and keep the findings reaching at least
        # half of the best score. Measured on a live case: requiring EVERY term dropped
        # "any connections to <IP>" to 3 of 7; matching ANY term let "srv" in a
        # follow-up pull everything srv touched (45% precise).
        import math
        w = {t: math.log((n + 1) / df[t]) + 0.1 for t in selective}
        score = {f.id: sum(w[t] for t in selective if f.id in has[t]) for f in findings}
        best = max(score.values(), default=0)
        hit = [f for f in findings if best and score[f.id] >= 0.5 * best]
        if host_ids:
            narrowed = [f for f in hit if host_ids & set(f.asset_ids or [])]
            hit = narrowed or hit
        return hit
    # Only common terms ("powershell" in a case where half the findings are
    # PowerShell): still an answer about them, just not a selective one -- the cap
    # and the severity order keep it small.
    common = [t for t in terms if df[t]]
    if common:
        hit = [f for f in findings if any(f.id in has[t] for t in common)]
        if host_ids:
            hit = [f for f in hit if host_ids & set(f.asset_ids or [])] or hit
        return hit
    return on_host


def question_findings(findings, question, also_finding_ids=None, graph=None,
                      context_text="", limit=15) -> list:
    """MICRO: the few findings a chat question is about, sent with their evidence
    details on top of the MACRO summary of the whole case. Selected by:
      * a date in the question ("2024-05-24", or a month "2024-05");
      * the words of the question matched against each finding's full text (title,
        hosts, file names, paths, users, command lines, IPs, hashes) -- generic words
        and words common to most of the case are ignored, and a host narrows the rest;
      * when the question itself names nothing, the previous exchange, so "and what
        was the full command line?" still knows what "it" is;
      * the analyst's verdicts, only when the question is about verdicts.
    Capped at `limit`, most severe first.

    Measured on a live case before this matched full text: "what was Rubeus used
    for?" and "is there any mimikatz?" selected nothing, and "powershell on
    ALClient09" selected every finding on the host (20% precise)."""
    q = (question or "").lower()
    dates = _question_dates(q)
    also = set(also_finding_ids or []) if _VERDICT_WORDS.search(q) else set()
    by_terms = []
    if graph is not None:
        # The date was already used above; its pieces ("2026", "june") are not search words.
        q_words = _DATE_TEXT_RE.sub(" ", q) if dates else q
        by_terms = _select_by_terms(findings, q_words, graph)
        if not by_terms and not dates and not also and context_text:
            by_terms = _select_by_terms(findings, context_text.lower(), graph)
    ids = {f.id for f in by_terms}
    picked = [f for f in findings
              if f.id in also or f.id in ids
              or any(str(t or "").startswith(d) for d in dates
                     for t in (f.ts, getattr(f, "occ_latest", None)))]
    picked.sort(key=lambda f: (-sev.rank(f.severity), str(f.ts or "")))
    return picked[:limit]


def case_extent(findings) -> dict:
    """How much the case holds, so a partial finding list is never read as all of it
    ("the evidence starts in March 2025" when it starts in 2024)."""
    return {"case_findings_total": len(findings),
            "case_evidence_span": [min((f.ts for f in findings if f.ts), default=None),
                                   max((f.occ_latest or f.ts for f in findings
                                        if (f.occ_latest or f.ts)), default=None)]}


def chat_subgraph(graph, question, *, window=None, min_severity="informational",
                  max_entities=20, pin_ids=None, focus_labels=None, also_finding_ids=None):
    """Question-scoped subgraph for chat — far smaller than the whole distilled graph,
    so chat tokens stay flat as cases grow. ALWAYS includes every >=high finding
    (escalation-critical facts must never be retrieved away), plus the findings and
    entities lexically relevant to the question.

    `pin_ids` are entities resolved from the question (services/fusion/resolve.py)
    — a pinned host gets its FULL context (all its findings, not just >=high) so
    'why is desktop-566 bad?' loads everything about DESKTOP-566AT85. `focus_labels`
    is echoed back in the payload so the assistant states which host it answered on
    (the analyst can catch a mis-resolution)."""
    q = (question or "").lower()
    pin_ids = set(pin_ids or [])
    _, findings = scope(graph, window=window, min_severity=min_severity)
    picked: dict = {f.id: f for f in findings if sev.at_least(f.severity, "high")}
    rel_ents: list = []

    # Resolved pins: full context for the named host/account (every finding on it).
    pin_asset_ids = {i for i in pin_ids if i.startswith("asset:")}
    for f in findings:
        if pin_asset_ids & set(f.asset_ids) or (pin_ids & set(f.entity_ids)):
            picked[f.id] = f
    for e in graph.entities.values():
        if e.id in pin_ids:
            rel_ents.append(e)

    for a in graph.by_type("asset"):                       # host mentioned (lexical)
        if a.label and a.label.lower() in q:
            for f in findings:
                if a.id in f.asset_ids:
                    picked[f.id] = f
    for e in graph.entities.values():                      # ioc/account/process mentioned
        if e.type in ("ioc", "account", "process", "service") and e.label \
                and e.label.lower() in q:
            rel_ents.append(e)
            for f in findings:
                if e.id in f.entity_ids:
                    picked[f.id] = f
    for f in question_findings(findings, q, also_finding_ids):
        picked[f.id] = f
    intents = [(("lateral", "move", "pivot", "spread"), lambda f: f.kind == "cross_host"),
               (("persist", "service", "autorun", "task"),
                lambda f: any(k in f.title.lower() for k in ("service", "persist", "task"))),
               (("vuln", "cve", "patch"), lambda f: f.title.lower().startswith("vulnerab")),
               (("inject", "c2", "beacon"),
                lambda f: any(k in f.title.lower() for k in ("inject", "c2", "indicator")))]
    for kws, pred in intents:
        if any(k in q for k in kws):
            for f in findings:
                if pred(f):
                    picked[f.id] = f

    # entity budget: question-relevant first, then key identities (accounts seen on
    # >1 host — central to infrastructure insight, often only informational severity),
    # then high-anomaly fill.
    key_accts = sorted((e for e in graph.entities.values()
                        if e.type == "account" and len(_assets_of(e)) > 1),
                       key=lambda e: -len(_assets_of(e)))
    fill = sorted((e for e in graph.entities.values()
                   if e.type != "asset" and sev.at_least(e.severity, "high")),
                  key=lambda e: -e.anomaly)
    ents, seen = [], set()
    for e in rel_ents + key_accts + fill:
        if e.id not in seen:
            seen.add(e.id); ents.append(e)
        if len(ents) >= max_entities:
            break
    out = {
        "case_id": graph.case_id,
        "question_scope": True,
        "assets": [{"id": a.id, "host": a.label, "severity": a.severity}
                   for a in graph.by_type("asset")],
        "findings": [_finding_dict(graph, f) for f in picked.values()],
        # The whole case's span, so a partial finding list is not read as the extent
        # of the evidence ("the data starts in March 2025" when it starts in 2024).
        **case_extent(findings),
        "top_entities": [_entity_dict(graph, e) for e in ents],
    }
    if focus_labels:
        # The assistant must state which identity it resolved to, so a wrong
        # resolution is visible to the analyst before they act on it.
        out["resolved_focus"] = list(focus_labels)
    return out


# ------------------------------------------------------------------ report


def _distinct(findings) -> list:
    """One representative per DISTINCT detection on a host set (its worst row).

    The Timeline shows one row per episode, so a rule that came back on eight days
    is eight rows. Every headline number — header, summary, Risk tally, scope-card
    ranking — counts DETECTIONS, not repeats (19 critical rows on jev_test were 5
    distinct critical detections), with rows as the secondary figure."""
    best: dict = {}
    for f in findings:
        k = (tuple(sorted(f.asset_ids or [])), _detection_name(f))
        if k not in best or sev.rank(f.severity) > sev.rank(best[k].severity):
            best[k] = f
    return list(best.values())


def _sev_tally(findings):
    t = {lv: 0 for lv in sev.LEVELS}
    for f in findings:
        t[f.severity] = t.get(f.severity, 0) + 1
    return t


def _join_nat(items) -> str:
    """Oxford-comma natural-language join: [a,b,c] -> 'a, b, and c'."""
    items = [i for i in items if i]
    if not items:
        return ""
    if len(items) == 1:
        return items[0]
    return ", ".join(items[:-1]) + f", and {items[-1]}"


# ---- the case VERDICT: is this an intrusion? ----------------------------------------
# 2026-10-14: a clean Server 2022 domain controller and a clean Windows 10 client (no
# attack) were both reported "Risk: HIGH", their admin and setup activity told as an
# uncontained compromise -- while by finding COUNTS they look like real one-step attacks
# (a lone DCSync is one high finding). Counts cannot tell them apart; what the detections
# ARE can. Deterministic, so it holds with no model and whatever a model writes.
VERDICT_IMPACT_TACTICS = ("Credential Access", "Lateral Movement", "Exfiltration", "Impact")
# ponytail: breadth as a technique count -- an intrusion chain (entry, execution,
# persistence, one more) reaches it, one admin task rarely does; a kill-chain model
# (ordered stages per host) is the upgrade if a case lands on the wrong side of it.
VERDICT_BREADTH_TECHNIQUES = 4
_TOOL_RULE = _tf_re.compile(r"\bhack ?tool\b", _tf_re.I)


# Events only a domain controller logs. A host's ROLE comes from its own evidence, never
# its name: the APT3 report would not call HFDC01 the DC although Kerberos traffic went to
# it, and so never rated the SYSTEM shell there as a domain compromise (2026-12-17).
_DC_EVENTS = {4661: "directory/SAM object handle (4661)", 4662: "directory object access (4662)",
              4741: "computer account created (4741)", 4742: "computer account changed (4742)",
              4768: "Kerberos ticket granted (4768)", 4769: "Kerberos service ticket (4769)",
              4771: "Kerberos pre-authentication failed (4771)",
              4928: "directory replication (4928)", 4929: "directory replication (4929)",
              4932: "directory replication (4932)", 4933: "directory replication (4933)"}


def host_roles(graph) -> dict:
    """{asset id: {"role": "domain controller", "because": [...]}} from DC-only event IDs."""
    cache = getattr(graph, "_roles_cache", None)
    if cache is not None and cache[0] == len(graph.entities):
        return cache[1]
    seen: dict = {}
    for e in graph.entities.values():
        if e.type != "event":
            continue
        a = e.attrs or {}
        try:
            eid = int(a.get("eid_num") or 0)
        except (TypeError, ValueError):
            continue
        if eid in _DC_EVENTS:
            for aid in a.get("_assets") or []:
                seen.setdefault(aid, set()).add(_DC_EVENTS[eid])
    out = {aid: {"role": "domain controller", "because": sorted(why)[:3]} for aid, why in seen.items()}
    try:
        graph._roles_cache = (len(graph.entities), out)
    except Exception:                                        # noqa: BLE001
        pass
    return out


def settled_facts(graph, lead=True) -> list:
    """Facts the deterministic layer established, for the model to state and never weaken
    (`lead`: with the chain that the whole report opens with):
    the AI made the krbtgt reset conditional and called a logged forged ticket a "string"
    while the evidence showed both (#69)."""
    out = []
    crit = [f for f in graph.findings if f.severity == "critical"]
    if any("Kerberos ticket forged" in (f.title or "") for f in crit):
        out.append("A Kerberos ticket was forged with the domain key (a critical finding): the domain "
                   "key is compromised; recovery is resetting the krbtgt account twice.")
    elif any("domain-level compromise" in (f.summary or "") for f in crit):
        out.append("Credentials were dumped on a domain controller or replicated from the directory "
                   "(a critical finding): treat the domain key as compromised; reset krbtgt twice.")
    for aid, r in host_roles(graph).items():
        out.append(f"{_host_label(graph, aid)} is a domain controller (from its own events: "
                   f"{', '.join(r['because'])}).")
    # Which chain leads: the AI's Impact line named a one-host cluster of critical alerts while
    # its summary led with the planted six-host chain (KESTREL round 3, #82).
    try:
        sp = _STORIES.get() if stories_engine() else None
        st = ((sp or {}).get("stories") or [None])[0]
        if lead and st and st.get("hosts"):
            hs = compact_hosts(list(st["hosts"]))
            out.insert(0, f"The most strongly linked chain is on {', '.join(hs[:6])}"
                          + (f" (+{len(hs) - 6} more)" if len(hs) > 6 else "")
                          + ": lead the summary, the risk and the impact with it. A severity alone, "
                          "on hosts outside it, does not outrank it; say those after it.")
            from .attack_path import act_on, facts
            out[1:1] = facts(graph, st)
            if (todo := act_on(graph)):
                out.append("The attack touched or used these; the actions of the first 24 hours must cover each of them: "
                           + "; ".join(f"{k} {', '.join(v)}" for k, v in todo.items()) + ".")
    except Exception:                                        # noqa: BLE001
        pass
    return out[:12]


def host_roles_payload(graph) -> list:
    return [{"host": _host_label(graph, aid), **v} for aid, v in host_roles(graph).items()]


def case_verdict(graph, findings) -> dict:
    """{level, ceiling, reasons, line} for the findings a report covers.

    corroborated  -- a critical finding, or a high one that is high-impact on its own
                     (credential access, lateral movement, exfiltration, impact) or names
                     an offensive tool, or spans hosts (machine accounts are not cross-host
                     findings any more), or high findings spanning several techniques.
                     Risk follows the findings.
    suspicious    -- high detections that map to an attack technique, none of the above:
                     one admin change or a cleared log looks like this, and so does a
                     one-step attack. Risk is held at MEDIUM and the report says review.
    none          -- no high detection maps to any attack technique. Risk is held at LOW.
    Activity from a host's earlier name (provisioning) never counts."""
    def counts(f):
        try:
            return not graph.before_current_name(f)
        except Exception:                                   # noqa: BLE001
            return True
    hi = [f for f in findings if sev.at_least(f.severity, "high") and counts(f)]
    crit = [f for f in hi if f.severity == "critical"]
    # Routine background (a nightly vssadmin rotation, on a schedule) is not "high-impact
    # on its own": it is listed under Ongoing activity. As impact it set the case's
    # verdict and every model's opening line (2026-12-02 simulations).
    _bg = background(graph, findings) if (episodes_on() or stories_engine()) else {}
    _nrm = _title_normaliser(graph) if _bg else None
    _rare = _rare_entities(graph) if _bg else set()
    impact = [f for f in hi if _phase(f) in VERDICT_IMPACT_TACTICS
              and not (_bg and _is_background(f, _bg, _nrm) and not _rare.intersection(f.entity_ids or ()))]
    tools = [f for f in hi if _TOOL_RULE.search(f.title or "")]
    spread = [f for f in hi if f.kind == "cross_host"]
    techs = sorted({str(t).upper().split(".")[0] for f in hi for t in (f.mitre or [])})
    mapped = [f for f in hi if f.mitre or _phase(f) != "Unclassified"]

    named: set = set()
    calm = _CALM.get()      # Threat Hunting: the same reasons in plain words

    def short(t, n=60):                     # cut at a word, never mid-word ("Certi")
        return t if len(t) <= n else t[:n].rsplit(" ", 1)[0].rstrip(" —-,:(") + "…"

    def names(fs):
        # Each detection is named once in the line: Szechuan's three accounts were
        # listed under "high-impact" and again under "spanning hosts".
        fs = sorted(fs, key=lambda f: (f.kind == "cross_host", -sev.rank(f.severity)))  # account use last
        fresh = [f for f in fs if _clean_det(f.title) not in named]
        # TEST C: "Defender Alert (Severe)" three times in one list; IR listed "vssadmin
        # (recurring daily)" three times too (2026-12-03), so both modes name it once.
        fresh = list({_clean_det(f.title): f for f in reversed(fresh)}.values())[::-1]
        named.update(_clean_det(f.title) for f in fresh)
        shown = [short(_clean_det(f.title)) for f in fresh[:3]]
        return (_join_nat(shown) + (f" (+{len(fresh) - 3})" if len(fresh) > 3 else "")) if shown else ""

    def why(label, fs):
        n = names(fs) if calm else ""       # an incident report names the strongest once, at the end
        return label + (f": {n}" if n else "")
    reasons = []
    if crit:
        reasons.append(why(f"{len(crit)} critical finding(s)", crit))
    if impact:
        reasons.append(why("items that stand out on their own" if calm else f"{len(impact)} high-impact on their own", impact))
    if tools:
        reasons.append(why("known testing or admin tools" if calm else f"{len(tools)} that name an attack tool", tools))
    if spread:
        reasons.append(why(f"{len(spread)} high finding(s) spanning hosts", spread))
    if len(techs) >= VERDICT_BREADTH_TECHNIQUES:
        reasons.append(f"{len(techs)} distinct " + ("ATT&CK technique types" if calm else "attack techniques")
                       + " across the high findings")
    if reasons:
        # Nine rule names in the first sentence hid the three numbers a manager reads (2026-12-28).
        strong = [] if calm else sorted(crit or impact or tools or spread, key=lambda f: (f not in impact, f not in tools))
        if strong:
            reasons[-1] += f". The strongest: {names(strong)}"
        return {"level": "corroborated", "ceiling": None, "reasons": reasons,
                "line": ("**Assessment:** findings that need review: " if _CALM.get() else
                         "**Assessment:** corroborated attacker activity: ") + "; ".join(reasons) + "."}
    if mapped:
        why = (f"{len(mapped)} high detection(s) map to attack techniques ({names(mapped)}), but none is "
               f"high-impact on its own, none is critical and they span fewer than "
               f"{VERDICT_BREADTH_TECHNIQUES} techniques -- ordinary administration can look like this, "
               f"and so can a single attack step")
        return {"level": "suspicious", "ceiling": "medium", "reasons": [why],
                "line": f"**Assessment:** suspicious activity, not corroborated as an intrusion -- {why}. "
                        f"Review these detections before treating the environment as compromised."}
    why = ("no high-severity detection maps to an attack technique" if hi else
           "no high-severity detection in scope")
    return {"level": "none", "ceiling": "low", "reasons": [why],
            "line": f"**Assessment:** no attack evidence -- {why}; what remains reads as routine activity."}


def _exec_summary(graph, assets, findings, *, initial_access=None, window=None) -> str:
    """A plain-language, story-telling executive summary: what happened in the
    organization, how the adversary operated, how far it spread, and the bottom line.
    Deterministic — the live LLM replaces this with a richer narrative."""
    if not findings:
        return ("This investigation did not surface findings at or above the configured "
                "severity threshold within the selected window. No adversary activity is "
                "indicated; routine monitoring is sufficient.")
    # Rank by risk_score first (same order as the Identity Risk table + Attack
    # Assessment) so "most affected" is consistent everywhere in the report.
    hosts = sorted(assets, key=lambda a: (-(a.attrs.get("risk_score") or 0),
                                          -sev.rank(a.severity)))
    dets = _distinct(findings)
    crit = [f for f in dets if sev.at_least(f.severity, "critical")]
    high = [f for f in dets if f.severity == "high"]
    xh = [f for f in dets if f.kind == "cross_host"]
    affected = [a for a in assets if any(a.id in f.asset_ids for f in findings)]
    order = [lab for lab, _ in _ASSESS_TACTICS]
    fleet: dict = {}
    for a in assets:
        for lab in _host_tactics(findings, a.id):
            fleet.setdefault(lab, set()).add(a.label)
    objectives = [lab for lab in order if lab in fleet]
    tl = timeline(graph, window=window)
    # Dated rows only, and a row's END counts: undated rows sort last with an empty
    # ts, so a 757-day case read "activity runs around 2024-05-24".
    _starts = sorted(r["ts"] for r in tl if r.get("ts"))
    _ends = sorted((r.get("last") or r["ts"]) for r in tl if r.get("ts"))
    first_ts = _starts[0] if _starts else None
    last_ts = _ends[-1] if _ends else None

    bits = []
    verdict = case_verdict(graph, findings)
    sev_word = "critical" if crit else ("high" if high else "moderate")
    if verdict["ceiling"] == "medium" and sev_word in ("critical", "high"):
        sev_word = "moderate"
    elif verdict["ceiling"] == "low":
        sev_word = "low"
    calm = _CALM.get() or verdict["level"] != "corroborated"
    bits.append(
        f"{'This review covered activity' if calm else 'This investigation correlated suspicious activity'} across "
        f"**{_scope_count(assets, affected or assets)}** and surfaced "
        f"**{len(dets)} distinct detection(s)** ({len(crit)} critical, {len(high)} high"
        f"{', across ' + str(len(findings)) + ' Timeline rows' if len(findings) != len(dets) else ''})"
        + ('. ' if calm else ', ')
        + (f"The highest severity found is **{sev_word}**"
           + ((f" ({len(crit)} critical) — " + ("the linked chains come first." if story_finding_ids()
                                                  else "those come first under What to check.")) if crit else ".")
           if calm else f"placing the overall severity of this incident at **{sev_word}**."))
    if first_ts:
        span = (f"between `{first_ts}` and `{last_ts}`" if last_ts and last_ts != first_ts
                else f"around `{first_ts}`")
        bits.append("The earliest time-anchored activity runs " + span
                    + (f", with initial access estimated near `{initial_access}`." if initial_access
                       else "."))
    _sp_told = _STORIES.get() if stories_engine() else None
    _chains = (_sp_told or {}).get("stories") or []
    if _chains:
        # The stories already say which hosts and stages belong together; the sentences
        # below read every finding as one "environment-wide" intrusion (offline review,
        # 2026-12-03: "the adversary executed code across 45 of 45 hosts").
        _ch = sorted({h for st in _chains for h in st.get("hosts") or []})
        bits.append(f"The evidence links **{len(_chains)} chain(s)** of related steps on "
                    f"{len(_ch)} host(s); "
                    + ("they are listed first under Activity to look at closely" if calm
                       else "each is one phase below")
                    + ". The other detections are reviewed separately.")
        objectives, hosts, xh = [], [], []
    if objectives and calm:
        bits.append(f"Across the environment the detections show {_tac_nouns(objectives)}; each is "
                    f"worth checking with the host's user or IT.")
    elif objectives:
        did = _join_nat([_TACTIC_VERB.get(l, l.lower()) for l in objectives])
        bits.append(f"Across the environment the adversary {did} — consistent with a "
                    f"hands-on-keyboard intrusion rather than isolated, unrelated alerts."
                    if (crit or high) and verdict["level"] == "corroborated" else
                    f"Across the environment the observed activity involved {did}.")
    if hosts:
        w = hosts[0]
        wt = [lab for lab in order if lab in _host_tactics(findings, w.id)]
        nf = sum(1 for f in dets if w.id in f.asset_ids)
        if calm:
            bits.append(f"**{w.label}** ({w.severity}, {nf} distinct detection(s)) has the most "
                        f"findings" + (", covering " + _tac_nouns(wt[:5]) if wt else "") + ".")
        else:
            focus = (" — the focal point, where activity spanned " + _tac_nouns(wt[:5])) if wt else ""
            bits.append(f"**{w.label}** ({w.severity}, {nf} distinct detection(s)) is the most affected "
                        f"system{focus}.")
    if xh and calm:
        bits.append(f"**{len(xh)} finding(s)** involve more than one host. That is often shared "
                    f"admin accounts or tools; check that it is expected.")
    elif xh:
        bits.append(f"Critically, **{len(xh)} finding(s)** correlate across multiple hosts — "
                    f"evidence the activity spread laterally or shares adversary infrastructure, "
                    f"so this should be treated as an environment-wide event, not single-host alerts.")
    if (crit or high) and verdict["level"] == "corroborated" and calm:
        _chains = bool(((_STORIES.get() if stories_engine() else None) or {}).get("stories"))
        bits.append(("**Bottom line:** start with the linked chains under Activity to look at closely, "
                     "then the items under What to check" + (", the critical finding(s) first" if crit else "")
                     if _chains else "**Bottom line:** start with the items under What to check"
                     + (", the critical finding(s) first" if crit else ""))
                    + ". If a check cannot explain what was seen, raise it with the security team.")
    elif (crit or high) and verdict["level"] == "corroborated":
        bits.append("**Bottom line:** immediate containment of the priority hosts and a "
                    "deeper forensic review (memory, full timeline) are recommended before "
                    "the adversary consolidates access further.")
    return verdict["line"] + "\n\n" + " ".join(bits)




def narrative_md(graph, *, window=None, min_severity="informational",
                 initial_access=None, case_name="Case") -> str:
    """The LLM-REPLACEABLE prose: exec summary, incident overview, attack narrative.
    When the real LLM is wired it regenerates this from ``distilled()`` — the
    deterministic fact tables in ``facts_md`` are never sent to it."""
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    def _w(v, dflt):
        return f"`{fmt_ts(v) or v}`" if v else dflt
    win = (f"{_w((window or {}).get('start'), 'open')} → {_w((window or {}).get('end'), 'now')}"
           if window else "all")
    out: list[str] = [f"# Incident Case Report — {case_name}\n"]
    # "unknown" read as a claim that nothing showed the way in (Szechuan had an RDP logon
    # from a public address); the automatic estimate just did not pick one.
    out.append(f"_Scope: {_scope_count(assets)} · window {win} · initial access ≈ "
               f"{('`' + str(initial_access) + '`') if initial_access else 'not estimated automatically'} · severity ≥ {min_severity} · "
               f"{len(findings)} findings_\n")
    if _CALM.get():
        sit = _situation_md(graph, assets, findings, window=window, min_severity=min_severity)
        if sit:
            out.append(sit)
    out.append("## Executive Summary\n")
    out.append(_exec_summary(graph, assets, findings,
                             initial_access=initial_access, window=window) + "\n")
    if not _CALM.get():                      # Threat Hunting says it under Current situation
        grp = _groups_md(graph, window=window, min_severity=min_severity)
        if grp:
            out.append(grp)
        est = _estimates_md(findings)
        if est:
            out.append(est)
    # NOTE: the deterministic "Incident Overview" + phase-grouped "Attack Narrative"
    # were removed — they duplicated the Executive Summary + the single Timeline. The
    # live-LLM path replaces this whole function with a real narrative.
    return "\n".join(out)


_STATE_LABEL = {"true_positive": "True Positive", "false_positive": "False Positive",
                "known": "Known (IT-confirmed)", "pending": "Pending"}


def _analyst_validations_md(graph, dispositions, validations) -> str:
    """What the analyst decided in the Timeline — so the report reflects the triage
    (confirmed real, dismissed as FP, or IT-acknowledged). Integration point with
    the Timeline tab."""
    title_of = {**part_titles(graph), **{f.id: f.title for f in graph.findings}}
    buckets = {"true_positive": [], "false_positive": [], "known": []}
    # One source with the Timeline: a re-opened verdict is not listed as dismissed,
    # and a chat "malicious" lands under True positive (it used to fall into FP).
    for fid, r in analyst_verdicts(dispositions, validations, graph).items():
        buckets[r["status"]].append(title_of.get(fid, str(fid)))
    people = identity_verdict_lines(graph)
    # Events the analyst added by hand ("IT pushed a GPO at 14:05"). They reached
    # every model call but not this report — the one an air-gapped box writes.
    manual = sorted(getattr(graph, "manual_events", None) or [], key=lambda e: e.get("ts") or "")
    if not any(buckets.values()) and not people and not manual:
        return ""
    out = ["## Analyst Validations\n",
           "_Operator triage from the Timeline. False-positive and known/expected "
           "items are suppressed from risk scoring._\n"]
    for st in ("true_positive", "false_positive", "known"):
        items = buckets[st]
        if items:
            out.append(f"**{_STATE_LABEL[st]} ({len(items)}):**")
            out += [f"- {t}" for t in items[:20]]
            out.append("")
    for verdict, label in (("compromised", "Identities marked compromised"),
                           ("not_compromised", "Identities marked not compromised")):
        items = [ln for v, ln in people if v == verdict]
        if items:
            out.append(f"**{label} ({len(items)}):**")
            out += [f"- {t}" for t in items[:20]]
            out.append("")
    if manual:
        out.append(f"**Events added by the analyst ({len(manual)}):**")
        for e in manual[:30]:
            sevs = f" [{e['severity']}]" if e.get("severity") else ""
            note = f" — {e['notes']}" if e.get("notes") else ""
            out.append(f"- `{e.get('ts') or 'no time'}` · {e.get('host') or '-'} · {e.get('title')}{sevs}{note}")
        out.append("")
    return "\n".join(out)


def identity_verdict_lines(graph) -> list:
    """[(verdict, "kobia — CORP\\kobia, kobia@corp")] from the analyst's Identities
    verdicts (store.view_graph carries them on the graph). Accounts no longer in
    the graph are skipped; a person with none left is not listed."""
    out = []
    for r in (getattr(graph, "identity_verdicts", None) or []):
        labels = list(dict.fromkeys(graph.entities[a].label for a in (r.get("accounts") or [])
                                    if a in graph.entities))   # "adim_std, adim_std, …" once
        if labels and r.get("verdict") and not r.get("needs_review"):     # an id several objects claim
            out.append((r["verdict"], f"{r.get('name') or labels[0]} — {', '.join(labels[:6])}"))
    return out


# Threat Hunting: the items a calm review must still put first. A plain "the critical
# finding needs review" hid a keylogger, LSASS access and remote execution on APT29.
_LOOK_FIRST = _tf_re.compile(
    r"lsass|mimikatz|credential|keylog|keystroke|psexec|winrm|invoke-command|remote (?:exec|service)|"
    r"sdelete|secure delet|wip(?:e|ing)|getsystem|named pipe|defender|real-time protection|"
    r"antivirus|ransom|lockbit|shadow cop|encrypt|log (?:file )?clear|eventlog clear|"
    r"event log(?:ging)?|malicious powershell|frombase64|shellcode|keylog", _tf_re.I)


_PLAIN = (   # (pattern, what a manager reads); first match wins
    # By what the rule detects (#59): an Office installer loading the shadow-copy library read
    # "files may have been encrypted or recovery copies removed" on a clean machine.
    (r"ransom|lockbit|encrypt", "files may have been encrypted"),
    (r"(?:delet|remov|wipe|resize)\w*.{0,40}shadow cop|shadow cop\w*.{0,40}(?:delet|remov|wipe|resize)",
     "recovery copies (shadow copies) were removed"),
    (r"shadow cop|\bvss", "a program used the shadow-copy service (backups and installers do this; "
                          "so does an attacker copying locked files)"),
    (r"keylog|keystroke", "keystrokes were recorded"),
    (r"inject|hollow", "code was injected into a running program"),
    (r"lsass|mimikatz|credential|sekurlsa|hashdump", "a program read the memory that holds passwords"),
    (r"getsystem|named pipe", "a service was created to gain SYSTEM rights"),
    (r"defender|real-time protection|antivirus|tamper", "antivirus protection was turned off or changed"),
    (r"log (?:file )?clear|eventlog clear|event log", "event logs were cleared or turned off"),
    (r"psexec|winrm|invoke-command|remote (?:exec|service)", "commands were run on another computer"),
    (r"sdelete|secure delet|wip(?:e|ing)", "files were securely deleted"),
    (r"frombase64|malicious powershell|shellcode|encoded", "a hidden PowerShell script ran"),
    (r"service install|new service|service creation", "a new service was installed"),
)


def _plain(title):
    t = (title or "").lower()
    if t.startswith("burst of"):     # a burst's title lists member rules; one of them is not what it is
        return None
    return next((txt for rx, txt in _PLAIN if _tf_re.search(rx, t)), None)


# Machine accounts (NAME$) and Windows' own accounts sign in on every host; naming
# them as "the user" would send the reader to nobody.
_BUILTIN_ACCOUNT = _tf_re.compile(r"(\$$|(^|\\)(system|local service|network service|anonymous logon|"
                                  r"dwm-\d+|umfd-\d+|-)$)", _tf_re.I)
_INTERACTIVE = {"2", "10", "11", "interactive", "remoteinteractive", "cachedinteractive"}


def _main_users(graph) -> dict:
    """{asset_id: account label} -- the account with the most interactive logons on
    each host (then the most logons of any kind), built-in and machine accounts
    left out. A hint for whom to ask, not a claim about who did what."""
    from collections import Counter
    acc = {e.id: e for e in graph.by_type("account")}
    per: dict = {}
    for r in graph.relationships:
        e = acc.get(r.src)
        if r.kind != "authenticated" or e is None:
            continue
        lab = (e.label or "").strip()
        if not lab or _BUILTIN_ACCOUNT.search(lab):
            continue
        lt = str((r.attrs or {}).get("logon_type") or "").replace("_", "").replace(" ", "").lower()
        per.setdefault(r.dst, Counter())[lab] += (1000 if lt in _INTERACTIVE or "interactive" in lt else 0) \
            + int(e.attrs.get("logon_count") or 1)
    return {a: c.most_common(1)[0][0] for a, c in per.items()}


def _who_to_ask(title, host):
    """Who can say whether this was expected, by what the detection is about."""
    t = (title or "").lower()
    if any(k in t for k in ("defender", "real-time protection", "antivirus", "tamper")):
        return "the endpoint or antivirus team"
    if any(k in t for k in ("lsass", "mimikatz", "credential", "kerberos", "ticket", "logon", "account")):
        return "the account owners and the domain admins"
    if any(k in t for k in ("service", "task", "getsystem", "named pipe", "autorun", "startup")):
        return f"the team that manages {host}"
    if any(k in t for k in ("ransom", "lockbit", "encrypt", "shadow cop")):
        return "IT (whoever owns backups) and the security team"   # no "today": calm, same severity
    return f"whoever was signed in to {host} and IT"


# Threat Hunting "Look at these first": for each kind, why it could matter and why it
# could be normal -- one line each, so an offline report gives the reader something to
# weigh, not only a rule name (adatum, 2026-12-02: "it doesn't show anything").
_WHY = (   # (pattern, could matter, could be normal); first match wins
    (r"ransom|lockbit|encrypt|shadow cop", "removing recovery copies is a step taken before files are encrypted",
     "backup software and disk clean-up also remove old copies"),
    (r"keylog|keystroke", "recorded keystrokes can capture passwords",
     "some monitoring or accessibility software records input"),
    (r"hacktool|rubeus|cobalt|wsass|sharphound|bloodhound|impacket",
     "a known attack or testing tool ran on the computer",
     "an authorised security test uses the same tools: ask whether one was running then"),
    (r"inject|hollow", "programs are hidden inside legitimate ones this way",
     "security, monitoring and some update tools hook into other programs"),
    (r"lsass|mimikatz|credential|sekurlsa|hashdump", "passwords read from memory can be used on other computers",
     "security tools, a penetration test or a backup agent may read it"),
    (r"getsystem|named pipe", "SYSTEM rights give full control of the computer",
     "installers and management agents run services as SYSTEM"),
    (r"defender|real-time protection|antivirus|tamper", "protection is often switched off before running other tools",
     "IT changes antivirus settings while troubleshooting or installing software"),
    (r"log (?:file )?clear|eventlog clear|event log", "clearing logs removes the record of what happened",
     "log-size policies and maintenance scripts clear logs too"),
    (r"psexec|winrm|invoke-command|remote (?:exec|service)|\brdp\b",
     "running commands on other computers is how activity spreads",
     "admins and deployment tools do this every day"),
    (r"sdelete|secure delet|wip(?:e|ing)", "secure deletion removes files for good",
     "privacy and disk-cleaning tools do this on purpose"),
    (r"frombase64|malicious powershell|shellcode|encoded|base64",
     "hidden scripts are a common way to run tools unnoticed",
     "management agents and installers often run encoded PowerShell"),
    (r"service install|new service|service creation|service path|service name",
     "a new service keeps a program running after restarts",
     "software installs and updates add services"),
)


def _why(title):
    return next(((m, n) for rx, m, n in _WHY if _tf_re.search(rx, title or "", _tf_re.I)),
                ("the rule flags this as unusual for the computer",
                 "admin work or installed software can match the same rule"))


def _look_first(graph, findings, limit=8) -> list:
    """One line per detection, with every host it was on (getsystem on Szechuan's two
    hosts was named for the DC only)."""
    from collections import OrderedDict
    groups: "OrderedDict[str, list]" = OrderedDict()
    for f in sorted(findings, key=lambda f: (-sev.rank(f.severity), f.ts or "")):
        if (f.kind == "cross_host" or not sev.at_least(f.severity, "high")
                or graph.before_current_name(f)):
            continue
        if f.severity == "critical" or _LOOK_FIRST.search(f.title or ""):
            key = _tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title))   # one row per rule
            groups.setdefault(key, []).append(f)
    picked = []
    users = _main_users(graph) if groups else {}
    # Within a severity, what the decision model thinks is malicious first (stable: no
    # estimates, no change).
    order = sorted(groups.items(), key=lambda kv: (-max(sev.rank(f.severity) for f in kv[1]),
                                                   _est_rank(kv[1])))
    for name, fs in order[:limit]:
        hosts = list(dict.fromkeys(_host_label(graph, a) for f in fs for a in (f.asset_ids or []))) or ["the host"]
        aids = list(dict.fromkeys(a for f in fs for a in (f.asset_ids or [])))
        user = users.get(aids[0]) if len(aids) == 1 else None
        _t = fmt_ts(min((f.ts for f in fs if f.ts), default=None))
        when = f"{_t[:10]} {_t[11:16]} UTC" if _t else ""     # prose: to the minute, no "T"
        worst = max(fs, key=lambda f: sev.rank(f.severity)).severity
        name_s = name if len(name) <= 90 else name[:90].rsplit(" ", 1)[0] + "…"
        where = ", ".join(hosts[:3]) + (f" (+{len(hosts) - 3})" if len(hosts) > 3 else "")
        what = _plain(fs[0].title)
        head = f"**{what[:1].upper() + what[1:]}** on {where}" if what else f"**{name_s}** on {where}"
        picked.append(f"- {head}" + (f" (first `{when}`, {worst})" if when else f" ({worst})")
                      + (f" — rule: {name_s}." if what else ".")
                      + " _Could matter:_ {}. _Could be normal:_ {}.".format(*_why(fs[0].title))
                      + f" Ask {(user + ' (most logons there) or ') if user else ''}"
                      + f"{_who_to_ask(fs[0].title, hosts[0] if len(hosts) == 1 else 'these computers')}"
                      " whether this was expected."
                      # A daily repeat is usually a scheduled job (backup, maintenance): say so,
                      # or "files may have been encrypted" reads as an emergency every morning.
                      + (" It repeats on a schedule, which often points to a backup or maintenance job."
                         if any(getattr(f, "recurring", None) or "(recurring" in (f.title or "") for f in fs) else "")
                      + _est_note(fs))
    return picked


# Threat Hunting "Areas to review": one group per kind of activity, first match wins.
# (label, title pattern, who can say whether it was expected)
_AREAS = (
    ("Remote access and admin tools",
     r"anydesk|teamviewer|radmin|screenconnect|splashtop|remote desktop|\brdp\b|psexec|winrm|"
     r"invoke-command|wmic|remote (?:exec|service)|\brmm\b|vnc\b",
     "IT and whoever uses remote access on these computers"),
    ("Passwords and accounts",
     r"lsass|mimikatz|credential|password|logon|account|kerberos|ticket|admin(?:s)? gr|group|sam\b",
     "the account owners and the domain admins"),
    ("Security controls (antivirus, logging)",
     r"defender|antivirus|real-time|tamper|log (?:file )?clear|eventlog|event log|audit|firewall|amsi|\betw\b",
     "the endpoint or antivirus team"),
    ("Backups and recovery copies",
     r"shadow cop|vssadmin|wbadmin|bcdedit|backup|recovery",
     "IT (whoever owns backups)"),
    ("Services, tasks and startup",
     r"service|scheduled task|\btask\b|startup|autorun|run key|persist",
     "the team that manages these computers"),
    ("Scripts and code execution",
     r"powershell|script|\bcmd\b|mshta|rundll|wscript|cscript|base64|encoded|lolbin|execution|inject|shellcode",
     "whoever was signed in, and IT"),
    ("Files and tools on many hosts",
     r"renamed binary|known tool|shared binary|copied as|\b7z|archive|download",
     "IT (software inventory)"),
)
_ROUTINE = ("Repeats on a schedule — probably routine, confirm once",
            "IT: name the job that runs it (backup, update, inventory)")


def _area_groups(findings):
    """{area label: findings} -- medium and above, one area per finding, first match wins."""
    from collections import OrderedDict
    groups: "OrderedDict[str, list]" = OrderedDict((lbl, []) for lbl, _, _ in _AREAS)
    groups[_ROUTINE[0]] = []
    groups["Other detections"] = []
    for f in findings:
        if f.kind == "dispositioned" or not sev.at_least(f.severity, "medium"):
            continue
        t = (f.title or "").lower()
        if getattr(f, "recurring", None) or "(recurring" in t:
            groups[_ROUTINE[0]].append(f)
            continue
        lbl = next((lbl for lbl, rx, _ in _AREAS if _tf_re.search(rx, t)), "Other detections")
        groups[lbl].append(f)
    return groups


# What the collection held, by kind: "nothing stood out" is said only for an area whose
# evidence was actually collected (no ransomware sign means nothing without event logs).
_EVIDENCE_KINDS = (
    ("event logs", r"hayabusa|evtx|eventlog|sigma|journal|syslog|accountusage|rdpauth"),
    ("programs and files", r"mft|amcache|binaryrename|prefetch|applications|hijack|lnk|untrusted|usn"),
    ("running processes", r"pstree|pslist|malfind|process|namedpipe|netstat"),
    ("local accounts", r"\bsam\b|forensics\.sam|users"),
    ("browser history", r"webhistory|browser|chrome|edge|firefox"),
    ("PowerShell history", r"psreadline|isesave|autosave"),
)
_AREA_NEEDS = {"Files and tools on many hosts": "programs and files"}     # every other area: event logs


def _situation_md(graph, assets, findings, *, window=None, min_severity="informational") -> str:
    """Threat Hunting, offline: what the review found, what was checked and what looked
    normal, in the first screen and before any list. A report of 181 detections that
    never said what they meant read as "it doesn't show anything" (adatum, 2026-12-02)."""
    arts = {str(e.attrs.get("artifact") or "").lower() for e in graph.entities.values()
            if e.attrs.get("artifact")}
    kinds = [k for k, rx in _EVIDENCE_KINDS if any(_tf_re.search(rx, a) for a in arts)]
    _told = story_finding_ids()
    _sp = _STORIES.get() if _told else None
    _n = len((_sp or {}).get("stories") or [])
    # Counted as What to check lists them: a chain's steps are under Activity to look at
    # closely, not there ("3 items listed first under What to check" over an empty list).
    first = _look_first(graph, [f for f in findings if f.id not in _told] if _told else findings, limit=99)
    groups = _area_groups(findings)
    dets = _distinct([f for fs in groups.values() for f in fs])
    shown = min(len(first), 8)                       # what _recommendations_md lists
    _name = lambda f: _tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title))
    if _n:
        status = (f"**{_n} linked chain(s)** of related steps come first, under **Activity to look at "
                  "closely**." + (f" Then {min(len(first), 8)} other item(s) under **What to check**." if first else "")
                  + " The other detections are grouped by kind under Areas to review.")
    elif not dets:
        status = "Nothing at medium severity or above was found in the collected evidence."
    elif first and len(first) > shown:
        # "99 items need a short answer" read as a to-do list nobody can finish: lead with
        # the few to answer first and say where the rest are.
        status = (f"**Start with {shown} item(s)** under **What to check**: they matter most. "
                  f"{len(first)} detections in all need a short answer from their owners; the rest "
                  "are grouped by kind under Areas to review.")
    elif first:
        status = (f"**{len(first)} item(s)** need a short answer from their owners before this review "
                  f"can be closed; " + ("they are" if shown == len(first) else f"the {shown} most important are")
                  + " listed first under **What to check**. The other detections are grouped by kind "
                  "under Areas to review.")
    else:
        status = ("Nothing here needs an urgent answer; the detections below are worth a routine look "
                  "with the people named.")
    notes = []
    rout = len({_name(f) for f in groups[_ROUTINE[0]]})              # counted as Areas to review counts
    tools = len({_name(f) for f in groups["Files and tools on many hosts"]})
    if rout:
        notes.append(f"{rout} detection(s) repeat on a schedule, which usually means a job "
                     f"(backup, update, inventory)")
    if tools:
        notes.append(f"{tools} concern tools or files found on several hosts, often admin or "
                     f"security software")
    dated = sorted(keys.norm_ts(f.ts) for f in findings if f.ts)
    span = f"; evidence from {dated[0][:10]} to {dated[-1][:10]}" if dated else ""
    clean = [lbl for lbl, _, _ in _AREAS
             if not groups[lbl] and _AREA_NEEDS.get(lbl, "event logs") in kinds]
    out = ["## Current situation\n", status + (" " + "; ".join(notes) + "." if notes else "") + "\n",
           f"**What was checked:** {_scope_count(assets)}"
           + (f"; {', '.join(kinds)}" if kinds else "") + span + ".\n"]
    if clean:
        out.append("**Nothing stood out in:** " + "; ".join(l[:1].lower() + l[1:] for l in clean) + ".\n")
    grp = _groups_md(graph, window=window, min_severity=min_severity)
    if grp:
        out.append(grp)
    est = _estimates_md(findings)
    if est:
        out.append(est)
    return "\n".join(out)


# SECTION BUDGETS, not organisation sizes: a section condenses only when its own content
# overflows, so a 5-host and a 500-host case follow one rule and nothing jumps at a host
# count. A 69-host hunt was 80k characters of every host and indicator (2026-12-02).
HOST_LINES_MAX = 10            # Activity Assessment host lines
TABLE_ROWS_MAX = 25            # indicator / cross-host rows before rarest-first + "N more"
AREA_HOSTS_SHOWN = 5           # an area naming more hosts than this shows unusual vs common
COMMON_HOST_SHARE = 0.25       # on this share of hosts or more: common, said in one line


def _common_at(n_hosts) -> int:
    return max(3, int(COMMON_HOST_SHARE * n_hosts + 0.999))


def _areas_md(graph, findings) -> str:
    """Threat Hunting: the case's detections grouped by kind, each with where, how much,
    the top rules and who to ask. Replaces phases, which read as a campaign."""
    from collections import Counter
    groups = _area_groups(findings)
    who = {lbl: w for lbl, _, w in _AREAS}
    who[_ROUTINE[0]] = _ROUTINE[1]
    who["Other detections"] = "IT"
    out = ["## Areas to review\n",
           "_The detections grouped by kind. Severities are as found; each group says who can "
           "confirm whether it was expected._\n"]
    total = len({a for f in findings for a in (f.asset_ids or ())})
    common = _common_at(total)
    shown = 0
    for lbl, fs in groups.items():
        if not fs:
            continue
        shown += 1
        names = Counter(_tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)) for f in fs)
        hosts = Counter(_host_label(graph, a) for f in fs for a in (f.asset_ids or []))
        tally = _sev_tally(_distinct(fs))
        sevs = ", ".join(f"{tally[lv]} {lv}" for lv in reversed(sev.LEVELS) if tally.get(lv))
        worst = {n: max((sev.rank(f.severity) for f in fs
                         if _tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)) == n), default=0)
                 for n in names}
        top = sorted(names, key=lambda n: (-worst[n], -names[n]))[:3]
        top_s = "; ".join((n if len(n) <= 70 else n[:70].rsplit(" ", 1)[0] + "…") + (f" ×{names[n]}" if names[n] > 1 else "")
                          for n in top)
        hs = [h for h, _ in hosts.most_common(5)]
        host_s = ", ".join(hs) + (f" (+{len(hosts) - 5} more)" if len(hosts) > 5 else "")
        if len(hosts) > AREA_HOSTS_SHOWN:
            # The host list would be cut anyway: say what is UNUSUAL instead. A rule on 61
            # of 69 hosts is tooling or policy; the same area's rule on two hosts is the
            # question worth asking. "Burst of N detections" rows are made of rules
            # already counted, so they are not listed as rules of their own.
            rh: dict = {}
            for f in fs:
                if (f.title or "").startswith("Burst of"):
                    continue
                rh.setdefault(_tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)), set()).update(
                    _host_label(graph, a) for a in (f.asset_ids or []))
            worst = {**worst, **{n: max((sev.rank(f.severity) for f in fs if _tf_re.sub(
                r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)) == n), default=0) for n in rh if n not in worst}}
            rare_r = sorted((n for n in rh if len(rh[n]) < common),
                            key=lambda n: (-worst[n], -names.get(n, 0)))   # as "Most seen" was
            wide_r = sorted((n for n in rh if len(rh[n]) >= common), key=lambda n: -len(rh[n]))
            parts = []
            if rare_r:
                seen_r, lines_r = set(), []
                for n in rare_r:                 # two names that cut to the same text: once
                    t_ = f"{_cut(n, 60)} on {', '.join(sorted(rh[n])[:3])}" + (f" (+{len(rh[n]) - 3})" if len(rh[n]) > 3 else "")
                    if t_ not in seen_r:
                        seen_r.add(t_)
                        lines_r.append(t_)
                parts.append("Unusual: " + "; ".join(lines_r[:3])
                             + (f" (+{len(rare_r) - 3} more rule(s))" if len(rare_r) > 3 else "") + ".")
            if wide_r:
                parts.append(f"On many hosts: {len(wide_r)} rule(s), e.g. {_cut(wide_r[0], 60)} on "
                             f"{len(rh[wide_r[0]])} of {total} hosts — usually tooling or policy, confirm once.")
            out.append(f"- **{lbl}** — {len(names)} detection(s) ({sevs}) on {len(hosts)} host(s). "
                       + " ".join(parts) + f" Ask {who[lbl]}.")
            continue
        out.append(f"- **{lbl}** — {len(names)} detection(s) ({sevs}) on {len(hosts)} host(s): {host_s}. "
                   f"Most seen: {top_s}. Ask {who[lbl]}.")
    if not shown:
        return ""
    out.append("")
    return "\n".join(out)


BURST_HOURS = 6        # a tight cluster inside a hunt: this long or shorter ...
BURST_MAX_HOSTS = 5    # ... on this many hosts or fewer ...
BURST_MIN_HIGH = 5     # ... with a critical, or this many different high detections


def _story_bursts_md(sp) -> str:
    """"Activity to look at closely" from the attacker stories, one block each, in the
    words the time bursts used."""
    out = []
    for st in sp.get("stories") or []:
        steps = st.get("steps") or []
        a, b = fmt_ts(st.get("start")), fmt_ts(st.get("end"))
        when = (f"{a[:10]}, {a[11:16]}–{b[11:16]} UTC" if a[:10] == b[:10]
                else f"{a[:16].replace('T', ' ')} – {b[:16].replace('T', ' ')} UTC")
        names = list(dict.fromkeys(_clean_det(s.get("title") or "") for s in steps))
        crit = sum(1 for s in steps if s.get("severity") == "critical")
        hosts = st.get("hosts") or []
        host_s = (", ".join(hosts[:5]) + (f" (+{len(hosts) - 5} more)" if len(hosts) > 5 else "")) if hosts \
            else "no host (cloud or mailbox)"
        what = list(dict.fromkeys(p for p in (_plain(n) for n in names) if p))
        accs = sorted({x for s in steps for x in s.get("accounts") or []})
        # The indicators the link rests on and what is new or off-hours: the line named accounts
        # only, and the shared domain, the new laptop and the night hours were nowhere (#83).
        inds = sorted({x.strip() for w in st.get("evidence") or [] if w.startswith("shares ")
                       for x in w[7:].split(",") if x.strip() and "\\" not in x and x.strip() not in accs})
        # Hours before "first appears" lines: the night-hours fact was the 4th and was cut (round 4).
        _so = st.get("stands_out") or []
        odd = ([x for x in _so if "first appear" not in x] + [x for x in _so if "first appear" in x])[:4]
        out.append(f"- **{when}** on {host_s} — {len(names)} different detection(s)"
                   + (f", {crit} critical" if crit else "") + ", linked by the evidence"
                   + (" (" + "; ".join(([f"accounts: {', '.join(accs[:3])}"] if accs else [])
                                       + ([f"indicators: {', '.join(inds[:3])}"] if inds else [])) + ")"
                      if accs or inds else "") + ". "
                   + (("Stands out: " + "; ".join(odd) + ". ") if odd else "")
                   + ((what[0][:1].upper() + what[0][1:] + ("; " + "; ".join(what[1:3]) if len(what) > 1 else "") + ". ") if what else "")
                   + "Rules: " + "; ".join(n if len(n) <= 70 else n[:70].rsplit(" ", 1)[0] + "…" for n in names[:4])
                   + (f" (+{len(names) - 4})" if len(names) > 4 else "") + ".")
    if not out:
        return ""
    return "\n".join(["## Activity to look at closely\n",
                      "_Detections the evidence links into one chain (a shared rare account or "
                      "indicator, a logon from one host to the next). Worth checking first with "
                      "whoever was working on them at that time._\n"] + out + [""])


def _bursts_md(graph, findings, limit=3) -> str:
    """Threat Hunting: the exception to "no phases". Activity that really clusters --
    a critical, or several different high detections on a few hosts within hours --
    gets a dated block at the top, so an attack during a hunt still stands out.
    With the stories engine the blocks are the attacker stories."""
    from datetime import datetime, timedelta
    sp = _STORIES.get()
    if sp is not None and stories_engine():
        return _story_bursts_md(sp)
    rows = []
    # The background the episodes set aside is not a burst either (one fleet-wide rule
    # firing at 01:32 on every host is routine, not "close together").
    _bg = background(graph, findings) if episodes_on() else {}
    _norm = _title_normaliser(graph)
    for f in findings:
        if (f.kind in ("cross_host", "dispositioned") or not f.ts or not sev.at_least(f.severity, "high")
                or graph.before_current_name(f) or getattr(f, "recurring", None)
                or (_bg and _is_background(f, _bg, _norm))):
            continue
        t = keys.norm_ts(f.ts)
        try:
            rows.append((datetime.fromisoformat(t), f))
        except Exception:                                   # noqa: BLE001
            continue
    rows.sort(key=lambda r: r[0])
    import bisect
    times = [r[0] for r in rows]
    span, picked, used = timedelta(hours=BURST_HOURS), [], set()
    for _round in range(limit):
        best = None
        for i in range(len(rows)):
            # Windows start at a TIME, with every row at that time in them: starting
            # mid-tie cut a fleet-wide event (one alert on 12 hosts at 01:32) into
            # "bursts" of 5 hosts.
            if (i and times[i] == times[i - 1]) or id(rows[i][1]) in used:
                continue
            j = bisect.bisect_right(times, times[i] + span)
            win = [r for r in rows[i:j] if id(r[1]) not in used]
            hosts = {a for _, f in win for a in (f.asset_ids or [])}
            crit = sum(1 for _, f in win if f.severity == "critical")
            highs = {_clean_det(f.title) for _, f in win}
            if not hosts or len(hosts) > BURST_MAX_HOSTS or not (crit or len(highs) >= BURST_MIN_HIGH):
                continue
            score = (crit, len(highs))
            if best is None or score > best[0]:
                best = (score, win, hosts)
        if not best:
            break
        _, win, hosts = best
        used.update(id(f) for _, f in win)
        picked.append((win, hosts))
    if not picked:
        return ""
    out = ["## Activity to look at closely\n",
           "_Several detections close together on a few computers. Worth checking first with "
           "whoever was working on them at that time._\n"]
    for win, hosts in sorted(picked, key=lambda p: p[0][0][0]):
        a, b = win[0][0], win[-1][0]
        when = f"{a:%Y-%m-%d}, {a:%H:%M}–{b:%H:%M} UTC" if a.date() == b.date() else f"{a:%Y-%m-%d %H:%M} – {b:%Y-%m-%d %H:%M} UTC"
        names = list(dict.fromkeys(_clean_det(f.title) for _, f in win))
        crit = sum(1 for _, f in win if f.severity == "critical")
        host_s = ", ".join(sorted(_host_label(graph, h) for h in hosts))
        what = list(dict.fromkeys(p for p in (_plain(n) for n in names) if p))
        out.append(f"- **{when}** on {host_s} — {len(names)} different detection(s)"
                   + (f", {crit} critical" if crit else "") + ". "
                   + ((what[0][:1].upper() + what[0][1:] + ("; " + "; ".join(what[1:3]) if len(what) > 1 else "") + ". ") if what else "")
                   + "Rules: " + "; ".join(n if len(n) <= 70 else n[:70].rsplit(" ", 1)[0] + "…" for n in names[:4])
                   + (f" (+{len(names) - 4})" if len(names) > 4 else "") + ".")
    out.append("")
    return "\n".join(out)


def _recommendations_md(graph, findings, assets) -> str:
    """Actionable, deterministic next steps derived from the findings (containment →
    eradication → credentials → network → patching → deeper collection → evidence)."""
    recs: list[tuple] = []
    # The SAME order as the Risk tab (score_assets_over on these findings): it used to
    # sort by tier alone and cut at 6 in graph order, so it named ALClient04 (#7)
    # and left out ALCA01 (#5). Every critical host is always named.
    from .correlate import score_assets_over
    sc = score_assets_over(assets, findings, len(assets))
    ranked = sorted(assets, key=lambda a: (-(sc.get(a.id) or {}).get("risk_score", 0),
                                           -(sc.get(a.id) or {}).get("risk_intensity", 0)))
    hot = [a for a in ranked if sev.at_least((sc.get(a.id) or {}).get("severity") or "informational", "high")]
    crit = [a for a in hot if (sc.get(a.id) or {}).get("severity") == "critical"]
    # The linked chains' hosts first, in story order (#63), then the other critical and high
    # hosts -- every one of them: containment named 4 of 24 hosts on the 108-host lab (#68).
    _sp = _STORIES.get() if stories_engine() else None
    _first = [h for st in (_sp or {}).get("stories") or [] for h in st.get("hosts") or []]
    _rank = {h: i for i, h in enumerate(dict.fromkeys(_first))}
    hot = sorted(hot, key=lambda a: (_rank.get(a.label, len(_rank)),
                                     0 if a in crit else 1))
    # Name the chains' hosts and the critical ones; COUNT the other high hosts. Naming every
    # high host made "Check first" list all 70 hosts of a busy hunt and containment the whole
    # 108-host fleet (round-3 review). Without chains: the top six by risk, as before.
    _named = [a for a in hot if a.label in _rank or a in crit] if _rank else hot[:max(6, len(crit))]
    _rest = len(hot) - len(_named)
    _hot_names = compact_hosts([a.label for a in _named]) + (
        [f"and {_rest} other host(s) with high findings (see Host Risk)"] if _rest else [])
    calm = _calm_here(graph, findings)
    if hot and calm:
        recs.append(("Check first", "Review these hosts first: " + ", ".join(_hot_names[:15])
                     + (f" and {len(_hot_names) - 15} more" if len(_hot_names) > 15 else "")
                     + "." + (" Critical finding(s) are on " + ", ".join(compact_hosts([a.label for a in crit])[:8])
                              + "; check them in the same pass." if crit else "")
                     + " If a check cannot explain what was seen, raise it with the security team."))
    elif hot:
        recs.append(("Containment", "Isolate the affected host(s) from the network pending "
                     "eradication, the linked chains' hosts first: " + ", ".join(_hot_names[:15])
                     + (f" and {len(_hot_names) - 15} more" if len(_hot_names) > 15 else "") + "."))
    # Every way of staying: the list missed a detected Run key, a WMI subscription and a
    # Startup item because their titles said none of these words (2026-12-17 review).
    def _where(f):
        # A service or task created REMOTELY ("sc \\\\HFDC01 create ...") is logged where the
        # command ran, but lives on the target: eradication named the wrong host (#62).
        txt = " ".join([f.summary or ""] + _finding_evidence(graph, f, cap_events=2, cap_chars=400))
        m = re.search(r"(?i)\b(?:sc|schtasks|reg)(?:\.exe)?\b[^\n|&;]{0,40}?\\\\([A-Za-z0-9][\w.-]{1,62})", txt)
        return f"{f.title} (created on {m.group(1)})" if m else f.title
    pers = list(dict.fromkeys(_where(f) for f in findings
                if any(k in f.title.lower() for k in ("service", "persist", "task", "autorun",
                                                      "run key", "wmi subscription", "event consumer",
                                                      "startup", "logon script", "scheduled"))))
    if pers and calm:
        recs.append(("Services and tasks", "Ask the team that manages these computers whether "
                     "these services and tasks were installed on purpose: " + "; ".join(pers[:4]) + "."))
    elif pers:
        recs.append(("Eradication", "Remove the malicious persistence and confirm it does "
                     "not re-create: " + "; ".join(pers[:4]) + "."))
    owned = [ln for v, ln in identity_verdict_lines(graph) if v == "compromised"]
    if owned:
        recs.append(("Credentials", "Treat these identities as compromised (analyst verdict): "
                     "reset their passwords, revoke sessions and tokens, and review what they "
                     "touched — " + "; ".join(owned[:6]) + "."))
    # The domain's own key in the attacker's hands (a forged ticket, credentials dumped on a
    # domain controller): resetting the account a forged ticket names does nothing; the key
    # that signs every ticket must change, twice (2026-12-17 review).
    _domain_key = any(f.severity == "critical" and ("Kerberos ticket forged" in f.title
                                                    or "domain-level compromise" in (f.summary or ""))
                      for f in findings)
    if _domain_key:
        recs.append(("Domain key", "Reset the krbtgt account password twice, with replication "
                     "completing in between, and expect every Kerberos ticket to be re-issued; "
                     "then reset the domain administrator and service accounts. Resetting the "
                     "account a forged ticket was made for does not stop it."))
    xacct = [e for e in graph.by_type("account") if "cross_host" in (e.flags or [])]
    if xacct and calm:
        recs.append(("Accounts", "Ask the owners of these accounts whether they used them on "
                     "these hosts at those times: " + ", ".join(e.label for e in xacct[:6]) + "."))
    elif xacct and _domain_key:
        # Per account (#52): the identity a forged ticket names is not that account's password
        # -- the krbtgt reset removes it -- while accounts used across hosts may have had their
        # real passwords taken and still need a reset ("resetting them does nothing" was wrong
        # for the harvested ones).
        forged = {m.group(1).strip("'\"").lower().split("\\")[-1]
                  for f in findings if "Kerberos ticket forged" in (f.title or "")
                  for m in re.finditer(r"(?i)/user:(\S+)", f.summary or "")}
        named = [e.label for e in xacct[:6]]
        real = [n for n in named if n.lower().split("\\")[-1] not in forged]
        fake = [n for n in named if n.lower().split("\\")[-1] in forged]
        recs.append(("Credentials", (("Reset the passwords of the accounts used across hosts ("
                                      + ", ".join(real) + "): they may have been taken. ") if real else "")
                     + (("The forged ticket names " + ", ".join(fake) + ": that is not their "
                         "password -- the krbtgt reset above removes that access. ") if fake else "")
                     + "End their sessions after the resets."))
    elif xacct:
        recs.append(("Credentials", "Reset and review the accounts used across multiple "
                     "hosts (" + ", ".join(e.label for e in xacct[:6]) + "); rotate tier-0 "
                     "credentials if a privileged/domain account is involved."))
    # Only recommend blocking VALIDATED / high-confidence indicators — never the
    # merely-observed hashes (don't send the SOC to block a benign binary).
    kept_iocs = [i for i, r in _high_confidence_iocs(graph)[0] if r != SHARED_SOFTWARE]
    _told = story_finding_ids()
    if _told and calm:
        # A linked chain's own addresses are not "sanctioned software" to confirm: the
        # chain above says what they are.
        _theirs = {e for f in graph.findings if f.id in _told for e in (f.entity_ids or [])}
        kept_iocs = [i for i in kept_iocs if i.id not in _theirs]
    if kept_iocs and calm:
        recs.append(("Destinations and files", "Confirm with IT that these are sanctioned: "
                     + ", ".join(f"`{e.label}`" for e in kept_iocs[:8]) + "."))
    elif kept_iocs:
        recs.append(("Network", "Block these indicators at the perimeter / EDR and hunt for "
                     "further callbacks: " + ", ".join(f"`{e.label}`" for e in kept_iocs[:8]) + "."))
    if [f for f in findings if f.title.lower().startswith("vulnerab")]:
        recs.append(("Patching", "Patch the exposed vulnerabilities on the affected hosts."))
    esc = [a for a in assets if a.attrs.get("escalate")]
    if esc and calm:
        recs.append(("Deeper collection", "If a check above is inconclusive, collect memory and a "
                     "full timeline on " + ", ".join(a.label for a in esc[:6]) + "."))
    elif esc:
        recs.append(("Deeper collection", "Collect memory + a full timeline (Timesketch) on "
                     + ", ".join(a.label for a in esc[:6]) + " — these hosts had only a quick "
                     "collection."))
    recs.append(("Evidence", "Keep the data collected for this review until the checks are closed.")
                if calm else
                ("Evidence preservation", "Capture disk + memory images and relevant logs for "
                 "the hosts above before remediation."))     # nothing here is "confirmed"
    out = ["## What to check\n" if calm else "## Recommendations\n"]
    first = _look_first(graph, [f for f in findings if f.id not in _told] if _told else findings) if calm else []
    if _told and calm:
        out.append("_The linked activity under **Activity to look at closely** comes first; "
                   "below are the other findings._\n")
    if first:
        out.append("**Look at these first** — each needs a short answer from the person named:\n")
        out += first
        out.append("\n**Then:**\n")
    out += [f"{i + 1}. **{title}** — {body}" for i, (title, body) in enumerate(recs)]
    out.append("")
    return "\n".join(out)



# Collector labels shown to the operator. The graph records the INTERNAL module that
# produced an entity, but several internal names are the same COLLECTOR from the
# analyst's point of view — a Velociraptor collection and a Velociraptor hunt are both
# just "velociraptor". Showing the internal split as if it were extra coverage
# overstates what was collected. Generic map, applied wherever coverage is rendered;
# add a line here rather than special-casing a call site.
_COLLECTOR_LABEL = {
    "agentic": "velociraptor",
    "velociraptor_collection": "velociraptor",
    "velociraptor_upload": "velociraptor",
    "velociraptor_hunt": "velociraptor",
    "velociraptor_offline_import": "velociraptor",
    "velociraptor_adopt": "velociraptor",
}


def _collectors(modules) -> list:
    """Canonical, de-duplicated collector names, order preserved."""
    out = []
    for m in (modules or []):
        lbl = _COLLECTOR_LABEL.get(str(m).strip().lower(), str(m).strip())
        if lbl and lbl not in out:
            out.append(lbl)
    return out


def risk_table(graph, *, window=None, min_severity="informational") -> list:
    """Per-endpoint ('identity') risk rows for the 'who to focus on first + why'
    table. One row per asset, sorted by risk_score desc. Each row carries the
    score, the severity rollup, module coverage, escalate/deep flags, a
    per-severity finding tally, and the CONCRETE top reasons (highest-severity
    findings) driving the score — so the table answers both 'which client' and
    'why', deterministically (no LLM). Drives the report section + /risk API."""
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    # Score against the SCOPED findings, not the entity's fusion-time attributes.
    # Those are computed over every finding ever, so a host whose activity all falls
    # outside the window rendered as "high, 61" on the same row as "0/0/0 - no
    # findings in window". Same formula (correlate.score_assets_over), one definition.
    from .correlate import score_assets_over
    scored = score_assets_over(assets, findings, len(assets))
    rows = []
    for a in assets:
        # cleared by the analyst (False Positive / Known): not counted, not a reason
        afind = [f for f in findings if a.id in f.asset_ids and f.kind != "dispositioned"]
        sc = scored.get(a.id) or {}
        tally = {lv: 0 for lv in sev.LEVELS}
        for f in _distinct(afind):                 # distinct detections, not episode rows
            if f.severity in tally:
                tally[f.severity] += 1
        # WHY = what actually drives the score, strongest first. It was sorted by
        # severity then title (alphabetical: "Account '…' used across…" always led)
        # and deduped by exact title, so one detection appeared twice under
        # "(+1 related)" / "(+2 related)". Now: one line per DISTINCT detection,
        # ordered by its contribution (the same weight the score uses), with
        # "×N episodes" / "(routine)" / "(earlier name)" said out loud; activity
        # logged under an earlier machine name goes after current activity.
        from .correlate import _RISK_W, _cross_host_factor, _risk_sev
        by_det: dict = {}
        for f in afind:
            by_det.setdefault(_detection_name(f), []).append(f)
        scored_reasons = []
        for name, fs in by_det.items():
            w = max(_RISK_W.get(_risk_sev(f), 0) * _cross_host_factor(f, len(assets)) for f in fs)
            w *= 1 + min(0.5, 0.1 * (len(fs) - 1))
            earlier = all(graph.before_current_name(f) for f in fs)
            tags = []
            if len(fs) > 1:
                tags.append(f"×{len(fs)} episodes")
            if any(f.kind == "cross_host" for f in fs):
                tags.append("cross-host")
            if any(getattr(f, "recurring", None) for f in fs):
                tags.append("routine")
            if earlier:
                tags.append("earlier name")
            last = max((f.occ_latest or f.ts or "" for f in fs), default="")
            scored_reasons.append((earlier, -w, -len(fs), last,
                                   name + (f" ({', '.join(tags)})" if tags else "")))
        scored_reasons.sort(key=lambda r: (r[0], r[1], r[2], [-ord(c) for c in r[3]]))
        reasons = [r[4] for r in scored_reasons[:4]]
        modules = a.attrs.get("modules") or []
        deep = bool(a.attrs.get("deep"))
        rows.append({
            "client_id": a.id,
            "host": a.label,
            "hostname": a.attrs.get("hostname") or a.label,
            "risk_score": int(sc.get("risk_score") or 0),
            "risk_intensity": float(sc.get("risk_intensity") or 0),
            "severity": sc.get("severity") or "informational",
            "escalate": False,          # set below, from the scoped ranking
            "deep": deep,
            "modules": _collectors(modules),
            "finding_count": len(_distinct(afind)),     # distinct detections
            "row_count": len(afind),                    # Timeline rows (episodes)
            "by_severity": tally,
            "cross_host": any(f.kind == "cross_host" for f in afind),
            "reasons": reasons,
            "why": "; ".join(reasons[:3]) or "no findings in window",
            "next_action": "",
        })
    _analyst_host_status(graph, rows)
    # risk_score encodes the tier band; raw intensity breaks display-integer ties
    # so 'who is #1 of the hosts showing 100' is always answered.
    rows.sort(key=lambda r: (-r["risk_score"], -r["risk_intensity"],
                             -sev.rank(r["severity"]), r["host"]))
    # NEXT ACTION from the SCOPED ranking. It read the fusion-time "escalate" flag
    # (high+ and no memory/Timesketch yet), which on a Velociraptor-only case was
    # true for every host: all nine said "Deep-dive now". Now only the critical
    # band — or, without one, the top 3 — is "Deep-dive now"; the rest triage next.
    crit_band = [r for r in rows if r["severity"] == "critical"]
    top = {id(r) for r in (crit_band or rows[:3])}
    for r in rows:
        if id(r) in top and sev.at_least(r["severity"], "high"):
            r["next_action"] = ("Deep-dive now — run memory + Timesketch" if not r["deep"]
                                else "Deep-dive now — coverage done, review findings")
            r["escalate"] = not r["deep"]
        elif sev.at_least(r["severity"], "medium"):
            r["next_action"] = "Triage next"
        else:
            r["next_action"] = "Low priority"
    return rows


def _analyst_host_status(graph, rows) -> None:
    """In place: the analyst's word on a host outranks its detections. Marked
    compromised or isolated, a host is critical (80 + a fifth of its own score, so
    two such hosts keep their order) whatever its findings say -- a host the analyst
    knows is breached with one quiet detection sat at "medium" under hosts of routine
    noise. Reimaged/clean takes the mark away, nothing more: its findings still count
    (a rule may lower, never hide). The computed values stay on the row."""
    hs = getattr(graph, "host_status_ids", None) or {}
    for r in rows:
        st = hs.get(r.get("client_id"))
        if not st:
            continue
        r["analyst_status"] = st
        if st in ("compromised", "isolated"):
            r["computed_severity"], r["computed_score"] = r["severity"], r["risk_score"]
            r["severity"] = "critical"
            r["risk_score"] = max(r["risk_score"], 80 + min(19, r["risk_score"] // 5))
            r["reasons"] = [f"Analyst: marked {st}"] + list(r.get("reasons") or [])
            r["why"] = "; ".join(r["reasons"][:3])


def risk_table_md(graph, *, window=None, min_severity="informational") -> str:
    """Markdown rendering of risk_table() — the 'Identity Risk / focus order'
    section. Deterministic; appended verbatim, never sent to the LLM."""
    rows = risk_table(graph, window=window, min_severity=min_severity)
    if not rows:
        return ""
    # "Host Risk", not "Identity Risk": every column here is a HOST (Host, Risk,
    # Severity, Findings, Coverage). It predated the Identities feature and the
    # old name now sits beside a real "Identities and Attribution" section about
    # people, so the two read as the same thing when they are not.
    out = ["## Host Risk — who to focus on first\n",
           # One short line: the 60-word scoring method read as noise to a manager.
           "Hosts ranked by risk (0-100; critical 80+, high 60+, medium 40+). _Why_ = the "
           "findings that drive the score; _needs deeper collection_ = only a quick "
           "collection exists for that host.\n",
           # No "Next" column: it restated the same three canned strings on every row
           # (escalate / deep-done / triage), so it added width without information.
           # The recommended action belongs in the narrative's Priority actions, which
           # is case-specific.
           "| # | Host | Risk | Severity | Findings (C/H/M) | Why | Coverage |",
           "|---|------|-----:|----------|------------------|-----|----------|"]
    # At fleet scale this table becomes a second wall of text. Rank order already
    # puts what matters on top, so show that and COUNT the tail rather than
    # printing a page of nominal hosts (the tail is still in the console).
    shown = rows[:RISK_TABLE_MAX_ROWS]
    _dc_labels = {_host_label(graph, aid) for aid in host_roles(graph)}
    _sp = _STORIES.get() if stories_engine() else None
    _ch = {h for st in (_sp or {}).get("stories") or [] for h in st.get("hosts") or []}
    if _ch:
        # The hosts of the linked chains first: the full ranking put the fleet's routine noise
        # at "high" under a report whose phases had set it aside (2026-12-02/03). Then every
        # other host with a high or critical finding: chains only hid APT29's day-two foothold
        # and its domain controller (2026-12-17).
        outside = [r for r in rows if r["host"] not in _ch and sev.at_least(r["severity"] or "informational", "high")]
        # Chain hosts in STORY order (story 1 first), risk breaking ties: a one-host cluster of
        # loud alerts sat above the six-host planted chain by raw score (#63).
        _order = {}
        for i, st in enumerate((_sp or {}).get("stories") or []):
            for h in st.get("hosts") or []:
                _order.setdefault(h, i)
        chain_rows = sorted((r for r in rows if r["host"] in _ch),
                            key=lambda r: (_order.get(r["host"], 99), -(r.get("risk_score") or 0)))
        shown = (chain_rows + outside)[:RISK_TABLE_MAX_ROWS]
        # Not "ranked by risk": the order is the chains' (#81).
        out[1] = out[1].replace("Hosts ranked by risk (0-100; ", "Risk is 0-100 (")
        out.insert(2, "_Order: the hosts of the linked chains in story order, then every other host with a "
                      "high or critical finding by risk; the full ranking is in the console._\n")
    for i, r in enumerate(shown, 1):
        cov = ", ".join(r["modules"]) or "—"
        # Words, not a 🔺 that rendered as an empty box in the exports.
        cov += " · needs deeper collection" if r["escalate"] else (" · deep collection done" if r["deep"] else "")
        t = r["by_severity"]
        chm = f"{t.get('critical',0)}/{t.get('high',0)}/{t.get('medium',0)}"
        why = (r["why"] or "").replace("|", "／")
        if len(why) > 140:                 # at a word, not "Certi"
            why = why[:140].rsplit(" ", 1)[0].rstrip(" —-,;:(") + "…"
        role = " (domain controller)" if r["host"] in _dc_labels else ""
        out.append(f"| {i} | **{r['host']}**{role} | {r['risk_score']} | {r['severity']} | "
                   f"{chm} | {why} | {cov} |")
    if _ch and len(rows) > len(shown):
        out.append("")
        out.append(f"_… and {len(rows) - len(shown)} other host(s) — full ranking in the console._")
    elif len(rows) > RISK_TABLE_MAX_ROWS:
        rest = rows[RISK_TABLE_MAX_ROWS:]
        top = max((r["risk_score"] for r in rest), default=0)
        out.append("")
        out.append(f"_… and {len(rest)} further host(s), all scoring ≤ {top} "
                   "(ranked below the focus set above) — full ranking in the console._")
    out.append("")
    return "\n".join(out)


# ATT&CK-tactic synthesis for the Attack Assessment — categorises each detection by
# what the adversary was DOING (objective), turning a flat detection list into
# analysis. Kept separate from correlate's coord proxy so it never affects calibration.
_ASSESS_TACTICS = [
    ("Execution",
     ("powershell", "encoded", "base64", "scriptblock", "mshta", "rundll", "wscript",
      "cscript", "iex", "frombase64", "obfuscat", "wmi exec", "script interpreter")),
    ("Process Injection", ("inject", "hollow", " rwx")),
    ("Credential Access",
     ("lsass", "mimikatz", "credential", "ntds", "sam dump", "password dump", "dumper",
      "rubeus", "kerberos", "dcsync", "secretsdump", "hashdump", "wdigest", "certipy",
      "krbrelay", "petitpotam", "safetykatz", "sharpdump", "seatbelt")),
    # getsystem is privilege escalation, not persistence: it was filed as "established
    # persistence" on Szechuan because its rule title says "Service Installation".
    ("Privilege Escalation",
     ("getsystem", "privilege escalation", "elevated system shell", "token manipulation",
      "bypass uac", "uac bypass", "named pipe impersonation")),
    ("Defense Evasion",
     ("log file cleared", "eventlog cleared", "disable", "bypass", "amsi", "etw",
      "defender", "real-time protection", "threat detection", "tamper", "uac",
      "renamed binary", "renamed file", "masquerad", "rename of", "exploitation framework",
      "hacktool", "relevant file paths", "antivirus")),
    ("Discovery",
     ("discovery", "recon", "whoami", "nltest", "enumerat", "adfind", "bloodhound",
      "sharphound", "ldap", "net group", "ip scanner", "epmap", "powerscan")),
    ("Lateral Movement",
     ("rdp", "psexec", "smbexec", "wmiexec", "crackmapexec", "netexec", "remote desktop",
      "outbound rdp", "pass the", "across ", "lateral")),
    ("Persistence",
     ("autorun", "run key", "service install", "scheduled task", "new service",
      "registry run", "startup", "service creation", "service path", "service name",
      "schtasks", "boot", "sharpersist", "inveigh")),
    ("Command & Control",
     ("beacon", "cobalt strike", "download", "webrequest", "dns query", "named pipe",
      "file sharing", "callback", "anydesk", "teamviewer", "tailscale", "quick assist")),
    ("Exfiltration / Tooling", ("data transfer", "7-zip", "archive", "rclone", "exfil")),
]

# Natural-language verb phrase per tactic (for the prose Attack Assessment + exec
# summary) and a short noun form (for inline lists), so the report reads as sentences
# describing what the adversary DID — not a flat list of detection titles.
_TACTIC_VERB = {
    "Execution": "executed code on the host",
    "Process Injection": "injected code into running processes",
    "Credential Access": "harvested credentials",
    "Defense Evasion": "took steps to evade or disable defenses",
    "Discovery": "performed host and domain reconnaissance",
    # No direction from a host's own rows: "WORKSTATION6 moved laterally" named the victim as
    # the source of a WMI attack (#60). The timeline names source and target where recorded.
    "Lateral Movement": "was involved in remote logons or remote execution between systems",
    "Persistence": "established persistence",
    "Command & Control": "established command-and-control",
    "Exfiltration / Tooling": "staged tooling or data for exfiltration",
    "Privilege Escalation": "escalated privileges",
}
_TACTIC_SHORT = {
    "Execution": "code execution", "Process Injection": "process injection",
    "Credential Access": "credential theft", "Defense Evasion": "defense evasion",
    "Discovery": "reconnaissance", "Lateral Movement": "lateral movement",
    "Persistence": "persistence", "Command & Control": "command-and-control",
    "Exfiltration / Tooling": "exfiltration tooling",
    "Privilege Escalation": "privilege escalation",
}


# Threat Hunting (case_mode.py): what was seen and who could confirm it, never what
# "the adversary" did. The no-AI report for a healthy environment read "the adversary
# moved laterally" for an admin account used on two hosts. Severities are unchanged:
# only the wording is. Set by store around the report.
_CALM = contextvars.ContextVar("fusion_calm_wording", default=False)
_TACTIC_CALM = {
    "Execution": "code execution", "Process Injection": "process injection",
    "Credential Access": "credential access", "Defense Evasion": "changes to security controls",
    "Discovery": "discovery commands", "Lateral Movement": "accounts or files seen on several hosts",
    "Persistence": "persistence-like changes", "Command & Control": "remote-access or outbound connections",
    "Exfiltration / Tooling": "archiving or file-transfer tools",
    "Privilege Escalation": "privilege changes",
}


def _calm_here(graph, findings) -> bool:
    """Calm (no "adversary", no "isolate") wording: a threat hunt, or a case whose own
    verdict is not corroborated attacker activity. A clean DC read "no attack evidence"
    in its first line and "the adversary executed code ... isolate the DC" below it
    (2026-12-17 review): the words must follow the verdict."""
    if _CALM.get():
        return True
    try:
        return case_verdict(graph, findings)["level"] != "corroborated"
    except Exception:                                        # noqa: BLE001
        return False


@contextlib.contextmanager
def calm_wording(on):
    """Write the template in Threat Hunting wording inside this block (store wraps the report)."""
    tok = _CALM.set(bool(on))
    try:
        yield
    finally:
        _CALM.reset(tok)


# The decision model's estimates for the report being written: {finding id: {"label",
# "p"}}, set by store around generation. They ORDER (likely malicious first within a
# severity) and are SHOWN as estimates; they never change a severity or a score and
# never hide a finding. Empty -- air-gapped, LLM only, or off -- the report is what it
# was without them.
_EST = contextvars.ContextVar("fusion_estimates", default=None)
# The story payload (story.payload) for the case being written or shown: with the
# "stories" engine its stories are the phases (zoom_targets) and the Threat Hunting
# "Activity to look at closely".
_STORIES = contextvars.ContextVar("fusion_stories", default=None)


@contextlib.contextmanager
def with_stories(sp):
    tok = _STORIES.set(sp)
    try:
        yield
    finally:
        _STORIES.reset(tok)


def story_finding_ids() -> set:
    """The findings the stories already tell (empty without the stories engine): the
    lists that would repeat them leave them out (offline review, 2026-12-03 -- one
    finding was in 7 of 12 sections)."""
    sp = _STORIES.get()
    if not (sp and stories_engine()):
        return set()
    return {i for st in sp.get("stories") or [] for s in st.get("steps") or [] for i in s.get("finding_ids") or []}
_EST_WORDS = {"true_positive": "likely malicious", "known": "likely expected activity",
              "false_positive": "likely a false detection"}


@contextlib.contextmanager
def estimates(est):
    tok = _EST.set(est or {})
    try:
        yield
    finally:
        _EST.reset(tok)


def _est_of(fs):
    """The estimate a group of findings is listed with: its strongest "likely malicious",
    else the most confident other one; None without any."""
    est = _EST.get() or {}
    got = [est[f.id] for f in fs if f.id in est]
    mal = [e for e in got if e["label"] == "true_positive"]
    return max(mal or got, key=lambda e: e.get("p", 0), default=None)


def _est_rank(fs) -> int:
    """0 likely malicious, 1 no estimate, 2 likely benign -- a tie-break inside a severity."""
    e = _est_of(fs)
    return 1 if not e else (0 if e["label"] == "true_positive" else 2)


def _est_note(fs) -> str:
    e = _est_of(fs)
    return f" _Automated estimate: {_EST_WORDS.get(e['label'], e['label'])} ({e['p']:.2f})._" if e else ""


def linked_groups(graph, *, window=None, min_severity="informational", limit=3) -> list:
    """The episodes that say most about what belongs together, from EVERY episode, not
    only the top phases: a quiet intrusion tied by a new account sat at rank 14 and 21
    behind bigger, noisier windows (anonymised-case simulation, 2026-12-02). Rare
    lateral links first, then pushes, then the rest in rank order."""
    if not episodes_on():
        return []
    key = (len(graph.findings), str(window), min_severity, tuple(sorted(phase_cfg().items())))
    memo = getattr(graph, "_all_episodes_memo", None)
    if memo and memo[0] == key:
        allz = memo[1]
    else:                    # one full grouping per report, not one per caller
        allz = zoom_targets(graph, window=window, min_severity=min_severity, n=10 ** 6)
        try:
            graph._all_episodes_memo = (key, allz)
        except Exception:                                # noqa: BLE001
            pass
    cands = [z for z in allz
             if not z.get("rollup") and (z.get("rare_repeat") or (len(z.get("host_labels") or []) >= 2
             and (z.get("rare_links") or z.get("links") or z.get("pattern"))))]
    cands.sort(key=lambda z: (-len(z.get("rare_links") or []), -len(z.get("rare_repeat") or []),
                              not z.get("pattern")))
    return cands[:limit]


def _group_steps(graph, ids, limit=12) -> list:
    """A group's own story for the model, in time order: when, where, which rule and the
    rare accounts / indicators involved. Given only counts and top rule names, the model
    flagged a quiet intrusion's hosts but could not say what happened (anonymised-case
    simulation, 2026-12-02)."""
    rare = _rare_entities(graph)
    # Also accounts / indicators on at most 2 hosts of the whole case: an insider's own
    # account is in more than a handful of findings, yet only ever on their machine.
    hosts_of: dict = {}
    for f in _case_findings(graph):
        for e in f.entity_ids or []:
            if e.split(":", 1)[0] in ("account", "ioc"):
                hosts_of.setdefault(e, set()).update(f.asset_ids or [])
    narrow = {e for e, hs in hosts_of.items() if len(hs) <= 2}
    by = {f.id: f for f in graph.findings}
    seen, out = set(), []
    for f in sorted((by[i] for i in ids if i in by and by[i].ts), key=lambda f: f.ts):
        rule = _cut(_tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)), 70)
        host = ", ".join(_host_label(graph, a) for a in (f.asset_ids or [])[:2])
        k = (rule, host, str(f.ts)[:10])     # per day: three nights stay three steps
        if k in seen:
            continue
        seen.add(k)
        ents = [getattr(graph.entities.get(e), "label", e) for e in (f.entity_ids or [])
                if e in rare or e in narrow][:3]
        out.append({"at": str(f.ts)[:16], "host": host, "rule": rule, "severity": f.severity,
                    **({"with": ents} if ents else {})})
        if len(out) >= limit:
            break
    return out


def _time_of_day(steps) -> str:
    """"all 11 steps between 00:50 and 03:10 UTC, on 6 days" when a group keeps to one
    narrow band of the day across several days (night work, a fixed upload hour); ""
    otherwise. The narrowest band holding every step, wrapping past midnight."""
    mins = sorted(int(s["at"][11:13]) * 60 + int(s["at"][14:16]) for s in steps if len(s.get("at", "")) >= 16)
    days = {s["at"][:10] for s in steps}
    if len(mins) < 3 or len(days) < 2:
        return ""
    best = None
    for i, m in enumerate(mins):
        if i and mins[i - 1] == m:
            continue                     # same minute as the one before: not a band start
        span = (mins[i - 1] - m) % 1440 if i else mins[-1] - m
        if best is None or span < best[0]:
            best = (span, m)
    span, start = best
    if span > 240:
        return ""
    end = (start + span) % 1440
    return (f"all {len(mins)} steps between {start // 60:02d}:{start % 60:02d} and "
            f"{end // 60:02d}:{end % 60:02d} UTC, on {len(days)} days")


def linked_groups_payload(graph, *, window=None, min_severity="informational", limit=6) -> list:
    out = [{"hosts": z.get("host_labels") or [], "window": shown_window(z), "detections": z["finding_count"],
             "top_detections": (z.get("top_titles") or [])[:4],
             **({"rare_links": z["rare_links"]} if z.get("rare_links") else {}),
             **({"new_hosts": z["new_hosts"]} if z.get("new_hosts") else {}),
             **({"rare_repeat": z["rare_repeat"]} if z.get("rare_repeat") else {}),
             **({"linked_by": z["links"]} if z.get("links") else {}),
             **({"pattern": z["pattern"]} if z.get("pattern") else {}),
             "steps": _group_steps(graph, z.get("finding_ids") or [])}
           for z in linked_groups(graph, window=window, min_severity=min_severity, limit=limit)]
    for g_ in out:
        tod = _time_of_day(g_["steps"])
        if tod:
            g_["time_of_day"] = tod
    # Groups that share no entity but each bring something NEW to the case (a new
    # account, host or C2) within 30 days of each other: a hint, not a link -- two
    # halves of one intrusion were read as unrelated (anonymised-case simulation).
    firsts = []
    for k, g in enumerate(out):
        g["id"] = f"G{k + 1}"
        ds = re.findall(r"first seen (\d{4}-\d{2}-\d{2})", " ".join(
            (g.get("rare_links") or []) + (g.get("new_hosts") or []) + (g.get("rare_repeat") or [])))
        firsts.append(min(ds) if ds else None)
    for i, a in enumerate(out):
        for j, b in enumerate(out):
            if i != j and firsts[i] and firsts[j] and abs(
                    (keys.to_utc_dt(firsts[i]) - keys.to_utc_dt(firsts[j])).days) <= 30:
                a.setdefault("may_relate_to", []).append(b["id"])
    return out


def campaign_candidates(groups) -> list:
    """Groups that may be one campaign (may_relate_to), merged into one timeline with the
    reasons -- shown apart, the two halves of one intrusion were read as unrelated leads
    (anonymised-case simulation). A hypothesis for the reader to confirm, never a link."""
    by = {g["id"]: g for g in groups}
    seen, out = set(), []
    for g in groups:
        if g["id"] in seen or not g.get("may_relate_to"):
            continue
        comp, todo = [], [g["id"]]
        while todo:
            k = todo.pop()
            if k in seen or k not in by:
                continue
            seen.add(k)
            comp.append(k)
            todo += by[k].get("may_relate_to") or []
        if len(comp) < 2:
            continue
        comp.sort(key=lambda k: int(k[1:]))
        why = ["each brings accounts, hosts or infrastructure new to the case, first seen within 30 days of the other"]
        bands = [by[k].get("time_of_day") for k in comp if by[k].get("time_of_day")]
        if len(bands) == len(comp):
            why.append("every group keeps to a narrow band of the day: " + "; ".join(
                f"{k}: {by[k]['time_of_day']}" for k in comp))
        steps = sorted((dict(st, group=k) for k in comp for st in by[k].get("steps") or []),
                       key=lambda st: st["at"])[:24]
        out.append({"groups": comp, "why": why, "timeline": steps,
                    "would_confirm": "a shared source address, tool, account or credential between them"})
    return out


def _group_line(graph, z) -> str:
    """One group of related activity as a bullet: what, where, since when and WHY."""
    hs = z.get("host_labels") or []
    tt = z.get("top_titles") or ["activity"]
    # A real rule name over a "Burst of 3 detections in 2 min — A, B, C …" composite.
    what = _cut(next((t for t in tt if not t.startswith("Burst of")),
                     re.sub(r"^Burst of \d+ detections[^—]*—\s*", "", tt[0])), 90)
    where = ", ".join(hs[:3]) + (f" (+{len(hs) - 3})" if len(hs) > 3 else "")
    why = "; ".join(([z["pattern"]] if z.get("pattern") else [])
                    + ([f"rare {', '.join(z['rare_links'])} moving between these hosts"]
                       if z.get("rare_links") else [])
                    + ([f"new host{'s' if len(z['new_hosts']) > 1 else ''} {', '.join(z['new_hosts'][:3])}"
                        + (f" (+{len(z['new_hosts']) - 3})" if len(z['new_hosts']) > 3 else "")]
                       if z.get("new_hosts") else [])
                    + ([f"linked by {', '.join(_other)}"] if (_other := [
                        l for l in (z.get("links") or [])
                        if l.split(" (")[0] not in {r.split(" (")[0] for r in (z.get("rare_links") or [])}]) else []))
    if z.get("rare_repeat"):
        why = "; ".join([f"rare {', '.join(z['rare_repeat'])} coming back"] + ([why] if why else []))
    tod = _time_of_day(_group_steps(graph, z.get("finding_ids") or []))
    if tod:
        why = "; ".join(([why] if why else []) + [tod])
    return (f"- **{what}** on {len(hs)} host{'' if len(hs) == 1 else 's'} ({where}) from "
            f"{str(z['window']['start'])[:10]} — {why}.")


def uncovered_groups_md(graph, narrative, *, window=None, min_severity="informational", limit=6) -> str:
    """The groups of related activity the AI narrative never mentions, listed anyway: the
    model was handed an insider's three nights of uploads and left them out of the report
    (anonymised-case simulation, 2026-12-02). A group counts as covered when the narrative
    names one of its hosts. "" when every group is covered, or without episodes."""
    if not episodes_on() or not narrative:
        return ""
    low = narrative.lower()
    miss = [z for z in linked_groups(graph, window=window, min_severity=min_severity, limit=limit)
            if (z.get("rare_links") or z.get("rare_repeat") or z.get("pattern"))
            and not any(h.lower() in low for h in (z.get("host_labels") or []))]
    if not miss:
        return ""
    return ("## Also worth a look\n\n_Related activity the narrative above does not discuss — "
            "listed from the case data so none of it is missed. Each is worth one question._\n\n"
            + "\n".join(_group_line(graph, z) for z in miss) + "\n")


def _groups_md(graph, *, window=None, min_severity="informational", limit=3) -> str:
    """The first screen's "what belongs together": the top episodes spanning hosts, each
    with WHY (shared rare account / indicator, a push). The offline first screen named
    neither a 10-host low-and-slow intrusion nor a 95-host coinminer push -- both
    lacked the critical / tool-name words "What to check" picks on (2026-12-02 simulations)."""
    if not episodes_on():
        return ""
    rows = [_group_line(graph, z) for z in linked_groups(graph, window=window, min_severity=min_severity,
                                                          limit=limit)]
    if not rows:
        return ""
    head = ("**Activity that belongs together** (worth one question each):" if _CALM.get()
            else "**Activity that belongs together:**")
    pairs = sorted({tuple(sorted((int(g["id"][1:]), int(r[1:])))) for g in linked_groups_payload(
        graph, window=window, min_severity=min_severity, limit=limit) for r in (g.get("may_relate_to") or [])})
    note = "".join(f"\n_Groups {a} and {b} share nothing, but each brings new accounts, hosts or "
                   f"infrastructure within 30 days of the other: possibly one campaign — check for a "
                   f"shared source address, tool or account._" for a, b in pairs)
    return head + "\n" + "\n".join(f"{k + 1}. {r[2:]}" for k, r in enumerate(rows)) + note + "\n"


def _estimates_md(findings) -> str:
    """One line: how many unreviewed findings the decision model thinks are malicious."""
    est = _EST.get() or {}
    mal = sorted((f for f in findings if (est.get(f.id) or {}).get("label") == "true_positive"),
                 key=lambda f: -est[f.id].get("p", 0))
    if not mal:
        return ""
    names = list(dict.fromkeys(_tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)) for f in mal))
    return (f"**Automated estimate:** {len(mal)} finding(s) look likely malicious and no analyst has "
            f"reviewed them yet — {'; '.join(names[:3])}{' …' if len(names) > 3 else ''}. "
            "An estimate is not a verdict; it only decides what is listed first.\n")


def _cut(text, n) -> str:
    """At a word boundary: a cut inside a host or user name leaves a fragment the
    masker's whole-name matching would not catch."""
    t = str(text or "")
    return t if len(t) <= n else t[:n].rsplit(" ", 1)[0] + "…"


def _case_findings(graph) -> list:
    """The WHOLE case's findings, also on a scoped or per-episode view: rarity and
    "first seen" measured on a 60-day scope called a years-old admin account new."""
    return getattr(graph, "_case_findings", None) or graph.findings


def _rare_entities(graph) -> set:
    """Accounts / indicators in at most rare_entity_max_findings of the case's findings
    (cached per graph size)."""
    cfg = phase_cfg()
    allf = _case_findings(graph)
    key = (len(allf), cfg["rare_entity_max_findings"])
    c = getattr(graph, "_rare_cache", None)
    if c and c[0] == key:
        return c[1]
    n: dict = {}
    for f in allf:
        for e in f.entity_ids or []:
            if e.split(":", 1)[0] in ("account", "ioc"):
                n[e] = n.get(e, 0) + 1
    out = {e for e, k in n.items() if k <= cfg["rare_entity_max_findings"]}
    try:
        graph._rare_cache = (key, out)
    except Exception:                                    # noqa: BLE001
        pass
    return out


def _first_seen(graph) -> dict:
    """{entity or host id: its earliest finding time in the case} (cached), plus the
    case's own first time under key None."""
    allf = _case_findings(graph)
    key = len(allf)
    c = getattr(graph, "_first_seen_cache", None)
    if c and c[0] == key:
        return c[1]
    out: dict = {}
    for f in allf:
        if not f.ts:
            continue
        t = str(keys.norm_ts(f.ts) or f.ts)
        for e in list(f.entity_ids or ()) + list(f.asset_ids or ()):
            if e not in out or t < out[e]:
                out[e] = t
        if None not in out or t < out[None]:
            out[None] = t
    try:
        graph._first_seen_cache = (key, out)
    except Exception:                                    # noqa: BLE001
        pass
    return out


def _new_since(graph, eid, start) -> str:
    """"first seen YYYY-MM-DD" when `eid` first appears in this case at (or after) an
    episode starting at `start` AND the case has two weeks of evidence before that --
    a new account / host / C2, not something that was always there. "" otherwise."""
    fs = _first_seen(graph)
    first, case0 = fs.get(eid), fs.get(None)
    if not first or not case0 or not start:
        return ""
    try:
        if keys.to_utc_dt(first) < keys.to_utc_dt(str(start)) - _timedelta(days=1):
            return ""
        if (keys.to_utc_dt(first) - keys.to_utc_dt(case0)).days < 14:
            return ""
    except Exception:                                    # noqa: BLE001
        return ""
    return f"first seen {first[:10]}"


def _rare_lateral(graph, fs, limit=3) -> list:
    """Rare accounts / indicators seen on 2+ hosts of these findings in ORDINARY findings
    (correlation findings excluded: they already count as cross-host): a new account or
    C2 moving between hosts -- lateral movement in plain terms."""
    rare = _rare_entities(graph)
    hosts: dict = {}
    for f in fs:
        if f.kind == "cross_host":
            continue
        for e in rare.intersection(f.entity_ids or ()):
            hosts.setdefault(e, set()).update(f.asset_ids or [])
    out = []
    start = min((f.ts for f in fs if f.ts), default=None)
    for e, hs in sorted(hosts.items(), key=lambda kv: -len(kv[1])):
        if len(hs) >= 2:
            ent = graph.entities.get(e)
            kind = (getattr(ent, 'attrs', None) or {}).get('kind') or getattr(ent, 'type', '')
            new = _new_since(graph, e, start)
            out.append(f"{getattr(ent, 'label', e)} ({kind}{', ' + new if new else ''})")
        if len(out) >= limit:
            break
    return out


def _rare_repeat(graph, fs, limit=3) -> list:
    """Rare accounts / indicators that come back on 2+ different days in these findings
    (one host is enough): an insider returning to the same upload site night after
    night shares nothing with another host, so _rare_lateral cannot see it."""
    rare = _rare_entities(graph)
    days: dict = {}
    for f in fs:
        if f.kind == "cross_host" or not f.ts:
            continue
        for e in rare.intersection(f.entity_ids or ()):
            days.setdefault(e, set()).add(str(f.ts)[:10])
    out = []
    start = min((f.ts for f in fs if f.ts), default=None)
    for e, ds in sorted(days.items(), key=lambda kv: -len(kv[1])):
        if len(ds) >= 2:
            ent = graph.entities.get(e)
            kind = (getattr(ent, 'attrs', None) or {}).get('kind') or getattr(ent, 'type', '')
            new = _new_since(graph, e, start)
            out.append(f"{getattr(ent, 'label', e)} ({kind}, on {len(ds)} days{', ' + new if new else ''})")
        if len(out) >= limit:
            break
    return out


def _push_pattern(graph, fs, norm=None) -> str:
    """"one rule on N hosts within X h: a push" when this episode's most widespread rule
    hit burst_min_hosts+ hosts within burst_hours; "" otherwise."""
    cfg = phase_cfg()
    if len({a for f in fs for a in (f.asset_ids or [])}) < cfg["burst_min_hosts"]:
        return ""                          # most episodes: too few hosts to be a push
    norm = norm or _title_normaliser(graph)
    by: dict = {}
    for f in fs:
        # A correlation finding ("seen on 61 hosts") is ONE row naming many hosts at one
        # time: not a push. A push is many findings, one per host.
        if f.ts and f.kind != "cross_host" and len(f.asset_ids or ()) == 1:
            by.setdefault(_rule_key(norm, f), []).append(f)
    best = max(by.items(), key=lambda kv: len({a for f in kv[1] for a in (f.asset_ids or [])}), default=None)
    if not best:
        return ""
    hs = {a for f in best[1] for a in (f.asset_ids or [])}
    ts = sorted(keys.to_utc_dt(f.ts) for f in best[1])
    hours = (ts[-1] - ts[0]).total_seconds() / 3600
    if len(hs) < cfg["burst_min_hosts"] or hours > cfg["burst_hours"]:
        return ""
    shown_r = re.sub(r"^Burst of \d+ detections[^—]*—\s*", "", best[0])   # the rules, not the wrapper
    if len({t.replace(microsecond=0) for t in ts}) == 1:
        # Every host at the same second: identical copies read as "a push" (#64).
        return (f"\"{_cut(shown_r, 80)}\" on {len(hs)} hosts at the same second: identical activity "
                "-- copies of one machine or one push; check which")
    return (f"\"{_cut(shown_r, 80)}\" on {len(hs)} hosts within {max(round(hours, 1), 0.1):g} h: a push to many "
            "hosts at once (a deployment or an attack)")


def _episode_link_labels(graph, fs, limit=3) -> list:
    """The rare accounts / indicators found on two or more of these findings' hosts,
    as "label (type)" -- the same rarity rule the episodes link by (hubs excluded)."""
    hosts = {a for f in fs for a in (f.asset_ids or [])}
    if len(hosts) < 2:
        return []
    cfg = phase_cfg()
    ent_hosts = getattr(graph, "_ent_hosts_cache", None)
    if ent_hosts is None or ent_hosts[0] != len(graph.findings):
        m: dict = {}
        for f in graph.findings:
            for e in f.entity_ids or []:
                m.setdefault(e, set()).update(f.asset_ids or [])
        ent_hosts = (len(graph.findings), m, len({a for f in graph.findings for a in (f.asset_ids or [])}))
        try:
            graph._ent_hosts_cache = ent_hosts
        except Exception:                                # noqa: BLE001
            pass
    _, m, total = ent_hosts
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * total)
    here: dict = {}
    for f in fs:
        for e in f.entity_ids or []:
            here.setdefault(e, set()).update(f.asset_ids or [])
    out = []
    for e, hs in sorted(here.items(), key=lambda kv: -len(kv[1])):
        ent = graph.entities.get(e)
        # A hub is busy OUTSIDE this episode: a push's own domain is on 95 hosts only
        # because of the push -- that makes it the link, not noise.
        if ent is None or ent.type not in ("account", "ioc") or len(hs) < 2 or len(m.get(e, set()) - hosts) > hub:
            continue
        kind = (ent.attrs or {}).get("kind") or ent.type
        lab = ent.label if not re.fullmatch(r"[0-9a-fA-F]{24,}", str(ent.label)) else str(ent.label)[:10] + "…"
        out.append(f"{lab} ({kind})")
        if len(out) >= limit:
            break
    return out


def further_episodes(graph, zt, *, window=None, min_severity="informational") -> list:
    """The episodes the main phases leave out -- the rollup's windows and the small ones
    -- each as (episode, the ids of its findings no main phase holds). Only these were
    never read by the model: a 69-host case narrated 7 phases and summed 196 more
    episodes into one line. [] under the time engine."""
    if not episodes_on():
        return []
    covered = {i for z in analysable(zt) for i in (z.get("finding_ids") or [])}
    out = []
    for z in zoom_targets(graph, window=window, min_severity=min_severity, n=10 ** 6):
        rest = [i for i in (z.get("finding_ids") or []) if i not in covered]
        if not z.get("rollup") and rest:
            out.append((z, rest))
    # Most important first: a cap on calls then leaves out the least of it.
    est = _EST.get() or {}
    out.sort(key=lambda zr: (-(zr[0].get("critical_count") or 0),
                             -sum(1 for i in zr[1] if (est.get(i) or {}).get("label") == "true_positive"),
                             -sev.rank(zr[0].get("severity")), -len(zr[1])))
    return out


def episode_record(graph, eid, z, ids, max_rules=12, by=None, verdicts=None) -> dict:
    """One episode for the model, compact: its window, hosts and one row per rule. `by`
    ({id: finding}) is built once by the caller: per episode it was episodes x findings."""
    from collections import OrderedDict
    by = by if by is not None else {f.id: f for f in graph.findings}
    est = _EST.get() or {}
    rules: "OrderedDict[str, list]" = OrderedDict()
    for f in sorted((by[i] for i in ids if i in by), key=lambda f: (-sev.rank(f.severity), f.ts or "")):
        rules.setdefault(_tf_re.sub(r"\s*\(recurring[^)]*\)", "", _clean_det(f.title)), []).append(f)
    rows = []
    for name, fs in list(rules.items())[:max_rules]:
        hosts = list(dict.fromkeys(_host_label(graph, a) for f in fs for a in (f.asset_ids or [])))
        row = {"rule": _cut(name, 120), "severity": max((f.severity for f in fs), key=sev.rank),
               "first": (fmt_ts(min((f.ts for f in fs if f.ts), default="")) or "")[:16],
               "count": len(fs), "hosts": hosts[:3] + ([f"+{len(hosts) - 3}"] if len(hosts) > 3 else [])}
        # The analyst's verdict rules: a critical marked benign stays critical, and
        # without this the review called it "worth checking" again.
        # Only when EVERY finding of the row has the same verdict: one host's pentest
        # marked benign must not label the unreviewed criticals beside it.
        vs = {row_verdict(f, verdicts) for f in fs} if verdicts else {None}
        v = next(iter(vs)) if len(vs) == 1 else ("mixed" if vs - {None} else None)
        if v:
            row["analyst"] = v
        else:
            e = _est_of(fs)
            if e:
                row["estimate"] = f"{_EST_WORDS.get(e['label'], e['label'])} {e['p']:.2f}"
        rows.append(row)
    w = z.get("window") or {}
    return {"id": eid, "window": [str(w.get("start") or "")[:16], str(w.get("end") or "")[:16]],
            "hosts": (z.get("host_labels") or [])[:8], "rules": rows,
            **({"more_rules": len(rules) - max_rules} if len(rules) > max_rules else {})}


def episode_links(graph, groups, limit=300) -> list:
    """What ties episodes together across batches: each account, address, file or
    other non-host entity found in two or more of `groups` ({label: finding ids}),
    except hubs (an entity on many hosts links everything, so it links nothing)."""
    by = {f.id: f for f in graph.findings}
    cfg = phase_cfg()
    hosts_all = {a for f in graph.findings for a in (f.asset_ids or [])}
    hub = max(cfg["hub_min_hosts"], cfg["hub_host_share"] * len(hosts_all))
    ent_hosts: dict = {}
    for f in graph.findings:
        for e in f.entity_ids or []:
            ent_hosts.setdefault(e, set()).update(f.asset_ids or [])
    seen: dict = {}
    for label, ids in groups.items():
        for i in ids:
            for e in (by[i].entity_ids if i in by else None) or []:
                if not str(e).startswith("asset:") and len(ent_hosts.get(e, ())) <= hub:
                    seen.setdefault(e, set()).add(label)
    out = []
    for e, labels in sorted(seen.items(), key=lambda kv: -len(kv[1])):
        if len(labels) >= 2:
            ent = graph.entities.get(e)
            out.append({"entity": getattr(ent, "label", None) or e, "type": getattr(ent, "type", ""),
                        "in": sorted(labels, key=lambda x: (x[0], int(x[1:]) if x[1:].isdigit() else 0))})
        if len(out) >= limit:
            break
    return out


def _tac_nouns(labels) -> str:
    table = _TACTIC_CALM if _CALM.get() else _TACTIC_SHORT
    return _join_nat([table.get(l, l.lower()) for l in labels])


def _clean_det(title: str) -> str:
    """A detection's display name: drop 'SIGMA:'/rule wrappers + the trailing host."""
    import re as _re
    t = title
    for p in ("Hayabusa/SIGMA rule ", "SIGMA: ", "Detection '", "Detection: "):
        if t.startswith(p):
            t = t[len(p):]
    t = _re.sub(r"\s+(on|across)\s+.*$", "", t)
    return t.strip().strip("'\"").rstrip(".")


def _kw_in(w, text):
    """A keyword in a title. Short ones (etw, uac, iex, rdp, sam) as whole words: "etw"
    matched "between", which filed "NTLMv1 Logon Between Client and Server" as defense
    evasion."""
    if len(w.strip()) > 4:
        return w in text
    return _tf_re.search(r"(?<![a-z0-9])" + _tf_re.escape(w.strip()) + r"(?![a-z0-9])", text) is not None


def _host_tactics(findings, host_id) -> dict:
    """{tactic-label: {detection names}} for one host — by adversary objective."""
    buckets: dict = {}
    for f in findings:
        if host_id not in f.asset_ids:
            continue
        tl = f.title.lower()
        for label, kws in _ASSESS_TACTICS:   # first (highest-priority) tactic wins — one bucket
            if any(_kw_in(w, tl) for w in kws) or (label == "Lateral Movement" and f.kind == "cross_host"):
                buckets.setdefault(label, set()).add(_clean_det(f.title))
                break
    return buckets


def _attack_assessment(graph, assets, findings, *, window=None, initial_access=None) -> str:
    """Reconstruct the intrusion as ONE infrastructure-wide story — how the adversary
    likely entered, moved between hosts (shared credentials / reused tooling), and what
    they did — ordered by the timeline rather than treating each host in isolation.
    More-malicious hosts (higher risk score / severity) get the deeper write-up."""
    order = [lab for lab, _ in _ASSESS_TACTICS]
    prof = []
    for a in assets:
        af = [f for f in findings if a.id in f.asset_ids]
        if not af:
            continue
        tac = _host_tactics(findings, a.id)
        # The host's OWN first finding. A cross-host row starts where the shared account
        # was first seen anywhere, which put three APT29 hosts at the same minute; rows
        # logged under an earlier machine name (image/setup) opened the story two days
        # early on Szechuan. Either is used only when the host has nothing else.
        own = [f for f in af if f.ts and f.kind != "cross_host"
               and not graph.before_current_name(f)] or [f for f in af if f.ts]
        ts_list = sorted(fmt_ts(f.ts) for f in own)
        prof.append({"host": a.label, "sev": a.severity, "aid": a.id,
                     "risk": int(a.attrs.get("risk_score") or 0),
                     "tactics": [l for l in order if l in tac], "tac_map": tac,
                     "first": ts_list[0] if ts_list else None, "n": len(_distinct(af))})
    if not prof:
        return ""
    chrono = sorted(prof, key=lambda p: (p["first"] or "9999", -p["risk"]))
    worst = max(prof, key=lambda p: (p["risk"], sev.rank(p["sev"])))
    # Where it started: the earliest host whose findings reach high, not the earliest row of
    # any kind -- a burst of agent noise named the wrong first host (APT29 Day 2, 2026-12-17).
    entry = next((p for p in chrono if sev.at_least(p["sev"], "high")), chrono[0])

    # how the adversary moved between systems (the "infrastructure" view)
    xacct = [e for e in graph.by_type("account") if "cross_host" in (e.flags or [])]
    xhash = [e for e in graph.by_type("ioc")
             if e.attrs.get("ioc_kind") == "hash" and "cross_host" in (e.flags or [])]
    xfind = [f for f in findings if f.kind == "cross_host"]

    calm = _calm_here(graph, findings)
    out = ["## Activity Assessment\n" if calm else "## Attack Assessment\n"]
    # 1. opening — entry point + scope, as a story
    if calm:
        out.append(f"This lists the reviewed activity across **{len(prof)} host(s)** in the order it "
                   f"was first seen. The earliest was on **{entry['host']}** "
                   + (f"around `{entry['first']}`" if entry['first'] else "(time not anchored)")
                   + (f", with detections matching {_tac_nouns(entry['tactics'][:3])}" if entry['tactics'] else "")
                   + ".")
    lead = (f"The earliest observed activity was on **{entry['host']}** "
            + (f"around `{entry['first']}`" if entry['first'] else "(time not anchored)")
            + (f", where the adversary "
               + _join_nat([_TACTIC_VERB.get(l, l.lower()) for l in entry['tactics'][:3]])
               if entry['tactics'] else "") + ".")
    if initial_access:
        lead += f" Initial access is estimated near `{initial_access}`."
    if not calm:
        out.append(f"This reconstructs the likely course of the intrusion across "
                   f"**{len(prof)} affected host(s)** as a single campaign — ordered as it "
                   f"unfolded, not host-by-host in isolation. {lead}")

    # 2. lateral movement — how he pivoted across the infrastructure
    move = []
    if xacct:
        move.append("the account(s) " + _join_nat([f"`{e.label}`" for e in xacct[:3]])
                    + " authenticated on multiple hosts")
    if xhash:
        move.append(f"{len(xhash)} tool/binary hash(es) were reused across hosts")
    if xfind and not (xacct or xhash):
        move.append(_join_nat([f.title for f in xfind[:2]]))
    if move and calm:
        out.append(f"\nSome accounts or files appear on more than one host: {_join_nat(move)}. "
                   f"That is often normal administration; check that it is expected before "
                   f"reading it as lateral movement.")
    elif move:
        # An account or a file seen on two hosts is not movement: it reversed the direction
        # of a WMI attack and made a DC "a hop" in DCSync (2026-12-17 review). Movement is
        # stated where a source and a target are recorded (the phases and timeline say so).
        out.append(f"\nSome accounts or files appear on more than one host: {_join_nat(move)}. "
                   f"That can be lateral movement or ordinary administration; the timeline names "
                   f"a source and a target where one was recorded (a remote logon, a remote "
                   f"service, an admin-share write).")

    # 3. the focal point — most-compromised host gets the spotlight
    if worst['tactics']:
        out.append(f"\n**{worst['host']}** ({worst['sev']}, {worst['n']} distinct detection(s)) "
                   + ("has the most findings, matching " if calm else
                      "is the focal point of the compromise, where activity reached ")
                   + f"{_tac_nouns(worst['tactics'][:5])}.")

    # 4. reconstructed progression by host — deeper detail for the malicious ones
    # The blank line after the label: without it markdown ran every host into one paragraph.
    out.append(("\n**Activity by host:**" if calm else "\n**Reconstructed progression:**") + "\n")
    cap = HOST_LINES_MAX
    if len(chrono) > cap:
        # A big case: 69 host lines of up to 1,471 characters each was a wall. The
        # riskiest hosts, briefly; the rest are in the Host Risk table.
        keep = {id(p) for p in sorted(prof, key=lambda p: (-p["risk"], -sev.rank(p["sev"])))[:cap]}
        rest = len(chrono) - cap
        chrono = [p for p in chrono if id(p) in keep]
    else:
        rest = 0
    brief = bool(rest)               # condensed only when the hosts do not all fit
    verbs = _TACTIC_CALM if calm else _TACTIC_VERB
    users = _main_users(graph) if calm else {}
    for p in chrono:
        when = f"`{p['first']}` — " if p['first'] else ""
        if sev.at_least(p['sev'], "high") or p['risk'] >= 60:    # malicious → full prose
            clauses = [f"{verbs.get(l, l.lower())} "
                       f"({', '.join(_cut(t, 60) if brief else t for t in sorted(p['tac_map'][l])[:1 if brief else 2])})"
                       for l in (p['tactics'][:3] if brief else p['tactics'])]
            body = _join_nat(clauses) if clauses else "suspicious activity recorded"
        else:                                                    # lower signal → brief
            body = _tac_nouns(p['tactics']) or "lower-severity activity"
        if calm:     # what was seen, then who can say whether it was expected
            u = users.get(p["aid"])
            out.append(f"- {when}**{p['host']}** ({p['sev']}): {body[:1].upper() + body[1:]} — worth "
                       f"checking with its user" + (f" (most logons: {u})" if u else "")
                       + " or IT whether this was expected.")
        elif sev.at_least(p['sev'], "high") or p['risk'] >= 60:
            out.append(f"- {when}**{p['host']}** ({p['sev']}): the adversary {body}.")
        else:                # a noun list: "the adversary credential theft." had no verb
            out.append(f"- {when}**{p['host']}** ({p['sev']}): activity included {body}.")
    if rest:
        out.append(f"\n_The {rest} other host(s) are in the Host Risk table and Areas to review._")
    out.append("")
    return "\n".join(out)


_HASH_NAME = re.compile(r"^[0-9A-Fa-f]{16,}(\.\w{1,5})?$")


def binary_display_name(attrs) -> str:
    """The name an analyst can act on: a file stored under its own hash
    ("01234567….exe") is named by what it really is -- "wmic.exe (renamed
    01234567….exe)". A 69-host hunt listed 76 shared binaries by hash name only (2026-12-02)."""
    a = attrs or {}
    shown = str(a.get("source_name") or a.get("name") or "")
    shown = re.sub(r"\s*\(\d+\)$", "", shown.replace("\\", "/").rsplit("/", 1)[-1])
    orig = str(a.get("original_name") or "").strip()
    if orig and orig.lower() != shown.lower():
        short = (shown[:8] + "…" + (("." + shown.rsplit(".", 1)[-1]) if "." in shown else "")
                 if _HASH_NAME.match(shown) else shown)
        return f"{orig} (renamed {short})" if shown else orig
    return shown or orig


def _ioc_source_label(graph, ioc):
    """The file/process NAME behind a hash IOC, so an analyst can act on it instead of a
    bare digest. Generic: it follows the graph relationship the hash was matched from, so
    it works for ANY binary — known or custom/unknown — because it keys on the link, not
    on a table of tool names. Returns a short 'name' or None."""
    if (ioc.attrs or {}).get("ioc_kind") != "hash":
        return None
    sn = (ioc.attrs or {}).get("source_name")
    if sn:
        return binary_display_name(ioc.attrs)              # pid dropped; a hash-named copy named
    for r in graph.relationships:
        other = r.src if r.dst == ioc.id else (r.dst if r.src == ioc.id else None)
        if not other:
            continue
        e = graph.entities.get(other)
        if e and e.type in ("process", "file", "binary") and e.label:
            lbl = str(e.label).strip()
            # prefer a basename if the label is a path
            return lbl.replace("\\", "/").rsplit("/", 1)[-1] or lbl
    return None


SHARED_SOFTWARE = "shared software"
_IOC_REASON_TEXT = {"validated": "validated (true positive)", "detection": "cited by a finding",
                    "high-anomaly": "high anomaly", "cross-host": "suspicious, on several hosts",
                    SHARED_SOFTWARE: "shared software — review"}


def _high_confidence_iocs(graph, validations=None):
    """Filter IOCs to those we can stand behind, so the IOC list is genuine indicators
    rather than an inventory of every benign hash on disk. KEEP an indicator only when:
      - validated — cited by a finding the analyst confirmed TRUE POSITIVE ('by us'),
      - detection — cited by any finding (it drove a detection),
      - cross-host — the same artefact appears on 2+ hosts (tool reuse / lateral spread),
      - high-anomaly — independently scored high on its own.
    Everything else (a hash merely seen once, low/zero anomaly) is dropped as noise.
    Returns (list[(ioc, reason)], suppressed_count)."""
    iocs = graph.by_type("ioc")
    cited = set()
    for f in graph.findings:
        cited.update(f.entity_ids or [])
    real_fids = {v.get("finding_id") for v in (validations or [])
                 if v.get("status") == "true_positive"}
    validated = set()
    for f in graph.findings:
        if f.id in real_fids:
            validated.update(f.entity_ids or [])
    kept = []
    for i in iocs:
        if i.id in validated:
            reason = "validated"
        elif i.id in cited:
            reason = "detection"
        elif sev.at_least(i.severity, "high"):
            reason = "high-anomaly"
        elif "cross_host" in (i.flags or []):
            # Being on several hosts is spread, not guilt: OneDrive, Everything and
            # Advanced IP Scanner were "high-confidence IOCs" on jev_test, and the
            # recommendations told the customer to block them. Suspicious AND spread
            # is an indicator; merely spread is software to review.
            reason = ("cross-host" if sev.at_least(i.severity, "medium") else SHARED_SOFTWARE)
        else:
            continue
        kept.append((i, reason))
    # validated/detection/cross-host first, then by host spread; shared software last
    rank = {"validated": 0, "detection": 1, "cross-host": 2, "high-anomaly": 3, SHARED_SOFTWARE: 9}
    kept.sort(key=lambda kr: (rank.get(kr[1], 9), -len(_assets_of(kr[0])), kr[0].label))
    return kept, len(iocs) - len(kept)


def report_header(graph, *, window=None, min_severity="informational") -> str:
    """Provenance block: what was examined, over what period, under what filter.

    Every professional DFIR report opens with this and ours did not — it began at
    "## Executive Summary" with no statement of scope, so a reader could not tell
    which hosts were in scope, how much data backed it, or what the filters
    excluded. Without that, "9 hosts, 93 findings" is unfalsifiable: findings
    BELOW the severity floor or outside the window are invisible, and a reader who
    does not know the floor cannot tell absence-of-evidence from evidence-of-
    absence. Timestamps are stamped UTC explicitly for the same reason — a
    forensic timeline whose zone is assumed is a timeline that gets misread.
    """
    from datetime import datetime, timezone
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    logs = sum(1 for a in assets if str(getattr(a, "id", a)).startswith("asset:log_source:"))
    dets = _distinct(findings)
    sev = _sev_tally(dets)
    ts = [f.ts for f in findings if f.ts]
    span = f"{min(ts)} → {max(ts)}" if ts else "no time-anchored activity"
    # Analysis window and severity floor are deliberately NOT here: they restate
    # the case Configuration rather than describing the evidence, and the
    # narrative's Limitations section already states the floor where it matters
    # (as a caveat on what the report could not see, not as a header field).
    rows = [
        "> **All timestamps are UTC.**",
        "",
        f"| | |",
        f"|---|---|",
        f"| **Report generated** | {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')} |",
        f"| **Machines in scope** | {len(assets) - logs}{f' (and {logs} log file(s) that name no machine)' if logs else ''} |",
        f"| **Detections** | {len(dets)} distinct "
        f"({sev.get('critical',0)} critical, {sev.get('high',0)} high, "
        f"{sev.get('medium',0)} medium), across {len(findings)} Timeline rows |",
        f"| **Evidence span** | {span} |",
        f"| **Entities correlated** | {len(graph.entities):,} across {len(graph.relationships):,} links |",
    ]
    return "\n".join(rows) + "\n"


def timeline_md(graph, findings, *, window=None, eff_detail="summary",
                max_groups=None, heading="## Timeline of Events", note=None, first=None) -> str:
    """The chronological timeline for ONE scope, as markdown.

    Extracted verbatim from facts_md so a SEGMENTED report can render one timeline
    per phase instead of a single flat list for the whole case -- the operator's
    "the timeline of events should be separate to each timeframe". `findings` is
    already scoped by the caller; `window` re-filters defensively as before.

    `eff_detail` is passed IN, never re-resolved: _resolve_detail() consults the
    scope it is given, so calling it per narrow phase would flip a macro case to
    `explicit` inside every section and blow the report up. `max_groups` budgets
    the collapse cap across phases -- TIMELINE_MAX_GROUPS is per-invocation, so N
    phases would otherwise allow 40xN groups. `first`: {finding id: how likely it is an attack
    step}, the rows that the cap keeps; without it the earliest stay, and the setup scripts of the
    day before took the place of the attack (2026-12-28).
    """
    cap = TIMELINE_MAX_GROUPS if max_groups is None else max(1, int(max_groups))
    out = []
    tally = _sev_tally(findings)
    out.append(heading + "\n")
    # An empty tally used to leave "_ — high/critical …_": the line opened on a
    # dash and the italics did not render (QA E-020).
    counts = ", ".join(f"{tally[lv]} {lv}" for lv in reversed(sev.LEVELS) if tally[lv])
    out.append("_" + (note or ((counts + " — h" if counts else "H")
                               + "igh/critical events in chronological order (host in each entry)"))
               + "._\n")
    tl = sorted((f for f in findings
                 if f.ts and finding_in_window(f, window)
                 and f.kind != "cross_host"                         # in Cross-Host Correlation
                 # The burst row used to be excluded as a vacuous rollup ("Coordinated
                 # suspicious activity" named nothing). It now names the detections it
                 # holds and their span, and it is the only place the medium-severity
                 # signals under the floor are visible at all — so it belongs here.
                 and sev.at_least(f.severity, "high")),
                key=lambda f: (f.ts, -sev.rank(f.severity)))
    # EVERY ATTACK STAGE SHOWS UP. High/critical only lost whole stages that the evidence
    # held at medium -- APT29's collection and exfiltration (email, the WebDAV copy, screen
    # capture), its initial access, a new local account (2026-12-17 review). One medium
    # finding, the earliest, for each stage no high finding covers.
    _have = {_phase(f) for f in tl}
    _extra = {}
    # Only beside the high findings: their hosts, their time span, and not a row a weighting
    # rule lowered (setup rows, a monitoring agent reading LSASS, hosts not involved that day
    # came in as "stages", #49).
    _hh = {a for f in tl for a in (f.asset_ids or [])}
    _t0, _t1 = (min(f.ts for f in tl), max(f.ts for f in tl)) if tl else (None, None)
    for f in sorted((f for f in findings
                     if f.ts and finding_in_window(f, window) and f.kind != "cross_host"
                     and f.severity == "medium" and not f.lowered_by
                     and _t0 and _t0 <= f.ts <= _t1
                     and set(f.asset_ids or []) & _hh), key=lambda f: f.ts):
        st = _phase(f)
        if st and st not in _have and st not in _extra and st != "Unclassified":
            _extra[st] = f
    if _extra:
        tl = sorted(tl + list(_extra.values()), key=lambda f: (f.ts, -sev.rank(f.severity)))
        out.append(f"_Also shown: one medium finding for each attack stage no high finding covers "
                   f"({', '.join(sorted(_extra))})._\n")
    _too_many = eff_detail != "summary" and len(tl) > EXPLICIT_MAX_EVENTS
    if _too_many:
        eff_detail = "summary"
        out.append(f"_{len(tl)} events: grouped below; every event with its evidence is on the "
                   "Timeline tab._\n")
    if not tl:
        out.append("_No time-anchored high/critical activity in window._\n")
    elif eff_detail == "summary":
        # AT SCALE the flat list is the single largest block in the report and most
        # of it is the SAME detection repeating — a senior report states a recurring
        # detection once, with its span and count, not forty times. Collapse on
        # (title, severity); criticals are never collapsed away, only grouped.
        from collections import OrderedDict
        # Finding titles embed the host ("SIGMA: Suspicious Service Path on ALDC02"),
        # so grouping on the raw title collapses NOTHING. Strip the trailing
        # " on <known-host>" so the SAME detection across hosts groups into one row
        # with its host list — which is the whole point of the collapse.
        _labels = {a.label for a in graph.by_type("asset") if a.label}

        def _norm_title(t):
            # "... on ALClient022K01 (logged as ALClient02K01)": the old name is the same machine,
            # and with it no two copies ever grouped -- 112 rows of one fact (#56).
            t = _LOGGED_AS.sub("", t)
            for lb in _labels:
                if t.endswith(f" on {lb}"):
                    return t[: -(len(lb) + 4)]
            return t

        from .story import _bare          # "EDR: X" and "Logs: X" are one rule in two logs
        groups: "OrderedDict[tuple, list]" = OrderedDict()
        for f in tl:
            groups.setdefault((_bare(_norm_title(f.title)), f.severity,
                               tuple(f.mitre or [])), []).append(f)
        # The cap must NEVER be able to drop a critical: groups are in chronological
        # order, so a plain head-slice silently hid late criticals behind earlier
        # high-severity noise. Keep every critical group, then fill the remaining
        # budget chronologically, then restore chronological order for display.
        _ordered = list(groups.items())
        _crit = [kv for kv in _ordered if kv[0][1] == "critical"]
        _rest = [kv for kv in _ordered if kv[0][1] != "critical"]
        if first:
            _rest.sort(key=lambda kv: -max(first.get(x.id, 0) for x in kv[1]))
        _keep = _crit + _rest[: max(0, cap - len(_crit))]
        _keep.sort(key=lambda kv: min((x.ts for x in kv[1] if x.ts), default=""))
        _omitted = len(_ordered) - len(_keep)
        for (title, sv, mit), fs in _keep:
            logged = {}
            for x in fs:
                logged.setdefault(_norm_title(x.title), []).append(x)
            if len(logged) == 1:
                title = next(iter(logged))
            else:
                title += " (in " + " and ".join(sorted({t.rpartition(" — ")[2].split(": ", 1)[0] for t in logged})) + ")"
            ts_all = sorted(x.ts for x in fs if x.ts)
            when = fmt_ts(ts_all[0])
            if len(ts_all) > 1 and ts_all[-1] != ts_all[0]:
                when += f" → {fmt_ts(ts_all[-1])}"
            hosts = compact_hosts(sorted({_host_label(graph, a) for f2 in fs for a in (f2.asset_ids or [])}))
            hs = (f" · {', '.join(hosts[:4])}" + ("…" if len(hosts) > 4 else "")) if hosts else ""
            mitre = f" `[{', '.join(mit)}]`" if mit else ""
            _n = max(map(len, logged.values()))      # the copy in the other log is no second time
            times = f" · ×{_n}" if _n > 1 else ""
            # The old names the rows were logged under: grouping took "(logged as ...)" off the
            # title and pre-rename rows read as current (#66).
            # Per host ("X logged as Y"): one tag after a mixed row read as if every host had the
            # old name (round-3 review #85).
            pairs = sorted({f"{_host_label(graph, (f2.asset_ids or ['?'])[0])} as {m.group(1)}"
                            for f2 in fs if (m := _LOGGED_AS_NAME.search(f2.title or ""))})
            hs += (f" (logged: {', '.join(pairs[:3])}" + (f" +{len(pairs) - 3} more" if len(pairs) > 3 else "")
                   + ")") if pairs else ""
            out.append(f"- `{when}` · **[{sv}]** {title}{mitre}{times}{hs}")
            # WHAT happened, not only the rule's name: summary detail printed titles alone and
            # APT3's report stated 3 of the 13 attack steps its own graph held (2026-12-17).
            # One evidence line per high+ group (command / process / account / target).
            if sev.at_least(sv, "high"):
                # Up to three DIFFERENT evidence lines (host names ignored when comparing): one
                # line per rule hid mimikatz.exe behind another host's Defender line (#65).
                _sigs, _n = set(), 0
                for f2 in fs:
                    ev = _finding_evidence(graph, f2, cap_events=1, cap_chars=SUMMARY_EVIDENCE_CHARS,
                                           strongest_first=True)
                    if not ev:
                        continue
                    sig = ev[0]
                    for a2 in (f2.asset_ids or []):
                        lb = _host_label(graph, a2)
                        if lb:
                            sig = sig.replace(lb, "<host>").replace(lb.split(".")[0], "<host>")
                    if sig in _sigs:
                        continue
                    _sigs.add(sig)
                    out.append(f"    - `{ev[0]}`")
                    _n += 1
                    if _n >= 3:
                        break
        if _omitted:
            out.append(f"- _… {_omitted} further **non-critical** recurring detection "
                       "group(s) omitted at this altitude — every critical group is "
                       "shown above; narrow the scope for the full timeline._")
        out.append(f"\n_{len(tl)} event(s) collapsed into {len(groups)} recurring "
                   "detection group(s); a repeated detection is stated once with its "
                   f"span and count. All {len(_crit)} critical group(s) are shown._\n")
    else:
        for f in tl:
            mitre = f" `[{', '.join(f.mitre)}]`" if f.mitre else ""
            out.append(f"- `{fmt_ts(f.ts)}` · **[{f.severity}]** {f.title}{mitre}")
            if eff_detail == "explicit":           # real per-event evidence inline
                for ev in _finding_evidence(graph, f,
                                            cap_chars=REPORT_EVIDENCE_CHARS):
                    out.append(f"    - `{ev}`")
    # Rows with no timestamp cannot be placed, but must not vanish: three web rows on
    # jev_test were on the Timeline tab and nowhere in the report.
    undated = [f for f in findings if not f.ts and f.kind != "cross_host"
               and sev.at_least(f.severity, "high")]
    if undated:
        names = "; ".join(f.title for f in undated[:8]) + (" …" if len(undated) > 8 else "")
        out.append(f"\n_Undated: {len(undated)} high/critical finding(s) carry no timestamp "
                   f"and are not placed above — {names}._\n")
    out.append("")     # a heading straight after a list line merged into it in markdown
    return "\n".join(out)


def facts_md(graph, *, window=None, min_severity="informational", initial_access=None,
             dispositions=None, validations=None, detail="auto", narrated=False,
             timeline_findings=None, timeline_heading=None, timeline_note=None,
             detail_reason=None) -> str:
    """DETERMINISTIC report body — Priority Hosts table, cross-host correlation,
    analyst validations, ONE flat chronological timeline, IOC appendix, MITRE,
    recommendations. Appended verbatim to every report; NEVER sent to the LLM.

    Deliberately NOT here (they duplicated each other): a second host-ranking list,
    an Escalation section (the table's Next column says it), per-host detail (the
    single timeline carries it), and phase-split sub-sections."""
    assets, findings = scope(graph, window=window, min_severity=min_severity)
    eff_detail, reason = _resolve_detail(graph, detail, window=window,
                                         min_severity=min_severity)
    # A CALLER THAT FORCED THE LEVEL MUST SAY SO. A segmented report overrides detail
    # to "summary" for this shared body (the depth lives in the per-phase sections),
    # and _resolve_detail cannot tell that apart from an operator setting it, so the
    # footer credited the operator with a choice they never made.
    out: list[str] = []
    out.append(f"_Report detail: **{eff_detail}** ({detail_reason or reason})._\n")
    if _CALM.get():                     # Threat Hunting: sort by what to check, not by phase
        out.append(_bursts_md(graph, findings))
        _told = story_finding_ids()
        out.append(_areas_md(graph, [f for f in findings if f.id not in _told] if _told else findings))

    # ---- Attack Assessment (infrastructure-wide story from the timeline) ----
    # Suppressed when the model wrote the narrative: it reconstructs the same
    # intrusion the LLM's "Attack Narrative" just told, in weaker prose, directly
    # underneath it. The per-host progression it carried is not lost — it now goes
    # INTO the payload as host_coverage, where it does more good.
    # Also suppressed when the attacker stories are the phases: rebuilt from every
    # finding, it read "a single campaign across 45 hosts ... WS-001 is the focal point"
    # (fleet noise) under phases that told the real chains, and repeated each of them
    # (offline review, 2026-12-03).
    _sp = _STORIES.get()
    if not narrated and not (_sp and _sp.get("stories") and stories_engine()):
        aa = _attack_assessment(graph, assets, findings, window=window,
                                initial_access=initial_access)
        if aa:
            out.append(aa)

    # ---- Cross-host correlation (stated ONCE) -------------------------
    xh = [f for f in findings if f.kind == "cross_host"]
    shared_hashes = [e for e in graph.by_type("ioc")
                     if e.attrs.get("ioc_kind") == "hash" and "cross_host" in e.flags]
    if narrated:
        # The LLM writes its own "Cross-Host Correlation" with hashes, direction
        # and reasoning. Emitting this one too produced two sections of the same
        # name in one report, the second strictly weaker. Keep only the fact the
        # bullet list had that the narrative does not reliably state — the shared
        # hash COUNT — and attach it to the IOC appendix that holds them.
        if shared_hashes:
            # No pointer to an "IOC appendix": there often is none (APT29 Day 1).
            out.append(f"_{len(shared_hashes)} file hash(es) are seen on more than one host "
                       + ("(the same tools or copies on several hosts)" if _CALM.get() else
                          "(tool reuse / lateral transfer)") + "._\n")
    elif xh or shared_hashes:
        out.append("## Cross-Host Correlation\n")
        from collections import Counter
        # Hash-named copies of system tools ("wmic.exe" stored as 01234567….exe): named,
        # and grouped per set of hosts -- 76 rows of hash names became a handful of lines
        # that say what the files are (a 69-host hunt, 2026-12-02).
        renamed: dict = {}
        plain = []
        for f in xh:
            ent = next((graph.entities.get(e) for e in (f.entity_ids or [])
                        if (graph.entities.get(e) is not None
                            and (graph.entities.get(e).attrs or {}).get("original_name"))), None)
            a = (ent.attrs or {}) if ent is not None else {}
            nm = str(a.get("source_name") or a.get("name") or "")
            if ent is not None and _HASH_NAME.match(nm.replace("\\", "/").rsplit("/", 1)[-1]):
                key = tuple(sorted(_host_label(graph, x) for x in (f.asset_ids or _assets_of(ent))))
                renamed.setdefault(key, []).append(str(a.get("original_name")))
            else:
                plain.append(f)
        for hs_, names_ in sorted(renamed.items(), key=lambda kv: -len(kv[1])):
            uniq = list(dict.fromkeys(n_.lower() for n_ in names_))
            out.append(f"- System tools copied under hash names on {', '.join(hs_[:4])}"
                       + (f" (+{len(hs_) - 4})" if len(hs_) > 4 else "")
                       + f": {len(names_)} file(s) — {', '.join(uniq[:8])}"
                       + (f" (+{len(uniq) - 8} more)" if len(uniq) > 8 else "")
                       + ". Worth one question: which tool or person makes these copies?")
        # Indicators (a file-sharing site, an IP scanner's site) first; accounts used on a couple of
        # hosts -- usually people moving between their machines -- in one line, admin-type
        # names first. 30 of those rows pushed the indicators below the fold (a 69-host hunt).
        acct = [f for f in plain if re.match(r"^(Account|Identity) '", f.title or "")]
        if len(acct) > 5:
            plain = [f for f in plain if f not in acct]
            nm = list(dict.fromkeys(re.match(r"^(?:Account|Identity) '([^']+)'", f.title).group(1) for f in acct))
            adm = [n_ for n_ in nm if re.search(r"adm|admin|svc|service|backup|root", n_, re.I)]
            rest_n = [n_ for n_ in nm if n_ not in adm]
            hs_n = [len(f.asset_ids or ()) for f in acct]
            out.append(f"- {len(nm)} account(s) each used on {min(hs_n)}–{max(hs_n)} hosts — usually people "
                       "moving between their own machines"
                       + (f"; admin-type first: {', '.join(adm[:6])}" + (f" (+{len(adm) - 6})" if len(adm) > 6 else "")
                          if adm else "")
                       + (f"; others: {', '.join(rest_n[:4])}" + (f" (+{len(rest_n) - 4})" if len(rest_n) > 4 else "")
                          if rest_n else "") + ".")
        n_all = len({a for f in findings for a in (f.asset_ids or ())})
        c_at = _common_at(n_all)
        ind = [f for f in plain if (f.title or "").startswith("Indicator ")]
        common_ind = [f for f in ind if len(f.asset_ids or ()) >= c_at and n_all > 2 * c_at]
        if len(common_ind) >= 2:
            plain = [f for f in plain if f not in common_ind]
        else:
            common_ind = []
        # Indicators first, rarest first: two hosts reaching an unknown domain is the
        # question; 37 hosts reaching a cloud-drive domain is business as usual.
        plain.sort(key=lambda f: (not (f.title or "").startswith("Indicator "), len(f.asset_ids or ())))
        xh = plain
        rows_x = list(Counter(f.title for f in xh).items())     # collapse identical titles
        if len(rows_x) > TABLE_ROWS_MAX:
            # A big case listed 135 of these. Worst first, then the ones on FEWEST hosts
            # (the unusual), then a count of the rest.
            worst_x = {f.title: max(sev.rank(f.severity), 0) for f in xh}
            hosts_x = {f.title: len(f.asset_ids or ()) for f in xh}
            rows_x.sort(key=lambda r: (-worst_x[r[0]], hosts_x[r[0]]))
            more_x, rows_x = len(rows_x) - TABLE_ROWS_MAX, rows_x[:TABLE_ROWS_MAX]
        else:
            more_x = 0
        for title, n in rows_x:
            out.append(f"- {title}" + (f" (×{n})" if n > 1 else ""))
        if common_ind:
            cn = [re.sub(r"^Indicator (\S+) seen on (\d+) hosts.*", r"\1 (\2)", f.title or "")
                  for f in sorted(common_ind, key=lambda f: -len(f.asset_ids or ()))]
            out.append(f"- {len(cn)} indicator(s) on many hosts — usually business services, confirm "
                       f"once: {', '.join(cn[:6])}" + (" …" if len(cn) > 6 else ""))
        if more_x:
            out.append(f"- … and {more_x} more on more hosts or at lower severity (in the Timeline)")
        if shared_hashes:
            out.append(f"- {len(shared_hashes)} file hash(es) shared across hosts "
                       + ("(the same tools or copies on several hosts)" if _CALM.get() else
                          "(tool reuse / lateral transfer)"))
        out.append("")

    # ---- analyst validations (Timeline triage) ------------------------
    av = _analyst_validations_md(graph, dispositions, validations)
    if av:
        out.append(av)

    # ---- chronological timeline — extracted so a SEGMENTED report can render
    # one per phase. It was ~70 lines inline here with no seam, which is why the
    # macro report could only ever carry ONE flat timeline for the whole case.
    # A SEGMENTED report already printed a timeline under every phase, so repeating
    # the whole case here is mostly re-reading: measured at 72% overlap, 29 of 40
    # detections. The caller passes only the findings NO phase covered, which turns
    # a redundant block into the answer to "what is not covered above". A focused
    # report passes nothing and keeps the full timeline -- it has no phases, and this
    # is its primary evidence.
    # ---- ongoing activity: the background the episodes set aside, said once --------
    if episodes_on():
        out.append(ongoing_md(graph, window=window, min_severity=min_severity))
    _tl = findings if timeline_findings is None else timeline_findings
    if _tl or timeline_findings is None:
        out.append(timeline_md(graph, _tl, window=window, eff_detail=eff_detail,
                               heading=timeline_heading or "## Timeline of Events",
                               note=timeline_note))

    # ---- 4. Key Indicators (IOCs) — high-confidence / validated only --------
    kept_iocs, suppressed = _high_confidence_iocs(graph, validations)
    # Shared means on hosts we can name: a hash flagged cross-host with no host list (an
    # imported or rebuilt graph) printed "on several hosts … (?; 0 hosts)" (2026-12-03).
    shared = [(i, r) for i, r in kept_iocs if r == SHARED_SOFTWARE and _assets_of(i)]
    kept_iocs = [(i, r) for i, r in kept_iocs if r != SHARED_SOFTWARE]
    calm = _CALM.get()
    # Threat Hunting: on most hosts usually means deployed software (7za.exe on 61 of 69).
    wide_at = max(5, (len(assets) + 1) // 2)
    common_iocs, more_iocs = [], 0
    if len(kept_iocs) > TABLE_ROWS_MAX:
        # A big case: two business-service domains on dozens of hosts led a 97-row table.
        # Rarest first; the ones on many hosts in one line; at most 25 rows.
        c_at = _common_at(len(assets))
        common_iocs = [(i, r) for i, r in kept_iocs if len(_assets_of(i)) >= c_at]
        kept_iocs = sorted([(i, r) for i, r in kept_iocs if len(_assets_of(i)) < c_at],
                           key=lambda ir: len(_assets_of(ir[0])))
        more_iocs = max(0, len(kept_iocs) - TABLE_ROWS_MAX)
        kept_iocs = kept_iocs[:TABLE_ROWS_MAX]
    from .attack_path import used_md
    used = used_md(graph)
    if used:
        out.append("## Indicators of Compromise (IOCs)\n\n" + used)
    if kept_iocs or common_iocs:
        out.append("### Other indicators\n" if used else "## Indicators to check\n" if calm else "## Indicators of Compromise (IOCs)\n")
        out.append("_Only validated or high-confidence indicators are listed; "
                   f"{suppressed} merely-observed artefact(s) were suppressed as noise._\n"
                   if suppressed else
                   "_Validated or high-confidence indicators._\n")
        if kept_iocs:
            out.append("| Indicator | Type | Confidence | Hosts | Cross-host |")
            out.append("|---|---|---|---|---|")
        for i, reason in kept_iocs:
            _ha = _assets_of(i)
            hosts = ", ".join(_host_label(graph, x) for x in (_ha[:3] if common_iocs or more_iocs else _ha)) \
                + (f" (+{len(_ha) - 3})" if (common_iocs or more_iocs) and len(_ha) > 3 else "")
            src = _ioc_source_label(graph, i)
            label = f"`{i.label}` ({src})" if src else f"`{i.label}`"
            if 'cross_host' not in i.flags:
                xh_cell = "no"
            elif calm and len(_assets_of(i)) >= wide_at:
                xh_cell = f"widespread ({len(_assets_of(i))} hosts) — likely deployed software; confirm"
            else:
                xh_cell = "yes" if calm else "⚠ YES"
            out.append(f"| {label} | {i.attrs.get('ioc_kind', '?')} | "
                       f"{_IOC_REASON_TEXT.get(reason, reason)} | {hosts} | {xh_cell} |")
        if more_iocs:
            out.append(f"\n_… and {more_iocs} more on more hosts, in the case's indicator export._")
        if common_iocs:
            ex = ", ".join(f"`{i.label if len(str(i.label)) <= 40 else str(i.label)[:12] + '…'}` "
                           f"({len(_assets_of(i))})" for i, _ in
                           sorted(common_iocs, key=lambda ir: -len(_assets_of(ir[0])))[:6])
            out.append(f"\n_{len(common_iocs)} indicator(s) are on many hosts — usually business "
                       f"services or deployed software, confirm once: {ex}"
                       + (" …" if len(common_iocs) > 6 else "") + "._")
        out.append("")
    if shared:
        # Its own section when there is no indicator table above it: as a "###" it sat
        # under the Timeline in the table of contents.
        out.append(("###" if kept_iocs else "##") + " Shared across hosts — review, not confirmed malicious\n")
        out.append("_These files are on several hosts and no detection names their hash. "
                   + ("Confirm with IT that they are sanctioned software._\n" if calm else
                      "Confirm they are sanctioned software; they are not in the indicator list above._\n"))
        out.append(", ".join(f"`{i.label}` (" + (f"{_src}; " if (_src := _ioc_source_label(graph, i)) else "")
                             + f"{len(_assets_of(i))} hosts)" for i, _ in shared[:15])
                   + (f" … and {len(shared) - 15} more" if len(shared) > 15 else "") + "\n")

    # ---- 5. MITRE ATT&CK ----------------------------------------------
    _mitre_at = len(out)
    techs: dict[str, list] = {}
    _told = story_finding_ids()
    _others = set()
    for f in findings:
        for t in f.mitre:
            if _told and f.id not in _told:
                _others.add(t)          # the chains' techniques are mapped; the rest counted
                continue
            techs.setdefault(t, []).append(f.title)
    _others -= set(techs)
    if techs:
        # HONESTY: state the mapping COVERAGE. Most findings carry no technique id,
        # and a bare technique list silently implies the whole case is mapped. A
        # reader must be able to tell "these are the mapped ones" from "this is all
        # that happened" — below a floor the list is a caption, not a section.
        mapped = sum(1 for f in findings if f.mitre)
        pct = (100 * mapped // len(findings)) if findings else 0
        if pct < MITRE_MIN_COVERAGE_PCT:
            out.append(f"_ATT&CK techniques are mapped for only **{mapped} of "
                       f"{len(findings)}** findings ({pct}%) — too sparse for a "
                       "technique matrix; the mapped ones appear inline in the "
                       "timeline above._\n")
            techs = {}
    if techs:
        out.append("## MITRE ATT&CK Mapping\n")
        out.append(f"_Techniques mapped for {sum(1 for f in findings if f.mitre)} of "
                   f"{len(findings)} findings — absence of a technique is not absence "
                   "of activity._\n")
        # A budget, like every list here: the techniques with the most detections, in id
        # order, then how many more -- a big hunt listed 60+ (2026-12-02).
        top_t = sorted(sorted(techs, key=lambda t: -len(techs[t]))[:TABLE_ROWS_MAX - 5])
        for t in top_t:
            extra = f" (+{len(techs[t]) - 1} more)" if len(techs[t]) > 1 else ""
            name = _mitre_name(t)
            label = f"{t} — {name}" if name else t          # no dangling '— ' when unknown
            out.append(f"- **{label}** · {techs[t][0]}{extra}")
        if len(techs) > len(top_t):
            out.append(f"- … and {len(techs) - len(top_t)} more technique(s) with fewer detections")
        if _others:
            out.append(f"- _{len(_others)} more technique(s) appear only in detections outside the "
                       "linked chains (see the Timeline)._")
        out.append("")
    mitre_md = []
    if _CALM.get():     # Threat Hunting: a reference list, at the end, not between the checks
        mitre_md = [ln.replace("## MITRE ATT&CK Mapping", "## Appendix — MITRE ATT&CK Mapping") for ln in out[_mitre_at:]]
        del out[_mitre_at:]

    # ---- Identity Risk (focus order) — placed near the bottom -------------
    rt = risk_table_md(graph, window=window, min_severity=min_severity)
    if rt:
        out.append(rt)

    # ---- Recommendations (actionable next steps) ----------------------
    # Suppressed when the model wrote the narrative: its "Priority actions"
    # (Contain now / Investigate next) is the same content, prioritised and
    # case-specific. Two near-identical action lists of equal length in one report
    # made the reader choose which to trust.
    if not narrated:
        out.append(_recommendations_md(graph, findings, assets))

    # ---- Limitations & Assumptions (what this report could NOT see) ----
    out.append(_limitations_md(graph, assets, findings, window=window,
                               min_severity=min_severity, suppressed_iocs=suppressed))
    out += mitre_md

    return "\n".join(out)


def _limitations_md(graph, assets, findings, *, window=None,
                    min_severity="informational", suppressed_iocs=0) -> str:
    """What the report could NOT see. Every professional interim states this: without
    it a reader cannot separate absence-of-evidence from evidence-of-absence, and the
    severity floor / window silently determine everything above. Derived entirely from
    the case's own filters and data — no LLM, so it cannot drift from what actually ran."""
    lines = []
    if min_severity and min_severity != "informational":
        lines.append(f"- Findings **below `{min_severity}`** were excluded from this "
                     "analysis and are not represented above.")
    # A time window only CONSTRAINS the report if it actually clips the evidence. The
    # case's default window is deliberately ~10 years wide (store.create_case) so it
    # excludes nothing; printing "activity between 2016 and 2026 was considered" read as a
    # real 10-year scope, which is misleading. State the TRUE evidence span, and call the
    # window a scope limit only when it genuinely narrows the dated findings.
    _dated = [d for d in (keys.to_utc_dt(f.ts) for f in findings if f.ts) if d]
    _ev_lo, _ev_hi = (min(_dated), max(_dated)) if _dated else (None, None)
    _ws = keys.to_utc_dt(window.get("start")) if window and window.get("start") else None
    _we = keys.to_utc_dt(window.get("end")) if window and window.get("end") else None
    if (_ws and _ev_lo and _ws > _ev_lo) or (_we and _ev_hi and _we < _ev_hi):
        lines.append(f"- Time scope was narrowed to **{window.get('start') or 'open'}** – "
                     f"**{window.get('end') or 'now'}** (UTC); activity outside this window "
                     "is excluded from this report.")
    elif _ev_lo and _ev_hi:
        lines.append(f"- Analysed evidence spans **{_ev_lo.date()}** to **{_ev_hi.date()}** "
                     "(range of dated findings); no narrower time filter was applied.")
    quiet = [a.label for a in assets
             if not any(a.id in (f.asset_ids or []) for f in findings)]
    if quiet:
        lines.append(f"- **{len(quiet)} host(s) in scope produced no findings** "
                     f"({', '.join(sorted(quiet)[:6])}{'…' if len(quiet) > 6 else ''}) — "
                     "this means nothing was detected in what was collected, NOT that "
                     "the host is known-clean.")
    import re as _re
    _logged = sorted({m for f in findings for m in _re.findall(r"\(logged as ([^)]+)\)", f.title or "")})
    _n_logged = sum(1 for f in findings if "(logged as " in (f.title or ""))
    if _n_logged:
        lines.append(f"- **{_n_logged} finding(s) come from event logs recorded under another "
                     f"computer name** ({', '.join(_logged[:4])}{'…' if len(_logged) > 4 else ''}). "
                     "These are usually an earlier name of the same machine, or of the image it "
                     "was built from; confirm before attributing them to this "
                     + ("review." if _CALM.get() else "incident."))
    for a in assets or []:
        try:
            prev = [h for h in ((a.attrs or {}).get("name_history") or []) if h.get("previous")]
            if not prev:
                continue
            # THIS host's findings only. It counted every finding in the case, so two
            # domain controllers with none were told "41 finding(s) predate its
            # current name" — telling a reader to discount 41 findings on a DC.
            n_before = len(_distinct([f for f in findings if a.id in (f.asset_ids or [])
                                      and graph.before_current_name(f)]))
            names = ", ".join(f"{h['name']} (until {str(h.get('last'))[:10]})" for h in prev[:4])
            lines.append(f"- **{a.label}** was previously recorded as {names}. "
                         + (f"**{n_before} of its detection(s) predate its current name** and are "
                            "listed after current activity; they usually come from the image the "
                            "machine was built from, not from this "
                            + ("review." if _CALM.get() else "incident.")
                            if n_before else "None of its findings predate its current name."))
        except Exception:                                     # noqa: BLE001
            continue
    undated = sum(1 for f in findings if not f.ts)
    if undated:
        lines.append(f"- **{undated} finding(s) carry no timestamp** and cannot be "
                     "placed on the timeline; they are excluded from time-based "
                     "conclusions.")
    if suppressed_iocs:
        lines.append(f"- **{suppressed_iocs} observed artefact(s)** were withheld from "
                     "the IOC list as low-confidence noise.")
    lines.append("- Findings derive from the artefacts collected on the hosts in scope. "
                 "Activity that left no artefact — or occurred on a host not collected "
                 "— cannot appear here.")
    lines.append("- Host **role hints are inferred from naming convention** and should "
                 "be confirmed against the asset inventory before being relied on.")
    return "## Limitations & Assumptions\n\n" + "\n".join(lines) + "\n"


def report(graph, *, window=None, min_severity="informational", initial_access=None,
           case_name="Case", dispositions=None, validations=None, detail="auto",
           altitude_mode="auto") -> str:
    """Full deterministic report = narrative prose + deterministic fact tables.
    The real-LLM path (llm_sim) swaps ONLY ``narrative_md`` for an LLM call over
    ``distilled()`` and re-appends ``facts_md`` verbatim.

    A BROAD case is written phase by phase here too. Without a model the report
    was one flat timeline while the Analysis tab showed its phase cards — the
    air-gapped default never explained its own phases."""
    head = narrative_md(graph, window=window, min_severity=min_severity,
                        initial_access=initial_access, case_name=case_name)
    phases, tl_kw = "", {}
    try:
        altitude, _r = _resolve_altitude(graph, window=window, min_severity=min_severity, mode=altitude_mode)
        if altitude == "macro":
            zt = zoom_targets(graph, window=window, min_severity=min_severity,
                              force_phases=((altitude_mode or "auto") == "macro"))
            phases = phases_md(graph, zt, min_severity=min_severity, eff_detail="summary",
                               dispositions=dispositions, validations=validations)
            if phases:
                rest = outside_phases(graph, zt, window=window, min_severity=min_severity)
                tl_kw = {"timeline_findings": rest,
                         "timeline_heading": "## Activity outside the analysed phases",
                         "timeline_note": f"{len(rest)} finding(s) that fall outside every phase above, in order"}
    except Exception:  # noqa: BLE001 — the flat report is always a correct fallback
        phases, tl_kw = "", {}
    why = None
    if hunt_flattened(graph, window=window, min_severity=min_severity, mode=altitude_mode):
        detail, why = "summary", "a large case, read as one Threat Hunting review"
    elif phases:
        # The phases carry the evidence; what falls outside them is summarised, as the
        # model's report does (the explicit list was 1 MB on a 108-host case, 2026-12-03).
        detail, why = "summary", "the phases above carry the per-event evidence"
    return (head + "\n" + (phases + "\n" if phases else "")
            + facts_md(graph, window=window, min_severity=min_severity,
                       dispositions=dispositions, validations=validations,
                       initial_access=initial_access, detail=detail, detail_reason=why, **tl_kw))


_MITRE_NAMES = {
    "T1055": "Process Injection", "T1071": "Application Layer Protocol (C2)",
    "T1021": "Remote Services", "T1078": "Valid Accounts",
    "T1543": "Create/Modify System Process", "T1053": "Scheduled Task/Job",
    "T1547": "Boot/Logon Autostart", "T1059": "Command & Scripting Interpreter",
    "T1534": "Internal Spearphishing", "T1570": "Lateral Tool Transfer", "T1574": "Hijack Execution Flow",
    "T1003": "OS Credential Dumping", "T1558": "Steal or Forge Kerberos Tickets",
    "T1562": "Impair Defenses", "T1070": "Indicator Removal", "T1105": "Ingress Tool Transfer",
    "T1082": "System Information Discovery", "T1087": "Account Discovery",
    "T1018": "Remote System Discovery", "T1049": "System Network Connections Discovery",
    "T1136": "Create Account", "T1218": "System Binary Proxy Execution",
    "T1548": "Abuse Elevation Control Mechanism", "T1134": "Access Token Manipulation",
    "T1027": "Obfuscated Files or Information", "T1036": "Masquerading",
    "T1112": "Modify Registry", "T1569": "System Services", "T1219": "Remote Access Software",
    "T1560": "Archive Collected Data", "T1048": "Exfiltration Over Alternative Protocol",
    "T1197": "BITS Jobs", "T1553": "Subvert Trust Controls",
    "T1052": "Exfiltration Over Physical Medium", "T1052.001": "Exfiltration over USB",
    "T1567": "Exfiltration Over Web Service", "T1566": "Phishing",
    # Sub-techniques worth naming in their own right: the parent name alone
    # ("Impair Defenses") loses the part an analyst triages on ("Disable or Modify
    # Tools"). Anything not named here still resolves through its parent below.
    "T1059.001": "PowerShell", "T1562.001": "Disable or Modify Tools",
    "T1543.003": "Windows Service", "T1553.005": "Mark-of-the-Web Bypass",
    "T1567.002": "Exfiltration to Cloud Storage", "T1003.001": "LSASS Memory",
    "T1558.003": "Kerberoasting", "T1547.001": "Registry Run Keys / Startup Folder",
    "T1053.005": "Scheduled Task", "T1218.011": "Rundll32",
    "T1070.001": "Clear Windows Event Logs", "T1021.001": "Remote Desktop Protocol",
    "T1021.002": "SMB/Windows Admin Shares", "T1027.010": "Command Obfuscation",
    "T1574.001": "DLL Search Order Hijacking", "T1036.005": "Match Legitimate Name or Location",
}


def _mitre_name(t: str) -> str:
    """Technique id -> readable name, falling back to the PARENT technique.

    Detections write sub-technique ids ("T1562.001"), but the table was keyed on base
    techniques ("T1562"), so every recovered id rendered as a bare number next to
    curated ones that had names. Resolving the parent means a sub-technique nobody has
    named yet still reads as "T1574.002 — Hijack Execution Flow" instead of a code."""
    return _MITRE_NAMES.get(t) or _MITRE_NAMES.get(t.split(".")[0], "")
