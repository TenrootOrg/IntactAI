"""A case's mode: IR (incident response, the default) or Threat Hunting.

IR reads every piece of evidence as possible compromise -- right when something
has happened. Threat Hunting is a routine look through an environment presumed
healthy: the same findings at the same severities, said calmly -- what was seen,
where, and who could confirm it ("PowerShell ran on this computer; worth checking
with its user or IT whether that was expected").

History: added 2026-11-22 as "Proactive", which also rated every finding below
critical one level lower and asked the decision model for more certainty. On
2026-12-01 it was renamed Threat Hunting and both were dropped: lowering the
severity hid how serious a finding is, and the point was only ever the tone. A
case or bundle that says "proactive" is read as Threat Hunting; one with no mode
(older appliances) is IR.

What Threat Hunting changes (each place reads it from here):
  - the AI: report and chat get HUNT_RULE as steering (store), Investigate too
  - the report written without the AI: render.calm_wording (store)
  - the report's title (titled)
"""

IR, HUNT = "ir", "threat_hunting"
_HUNT_NAMES = (HUNT, "threat hunting", "threat-hunting", "proactive")   # "proactive": before 2026-12-01

HUNT_RULE = (
    "CASE MODE: THREAT HUNTING. This is a routine threat hunt in an environment presumed to "
    "be operating normally, not an incident response. Keep every severity and risk exactly "
    "as the findings give them; only the tone is different. Write calmly and plainly: say "
    "what was seen, on which host, and who could confirm it -- for example \"PowerShell "
    "downloaded a file on HR-PC04; worth checking with its user or IT whether that was "
    "expected.\" Do not assume compromise and do not use alarming words (attacker, "
    "adversary, intrusion, compromise, breach) unless the evidence for that item is strong "
    "and specific. Ordinary administration, software installs and updates, and security or "
    "management tools' own activity are normal unless something specific says otherwise. "
    "For each item you raise give: what was seen, why it could matter, why it could be "
    "normal, and what to check and with whom -- a named person or team: the account owner, "
    "the domain admins, the endpoint or antivirus team, the team that manages that server, "
    "or whoever was signed in. Write an automated estimate as '(automated estimate: 0.87)', "
    "without the words 'likely malicious' or 'likely compromised'. Mention security testing "
    "at most once, as one question to ask, never as the likely explanation: testing tools "
    "installed earlier on a host are not evidence that later activity was a test. Calm "
    "wording is not a benign verdict -- for a strong item write e.g. 'If nobody on your side "
    "ran a test on <host> between <start> and <end>, raise it with the security team.' "
    "Anything critical is still said plainly; do not call a host 'the focal point' or say "
    "something 'needs urgent/prompt' action. When the evidence shows the account signed in "
    "on that host, name it as the person to ask. In Recommended Next Steps lead with what to check and "
    "whom to ask; containment only as 'if this was not expected'. Say the environment looks "
    "healthy only when nothing stands out AND nothing is left open: while the payload lists "
    "high-severity rules set aside as routine (set_aside) or leads that link to no chain, "
    "say instead how many of each remain and which one to confirm first.")

TITLE_IR = "# Incident Case Report — "
TITLE_HUNT = "# Threat Hunting Review — "


def clean(v) -> str:
    """A posted or stored value: Threat Hunting (or its old name), else IR."""
    return HUNT if str(v or "").strip().lower() in _HUNT_NAMES else IR


def of(d) -> str:
    """The case's mode; IR when it has none (old cases and bundles)."""
    return clean((d or {}).get("case_mode") if isinstance(d, dict) else None)


def steering(d):
    """What the report and chat are steered with: Threat Hunting's rule, then the
    operator's own Steering (master prompt). None when there is neither."""
    own = ((d or {}).get("master_prompt") or "").strip()
    rule = HUNT_RULE if of(d) == HUNT else ""
    return "\n\n".join(x for x in (rule, own) if x) or None


def titled(md, d) -> str:
    """The report under its mode's title (render and llm_sim write the IR one)."""
    if of(d) == HUNT and (md or "").startswith(TITLE_IR):
        return TITLE_HUNT + md[len(TITLE_IR):]
    return md
