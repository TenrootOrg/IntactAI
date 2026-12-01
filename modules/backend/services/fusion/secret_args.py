"""Hide passwords and key material typed on command lines in the evidence.

2026-12-01: the APT29 Day 1 report printed a domain password from a PsExec
command line (`-u dmevals\\pbeesly -p <password>`) six times, including in "rotate
<password>" under next steps, in a TLP:AMBER deliverable meant to be mailed around.
The evidence keeps it (the timeline is evidence); what the model reads and what a
report prints do not. services/proc.redact_command covers the appliance's own
commands; this covers the shapes attackers and admins type on Windows.

Generic argument shapes only, never a tool's name. A value that is only digits
stays (`-p 4444` is a port), and so does a value already hidden.
"""
import re

HIDDEN = "<password hidden>"

_PATTERNS = (
    # -p <pw> / -pw <pw> / -password <pw> / /p <pw> / /password <pw> (PsExec, sc, PowerShell)
    re.compile(r'(?i)((?:^|[\s"\'])(?:-|/)(?:p|pw|rp|pass|passwd|password|securepassword)\s+)'
               r'(?!\d+(?:[\s"\']|$))("[^"]+"|\'[^\']+\'|[^\s"\']+)'),
    # /p:<pw> /password:<pw> /pass:<pw> (schtasks, net use, runas-style tools)
    re.compile(r'(?i)((?:^|[\s"\'])/(?:p|pass|passwd|password|pw):)("[^"]+"|[^\s"\']+)'),
    # Kerberos / NTLM key material: /rc4:<hex> /aes256:<hex> /ntlm:<hex> (Mimikatz-style)
    re.compile(r'(?i)(/(?:rc4|ntlm|aes128|aes256|des|hash|krbkey):)([0-9a-f]{16,})'),
    # net user [/add] <name> <pw> -- the word after the name, when it is not a switch
    re.compile(r'(?i)(\bnet1?(?:\.exe)?["\']?\s+user\s+(?:/\w+\s+)*(?:"[^"]+"|[^\s/"\']+)\s+)'
               r'(?!/)("[^"]+"|[^\s/"\']+)'),
    # net use \\host\share <pw> /user:...
    re.compile(r'(?i)(\bnet1?(?:\.exe)?["\']?\s+use\s+\S+\s+)(?!/)("[^"]+"|[^\s/"\']+)(?=\s+/user:)'),
    # ConvertTo-SecureString '<pw>' -AsPlainText
    re.compile(r'(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]+"|\'[^\']+\')'),
)


# -p<pw> / -hp<pw> glued to the switch: only on an archiver's command line, where the
# switch means a password. Elsewhere "-Path" or "-PassThru" would match.
_ARCHIVER = re.compile(r'(?i)\b(?:7z|7za|7zr|7zg|rar|winrar)(?:\.exe)?\b')
_GLUED = re.compile(r'(?i)((?:^|\s)-h?p)(?!\d+(?:\s|$))([^\s"\'-][^\s"\']*)')


def hide(text):
    """(text with secret values replaced by HIDDEN, how many were replaced)."""
    if not text or not isinstance(text, str):
        return text, 0
    n = 0
    for p in _PATTERNS:
        def _sub(m):
            nonlocal n
            if m.group(2).lstrip('"\'').startswith(HIDDEN[:9]):   # already hidden: run twice safely
                return m.group(0)
            n += 1
            return m.group(1) + HIDDEN
        text = p.sub(_sub, text)
    if _ARCHIVER.search(text):
        def _glued(m):
            nonlocal n
            if m.group(2).startswith(HIDDEN[:9]):
                return m.group(0)
            n += 1
            return m.group(1) + HIDDEN
        text = _GLUED.sub(_glued, text)
    return text, n
