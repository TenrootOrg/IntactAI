"""Hide passwords and key material typed on command lines in the evidence.

2026-12-01: the APT29 Day 1 report printed a domain password from a PsExec
command line (`-u dmevals\\pbeesly -p <password>`) six times, including in "rotate
<password>" under next steps, in a TLP:AMBER deliverable meant to be mailed around.
The evidence keeps it (the timeline is evidence); what the model reads and what a
report prints do not. services/proc.redact_command covers the appliance's own
commands; this covers the shapes attackers and admins type on Windows and Linux.

Generic argument shapes only, never a tool's name. A value that is only digits
stays (`-p 4444` is a port), and so does a value already hidden.
"""
import re

HIDDEN = "<password hidden>"

_PATTERNS = (
    # A literal turned into key bytes in a script (an implant's staging / RC4 key): printed three
    # times in the WMI hold-out (round-3 review #88). 12+ characters, so GetBytes('abc') stays.
    re.compile(r'(?i)(\bGetBytes\(\s*[\'"])([^\'"\s]{12,})(?=[\'"])'),
    # -p <pw> / -pw <pw> / -password <pw> / /p <pw> / /password <pw> (PsExec, sc, PowerShell)
    re.compile(r'(?i)((?:^|[\s"\'])(?:--?|/)(?:p|pw|rp|pass|passwd|password|securepassword)\s+)'
               # Not a separator or the next switch: "svchost -k DcomLaunch -p · SHA256" lost its "·"
               # and read as a hidden password (round-4 review).
               r'(?!\d+(?:[\s"\']|$))(?![-/·¦|])("[^"]+"|\'[^\']+\'|[^\s"\']+)'),
    # /p:<pw> /password:<pw> /pass:<pw> /authpassword:<pw> (schtasks, net use, runas-style tools)
    re.compile(r'(?i)((?:^|[\s"\'])/(?:p|pass|pw|\w{0,20}passw(?:or)?d):)("[^"]+"|[^\s"\']+)'),
    # Kerberos / NTLM key material: /rc4:<hex> /aes256:<hex> /ntlm:<hex> (Mimikatz-style)
    re.compile(r'(?i)(/(?:rc4|ntlm|aes128|aes256|des|hash|krbkey):)([0-9a-f]{16,})'),
    # net user [/add] <name> <pw> -- the word after the name, when it is not a switch
    re.compile(r'(?i)(\bnet1?(?:\.exe)?["\']?\s+user\s+(?:/\w+\s+)*(?:"[^"]+"|[^\s/"\']+)\s+)'
               r'(?!/)("[^"]+"|[^\s/"\']+)'),
    # net use \\host\share <pw> /user:...
    re.compile(r'(?i)(\bnet1?(?:\.exe)?["\']?\s+use\s+\S+\s+)(?!/)("[^"]+"|[^\s/"\']+)(?=\s+/user:)'),
    # net use <drive> <share> /user:<acct> <pw> -- the password AFTER the account (2026-12-17:
    # a WebDAV mount printed its password in clear)
    re.compile(r'(?i)(\bnet1?(?:\.exe)?["\']?\s+use\b[^\n]*?\s/user:(?:"[^"]+"|\S+)\s+)(?![/*])("[^"]+"|[^\s/"\'`]+)'),
    # Credential-dump output: "Hash NTLM: <hex>", "ntlm- 0: <hex>", "* NTLM : <hex>",
    # "aes256_hmac (4096) : <hex>" -- a krbtgt key printed in a report is a domain key
    # handed to every reader (2026-12-17, DCSync)
    re.compile(r'(?i)(\b(?:hash\s+ntlm|hash\s+lm|ntlm|lm|(?:ntlm|lm)\s*-\s*\d+|aes(?:128|256)_hmac'
               r'|des_cbc_md5|rc4_hmac(?:_nt)?)\b[^\n:]{0,16}:\s*)([0-9a-f]{16,})'),
    # ConvertTo-SecureString '<pw>' -AsPlainText
    re.compile(r'(?i)(ConvertTo-SecureString\s+(?:-String\s+)?)("[^"]+"|\'[^\']+\')'),
    # 2026-12-28: a report printed the password that a script took after the account's name
    # a script's own order of arguments: 'CORP\ann' '<pw>', ann@corp.example <pw>. shortcut: a value of small
    # letters and digits only stays (it looks like a machine's name), widen it when one is seen in a report
    re.compile(r'''((?<![\w\\/:.$-])(?:[\w.-]{1,64}\\{1,2}[\w.$-]{1,64}|[\w.+-]{1,64}@[\w-]{1,64}(?:\.[\w-]{1,64})+)["']?\s{1,4})("(?![-/(\\]|[A-Za-z]:)(?=[^"\s]*[A-Za-z])(?=[^"\s]*[!@#$%^&*+?~]|(?=[^"\s]*\d)(?=[^"\s]*[a-z])[^"\s]*[A-Z])[^"\s]{6,128}"|'(?![-/(\\]|[A-Za-z]:)(?=[^'\s]*[A-Za-z])(?=[^'\s]*[!@#$%^&*+?~]|(?=[^'\s]*\d)(?=[^'\s]*[a-z])[^'\s]*[A-Z])[^'\s]{6,128}'|(?![-/(\\|]|[A-Za-z]:)(?=\S*[a-z])(?=\S*[A-Z])(?=\S*\d)(?=\S*[!#$%^&*+?~])[^\s"'`]{8,128})'''),
    # scheme://user:<pw>@host
    re.compile(r'''(://[^\s/:@"'<>]{0,128}:)([^\s/"'<>]{1,256})(?=@)'''),
    # corp/ann:<pw>@10.0.0.1; an image's name:tag@sha256 is none
    re.compile(r'''((?<![\w/:.@-])[\w.-]{1,64}/[\w.$-]{1,64}:)([^\s"'<>]{3,256})(?=@(?!sha\d)[\w.\[-])'''),
    # -U ann%<pw> (smbclient, rpcclient)
    re.compile(r'''((?:^|[\s"'])-U[ =]?["']?[^\s%"']{1,128}%)([^\s"']+)'''),
    # curl -u ann:<pw>
    re.compile(r'''(?i)(\bcurl(?:\.exe)?\b[^\n|;]{0,400}?\s(?:-u|--user|--proxy-user)[ =]?["']?[^\s:"'$]{1,128}:)(?![$<])([^\s"']+)'''),
    # PGPASSWORD=<pw>, --password=<pw>, $pass..., Password=<pw>; of a connection string
    re.compile(r'''(?i)((?<![\w-])(?:--?)?\$?(?:env:)?[\w.-]{0,64}(?:password|passwd|passphrase|client_?secret|accountkey|sharedaccesskey)["']?[ \t]{0,3}=[ \t]{0,3})(?!["']?[$%*<(=\[{·¦|]|(?:true|false|yes|no|null|none|\d{1,2})\b)("[^"\n]+"|'[^'\n]+'|[^\s"';&,)|]+)'''),
    # Pwd=<pw>; $pass = '<pw>'. PWD=/home alone is a folder
    re.compile(r'''(?i)((?:[;"'][ \t]?pwd|\$(?:pwd|pass|pw|cred)\w{0,20})[ \t]?=[ \t]?)(?!["']?[$%*<(=\[{/])("[^"\n]+"|'[^'\n]+'|(?<![ \t])[^\s"';]+)'''),
    # mysql -p<pw>; -P is its port
    re.compile(r'''(\b(?:mysql|mysqldump|mysqladmin|mariadb|mariadb-dump)(?:\.exe)?\b[^\n|;]{0,400}?\s-p)(?![$<])([^\s"'-][^\s"']*|"[^"\s]+"|'[^'\s]+')'''),
)


# -p<pw> / -hp<pw> glued to the switch: only on an archiver's command line, where the
# switch means a password. Elsewhere "-Path" or "-PassThru" would match.
_ARCHIVER = re.compile(r'(?i)\b(?:7z|7za|7zr|7zg|rar|winrar)(?:\.exe)?\b')
_GLUED = re.compile(r'(?i)((?:^|\s)-h?p)(?!\d+(?:\s|$))([^\s"\'-][^\s"\']*)')
_ARCHIVER_CMD = re.compile(r'(?i)\b(?:7z|7za|7zr|7zg|rar|winrar)(?:\.exe)?\b[^|&;\n`]*')
_WDIGEST = re.compile(r'(?i)primary:wdigest[^\n]*')
_WDIGEST_ITEM = re.compile(r'(\b\d{2}\s+)([0-9a-f]{32})\b')
_RANDOM_VALUE = re.compile(r'(?i)(random\s+value\s*:\s*)([0-9a-f]{16,})')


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

        # Only the archiver's OWN command: from its name to the next separator or line end.
        # Over the whole text, a report holding "7z" anywhere turned every "-Path" into
        # "-P<password hidden>" (2026-12-17 review).
        def _segment(m):
            return _GLUED.sub(_glued, m.group(0))
        text = _ARCHIVER_CMD.sub(_segment, text)
    if "wdigest" in text.lower() or "random value" in text.lower():
        # Credential-dump output: the numbered WDigest hash list and the "Random Value" of a
        # replicated account are key material too (DCSync review, 2026-12-17).
        def _hashes(m):
            nonlocal n
            n += 1
            return m.group(1) + HIDDEN
        text = _WDIGEST.sub(lambda m: _WDIGEST_ITEM.sub(_hashes, m.group(0)), text)
        text = _RANDOM_VALUE.sub(_hashes, text)
    return text, n


# An encoded blob (base64 / hex) this long is evidence once; the same one printed again
# is noise: a WMI report printed one 5 KB PowerShell payload five times (2026-12-17).
_BLOB = re.compile(r'[A-Za-z0-9+/=]{400,}')


def dedupe_blobs(text, shorten_first=False):
    """Keep the first copy of each long encoded blob; later copies become a short
    reference. The evidence store keeps every copy; this is what a report shows.
    shorten_first: the report prints even the first copy only in part -- a 5 KB blob is
    unreadable on paper and the Timeline has it whole (#77). The model's input keeps it."""
    if not text or not isinstance(text, str):
        return text
    seen = {}

    def _sub(m):
        b = m.group(0)
        if b in seen:
            return f"<same {len(b):,}-character encoded blob as {seen[b]}>"
        seen[b] = f"earlier ({b[:12]}…)"
        if shorten_first and len(b) > 300:
            return f"{b[:300]}…<{len(b):,}-character encoded blob, whole on the Timeline>"
        return b
    return _BLOB.sub(_sub, text)
