"""The Rust readers (fusion_rs/src/parse) give the rows that the Python readers give.

FUSION_RS_TEXTS=<folder of log files> compares on real logs too. FUSION_RS_SUITES=1 also runs the
suites that use these functions, each call compared."""
import csv
import glob
import html
import inspect
import os
import random
import re
import runpy
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import _optional_deps  # noqa: E402,F401
sys.path.insert(0, os.path.join(HERE, "..", "modules", "backend"))
from services.fusion import external_logs as X, timeframe  # noqa: E402
try:
    from services.fusion import fusion_rs as rs
except ImportError:
    rs = None

RND = random.Random(11)
HALF = re.compile(r"\\ud[89a-f][0-9a-f]{2}")            # half a surrogate pair: no text in Rust can hold it
PY = {"read": X.read, "thor_rows": X.thor_rows, "indicators": X.indicators, "indicator_rows": X.indicator_rows, "_event_table": X._event_table}


# The image's Python (3.11.18) finds the quotes of a CSV in another way than an older one: the Rust code
# follows the image, so an older Python gets the image's way here.
def _quotes(self, data, delimiters):
    body = r'(?:(?P=quote){2}|(?!(?P=quote)).)*+'
    for rx in (r'(?P<delim>[^\w\n"\'])(?P<space> ?)(?P<quote>["\'])%s(?P=quote)(?P=delim)', r'(?:^|\n)(?P<quote>["\'])%s(?P=quote)(?P<delim>[^\w\n"\'])(?P<space> ?)',
               r'(?P<delim>[^\w\n"\'])(?P<space> ?)(?P<quote>["\'])%s(?P=quote)(?:$|\n)', r'(?:^|\n)(?P<quote>["\'])%s(?P=quote)(?:$|\n)'):
        found = [m.groupdict() for m in re.finditer(rx % body, data, re.S | re.M)]
        if found:
            break
    if not found:
        return "", False, None, 0
    quotes, delims = {}, {}
    for m in found:
        quotes[m["quote"]] = quotes.get(m["quote"], 0) + 1
        if m.get("delim") and m["delim"] in delimiters:
            delims[m["delim"]] = delims.get(m["delim"], 0) + 1
    quote = max(quotes, key=quotes.get)
    if not delims:
        return quote, False, "", 0
    delim = max(delims, key=delims.get)
    whole = r"(?:(?<=%(d)s)|^) *+%(q)s((?:%(q)s%(q)s|[^%(q)s]++)*+)%(q)s(?:%(d)s|$)" % {"d": re.escape(delim), "q": quote}
    return quote, any(quote * 2 in m[1] for m in re.finditer(whole, data, re.M)), delim, delims[delim] == sum(bool(m.get("space")) for m in found)


if "{2}" not in inspect.getsource(csv.Sniffer):
    csv.Sniffer._guess_quote_and_delimiter = _quotes


def same(name, got, want):
    """AssertionError with the first difference; the order of the keys counts."""
    a, b = HALF.sub("\ufffd", repr(got)), HALF.sub("\ufffd", repr(want))
    if a == b:
        return
    i = next((i for i, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    raise AssertionError(f"{name}: at {i}\n  rust   ...{a[max(0, i - 90):i + 90]}\n  python ...{b[max(0, i - 90):i + 90]}")


_SET = [None]


def layouts():
    lo = X.rules()["layouts"]
    if _SET[0] is not lo:
        rs._set_layouts(lo)
        _SET[0] = lo


def check(name, *args):
    """What Python gives; the Rust function must give the same."""
    if name == "read":
        layouts()
    if name == "indicator_rows":
        args = [list(args[0])]
    if name == "_event_table":
        got = rs._event_table(args[0])                      # Python changes the rows it is given
        want = PY[name](*args)
    else:
        try:
            want = PY[name](*args)
        except OverflowError:                               # a year 0 or 10000: Rust has no time there
            return None
        got = getattr(rs, "_" + name)(*args)
    same(f"{name}({str(args[0])[:150]!r})", got, want)
    return want


class Both:
    """timeframe.Window, each answer compared."""
    def __init__(self, window):
        self.py, self.rs = ORIGINAL_WINDOW(window), rs._window(window)

    def __getattr__(self, name):
        return getattr(self.py, name)

    @property
    def skipped(self):
        assert self.py.skipped == self.rs.skipped or self.other, (self.py.skipped, self.rs.skipped)
        return self.py.skipped

    other = False                                           # `rows` is not in Rust: it counts by itself

    def rows(self, collected):
        self.other = True
        return self.py.rows(collected)

    def skips(self, line):
        want = self.py.skips(line)
        same(f"skips {line[:200]!r}", self.rs.skips(line), want)
        return want

    def cut(self, text):
        want = self.py.cut(text)
        same(f"cut {text[:150]!r}", self.rs.cut(text), want)
        return want

    def has(self, ts):
        want = self.py.has(ts)
        same(f"has {ts!r}", self.rs.has(ts), want)
        return want

    def keeps(self, row, ts_column=""):
        want = self.py.keeps(row, ts_column)
        same(f"keeps {row['n']!r}", self.rs.keeps(row["n"], ts_column), want)
        return want


ORIGINAL_WINDOW = timeframe.Window


def watch():
    """Each call of the running suite is compared; a difference is written to the file FUSION_RS_BAD."""
    def one(name):
        def f(*a, **k):
            try:
                with open(os.environ["FUSION_RS_BAD"], "a") as fh:
                    fh.write(f"called {name}\n")
                if not k:
                    return check(name, *a)
            except AssertionError as e:
                with open(os.environ["FUSION_RS_BAD"], "a") as fh:
                    fh.write(f"DIFFERS {e}\n")
            return PY[name](*a, **k)
        return f
    for name in PY:
        setattr(X, name, one(name))
    timeframe.Window = Both


SUITES = """actions_case app_log_rules aws_detection_rules azure_pim bitbucket_audit case_files_chunked case_files cloud_audit_rules cloud_field_names
 device_log_rules edr_telemetry external_bare_accounts external_data_description external_log_behaviour external_log_providers external_log_rules
 external_logs external_thor file_readers file_rename_and_sysmon29 folder_upload fortigate_and_file_access fusion_cannot_crash fusion_round10
 hunt_download incident_notes low_tier_sources opencanary part_workers saas_audit_rules sigma_correlation sigma_eval storage_check timeframe
 winlogbeat_events""".split()

LINES = {
    "json": ['{"@timestamp":"2026-12-07T10:00:00Z","host":{"name":"a","ip":["10.0.0.1","fe80::1"]},"n":-1.5e3,"t":true,"x":null,"u":"\\u00e9\\n"}',
             '{"preview":false,"result":{"_time":"1793872800","a.b":1,"a":{"b":2}}}', '{"Impact":-,"b":[{"c":1},{"c":[2]}]}', '{"":{"a":1},"a":2,"c":{"":{"d":3}}}', "{}"],
    "sjson": ['Dec  7 10:00:01 fw1 agent: {"a":{"b":[1,2,"x"]},"c":"d"}', '<13>1 2026-12-07T10:00:00Z h {"user":"x","o":{}}  '],
    "cef": [r'<134>Dec  7 10:00:01 h CEF:0|V|P\|x|1.0|100|name|7|src=1.2.3.4 msg=a b\=c d request=http://x/?a=1 cs1Label=k  act=blocked ',
            'CEF:1|V|P|1.0|100|name|High', "LEEF:1.0|V|P|1|login|src=1.2.3.4\tusrName=bob^cat=x y\tq", "LEEF:2.0|V|P|1|login|^|src=1.2.3.4^usrName=bob"],
    "clf": ['1.2.3.4 - bob [30/Nov/2026:06:39:00 -0800] "GET /p?q=1&r=? HTTP/1.1" 200 512 "http://ref/" "Mozilla/5.0 (x)"',
            'site.example:443 1.2.3.4 - - [30/Nov/2026:06:39:00 -0800] "-" 408 -', '::1 - - [30/Nov/2026:06:39:00 +0000] "POST /a HTTP/1.0" 302 0'],
    "colon": ['<134>1 2026-12-07T10:00:00Z gw CheckPoint - [action:"Accept"; src:"1.2.3.4"; dst:"5.6.7.8"; note:"a \\"b\\" c"; port:"-"]',
              "Dec 07 10:00:00 ftd: %FTD-1-430002: SrcIP: 1.2.3.4, DstIP: 5.6.7.8, User: \"bob\", Action: Allow, Note: a: b, Empty: , x"],
    "kv": ['date=2026-12-07 time=10:00:00 devname="fw 1" srcip=1.2.3.4 msg=\'a b\' action=deny', "sshd[1]: a=1 b=2 c=3 the session was closed here",
           'type=EXECVE msg=audit(1793872800.123:44): argc=3 a0="ls" a1=2D6C61 a2=2F746D702F61206200 a10=x',
           'type=SYSCALL msg=audit(1793872800.123:44): arch=c000003e syscall=59 success=yes exe="/usr/bin/id" key=(null)',
           "type=CWD msg=audit(1793872800.123:44): cwd=\"/etc\"", 'type=PATH msg=audit(1793872800.123:44): item=0 name="sudoers" inode=1',
           "type=PROCTITLE msg=audit(12/07/2026 10:02:51.145:899) : proctitle=bash -c id", "type=USER_CMD msg=audit(1793872800.1:9): pid=1 uid=0 msg='cwd=\"/\" cmd=6C73202D6C hostname=? res=success'",
           "type=PROCTITLE msg=audit(1793872800.123:44): proctitle=6C73002D6C61 x=1"],
    "wintext": ["12/07/2026 10:00:00 AM", "LogName=Security", "EventCode=4688", "Message=A new process", "\tAccount=x", "", "  Name:  y  ", "Source Name=a=b"],
    "w3c": ["#Software: x", "#Fields: date time c-ip cs-method cs-uri-stem", "2026-12-07 10:00:00 1.2.3.4 GET /a", "2026-12-07 10:00:01 1.2.3.4 GET /a extra1 extra2", "2026-12-07 1", "#fields ts c-ip x x"],
    "zeek": ["#separator \\x09", "#fields\tts\tuid\tid.orig_h\tid.resp_h", "1793872800.1\tC1\t1.2.3.4\t5.6.7.8", "1793872800.1\tC1\t1.2.3.4", "1\t2\t3\t4\t5\t6"],
    "csv": ["time,host,user,src_ip,message", '2026-12-07 10:00:00,h1,bob,1.2.3.4,"a, ""b"" c"', "2026-12-07 10:00:00, h1, bob, 1.2.3.4, x", ",,,,", "only", '"2026-12-07 10:00:00","h","u","1.2.3.4","two', 'lines"',
            "a,b,c,d,e,f,g", "time,host,user,src_ip,action,message", "'q','w','e','r','t'"],
    "tsv": ["time\thost\tuser\tsrc_ip", "2026-12-07 10:00:00\th1\tbob\t1.2.3.4", "2026-12-07 10:00:00\t\"h\t1\"\tbob\t1.2.3.4\tx", "a\tb"],
    "semi": ["time;host;user", "2026-12-07 10:00:00;h1;bob", '"x";"y""z";"w"', "1|2|3;4", "5,6,7;8"],
    "space": ["Proto Local Foreign State PID", "TCP 0.0.0.0:135 0.0.0.0:0 LISTENING 1", "UDP 1.2.3.4:5 *:* x 7", "a b c d e", "1 2 3", "x y z w v"],
    "layout": ['1793872800.123    120 10.0.0.1 TCP_MISS/200 512 GET http://a.b/ - DIRECT/1.2.3.4 text/html', '1793872800.123    120 10.0.0.1 TCP_MISS/- 512 GET http://a.b/ - DIRECT/- text/html',
               "Dec 7 10:00:00 fw 1,2026/12/07 10:00:00,001,TRAFFIC,end,1,2026/12/07 10:00:00,1.2.3.4,5.6.7.8,,,rule 1,\"a,b\",,ssl,vsys1", "1,2026/12/07 10:00:00,001,THREAT,url,1,2026/12/07 10:00:00,1.2.3.4,5.6.7.8",
               "2 123456789012 eni-0a1b 1.2.3.4 5.6.7.8 443 5123 6 10 840 1793872800 1793872860 REJECT OK",
               '"2026-12-07 10:00:00","h","h","10.0.0.1","1.2.3.4","Allowed","1 (A)","NOERROR","a.b.","News"', "1793872800.1\tC1\t1.2.3.4\t5\t5.6.7.8\t53\tudp\t1\ta.b\t1\tC_INTERNET\t1\tA\t0\tNOERROR\tF\tF\tT\tT\t0\t1.1.1.1\t60\tF",
               "2026/12/07 10:00:00 [error] 1#1: *2 open() failed, client: 1.2.3.4, server: _, request: \"GET /x HTTP/1.1\", host: \"h\""],
    "text": ["Dec  7 10:00:01 web1 sshd[812]: Failed password for CORP\\bob from 203.0.113.9 port 22", "2026-12-07T10:00:00+02:00 h app: mail to a.b@example.com and http://203.0.113.5/x.sh",
             "<13>1 2026-12-07T10:00:00Z host1 app 12 - x evil-site.top d41d8cd98f00b204e9800998ecf8427e", "Dec  7 2026 10:00:01 asa : %ASA-6-302013: Built 1.2.3.4.5 update.microsoft.com setup.exe",
             "C:\\Windows\\System32\\cmd.exe $env:TEMP\\p.exe NT AUTHORITY\\SYSTEM x\\setup.exe", "Oct  1 10:05:00 10.0.0.1 a: b"],
    "xml": ['<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event">', "<System>", "<Provider Name='P' Guid=\"{1}\"/>", "<EventID Qualifiers=\"\">4688</EventID>", '<TimeCreated SystemTime="2026-12-07T10:00:00.1Z"/>', "</System>",
            '<EventData><Data Name="A">a &lt;b&gt; &amp;&#x41;&#10;</Data><Data>plain</Data><Data Name="B"/><Data Name="">e</Data></EventData>', "<x:y xmlns:x='u:1' x:z='1'>t</x:y>", "<!-- c -->", "<![CDATA[ <raw> ]]>", "</Event>",
            "<Event><System><Computer>h</Computer></System></Event>", "<Event><EventID>1</EventID> tail </Event>"],
    "thor": ["Nov 30 10:07:31 HOST/169.254.1.2 THOR: Warning: MODULE: Filescan MESSAGE: Possibly Dangerous file found SCORE: 60 FILE: C:\\x\\a.exe SCANID: S-1 MODIFIED: Mon Nov 16 09:11:00.247 2026 SHA256: ab REASON_1: YARA rule X / y REF: z TAGS_1: T1505_003, T1003 SIGCLASS_1: Filename IOC REF_1: Cred Dumping",
             "Nov 30 10:07:31 HOST THOR: Info: MODULE: Startup MESSAGE: hi SCANID: S-1", "Nov 30 10:07:31 HOST THOR: Alert: MODULE: Logscan SCANID: S-1 SCORE: 1x REASON_1: r   SUBSCORE 1",
             '{"time":"2026-11-30T10:07:31.123456789+02:00","hostname":"H","level":"Alert","module":"Filescan","scanid":"S","score":"75","file":"C:\\\\a","reason_1":"YARA rule M REF: x","sha256":"cc","created":"x","Modified":"2026-11-16T09:11:00Z"}',
             '{"type":"THOR assessment","meta":{"level":"Warning","module":"m","scan_id":"1","time":"2026-11-30T10:07:31Z","hostname":" h "},"score":81.9,"subject":{"path":"/a","hashes":{"sha256":"dd"},"modified":"2026-11-16T09:11:00Z"},"reasons":[{"summary":"s","signature":{"rule_name":"R","tags":["T1003.001"]},"tags":"T1059"}],"log_version":"v3"}',
             '{"type":"THOR message","meta":{"level":"Warning","module":"m","scan_id":"1"},"log_version":"v3"}'],
}
WHOLE = ['[{"a":1},{"a":2,"b":{"c":[]}}]', '{"value":[{"id":1,"x":{"y":2}},{"id":2}],"@odata.nextLink":"n"}', '{"hits":{"total":2,"hits":[{"_source":{"a":1},"_id":1},{"_id":2}]}}',
         '{"data":[{"clickLogs":[{"u":1},{"u":2}],"n":1},{"clickLogs":[]}]}', '{"time":"2026-12-07T10:00:00Z","evidence":[{"a":1},{"b":2}]}', '{"meta":{"start":"x","l":{"items":[{"a":1}]}},"empty":"","s":"[1]"}',
         '[{"a":1}]\n[{"a":2}]\n', '{\n"a":1}\n{"a":2}', '{"a":1} {"a":2}', '[1,"x",{"a":NaN}]', '[{"a":1},]', '[2026-12-07 10:00:00] text\n[2026-12-07 10:00:01] more', '{"a":{"b":{"c":{"d":{"e":{"f":{"g":{"h":{"i":{"j":1}}}}}}}}}}',
         "", " \n ", "[", "{", "<", '<Events><Event><EventID>1</EventID></Event></Events>', '<?xml version="1.0"?><!DOCTYPE Events><Events><Event><EventID>&#x32;</EventID></Event></Events >\n<!-- end -->']
ODD = ["", " ", "é", "ſ", "\u00a0", "\x1c", "\x85", "\u2028", "\n", "\r\n", "\r", "\t", "'", '"', '""', "\\", "/", "٣", "²", "e\u0301", "😀", "\x7f", "\x01", "0", "-", "{", "}", "[", "]", ",", ";", "|", ":", ": ", "=", "&", "<", ">", "#",
       "&amp;", "a", "Z", "@", ".", "10.0.0.1", "2026-12-07T10:00:00Z", "]]>", "%", "(", ")", "^", "\ufffe", "中"]


def mutated(s):
    for _ in range(RND.choice((0, 0, 1, 1, 2, 5))):
        i = RND.randint(0, len(s))
        s = s[:i] + RND.choice(ODD) + s[i + RND.choice((0, 0, 1, 1, 3, 20)):]
    return s


def random_texts(n):
    kinds = list(LINES)
    for k, ls in LINES.items():
        yield "\n".join(ls)
        for ln in ls:
            yield ln
            yield "\n".join([ln] * 12)
    yield from WHOLE
    for _ in range(n):
        if RND.random() < .15:
            yield mutated(RND.choice(WHOLE))
            continue
        kind = RND.choice(kinds)
        ls = LINES[kind]
        if kind in ("xml", "wintext", "csv", "w3c", "zeek", "tsv", "space", "semi") and RND.random() < .5:
            lines = list(ls)                                # as it is, a little changed
            for _ in range(RND.randint(0, 4)):
                lines.insert(RND.randint(0, len(lines)), RND.choice(ls))
        else:
            some = RND.sample(ls, RND.randint(1, len(ls)))
            lines = [RND.choice(some) for _ in range(RND.randint(1, 30))]
        if RND.random() < .3:
            lines.insert(RND.randint(0, len(lines)), RND.choice(LINES[RND.choice(kinds)]))
        share = RND.choice((0, .1, .5))
        yield RND.choice(("\n", "\n", "\r\n")).join(mutated(ln) if RND.random() < share else ln for ln in lines) + RND.choice(("", "\n"))


def out_of(parts, n):
    return "".join(RND.choice(parts) for _ in range(RND.randint(1, n)))


def random_json(depth=0):
    """Few names, so that one comes twice and "a.b" meets {"a": {"b": ..}}; written by hand, as json.dumps repeats none."""
    k = RND.randint(0, 9 if depth < 9 else 5)
    if k > 6 or not depth:
        return "{" + ", ".join(f'"{RND.choice(["a", "b", "a.b", "", "c", "result", "_source", "x" + chr(92) + "n", "d", "e", "f"])}": {random_json(depth + 1)}' for _ in range(RND.choice((0, 1, 2, 4)))) + "}"
    if k == 6:
        return "[" + ",".join(random_json(depth + 1) for _ in range(RND.randint(0, 3))) + "]"
    return RND.choice(("1", "-1.50", "null", "true", '""', '"v"', '"a' + chr(92) + '"b"', '"é"', "1e400", "12345678901234567890", '"0123456789abcdef"', "NaN"))


def tight_lines():
    """Lines made of the few characters on which each reader decides."""
    for _ in range(2500):
        yield 'a=1 b=2 c=3 ' + out_of(["=", '"', "'", " ", "k", ".", "-", "_", "é", "x" * 61, "\u00a0"], 12)
        yield "CEF:0|a|b|c|d|e|f|" + out_of(["=", "\\", " ", "k", "v w", "|", "é", "  ", "k1=", ","], 14)
        yield 'a:"1" b:"2" c:"3" d:"4" ' + out_of([":", '"', "\\", " ", "k", ':"', "é", "y" * 62], 12)
        yield "a: 1, b: 2, c: 3, d: 4" + out_of([":", ": ", ",", " ", "K", "z" * 41, "(", "é", "x: "], 12)
        yield out_of(["::1 ", "h:80 ", "1.2.3.4 ", "- ", "- ", "bob "], 4) + "[" + out_of(["t", " ", "[", "]"], 4) + '] "' + out_of(["GET", " ", "/p?a", "-", "HTTP/1", "?", "G"], 6) + '" ' + \
            out_of(["200", " ", "5", "-", "20"], 4) + out_of([' "r"', ' "a b"', '"', " ", ' "-"'], 4)
        yield '1.2.3.4 - - [30/Nov/2026:06:39:00 +0000] "GET ' + out_of(["/a", "?", " ", "HTTP/1.1", '"'], 5) + '" 200 ' + out_of(["5", "-", " ", ' "r"', "x"], 5)


def real():
    for p in sorted(glob.glob(os.path.join(os.environ.get("FUSION_RS_TEXTS") or "/nowhere", "*"))):
        yield os.path.basename(p)[:12], X.read_text(p)


@unittest.skipUnless(rs, "fusion_rs is not built (modules/backend/rust/fusion_rs/build.sh)")
class Parse(unittest.TestCase):
    def compare(self, name, values):
        bad, n = [], 0
        for v in values:
            n += 1
            try:
                check(name, v)
            except AssertionError as e:
                bad.append(str(e))
        print(f"{name}: {n} inputs, {len(bad)} differ", flush=True)
        self.assertFalse(bad, "\n".join(bad[:6]))

    def test_read_random(self):
        n = int(os.environ.get("FUSION_RS_RANDOM", 6000))
        self.compare("read", random_texts(n))
        self.compare("read", tight_lines())
        self.compare("read", (RND.choice(("%s", "[%s]", "%s\n%s", '{"n":1}\n%s')).replace("%s", "{0}").replace("{0}", random_json(), 1).replace("{0}", random_json())
                              if RND.random() < .7 else "[" + ",".join(random_json() for _ in range(4)) + "]" for _ in range(n)))

    def test_thor_random(self):
        ls = LINES["thor"]
        self.compare("thor_rows", ["\n".join(mutated(RND.choice(ls)) for _ in range(RND.randint(1, 12))) for _ in range(1500)])
        self.compare("thor_rows", ["\n".join(["Nov 30 10:07:31 h THOR: Alert: MODULE: a MESSAGE: b SCORE: 7"] + [
            RND.choice(("Nov 30 10:07:31 h/1 THOR: ", "Nov  3 10:07:31 h THOR: ", "Nov 3 10:07:31  h THOR: ")) + RND.choice(("Alert: ", "warning: ", "WARNING:", "Info: ", "é: "))
            + out_of(["A", "B_1", ": ", " ", ":", "SCORE: 9", " FILE: x", "é", "CREATED: Mon Nov 16 09:11:00.247 2026 ", "1"], 14) for _ in range(6)]) for _ in range(1500)])

    def test_indicators_random(self):
        pool = [ln for ls in LINES.values() for ln in ls]
        lines = [mutated(RND.choice(LINES["text"] if RND.random() < .6 else pool)) for _ in range(6000)]
        self.compare("indicators", lines[:3000])
        self.compare("indicators", [out_of(["a", "bc", "Z9", "-", ".", "_", "/", "\\", "@", ":", " ", "$", "%", "x" * 40, "com", "1.2.3.4", "é"], 14) for _ in range(20000)])
        self.compare("indicators", [out_of(["C:", "\\", "\\", " ", " ", "Windows Defender", "User Data", "CORP", "ann", ".txt", "Hklm", "HKEY_A", "u0026", "(x86)", "/", "--ca ", "/config=", "\"", "'", ":", "é", "a" * 41, "b.hiv", "$"], 12) for _ in range(20000)])      # accounts beside paths
        self.compare("indicator_rows", [["Dec  7 10:00:01 " + out_of(["a", "1.2", ".3.4", " ", "sshd", "[1]", ":", ": ", "<x> ", "%A-1", "- ", "7 ", "z "], 10) for _ in range(8000)]])
        self.compare("indicator_rows", [lines, [], ["", " ", "x"], ["y" * 5000]])
        said = []
        want = X._free_text(lines, None, lambda t, level: said.append((t, level)), "f.log")
        rows, how = rs._free_text(lines, "f.log")
        same("_free_text", (rows, "indicators", None, [(how, "info")]), (*want, said))
        self.assertIsNone(rs._free_text([], ""))

    def test_small_parts(self):
        for _ in range(5000):
            part = lambda ks: {RND.choice(ks): RND.choice(("", None, 0, True, "v", ["a", 1, None, 1.5], {"x": 1})) for _ in range(RND.randint(0, 2))}
            ls = [{**{RND.choice(("name", "Name", "key", "displayName", "Key", "z")): RND.choice(("a", "b", "", 1, "c", "d", "e"))},
                   **part(RND.choice((("value", "Value", "multiValue", "boolValue"), ("NewValue", "newValue", "OldValue", "oldValue"))))} if RND.random() < .97 else "x"
                  for _ in range(RND.choice((0, 1, 1, 2)))]
            same(repr(ls), rs._name_value_pairs(ls), X._name_value_pairs(ls))
        for name, cands in X._CANDS.items():
            same(f"known {name}", rs._known(name), any(f == "ts" for f, _ in cands))
        names = [mutated(n) for n in ("source.ip", "TimeGenerated [UTC]", "container.host_name", "ruleInfo.name", "agent.details.name", "x.type", "proxy.time", "a (b)", "event.start") for _ in range(300)]
        for n in names:
            c = X._cands(n)
            same(f"known {n!r}", rs._known(n), any(f == "ts" for f, _ in c) if c else None)
        for s in [f"&{k}{t}" for k in html.entities.html5 for t in ("", "x", ";")] + [f"&#{'x' * (i % 2)}{i}{';' * (i % 3)}" for i in range(0, 70000, 7)] + \
                [mutated("a &lt;b&#65;&#x1F600;&notit; &copy=1 &#; & &&amp;amp;") for _ in range(2000)]:
            same(repr(s), rs._unescape(s), html.unescape(s))
        for _ in range(4000):
            s = "\n".join("".join(RND.choice(('"', '"', "'", ",", ";", "\t", "|", " ", "a", "bc", '""', "é")) for _ in range(RND.randint(1, 14))) for _ in range(RND.randint(1, 25)))
            try:
                d = csv.Sniffer().sniff(s, delimiters=",\t;|")
                want = d.delimiter, d.quotechar, d.doublequote, bool(d.skipinitialspace)
            except csv.Error:
                want = None
            same(f"sniff {s!r}", rs._sniff(s), want)

    def test_long_field_ends_the_reader(self):
        head = "time,host,user\n" + "2026-12-07 10:00:00,h,u\n" * 40
        for n in (131071, 131072, 131073):
            check("read", head + 'x,"' + "y" * n + '",z\n' + "2026-12-07 10:00:00,h,u\n" * 40)
        check("read", head + 'x,"open\n' + "2026-12-07 10:00:00,h,é\n" * 9000)

    def test_long_texts_in_parts(self):
        ev = "".join(f"<Event><System><EventID>{i}</EventID></System><EventData><Data Name='n'>v{i} é</Data></EventData></Event>\n" for i in range(9000))
        for t in (ev, f"<Events>\n{ev}</Events>\n", f"<Events a='>'>\n{ev}</Events>\n", ev + "<Event>", ev.replace("v77 ", "<![CDATA[</Event>]]>"), ev.replace("v77 ", "\x01"), f"<Event>{ev}</Event>",
                  f"<Events xmlns:e='x'>{ev.replace('EventID', 'e:EventID')}</Events>", ev + "tail"):
            check("read", t)
        rec = "".join('{"a":"x]},\\"{","b":[1,{"c":%d}]},\n' % i for i in range(30000))
        for t in (f"[{rec}1]", f"[{rec}]", f"[{rec}{{}}]\n[{rec}1]", f"[{rec}{{}}", f"[{rec}{{]}}1]", f"[{rec}2}}"):
            check("read", t)
        check("read", "\n".join(ln for ln in LINES["wintext"] * 9000))

    def test_window(self):
        line = ['{"time":"2026-12-%02dT10:00:00Z","a":1}', '{"createdDateTime":"2026-12-%02d 10:00","x":1}', '{"createdDateTime":"2026-12-%02d 10:00","activity":1}', '{"t":"2026-12-%02dT10:00:00Z","e":1793872800,"f":2}',
                "2026-12-%02d 10:00:00 x", '{"a":"%02d/Dec/2026"}', '{"a":"2026-12-%02dT10:00","b":"Dec 7"}']
        for w in ({"start": "2026-12-10T00:00:00Z", "end": "2026-12-12T00:00:00Z"}, {"start": "2026-12-10"}, {"end": "2026-12-10T10:00:00+02:00", "start": None}, {}, {"start": "x"}, {"start": 1793872800, "end": 1793872800}):
            self.assertEqual(rs._window(w) is None, timeframe.of(w) is None)
            if timeframe.of(w) is None:
                continue
            b = Both(w)
            for _ in range(150):
                b.cut("\n".join(mutated(RND.choice(line) % RND.randint(1, 28)) if RND.random() < .3 else RND.choice(line) % RND.randint(1, 28) for _ in range(30)))
                b.skips(mutated(RND.choice(line) % RND.randint(1, 28)))
                n = {"ts": RND.choice((None, "", "2026-12-%02dT10:00:00" % RND.randint(1, 28), 1793872800, "x"))}
                n.update({k: "v" for k in ("user", "host", "action", "rule") if RND.random() < .3})
                b.keeps({"n": n}, RND.choice(("Created DateTime", "time", "", "createdAt")))
            self.assertEqual(b.skipped, b.rs.skipped)

    def test_event_table(self):
        x = '<EventData><Data Name="A">a &lt;b&gt;</Data><Data>plain</Data><Data Name=\'B\' /><Data/><Data Name="">e</Data>\n<Data Name="A">2</Data></EventData>'
        rows = [{"EventLog": "L", "EventID": 1, "Source": "S", "EventData": mutated(x), "B": "own"} for _ in range(800)]
        rows += [{"EventLog": "L", "EventID": "", "EventData": x}, {"EventLog": "", "EventID": 1, "EventData": x}, {"EventLog": "L", "EventID": 0, "EventData": x}, {"EventData": {"a": 1}, "EventLog": 1, "EventID": 1}]
        check("_event_table", rows)

    def test_real(self):
        for name, t in real():
            began = time.perf_counter()
            X.rules()
            fmt, rows, left = X.read(t)
            py = time.perf_counter() - began
            layouts()
            got = min(rs._read_seconds(t) for _ in range(3))
            print(f"{name}: {len(t) / 1e6:.1f} MB {fmt} {len(rows)} rows, {len(left)} left: Python {py:.2f} s, Rust {got:.3f} s ({py / got:.0f}x)", flush=True)
            same(name, rs._read(t), (fmt, rows, left))
            if rows and "EventLog" in rows[0]:
                check("_event_table", rows)
            check("thor_rows", t)
            check("indicator_rows", t.splitlines()[:1500])
            b = Both({"start": "2026-12-01T00:00:00Z", "end": "2026-12-10T00:00:00Z"})
            b.cut(t)
            self.assertEqual(b.skipped, b.rs.skipped)

    @unittest.skipUnless(os.environ.get("FUSION_RS_SUITES"), "FUSION_RS_SUITES is not set")
    def test_the_other_suites(self):
        import tempfile
        with tempfile.TemporaryDirectory() as tmp:
            def run(suite):
                bad = os.path.join(tmp, suite)
                p = subprocess.run([sys.executable, "-W", "ignore", os.path.abspath(__file__), "--watch", suite], env={**os.environ, "FUSION_RS_BAD": bad}, capture_output=True, text=True)
                lines = open(bad).read().splitlines() if os.path.exists(bad) else []
                calls = {n: lines.count(f"called {n}") for n in PY if f"called {n}" in lines}
                print(suite, "calls", calls, "last line:", (p.stderr.strip().splitlines() or ["?"])[-1], flush=True)
                text = "\n".join(lines)
                return [f"{suite}: {text[text.index('DIFFERS'):][:900]}"] if "DIFFERS" in text else []
            with ThreadPoolExecutor(3) as pool:
                bad = sum(pool.map(run, SUITES), [])
        self.assertFalse(bad, "\n".join(bad))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--watch"]:
        watch()
        path = os.path.join(HERE, f"test_{sys.argv[2]}.py")
        sys.argv = [path]
        runpy.run_path(path, run_name="__main__")
    else:
        unittest.main()
