"""The timeline draws a page of rows and adds the next as the list scrolls.

2026-12-06: a 69-host case (33,453 rows) froze the Timeline tab: tlPaint built
every row's HTML and inserted it at once, again on every search keystroke. Now
it draws TL_PAGE entries, appends the next page when the end scrolls into view
(prepared in idle time), keeps the count on a repaint (a verdict must not jump
the list to the top) and starts from the top on a new filter.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile
import unittest

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class Paging(unittest.TestCase):
    def test_pages_append_keep_and_reset(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("no node on this host")
        with open(os.path.join(_ROOT, "modules/nginx/html/cases.html"), encoding="utf-8") as fh:
            src = fh.read()
        fns = [re.search(r"const TL_PAGE=\d+;", src).group(0)] + [
            re.search(rf"function {n}\(.*?\n\}}", src, re.S).group(0)
            for n in ("tlPaint", "_tlEntries", "_tlChunk", "_tlMore", "_tlWatch")] + [
            re.search(r"function tlSet\(k,v\)\{[^\n]*\}", src).group(0)]       # a one-liner
        js = ("const els={}; let BODY=0;"
              "const $=sel=>els[sel]||(els[sel]={set innerHTML(v){BODY=0}, insertAdjacentHTML(w,v){BODY+=(v.match(/<row>/g)||[]).length}, textContent:''});"
              "const _tlRow=r=>'<row>'; const _tlGroupHead=()=>''; let pending=[];"
              "const setTimeout=f=>pending.push(f), _routeWrite=()=>{};\n" + "\n".join(fns) + """
const rows=[]; for(let i=0;i<700;i++) rows.push({finding_id:'f'+i, ts:'2026-01-01T00:00:'+i});
window={_tlData:rows, _tlf:{}}; const tlVisible=()=>rows.slice(0, window._tlf.q?50:700);
const out=[];
tlPaint(); out.push(BODY, $('#tlmore').textContent);
pending.splice(0).forEach(f=>f());            // idle time: the next page is built
const prepared=!!(window._tlView.next && window._tlView.next.from===300);
_tlMore(); out.push(BODY, prepared);
tlPaint(); out.push(BODY);                     // a verdict's repaint keeps 600
_tlMore(); _tlMore(); out.push(BODY, $('#tlmore').textContent);
tlSet('q','x'); out.push(BODY, $('#tlmore').textContent);
console.log(JSON.stringify(out));""")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as t:
            t.write(js)
        try:
            r = subprocess.run([node, t.name], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr[-800:])
            first, first_more, second, prepared, repaint, last, last_more, filtered, filtered_more = json.loads(r.stdout)
        finally:
            os.unlink(t.name)
        self.assertEqual(first, 300)
        self.assertIn("300 of 700 shown", first_more)
        self.assertTrue(prepared, "the next page is built before it is needed")
        self.assertEqual(second, 600)
        self.assertEqual(repaint, 600, "a repaint keeps what was on screen")
        self.assertEqual(last, 700)
        self.assertEqual(last_more, "")
        self.assertEqual(filtered, 50, "a new filter starts from the top")
        self.assertEqual(filtered_more, "")


if __name__ == "__main__":
    unittest.main()
