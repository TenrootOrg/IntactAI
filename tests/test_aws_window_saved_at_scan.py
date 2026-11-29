"""Decision 10 (B-012, C-079, C-081, E-054, F-069): the AWS regions and time
window are box-wide, and saved only when a scan starts -- never on page load or
a chip click -- and a rolling "last N days" window stays rolling ({hours}).

The page's $watch PUT /api/aws/regions on every page load by every user, and
cloudTimeWindowToSave never answered {hours}, so the first edit turned the box's
rolling window fixed for everyone with no way back.

The real cloud-datepickers.js runs under node with a stub DOM (no jsdom here)."""

import os
import re
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
HELPER = os.path.join(ROOT, "modules/nginx/html/js/components/cloud-datepickers.js")
AWS = os.path.join(ROOT, "modules/nginx/html/partials/aws.html")
ROUTES = os.path.join(ROOT, "modules/backend/routes/aws_routes.py")

HARNESS = r"""
const fs = require('fs'), vm = require('vm'), assert = require('assert');
const els = {};
const ctx = { Date, document: { getElementById: id => els[id] || (els[id] = { value: '' }) } };
vm.createContext(ctx);
vm.runInContext(fs.readFileSync(process.argv.slice(-1)[0], 'utf8') +
  ';this.set = setCloudTimeWindow; this.save = cloudTimeWindowToSave;', ctx);
// A rolling window shown and untouched stays rolling.
ctx.set('aws', { hours: 7 * 24 });
assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.save('aws'))), { hours: 168 });
// The operator edits the start: it is kept as typed, fixed.
els['aws-tw-start'].value = '2026-11-01T10:00:00';
assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.save('aws'))), { start: '2026-11-01T10:00:00', end: '' });
// A fixed saved window stays fixed; a later "Last 30 days" is rolling again.
ctx.set('aws', { start: '2026-11-02T00:00:00', end: '2026-11-03T00:00:00' });
assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.save('aws'))), { start: '2026-11-02T00:00:00', end: '2026-11-03T00:00:00' });
ctx.set('aws', { hours: 720 });
assert.deepStrictEqual(JSON.parse(JSON.stringify(ctx.save('aws'))), { hours: 720 });
// Setting an end on a rolling window makes it fixed.
els['aws-tw-end'].value = '2026-11-29T00:00:00';
assert.ok(!('hours' in ctx.save('aws')));
console.log('OK');
"""


def _read(p):
    with open(p, encoding="utf-8") as fh:
        return fh.read()


class TheWindowStaysRolling(unittest.TestCase):
    @unittest.skipUnless(shutil.which("node"), "node not installed")
    def test_rolling_window_is_saved_as_hours(self):
        out = subprocess.run(["node", "-e", HARNESS, "--", HELPER], capture_output=True, text=True, timeout=60)
        self.assertEqual(out.returncode, 0, out.stderr)
        self.assertIn("OK", out.stdout)


class NothingIsSavedOnLoadOrClick(unittest.TestCase):
    def test_the_page_never_puts_regions_or_window(self):
        html = _read(AWS)
        self.assertNotIn("/api/aws/regions", html)
        self.assertNotIn("/api/aws/time-window", html)
        self.assertNotRegex(html, r"\$watch\('awsRegions'")

    def test_the_scan_sends_the_window_to_remember(self):
        self.assertIn("time_window: cloudTimeWindowToSave('aws')", _read(AWS))

    def test_the_scan_route_saves_both_after_validating(self):
        src = _read(ROUTES)
        body = re.search(r"def start_scan\(\):(.*?)run_id = create_automation_run", src, re.S).group(1)
        self.assertLess(body.index("_clean_time_window(data.get('time_window'))"), body.index("_remember_regions(regions)"))
        self.assertIn("_remember_time_window(tw)", body)


if __name__ == "__main__":
    unittest.main()
