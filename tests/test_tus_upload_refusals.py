"""C-071 / C-072 / C-074: a refused upload (tusd hook 400 "Memory images must be
one of ...") was retried five times (~19 s) before the operator heard of it, the
Upload button stayed disabled meanwhile, and the error read as tus's internal
"unexpected response while creating upload". Callers also left the page before
the server had said yes.

The real js/upload.js runs under node with a stub tus (no jsdom here)."""

import os
import shutil
import subprocess
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
UPLOAD_JS = os.path.join(ROOT, "modules/nginx/html/js/upload.js")

DRIVER = r"""
const fs = require('fs');
let opts;
global.window = global;
global.location = { replace() {} };
global.tus = { Upload: class { constructor(f, o) { opts = o; } findPreviousUploads() { return Promise.resolve([]); } start() {} } };
eval(fs.readFileSync(process.argv[1], 'utf8') + ';global.TusUploader = TusUploader;');
const res = (status, body) => ({ getStatus: () => status, getBody: () => body });
const err = (status, body) => ({ message: 'tus: unexpected response while creating upload', originalResponse: res(status, body) });
const out = { errors: [], accepted: 0 };
// tus is the upgrade package's path now; every other purpose is one request (DIRECT below).
const u = new TusUploader({ purpose: 'upgrade_package', systemGuard: false, onError: e => out.errors.push(e.message), onAccepted: () => out.accepted++ });
u.upload({ name: 'x.txt', type: 'text/plain' });
out.retry = {};
for (const s of [0, 400, 413, 409, 423, 500, 502]) out.retry[s] = opts.onShouldRetry(s ? err(s, '') : { message: 'network' }, 0, {});
opts.onError(err(400, JSON.stringify({ error: 'Memory images must be one of: .raw, .zip' })));
opts.onError(err(502, '<html>bad gateway</html>'));
opts.onUploadUrlAvailable();
console.log(JSON.stringify(out));
"""


@unittest.skipUnless(shutil.which("node"), "node not installed")
class TusRefusals(unittest.TestCase):
    def setUp(self):
        p = subprocess.run(["node", "-e", DRIVER, UPLOAD_JS], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.out = __import__("json").loads(p.stdout.strip().splitlines()[-1])

    def test_a_refusal_is_not_retried_but_network_and_5xx_are(self):
        r = self.out["retry"]
        self.assertEqual((r["400"], r["413"]), (False, False))
        self.assertEqual((r["0"], r["409"], r["423"], r["500"], r["502"]), (True, True, True, True, True))

    def test_the_server_says_why(self):
        self.assertEqual(self.out["errors"][0], "Memory images must be one of: .raw, .zip")
        self.assertIn("tus:", self.out["errors"][1])        # an HTML 5xx page is not shown

    def test_accepted_fires_when_the_server_took_it(self):
        self.assertEqual(self.out["accepted"], 1)


DIRECT = r"""
const fs = require('fs');
global.window = global;
global.location = { replace() {} };
global.crypto = require('crypto').webcrypto;
global.btoa = s => Buffer.from(s, 'binary').toString('base64');
const sent = [];
global.XMLHttpRequest = class { constructor() { this.upload = {}; } open(m, u) { this.url = u; }
  setRequestHeader() {} send(b) { sent.push(b); } abort() {} };
global.fetch = (url, o) => Promise.resolve({ ok: false, status: 400,
  json: () => Promise.resolve({ error: 'Memory images must be one of: .raw, .zip' }) });
eval(fs.readFileSync(process.argv[1], 'utf8') + ';global.TusUploader = TusUploader;');
const out = { errors: [], accepted: 0 };
const u = new TusUploader({ purpose: 'memory', systemGuard: false,
  onError: e => out.errors.push(e.message), onAccepted: () => out.accepted++ });
u.upload({ name: 'x.txt', type: 'text/plain', size: 3 });
setTimeout(() => { out.sent = sent.length; console.log(JSON.stringify(out)); }, 50);
"""


@unittest.skipUnless(shutil.which("node"), "node not installed")
class DirectRefusals(unittest.TestCase):
    """The one-shot path asks first with no body (X-Upload-Check): a refusal arrives
    with its reason and the file is never sent (a refusal answered mid-body reaches the
    browser as a dropped connection)."""
    def setUp(self):
        p = subprocess.run(["node", "-e", DIRECT, UPLOAD_JS], capture_output=True, text=True, timeout=60)
        self.assertEqual(p.returncode, 0, p.stderr)
        self.out = __import__("json").loads(p.stdout.strip().splitlines()[-1])

    def test_the_reason_is_shown_and_nothing_is_sent(self):
        self.assertEqual(self.out["errors"], ["Memory images must be one of: .raw, .zip"])
        self.assertEqual(self.out["sent"], 0)
        self.assertEqual(self.out["accepted"], 0)     # not "accepted" before the server said yes


if __name__ == "__main__":
    unittest.main()
