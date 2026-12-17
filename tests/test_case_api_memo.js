// Case page GET memo (QA E-002): opening Case Analysis fired GET /api/cases/<id>
// ~13x in 4 s. Identical GETs share one request and its answer briefly; a write,
// or a case payload whose state moved, clears it so a refresh never reads stale.
//
// Evaluates the REAL block out of cases.html (no live box needed).
//
//   node tests/test_case_api_memo.js [repo-root]
const fs = require('fs');
const path = require('path');
const ROOT = process.argv[2] || path.join(__dirname, '..');
const html = fs.readFileSync(path.join(ROOT, 'modules/nginx/html/cases.html'), 'utf8');
const a = html.indexOf('const _getMemo=');
const endMark = 'JSON.parse(JSON.stringify(d)));\n};';
const b = html.indexOf(endMark, a);
if (a < 0 || b < 0) throw new Error('memo block not found in cases.html');
const src = html.slice(a, b + endMark.length);

let timers = [];
const calls = [];
let answers = {}, statuses = {};
const window = {
  fetch: (p, o) => { calls.push(((o && o.method) || 'GET') + ' ' + p);
                     const body = answers[p] || {};
                     const status = statuses[p] || 200;
                     // A proxy timeout answers an HTML page: json() throws on it.
                     return Promise.resolve({ status, json: () => [502, 503, 504].includes(status)
                       ? Promise.reject(new SyntaxError('Unexpected token <'))
                       : Promise.resolve(JSON.parse(JSON.stringify(body))) }); },
};
const setTimeout = (fn) => { timers.push(fn); return timers.length; };
const fetch = (p, o) => window.fetch(p, o);
const api = new Function('window', 'setTimeout', 'fetch', src + '\nreturn api;')(window, setTimeout, fetch);
const fireTimers = () => { const t = timers; timers = []; t.forEach(f => f()); };
const tick = () => new Promise(r => setImmediate(r));

let failed = 0;
const ok = (c, why) => { console.log((c ? '  ok   ' : '  FAIL ') + why); if (!c) failed++; };

(async () => {
  answers['/api/cases/c1'] = { case_id: 'c1', fused_at: 't1', counts: { findings: 3 } };
  answers['/api/cases/c1/report'] = { report_md: 'old' };

  const [x, y] = await Promise.all([api('/api/cases/c1'), api('/api/cases/c1')]);
  ok(calls.length === 1, 'two GETs in flight share one request');
  x.counts.findings = 99;
  ok(y.counts.findings === 3, 'each caller gets its own copy');

  await api('/api/cases/c1');
  ok(calls.length === 1, 'an answer is reused until its short timer fires');
  fireTimers();
  await api('/api/cases/c1');
  ok(calls.length === 2, 'and fetched again after');

  await api('/api/cases/c1/report');
  const n = calls.length;
  await window.fetch('/api/cases/c1', { method: 'PATCH' });
  await tick();
  await api('/api/cases/c1/report');
  ok(calls.length === n + 2, 'a write clears the memo');

  // The poll sees the report written; the refresh it triggers must not read the
  // /report answer from before.
  fireTimers();                                      // nothing memoised
  ok((await api('/api/cases/c1/report')).report_md === 'old', '/report answered and memoised');
  answers['/api/cases/c1/report'] = { report_md: 'new' };
  answers['/api/cases/c1'] = { case_id: 'c1', fused_at: 't1', report_written_at: 'w2' };
  await api('/api/cases/c1');
  const rep = await api('/api/cases/c1/report');
  ok(rep.report_md === 'new', 'a moved case stamp drops the older /report answer');

  ok((await api('/api/x', { method: 'POST' })) !== undefined && calls[calls.length - 1] === 'POST /api/x',
     'a POST through api() is never memoised');

  // The proxy gave up on a 5-minute request (2026-12-17): a gateway error, not a crash.
  for (const st of [502, 503, 504]) {
    statuses['/api/slow'] = st;
    const r = await api('/api/slow', { method: 'POST' });
    ok(r && r.error === 'gateway_timeout' && r.gateway_timeout === true, `a POST answered ${st} by the proxy is gateway_timeout`);
  }
  statuses['/api/slow'] = 500; answers['/api/slow'] = { error: 'fuse crashed' };
  ok((await api('/api/slow', { method: 'POST' })).error === 'fuse crashed', "a backend 500 keeps the backend's own error");

  if (failed) { console.log(failed + ' failure(s)'); process.exit(1); }
  console.log('all ok');
})().catch(e => { console.error(e); process.exit(1); });
