// The REAL ClientManager with the scheduler's options: offline clients are listed
// and say, in red, that a scheduled run will not work for them while offline.
// Other pages (no offlineNote) are unchanged. `node <file> <root>`
const fs = require('fs'), path = require('path'), assert = require('assert');
const { fakeClientsApi } = require('./fake_clients_api.js');
const src = fs.readFileSync(path.join(process.argv[2], 'modules/nginx/html/js/utils/client-manager.js'), 'utf8');

function el() {
  return { innerHTML: '', className: '', children: [], addEventListener() {}, querySelector: () => null, parentNode: null };
}
async function build(opts, clients) {
  const container = el();
  container.parentNode = { insertBefore: () => {} };
  const doc = { getElementById: id => (id === 'list' ? container : null), createElement: () => el() };
  const fetch = fakeClientsApi(clients).fetch;
  const escapeHtml = s => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
  const window = {};
  new Function('document', 'fetch', 'escapeHtml', 'window', src)(doc, fetch, escapeHtml, window);
  const m = new window.ClientManager('list', 'cb', opts);
  await m.load();
  return container.innerHTML;
}
const now = Date.now() * 1000;
const clients = [
  { client_id: 'C.on', hostname: 'ONLINE-PC', os: 'windows', labels: [], last_seen_at: now },
  { client_id: 'C.off', hostname: 'OFFLINE-PC', os: 'windows', labels: [], last_seen_at: 1 },
];
const NOTE = 'Offline now. The schedule works for this machine only if it is online when the schedule runs.';

(async () => {
  // the scheduler's settings (js/scheduler.js)
  const sched = await build({ onlineOnly: false, offlineNote: NOTE }, clients);
  assert(sched.includes('ONLINE-PC') && sched.includes('OFFLINE-PC'), 'offline clients must be listed');
  assert.strictEqual(sched.split(NOTE).length - 1, 1, 'the red note is on the offline row only');
  assert(sched.includes('color:#f87171'), 'the note is red');

  // each row says its state: whether a collection can start on it now
  const state = name => /(online|offline)<\/span>/.exec(sched.slice(sched.indexOf('>' + name)))[1];
  assert.deepStrictEqual([state('ONLINE-PC'), state('OFFLINE-PC')], ['online', 'offline'], 'state in each row');

  // every other picker keeps its default: online only, no note
  const other = await build({}, clients);
  assert(other.includes('ONLINE-PC') && !other.includes('OFFLINE-PC'), 'default stays online only');
  assert(!other.includes('Offline now'), 'no note without the option');

  // no clients at all: the scheduler says why nothing can be picked, in red
  const EMPTY = 'No Velociraptor machines exist yet';
  const none = await build({ onlineOnly: false, offlineNote: NOTE, emptyNote: EMPTY + ', online or offline.' }, []);
  assert(none.includes(EMPTY) && none.includes('color:#f87171'), 'empty fleet: a red explanation');
  const noneDefault = await build({}, []);
  assert(noneDefault.includes('No machines found') && !noneDefault.includes(EMPTY), 'other pickers keep their text');

  // and the scheduler really is built with those settings
  const sj = fs.readFileSync(path.join(process.argv[2], 'modules/nginx/html/js/scheduler.js'), 'utf8');
  const ctor = sj.slice(sj.indexOf("const schedulerClientManager = new ClientManager("));
  assert(/onlineOnly:\s*false/.test(ctor.slice(0, 400)) && ctor.slice(0, 400).includes(NOTE), 'scheduler options');
  assert(/emptyNote:\s*SCHEDULE_NO_CLIENTS/.test(ctor.slice(0, 400)), 'scheduler empty-fleet note');
  console.log('ok');
})().catch(e => { console.error(e.message); process.exit(1); });
