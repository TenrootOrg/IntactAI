/**
 * Settings -> Security (partials/settings.html, x-data="securityPanel()") and
 * the Dashboard alert banner (partials/dashboard.html, x-data="securityBanner()").
 *
 * Audit forwarding sends every audit line to the customer's own syslog server
 * (services/audit_forward.py); the alerts come from services/security_alerts.py.
 * Admins and up only: the server enforces it (access_policy), and the banner
 * never polls for a lower role, because each refused call is itself audited
 * and enough of them raise a "refused" alert.
 */
(function () {
  function when(ts) { return ts ? new Date(ts).toLocaleString() : ''; }

  async function api(url, method, body) {
    const opts = { method: method || 'GET', credentials: 'same-origin' };
    if (body !== undefined) {
      opts.headers = { 'Content-Type': 'application/json' };
      opts.body = JSON.stringify(body);
    }
    const r = await fetch(url, opts);
    const d = await r.json().catch(() => ({}));
    return { ok: r.ok, status: r.status, d };
  }

  function isAdmin(s) { return !!(s && s.can && s.can.settings); }

  window.securityPanel = function () {
    return {
      cfg: { enabled: false, protocol: 'udp', host: '', port: 514 },
      st: null, alerts: [], showAcked: false, alertsShown: 10,
      busy: false, err: '', msg: '', msgOk: true,

      init() {
        const acc = window.IntactAccess;
        if (!acc) return this.load();
        acc.ready.then(s => { if (isAdmin(s)) this.load(); });
      },

      load() {
        this.err = '';
        return Promise.all([this.loadForward(), this.loadAlerts()]);
      },

      // The form as the server has it: what differs from it is typed and not saved.
      _saved: null,

      async loadForward() {
        try {
          const f = await api('/api/security/audit-forward');
          if (!f.ok) { this.err = f.d.message || 'Intact could not load the security settings.'; return; }
          this.st = f.d.status || null;
          if (this._saved && this._saved !== JSON.stringify(this.form())) return;
          this.cfg = Object.assign(this.cfg, f.d.config || {});
          this._saved = JSON.stringify(this.form());
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
      },

      async loadAlerts() {
        try {
          const a = await api('/api/security/alerts' + (this.showAcked ? '' : '?unacked=1'));
          if (a.ok) this.alerts = a.d.alerts || [];
          else this.err = a.d.message || 'Intact could not load the security alerts.';
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
      },

      form() {
        return { enabled: !!this.cfg.enabled, protocol: this.cfg.protocol,
                 host: (this.cfg.host || '').trim(), port: Number(this.cfg.port) };
      },

      say(text, ok) { this.msg = text; this.msgOk = ok; },

      async save() {
        this.busy = true; this.say('', true);
        try {
          const r = await api('/api/security/audit-forward', 'PUT', this.form());
          if (r.ok) { this.cfg = Object.assign(this.cfg, r.d.config); this._saved = JSON.stringify(this.form()); this.st = r.d.status; this.say('Saved.', true); }
          else if (!(r.status === 403 && r.d.error === 'forbidden')) this.say(r.d.message || ('Error ' + r.status), false);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.busy = false;
      },

      async test() {
        this.busy = true; this.say('In progress…', true);
        try {
          const r = await api('/api/security/audit-forward/test', 'POST', this.form());
          this.say(r.d.message || (r.ok ? 'Sent.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.busy = false;
      },

      statusLine() {
        const s = this.st;
        if (!this.cfg.enabled) return 'Forwarding is off. The audit log stays only on the Intact server.';
        if (!s) return '';
        const tail = ' Not sent yet: ' + s.queued + '. Lost since the backend started: ' + s.dropped + '.';
        // ISO times in UTC compare as strings.
        if (s.last_error && (!s.last_success || s.last_error_at > s.last_success))
          return 'Intact could not send to the server: ' + s.last_error + ' (' + when(s.last_error_at) + ').' + tail;
        if (s.last_success) return 'Forwarding operates correctly. Last message: ' + when(s.last_success) + '.' + tail;
        return 'Intact sent no message yet.' + tail;
      },
      failing() {
        const s = this.st;
        return !!(this.cfg.enabled && s && s.last_error && (!s.last_success || s.last_error_at > s.last_success));
      },

      sevClass(a) { return a.severity === 'high' ? 'text-red-400' : a.severity === 'medium' ? 'text-yellow-300' : 'text-gray-400'; },
      when,

      async ack(a) {
        this.busy = true;
        try {
          const r = await api('/api/security/alerts/' + encodeURIComponent(a.id) + '/ack', 'POST', {});
          if (!r.ok && !(r.status === 403 && r.d.error === 'forbidden')) this.err = r.d.message || ('Error ' + r.status);
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
        this.busy = false;
        window.dispatchEvent(new CustomEvent('security-alerts-changed'));
        this.loadAlerts();
      },
    };
  };

  // Settings -> Users: sign-in with the organisation's Active Directory over
  // LDAPS (services/directory_auth.py, routes/user_routes.py). The CA certificate
  // is write-only: the server returns only its subject, expiry and fingerprint.
  window.directoryLogin = function () {
    return {
      cfg: { enabled: false, servers: [], base_dn: '', upn_suffix: '', netbios_domain: '',
             group_roles: [], timeout: 5, recheck_hours: 8, ca: null },
      serversText: '', caPem: '', mappable: [], available: true, myRole: '',
      testUser: '', testPw: '',
      busy: false, msg: '', msgOk: true,
      open: false,                 // the section starts collapsed (Settings > Users)

      init() {
        const acc = window.IntactAccess;
        if (!acc) return this.load();
        acc.ready.then(s => { this.myRole = (s && s.role) || ''; if (isAdmin(s)) this.load(); });
      },

      async load() {
        try {
          const r = await api('/api/directory-login');
          if (!r.ok) return this.say(r.d.message || 'Intact could not load the directory settings.', false);
          this.cfg = Object.assign(this.cfg, r.d.config || {});
          this.serversText = (this.cfg.servers || []).join('\n');
          this.mappable = r.d.mappable || [];
          this.available = r.d.available !== false;
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
      },

      // Mirror the server's rules to avoid dead controls: a group may get only a role
      // below your own, and the directory itself is the Super-admin's.
      superadmin() { return this.myRole === 'superadmin'; },
      grantable(role) { return this.superadmin() || role !== 'admin'; },
      addRow() { this.cfg.group_roles.push({ group_dn: '', role: 'readonly' }); },
      removeRow(i) { this.cfg.group_roles.splice(i, 1); },

      readCa(ev) {
        const f = ev.target.files && ev.target.files[0];
        if (!f) return;
        const rd = new FileReader();
        rd.onload = () => { this.caPem = String(rd.result || ''); };
        rd.readAsText(f);
      },

      form() {
        const out = {
          enabled: !!this.cfg.enabled,
          servers: this.serversText.split(/[\s,]+/).filter(Boolean),
          base_dn: (this.cfg.base_dn || '').trim(), upn_suffix: (this.cfg.upn_suffix || '').trim(),
          netbios_domain: (this.cfg.netbios_domain || '').trim(), timeout: Number(this.cfg.timeout),
          recheck_hours: Number(this.cfg.recheck_hours),
          group_roles: this.cfg.group_roles.map(r => ({ group_dn: (r.group_dn || '').trim(), role: r.role })),
        };
        if (this.caPem.trim()) out.ca_pem = this.caPem;    // empty keeps the stored one
        return out;
      },

      say(text, ok) { this.msg = text; this.msgOk = ok; },

      async save() {
        this.busy = true; this.say('', true);
        try {
          const r = await api('/api/directory-login', 'PUT', this.form());
          if (r.ok) {
            this.cfg = Object.assign(this.cfg, r.d.config); this.caPem = '';
            this.say('Saved.', true);
          } else if (!(r.status === 403 && r.d.error === 'forbidden')) this.say(r.d.message || ('Error ' + r.status), false);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.busy = false;
      },

      async test() {
        this.busy = true; this.say('In progress…', true);
        try {
          const body = Object.assign(this.form(), { username: this.testUser.trim(), password: this.testPw });
          const r = await api('/api/directory-login/test', 'POST', body);
          this.say(r.d.message || (r.ok ? 'OK.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.testPw = '';
        this.busy = false;
      },
    };
  };

  // Settings -> Velociraptor -> Sysmon (routes/nextron_routes.py). Install / Remove need
  // the password again (step-up), which the fetch hook in active-case.js asks for.
  window.nextronCard = function () {
    const NAME = { windows: 'Windows', linux: 'Linux' };
    return {
      st: null, deploy: {}, busy: false, msg: '', msgOk: true, timer: null, watching: false, building: false,
      scope: 'all', systems: ['windows', 'linux'], labels: [], allLabels: [], picker: null,

      init() {
        const acc = window.IntactAccess;
        const go = () => { this.load(); this.loadDeploy(); setInterval(() => this.loadDeploy(), 15000); };
        if (!acc) return go();
        acc.ready.then(s => { if (isAdmin(s)) go(); });
      },

      async load() {
        try {
          const r = await api('/api/nextron/status');
          if (!r.ok) return this.say(r.d.message || ('Intact could not read the Sysmon status (error ' + r.status + ').'), false);
          this.st = r.d;
          clearTimeout(this.timer);
          const runs = r.d.sysmon.state === 'building' || this.trialRuns();
          if (runs) { this.watching = true; this.timer = setTimeout(() => this.load(), 3000); }
          // The "started" note is old when the work ends; the result shows in its own row.
          else if (this.watching) {
            this.watching = false; this.loadDeploy();
            this.say(this.building && r.d.sysmon.ready ? 'The Sysmon file is available. Click Install to install Sysmon.' : '', true);
          }
          this.building = r.d.sysmon.state === 'building';
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
      },

      async loadDeploy() {
        if (document.hidden) return;
        try {
          const r = await api('/api/nextron/sysmon/deploy');
          if (r.ok) this.deploy = r.d;
        } catch (e) { /* the status lines stay as they were */ }
      },

      async loadLabels() {
        try {
          const r = await api('/api/clients?limit=1');
          const f = (r.d.facets || {}).labels || {};
          this.allLabels = Object.keys(f).sort().map(name => ({ name, n: f[name] }));
        } catch (e) { this.allLabels = []; }
      },
      loadPicker() {
        if (!this.picker) this.picker = new ClientManager('sysmon-client-list', 'sysmon-client-checkbox', { onlineOnly: false });
        this.$nextTick(() => this.picker.load());
      },

      count(os) { const d = this.deploy[os]; return d ? ' (' + d.clients + ')' : ''; },
      trialRuns() { return !!(this.st && this.st.trial && this.st.trial.state === 'running'); },
      trialText() {
        const t = (this.st || {}).trial || {};
        if (t.state === 'running') return 'Intact tests your configuration on ' + t.host + '.';
        if (t.state === 'failed') return 'The test on ' + (t.host || 'the first machine') + ' failed. Intact did not change the other machines. Reason: ' + t.error;
        return '';
      },
      lastRun(os) {
        const d = this.deploy[os] && this.deploy[os].last;
        if (!d) return '';
        const n = d.scheduled || 0, done = d.done || 0, bad = d.failed || 0;
        return NAME[os] + ', ' + (d.action === 'disable' ? 'removal' : 'installation') +
          (d.at ? ' (' + new Date(d.at * 1000).toLocaleString() + ')' : '') + ': ' +
          (n ? done + ' of ' + n + ' machines completed, ' + bad + ' failed.' : 'no machine started yet.') +
          (bad ? ' For the reason, open hunt ' + d.hunt_id + ' in Velociraptor.' : '');
      },

      stateText(p) {
        if (p.state === 'building') return 'In progress';
        if (p.state === 'error') return 'Failed';
        return p.ready ? 'Available' + (p.version ? ', version ' + p.version : '') : 'Not available';
      },
      stateClass(p) {
        return p.state === 'building' ? 'text-yellow-400' : p.state === 'error' ? 'text-red-400' : p.ready ? 'text-green-400' : 'text-gray-400';
      },
      say(text, ok) { this.msg = text; this.msgOk = ok; },

      async send(url, method, form) {
        this.busy = true; this.say('In progress.', true);
        try {
          const r = await fetch(url, { method, credentials: 'same-origin', body: form });
          const d = await r.json().catch(() => ({}));
          this.say(d.message || (r.ok ? 'Completed.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.busy = false;
        return this.load();
      },
      _upload(ref, field, url) {
        const input = this.$refs[ref], file = input.files[0];
        if (!file) return;
        const f = new FormData();
        f.append(field, file);
        input.value = '';                 // the same file can be selected again
        return this.send(url, 'POST', f);
      },
      downloadSysmon() { return this.send('/api/nextron/sysmon', 'POST'); },
      uploadSysmon() { return this._upload('sysmonZip', 'sysmon_zip', '/api/nextron/sysmon'); },
      uploadConfig() { return this._upload('sysmonConfig', 'config', '/api/nextron/sysmon/config'); },
      resetConfig() { return this.send('/api/nextron/sysmon/config', 'DELETE'); },

      async run(action) {
        const systems = [...this.systems], ids = this.scope === 'machines' && this.picker ? this.picker.getSelected() : [];
        if (!systems.length) return this.say('Select an operating system.', false);
        if (this.scope === 'labels' && !this.labels.length) return this.say('Select a label.', false);
        if (this.scope === 'machines' && !ids.length) return this.say('Select a machine.', false);
        const os = systems.map(s => NAME[s]).join(' and ');
        const who = this.scope === 'machines' ? this.picker.describeSelected()
          : this.scope === 'labels' ? os + ' machines with the label ' + this.labels.join(' or ') : 'the entire fleet (' + os + ')';
        const text = action === 'enable'
          ? 'Install Sysmon on ' + who + '?\n\nIf a machine has Sysmon, Intact replaces its configuration.'
            + (systems.includes('windows') && !this.st.sysmon.ready ? '\n\nThe Sysmon file is not available. The installation will fail on machines without Sysmon in Windows, for example Windows 10 and Windows Server 2022.' : '')
          : 'Remove Sysmon from ' + who + '?\n\nIntact removes Sysmon also if a different team installed it. On Windows, Intact first saves the Sysmon event log in C:\\ProgramData.';
        if (!await uiAsk(text, { ok: action === 'enable' ? 'Install' : 'Remove', danger: action !== 'enable' })) return;
        this.busy = true; this.say('In progress.', true);
        try {
          const r = await api('/api/nextron/sysmon/deploy', 'POST',
            { action, os: systems, labels: this.scope === 'labels' ? [...this.labels] : [], client_ids: ids });
          this.say(r.d.message || (r.ok ? 'Started.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('The browser could not connect to Intact.', false); }
        this.busy = false;
        this.load(); this.loadDeploy();
      },

      // THOR Lite (paused 2026-12-15, see services/nextron.py):
      // setupThor() {
      //   const f = new FormData();
      //   const lic = this.$refs.lic && this.$refs.lic.files[0];
      //   if (lic) f.append('licence', lic);
      //   for (const p of ((this.$refs.thorPkg && this.$refs.thorPkg.files) || [])) f.append('package', p);
      //   if (!lic && !this.st.thor.licence) return this.say('Choose the THOR Lite licence file (.lic) first.', false);
      //   return this.send('/api/nextron/thor', 'POST', f);
      // },
      // removeThor() {
      //   if (!confirm('Remove the THOR Lite licence and package from this box?')) return;
      //   return this.send('/api/nextron/thor', 'DELETE');
      // },
    };
  };

  window.securityBanner = function () {
    return {
      count: 0, allowed: false,

      init() {
        const acc = window.IntactAccess;
        if (!acc) return;
        acc.ready.then(s => {
          this.allowed = isAdmin(s);
          if (!this.allowed) return;
          this.refresh();
          // Every 60 s, only while this browser tab is visible.
          setInterval(() => { if (!document.hidden) this.refresh(); }, 60000);
          document.addEventListener('visibilitychange', () => { if (!document.hidden) this.refresh(); });
          window.addEventListener('security-alerts-changed', () => this.refresh());
        });
      },

      async refresh() {
        try {
          const r = await api('/api/security/alerts/count');
          if (r.ok) this.count = r.d.unacknowledged || 0;
        } catch (e) { /* keep the last count */ }
      },

      text() { return this.count === 1 ? '1 security alert' : this.count + ' security alerts'; },

      open() {
        Alpine.store('app').switchTab('settings');
        // The Settings tab bar listens for this and opens its Security tab.
        setTimeout(() => window.dispatchEvent(new CustomEvent('show-security')), 0);
      },
    };
  };

  // Settings -> Security -> Audit log: who did what, to what or whom, when, from
  // where and how it went (GET /api/security/audit, services/audit_trail.py).
  window.auditLog = function () {
    const PERIODS = { '24h': 1, '7d': 7, '30d': 30, '90d': 90, '365d': 365 };
    return {
      rows: [], more: false, offset: 0, limit: 25, oldest: null, chainOk: null,
      categories: [], period: '7d', from: '', to: '', user: '', category: '', result: '', q: '',
      open: {}, busy: false, err: '',

      init() {
        const acc = window.IntactAccess;
        if (!acc) return this.load(true);
        acc.ready.then(s => { if (isAdmin(s)) this.load(true); });
      },

      query(extra) {
        const p = new URLSearchParams();
        if (this.period === 'custom') {
          if (this.from) p.set('since', new Date(this.from).toISOString());
          if (this.to) p.set('until', new Date(this.to).toISOString());
        } else if (PERIODS[this.period]) {
          p.set('since', new Date(Date.now() - PERIODS[this.period] * 86400000).toISOString());  // local-clock-ok: a days-wide filter window, not a duration shown as running time
        }
        for (const k of ['user', 'category', 'result', 'q']) if (this[k]) p.set(k, this[k].trim());
        for (const [k, v] of Object.entries(extra || {})) p.set(k, v);
        return p.toString();
      },

      async load(first) {
        if (first) this.offset = 0;
        this.busy = true; this.err = '';
        try {
          const r = await api('/api/security/audit?' + this.query({ limit: this.limit, offset: this.offset,
                                                                      verify: first ? '1' : '0' }));
          if (r.ok) {
            this.rows = r.d.rows || []; this.more = !!r.d.more; this.oldest = r.d.oldest || null;
            if (r.d.categories) this.categories = r.d.categories;
            if (first && typeof r.d.chain_ok === 'boolean') this.chainOk = r.d.chain_ok;
            this.open = {};
          } else this.err = r.d.message || ('Error ' + r.status);
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
        this.busy = false;
      },

      page(dir) { this.offset = Math.max(0, this.offset + dir * this.limit); this.load(false); },
      exportCsv() { window.location.href = '/api/security/audit/export?' + this.query(); },
      when(ts) { return when(ts); },
      resultClass(r) {
        return { done: 'text-green-400', refused: 'text-yellow-300', rejected: 'text-yellow-300',
                 failed: 'text-red-400' }[r.result] || 'text-gray-300';
      },
      changes(r) { return (r.details && r.details.changes) || []; },
      detailText(r) {
        const d = Object.assign({}, r.details || {});
        delete d.changes;
        return Object.entries(d).filter(([, v]) => v !== null && v !== '' && v !== undefined)
          .map(([k, v]) => k + ': ' + (typeof v === 'object' ? JSON.stringify(v) : v)).join('\n');
      },
    };
  };
})();
