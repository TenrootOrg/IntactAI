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
      st: null, alerts: [], unackedOnly: false,
      busy: false, err: '', msg: '', msgOk: true,

      init() {
        const acc = window.IntactAccess;
        if (!acc) return this.load();
        acc.ready.then(s => { if (isAdmin(s)) this.load(); });
      },

      async load() {
        this.err = '';
        try {
          const [f, a] = await Promise.all([
            api('/api/security/audit-forward'),
            api('/api/security/alerts' + (this.unackedOnly ? '?unacked=1' : '')),
          ]);
          if (f.ok) { this.cfg = Object.assign(this.cfg, f.d.config || {}); this.st = f.d.status || null; }
          if (a.ok) this.alerts = a.d.alerts || [];
          if (!f.ok || !a.ok) this.err = (f.d.message || a.d.message || 'Could not load the security settings.');
        } catch (e) {
          this.err = 'Could not reach the backend.';
        }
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
          if (r.ok) { this.cfg = Object.assign(this.cfg, r.d.config); this.st = r.d.status; this.say('Saved.', true); }
          else if (!(r.status === 403 && r.d.error === 'forbidden')) this.say(r.d.message || ('Error ' + r.status), false);
        } catch (e) { this.say('Could not reach the backend.', false); }
        this.busy = false;
      },

      async test() {
        this.busy = true; this.say('Sending a test message…', true);
        try {
          const r = await api('/api/security/audit-forward/test', 'POST', this.form());
          this.say(r.d.message || (r.ok ? 'Sent.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('Could not reach the backend.', false); }
        this.busy = false;
      },

      statusLine() {
        const s = this.st;
        if (!this.cfg.enabled) return 'Forwarding is off. The audit log stays on this box only.';
        if (!s) return '';
        const tail = ' ' + s.queued + ' waiting, ' + s.dropped + ' dropped since the backend started.';
        // ISO times in UTC compare as strings.
        if (s.last_error && (!s.last_success || s.last_error_at > s.last_success))
          return 'Not reaching the server: ' + s.last_error + ' (' + when(s.last_error_at) + ').' + tail;
        if (s.last_success) return 'Working. Last sent ' + when(s.last_success) + '.' + tail;
        return 'Nothing sent yet.' + tail;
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
        } catch (e) { this.err = 'Could not reach the backend.'; }
        this.busy = false;
        window.dispatchEvent(new CustomEvent('security-alerts-changed'));
        this.load();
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
          if (!r.ok) return this.say(r.d.message || 'Could not load the directory settings.', false);
          this.cfg = Object.assign(this.cfg, r.d.config || {});
          this.serversText = (this.cfg.servers || []).join('\n');
          this.mappable = r.d.mappable || [];
          this.available = r.d.available !== false;
        } catch (e) { this.say('Could not reach the backend.', false); }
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
        } catch (e) { this.say('Could not reach the backend.', false); }
        this.busy = false;
      },

      async test() {
        this.busy = true; this.say('Testing…', true);
        try {
          const body = Object.assign(this.form(), { username: this.testUser.trim(), password: this.testPw });
          const r = await api('/api/directory-login/test', 'POST', body);
          this.say(r.d.message || (r.ok ? 'OK.' : 'Error ' + r.status), r.ok);
        } catch (e) { this.say('Could not reach the backend.', false); }
        this.testPw = '';
        this.busy = false;
      },
    };
  };

  // Settings -> Velociraptor -> Nextron (routes/nextron_routes.py). Builds run on
  // the server in the background; while one is running the card polls status.
  window.nextronCard = function () {
    return {
      st: null, busy: false, msg: '', msgOk: true, timer: null, watching: false,

      init() {
        const acc = window.IntactAccess;
        if (!acc) return this.load();
        acc.ready.then(s => { if (isAdmin(s)) this.load(); });
      },

      async load() {
        try {
          const r = await api('/api/nextron/status');
          if (!r.ok) return this.say(r.d.message || ('Could not load the Nextron status (error ' + r.status + ').'), false);
          this.st = r.d;
          const building = [r.d.thor, r.d.sysmon].some(p => p && p.state === 'building');
          clearTimeout(this.timer);
          if (building) this.timer = setTimeout(() => this.load(), 3000);
          // The "Building…" note is stale once the build ends; its result shows in the box.
          else if (this.watching) { this.watching = false; this.say('', true); }
        } catch (e) { this.say('Could not reach the backend.', false); }
      },

      stateText(p) {
        if (!p || !p.state) return 'Not set up';
        if (p.state === 'building') return 'Preparing…';
        if (p.state === 'error') return 'Failed';
        return 'Ready' + (p.version ? ' · v' + p.version : '');
      },
      stateClass(p) {
        const s = p && p.state;
        return s === 'ready' ? 'text-green-400' : s === 'error' ? 'text-red-400' : s === 'building' ? 'text-yellow-400' : 'text-gray-400';
      },
      say(text, ok) { this.msg = text; this.msgOk = ok; },

      async send(url, method, form) {
        this.busy = true; this.say('', true);
        try {
          const r = await fetch(url, { method, credentials: 'same-origin', body: form });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) this.say(d.message || ('Error ' + r.status), false);
          else { if (d.message) this.say(d.message, true); this.watching = r.status === 202; }
        } catch (e) { this.say('Could not reach the backend.', false); }
        for (const ref of ['lic', 'thorPkg', 'sysmonZip']) if (this.$refs[ref]) this.$refs[ref].value = '';
        this.busy = false;
        this.load();
      },

      setupThor() {
        const f = new FormData();
        const lic = this.$refs.lic && this.$refs.lic.files[0];
        if (lic) f.append('licence', lic);
        for (const p of ((this.$refs.thorPkg && this.$refs.thorPkg.files) || [])) f.append('package', p);
        if (!lic && !this.st.thor.licence) return this.say('Choose the THOR Lite licence file (.lic) first.', false);
        return this.send('/api/nextron/thor', 'POST', f);
      },
      removeThor() {
        if (!confirm('Remove the THOR Lite licence and package from this box?')) return;
        return this.send('/api/nextron/thor', 'DELETE');
      },
      enableSysmon() {
        const f = new FormData();
        const z = this.$refs.sysmonZip && this.$refs.sysmonZip.files[0];
        if (z) f.append('sysmon_zip', z);
        return this.send('/api/nextron/sysmon', 'POST', f);
      },
      disableSysmon() { return this.send('/api/nextron/sysmon', 'DELETE'); },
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
      rows: [], more: false, offset: 0, limit: 100, oldest: null, chainOk: null,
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
        } catch (e) { this.err = 'Could not reach the backend.'; }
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
