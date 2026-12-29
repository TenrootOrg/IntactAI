/**
 * Settings -> Users (partials/settings.html, x-data="usersCard()").
 *
 * Mirrors the rank rule only to avoid dead buttons: a row gets actions when its
 * role is one the signed-in user may grant (strictly below their own), never
 * on their own row and never on the Super-admin's. routes/user_routes.py checks
 * every rule again. A change that needs the password re-typed (403
 * reauth_required) is prompted for and retried by the fetch hook
 * (js/active-case.js + js/access.js); a 403 forbidden toasts there too.
 */
window.usersCard = function () {
  return {
    users: [], roles: [], me: '', myRole: '',
    loading: false, busy: false, err: '',
    addName: '', addRole: '',
    addRequireMfa: true,        // Add user > "Require two-step sign-in": on by default
    otp: null, copied: false,
    transferTo: '', transferPw: '',
    // Tool accounts per user (GET /api/users/tool-accounts, decision 11): a new
    // user's are made in the background, so say "preparing" until they work.
    tools: {}, toolTries: 0, _toolTimer: null,
    // Sign-in locks (GET /api/users/sign-in-locks): Admins see and lift them.
    locks: [],

    init() {
      const acc = window.IntactAccess;
      if (!acc) return;
      acc.ready.then(s => {
        this.myRole = (s && s.role) || '';
        if (s && s.can && s.can.users) this.load();
      });
    },

    async load() {
      this.loading = true;
      try {
        const r = await fetch('/api/users', { credentials: 'same-origin' });
        const d = await r.json().catch(() => ({}));
        if (!r.ok) { this.err = d.message || 'Intact could not load the users.'; return; }
        this.users = d.users || [];
        this.roles = d.roles || [];
        this.me = d.me || '';
        this.toolTries = 0;
        // this.loadTools();   // off 2026-12-06: no per-user tool accounts (Tool accounts column)
        this.loadLocks();
        if (!this.grantable().some(x => x.role === this.addRole)) {
          const g = this.grantable();
          this.addRole = g.length ? g[g.length - 1].role : '';   // the highest role you may give
        }
      } catch (e) {
        this.err = 'The browser could not connect to Intact.';
      } finally {
        this.loading = false;
      }
    },

    async loadTools() {
      clearTimeout(this._toolTimer);
      try {
        const r = await fetch('/api/users/tool-accounts', { credentials: 'same-origin' });
        if (!r.ok) return;                       // an older backend: no column content
        this.tools = (await r.json()).accounts || {};
      } catch (e) { return; }
      // While one is being made, look again (bounded: ~5 minutes).
      const busy = Object.values(this.tools).some(t => Object.values(t).some(x => x.state === 'preparing'));
      if (busy && this.toolTries++ < 60) this._toolTimer = setTimeout(() => this.loadTools(), 5000);
    },
    async loadLocks() {
      try {
        const r = await fetch('/api/users/sign-in-locks', { credentials: 'same-origin' });
        if (r.ok) this.locks = (await r.json()).locks || [];
      } catch (e) { /* the card works without it */ }
    },
    lockWhat(l) {
      if (l.kind === 'account') return (l.user || '?') + ' (from any address)';
      if (l.kind === 'address') return 'Address ' + l.address + ' (every name)';
      return (l.user || '(setup page)') + ' from ' + l.address;
    },
    lockState(l) {
      if (l.locked_seconds) return 'Locked, ' + Math.max(1, Math.round(l.locked_seconds / 60)) + ' min left';
      if (l.slowed) return 'One try each 30 s';
      return 'Not locked';
    },
    async unlock(l) {
      this.busy = true;
      try {
        const r = await fetch('/api/users/sign-in-locks/clear', {
          method: 'POST', credentials: 'same-origin', headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ kind: l.kind, address: l.address, user: l.user }) });
        if (!r.ok) { const d = await r.json().catch(() => ({})); this.err = d.message || d.error || 'Intact could not remove this lock.'; }
      } finally {
        this.busy = false;
        this.loadLocks();
      }
    },
    TOOL_LABELS: { velociraptor: 'Velociraptor', timesketch: 'Timesketch', kibana: 'Kibana', volweb: 'VolWeb' },
    // Installed tools only: a tool that is not on this box would only ever say "error".
    toolsOf(u) {
      const has = t => !window.Alpine || !Alpine.store('services') || Alpine.store('services').has(t);
      return Object.entries(this.tools[u.username] || {}).filter(([t]) => has(t))
        .map(([t, x]) => ({ tool: t, label: this.TOOL_LABELS[t] || t, state: x.state, error: x.error }));
    },
    toolText(x) {
      return { ready: 'ready', preparing: 'preparing…', error: 'error', disabled: 'disabled', none: 'no access' }[x.state] || x.state;
    },
    toolClass(x) {
      return { ready: 'text-green-400', preparing: 'text-yellow-300', error: 'text-red-400' }[x.state] || 'text-gray-400';
    },
    toolTitle(x) {
      if (x.state === 'preparing') return x.label + ': the account is being made. Opening ' + x.label + ' signs them in once it is ready.';
      if (x.state === 'error') return x.label + ': ' + (x.error || 'the last try failed') + ' (tried again automatically)';
      if (x.state === 'none') return 'This role does not open ' + x.label + '.';
      return x.label + ': ' + this.toolText(x);
    },

    grantable() { return this.roles.filter(r => r.grantable); },
    label(role) { return (this.roles.find(r => r.role === role) || {}).label || role; },
    canManage(u) {
      return u.username !== this.me && u.role !== 'superadmin' && this.grantable().some(r => r.role === u.role);
    },
    // Mirrors the backend's rule (admin and up must use two-step sign-in) for the hint only.
    // The backend says (users.MFA_REQUIRED_ROLES); the role list is the fallback for an older one.
    roleNeedsMfa(role) { return role === 'admin' || role === 'superadmin'; },
    mfaRequired(u) { return 'mfa_required' in u ? !!u.mfa_required : (u.role === 'admin' || u.role === 'superadmin'); },
    // The Super-admin stays local (break-glass), so no directory user is offered.
    admins() { return this.users.filter(u => u.role === 'admin' && u.enabled && u.username !== this.me && u.source !== 'directory'); },
    when(ts) { return ts ? new Date(ts * 1000).toLocaleString() : 'Never'; },

    // One request; the message to show on failure, or the JSON body.
    async send(url, method, body) {
      this.busy = true; this.err = '';
      try {
        const r = await fetch(url, {
          method, credentials: 'same-origin',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify(body || {}),
        });
        const d = await r.json().catch(() => ({}));
        if (r.ok) return d;
        // A 403 forbidden is already a toast; anything else is said here.
        if (!(r.status === 403 && d.error === 'forbidden')) this.err = d.message || ('Error ' + r.status);
        return null;
      } catch (e) {
        this.err = 'The browser could not connect to Intact.';
        return null;
      } finally {
        this.busy = false;
      }
    },

    showOtp(d) {
      this.copied = false;
      this.otp = { name: d.username, password: d.temporary_password, hours: d.expires_hours || 24 };
    },

    async add() {
      const name = this.addName.trim().toLowerCase();
      if (!name || !this.addRole) return;
      const d = await this.send('/api/users', 'POST', { username: name, role: this.addRole,
                                                          require_mfa: this.addRequireMfa || this.roleNeedsMfa(this.addRole) });
      if (!d) return;
      this.addName = '';
      this.addRequireMfa = true;
      this.showOtp(d);
      this.load();
    },

    async setRole(u, role) {
      if (role === u.role) return;
      const d = await this.send('/api/users/' + encodeURIComponent(u.username), 'PATCH', { role });
      this.load();   // on refusal too: puts the select back
      return d;
    },

    async setEnabled(u, enabled) {
      if (!enabled && !await uiAsk('Disable ' + u.username + '?\n\nIntact signs them out immediately. They cannot sign in until an Admin enables them again.', { ok: 'Disable', danger: true })) return;
      await this.send('/api/users/' + encodeURIComponent(u.username), 'PATCH', { enabled });
      this.load();
    },

    async reset(u) {
      if (!await uiAsk('Reset the password of ' + u.username + '?\n\nTheir current password will not work. You get a one-time password to give them.', { ok: 'Reset password', danger: true })) return;
      const d = await this.send('/api/users/' + encodeURIComponent(u.username) + '/reset-password', 'POST', {});
      if (!d) return;
      this.showOtp(d);
      this.load();
    },

    async resetMfa(u) {
      if (!await uiAsk('Reset two-step sign-in for ' + u.username + '?\n\nTheir authenticator app and recovery codes will not work here. If two-step sign-in is necessary for their role, they set it up again at their next sign-in.', { ok: 'Reset', danger: true })) return;
      await this.send('/api/users/' + encodeURIComponent(u.username) + '/reset-mfa', 'POST', {});
      this.load();
    },

    async transfer() {
      const to = this.transferTo;
      if (!to || !this.transferPw) return;
      if (!await uiAsk('Make ' + to + ' the Super-admin?\n\nYou become an Admin. Then you cannot do upgrades, restores or data moves, or use Portainer. Only ' + to + ' can give the role back.', { ok: 'Transfer', danger: true })) return;
      const d = await this.send('/api/users/transfer-superadmin', 'POST', { to, current_password: this.transferPw });
      this.transferPw = '';
      if (d) location.reload();   // the role changed: every page must redraw for it
    },

    async copy() {
      const text = (this.otp && this.otp.password) || '';
      try {
        await navigator.clipboard.writeText(text);
      } catch (e) {
        // Plain http or an old browser: select it, so Ctrl+C works.
        const el = document.getElementById('otp-value');
        if (el && window.getSelection) {
          const range = document.createRange();
          range.selectNodeContents(el);
          window.getSelection().removeAllRanges();
          window.getSelection().addRange(range);
          try { document.execCommand('copy'); } catch (_) { /* nothing more to try */ }
        }
      }
      this.copied = true;
    },
  };
};
