/**
 * Settings -> Velociraptor -> Third-party tools (partials/settings.html,
 * x-data="veloToolsCard()"): whether this box has the default tools and the additional
 * ones. Default tools come with every install; the additional ones only with
 * options.download_tools, off by default. So the second button downloads them while
 * any is missing, and updates everything once they are here.
 * Server side: routes/maintenance_routes.py download-tools.
 */
(function () {
  window.veloToolsCard = function () {
    return {
      tools: null, running: false, airgapped: false, busy: false, err: '',

      async load() {
        try {
          const r = await fetch('/api/maintenance/tools-config', { credentials: 'same-origin' });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) { this.err = d.error || d.message || ('Error ' + r.status); return; }
          this.tools = d.tools || {}; this.running = !!d.running; this.airgapped = !!d.airgapped;
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
      },

      async start(mode) {
        this.busy = true; this.err = '';
        try {
          const r = await fetch('/api/maintenance/download-tools', {
            method: 'POST', credentials: 'same-origin',
            headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ mode })
          });
          const d = await r.json().catch(() => ({}));
          if (!r.ok) this.err = d.error || d.message || ('Error ' + r.status);
          else { this.running = true; Alpine.store('workflows').viewLogs(d.run_id, { follow: true }); }
        } catch (e) { this.err = 'The browser could not connect to Intact.'; }
        this.busy = false;
      },

      complete(kind) { const g = (this.tools || {})[kind]; return !!g && g.here > 0 && g.here === g.total; },
      status(kind) {
        const g = (this.tools || {})[kind];
        if (!g) return this.tools ? 'Unknown: Velociraptor did not answer' : '';
        if (!g.here) return 'Not downloaded';
        return (this.complete(kind) ? 'On the Intact server' : g.here + ' of ' + g.total + ' on the Intact server')
          + ' \u00b7 updated ' + new Date(g.updated_at * 1000).toLocaleDateString();
      }
    };
  };
})();
