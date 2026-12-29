/**
 * Locks the dashboard while an upgrade is being applied: only its log can be opened.
 *
 * The backend restarts early in an upgrade, so the operator is signed out, signs in
 * again and used to get a working dashboard over modules still being replaced (QA
 * 2026-12-22). Asked of the server on every page load and every few seconds after, so
 * it also covers people who did not start the upgrade. The server refuses the changes
 * itself (services/upgrade_lock.py); this is what the person sees.
 */
document.addEventListener('alpine:init', () => {
    Alpine.store('upgradeLock', {
        state: '',          // '' | 'locked' | 'ended'
        runId: '', name: '', progress: 0,

        init() {
            this.check();
            setInterval(() => this.check(), 4000);
        },

        async check() {
            if (this.state === 'ended' || document.hidden) return;
            let d;
            try {
                const r = await fetch('/api/system/upgrade-lock');
                if (!r.ok) return;
                d = await r.json();
            } catch (e) { return; }     // the backend is restarting: stay as we are
            if (!d.locked) {
                // Reload on Continue: this page's own files may be the old release's.
                if (this.state === 'locked') this.state = 'ended';
                return;
            }
            const first = this.state !== 'locked';
            Object.assign(this, { state: 'locked', name: d.name || this.name, progress: d.progress,
                                  runId: d.run_id || this.runId });
            if (!first) return;
            // Nothing behind the lock can be reached with the keyboard either.
            const log = document.getElementById('workflow-logs-container');
            for (const el of document.body.children) {
                if (!['upgrade-lock', 'ui-notices'].includes(el.id) && !el.contains(log)) el.inert = true;
            }
            const w = Alpine.store('workflows');
            if (this.runId && !(w.modalOpen && w.currentRunId === this.runId)) w.viewLogs(this.runId);
        },
    });
});
