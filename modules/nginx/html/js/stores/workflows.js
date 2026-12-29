// Workflows store — registered on Alpine init.
document.addEventListener('alpine:init', () => {
    // Workflows store
    Alpine.store('workflows', {
        runs: [],
        typeFilter: '',
        loading: true,
        selectedRun: null,
        modalOpen: false,
        initialLoad: true,
        autoScroll: true,
        refreshInterval: null,
        currentRunId: null,
        rerunning: null,        // run_id currently being relaunched

        // One name for each workflow type: the filter, the Type column and the log window.
        // The first group is what the filter offers: every type that a case's list holds
        // (B-033). The rest are system workflows, and old names that the server no longer writes.
        FILTER_TYPES: {
            velociraptor_collection: 'Velociraptor Collection',
            velociraptor_hunt: 'Velociraptor Hunt',
            velociraptor_upload: 'Velociraptor Upload',
            velociraptor_offline_collector: 'Offline Collector',
            velociraptor_offline_import: 'Offline Import',
            velociraptor_adopt: 'Adopted Collection',
            memory: 'Volatile Memory',
            memory_batch: 'Volatile Memory (batch)',
            timesketch: 'Timesketch',
            timesketch_upload: 'Timesketch Upload',
            aws_scan: 'AWS Scan',
            azure_scan: 'Microsoft 365 Scan',
            external_log: 'External Log',
            case_export: 'Case Export',
            case_import: 'Case Import',
        },
        OTHER_TYPES: {
            agentic: 'Velociraptor Collection',
            hunt: 'Velociraptor Hunt',
            offline_collector: 'Offline Collector',
            offline_import: 'Offline Import',
            prepare_package: 'Upgrade package',
            decision_relevance: 'Decision model',
            jev_relevance: 'Decision model',
            memory_symbols_upload: 'Symbol table upload',
        },
        typeName(type) {
            const t = type || 'system';
            return this.FILTER_TYPES[t] || this.OTHER_TYPES[t]
                || (t.charAt(0).toUpperCase() + t.slice(1)).replace(/_/g, ' ');
        },

        statusName(status) {
            const names = { completed: 'Completed', failed: 'Failed', cancelled: 'Stopped', running: 'Running', pending: 'Pending' };
            return names[status] || status || 'Unknown';
        },
        // A color only for a status that needs a look.
        statusText(status) {
            const colors = { failed: 'text-red-400 font-semibold', cancelled: 'text-orange-400 font-semibold', running: 'text-blue-400 font-semibold' };
            return colors[status] || 'text-gray-300';
        },
        // "Running, 40%" in the log window. A stopped or failed workflow has no percent:
        // the number is only how far it got.
        runState(run) {
            if (!run || !run.status) return '';
            const s = this.statusName(run.status);
            if (run.is_system_log) return `${s}, last ${(run.logs || []).length} lines`;
            return ['running', 'pending'].includes(run.status) ? `${s}, ${run.progress || 0}%` : s;
        },

        // A click on the row opens the log, but not a click on a button or a text selection.
        rowClick(run, ev) {
            if (ev.target.closest('a, button, .row-menu') || String(window.getSelection())) return;
            this.viewLogs(run.id);
        },
        // The "..." menu is a popover: in the top layer, so the table cannot cut it.
        placeMenu(ev) {
            if (ev.newState !== 'open') return;
            const menu = ev.target, r = menu.previousElementSibling.getBoundingClientRect(), low = r.bottom > window.innerHeight - 160;
            Object.assign(menu.style, { inset: 'auto', right: (document.documentElement.clientWidth - r.right) + 'px',
                [low ? 'bottom' : 'top']: (low ? window.innerHeight - r.top : r.bottom) + 4 + 'px' });
            window.addEventListener('scroll', () => menu.hidePopover(), { once: true, capture: true });
        },
        async copyId(ev) {
            const btn = ev.currentTarget, id = this.selectedRun?.id || '';
            // Plain http has no clipboard API: select the ID, so Ctrl+C works.
            try { await navigator.clipboard.writeText(id); btn.textContent = 'Copied'; }
            catch (e) { window.getSelection().selectAllChildren(btn.previousElementSibling); return; }
            setTimeout(() => { btn.textContent = 'Copy'; }, 2000);
        },

        // The filter in the address: #workflows/memory, or #workflows/all/text for a search.
        enter() {
            const app = Alpine.store('app'), sub = app.sub('workflows'), cut = sub.indexOf('/');
            const type = cut < 0 ? sub : sub.slice(0, cut);
            if (type === 'all' || Object.hasOwn(this.FILTER_TYPES, type)) {
                const text = cut < 0 ? '' : sub.slice(cut + 1), filter = type === 'all' ? '' : type;
                if (filter !== this.typeFilter || text !== this.searchText) {
                    this.typeFilter = filter;
                    this.searchText = text;
                    this.limit = this.PAGE_SIZE;
                }
            } else this._writeFilter();
            return this.load();
        },
        _writeFilter() {
            const q = this.searchText.trim();
            Alpine.store('app').setSub('workflows', q ? (this.typeFilter || 'all') + '/' + q : this.typeFilter);
        },

        // An upgrade signs the operator out halfway through: the backend
        // restarts to load the new code, every session dies with it, and on a
        // pre-auth box the auth migration lands them on the SETUP page as well.
        // The run id lived only in this store, so the page that came back after
        // signing in had nothing to poll and just sat there. Operators read that
        // as "the upgrade is stuck at some point" -- on runs that were finishing
        // normally. Ask the SERVER what is in flight instead of trying to
        // remember across a page we know is about to be destroyed.
        async reattachToActiveRun() {
            if (this.modalOpen) return false;
            try {
                const r = await fetch('/api/upgrade/active');
                if (!r.ok) return false;
                const data = await r.json();
                const active = data && data.active;
                if (!active || !active.run_id) return false;
                await this.viewLogs(active.run_id);
                return true;
            } catch (e) {
                return false;   // never let this break the page it runs on
            }
        },

        // The list is one server-side page: summary rows only (no logs), filtered
        // by workspace and type in SQL. It used to be every run of every case
        // with every log line, once a second, JSON.stringify-compared here --
        // megabytes per poll at fleet scale, and the tab froze.
        PAGE_SIZE: 200,
        limit: 200,
        total: 0,
        _sig: '',
        loadError: false,        // the last request failed: say so, an empty list looks like lost data

        async load() {
            // Only show loading spinner on initial load
            if (this.initialLoad && !this.loadError) this.loading = true;

            const query = this._query();
            try {
                const response = await fetch('/api/dashboard/automations?' + query);
                if (!response.ok) throw new Error('HTTP ' + response.status);
                const data = await response.json();
                // The filter or page size changed while this was in flight: a
                // newer load() owns the list.
                if (this._query() !== query) return;
                this.loadError = false;
                const newRuns = data.runs || [];
                this.total = data.total || newRuns.length;

                // Only reassign when something the table shows changed (avoids
                // flicker). A short per-row signature, not a stringify of it all.
                const sig = newRuns.map(r =>
                    `${r.id}|${r.status}|${r.progress}|${r.updated_at}|${r.error_count}`).join(',');
                if (this.initialLoad || sig !== this._sig || this.runs.length !== newRuns.length) {
                    this.runs = newRuns;
                    this._sig = sig;
                }
                const wasFirst = this.initialLoad;
                this.initialLoad = false;
                // First listing after a (re)load — including the one that
                // follows the mid-upgrade sign-out. If a run is still in
                // flight, reopen it instead of leaving a frozen page.
                if (wasFirst) this.reattachToActiveRun();
            } catch (e) {
                console.error('Failed to load workflows:', e);
                this.loadError = true;
                // Only blank the list on the very first load. On a transient poll
                // error keep the last-known-good list rather than flashing empty.
                if (this.initialLoad) { this.runs = []; this._sig = ''; }
            }
            this.loading = false;
        },

        _query() {
            const q = this.searchText.trim();
            return `limit=${this.limit}` +
                (this.typeFilter ? `&type=${encodeURIComponent(this.typeFilter)}` : '') +
                (q ? `&q=${encodeURIComponent(q)}` : '');
        },

        // Name / run id / blueprint search, in SQL like the type filter (B-034):
        // the list is paged, so filtering the rows already here would miss runs.
        // Debounced so typing a run id is one request, not one per key.
        searchText: '',
        _searchTimer: null,
        onSearchInput() {
            clearTimeout(this._searchTimer);
            this._searchTimer = setTimeout(() => this.applyFilter(), 300);
        },

        // The type filter is applied server-side now; start again from page one.
        applyFilter() {
            this.limit = this.PAGE_SIZE;
            this._writeFilter();
            this.load();
        },

        showMore() {
            this.limit += this.PAGE_SIZE;
            this.load();
        },

        recollecting: null,

        // Relaunch a finished run with its ORIGINAL configuration.
        //
        // Two steps on purpose. The server returns a SPEC (endpoint + payload)
        // rebuilt from what the run persisted, and the browser POSTs it — so the
        // rerun goes through the exact same route the launch page uses, with the
        // same validation and the same active-workspace header. Re-dispatching
        // server-side would mean a second copy of the launch logic that drifts
        // the first time a route gains a parameter.
        //
        // A run that never recorded its configuration (died early, or was made
        // by an older release that stored less) reports supported:false with a
        // reason, rather than quietly relaunching with defaults — which would be
        // a different job wearing the same name.
        async rerun(runId) {
            if (this.rerunning) return;              // one at a time
            this.rerunning = runId;
            try {
                const specRes = await fetch(`/api/dashboard/automation/${runId}/rerun-spec`);
                const spec = await specRes.json();
                if (!spec || !spec.supported) {
                    uiNotice(spec?.reason || spec?.error || 'Intact cannot run this workflow again.', 'error');
                    return;
                }
                const what = (spec.payload || {}).dump_path ? 'Intact analyzes the same memory image again.'
                                                             : 'Intact starts the same work on the same machines.';
                if (!await uiAsk(`Run the workflow "${this._nameOf(runId)}" again?\n\n` + what, { ok: 'Run again' })) return;
                if (spec.endpoint === '/api/memory/run' && !await confirmOtherModule('memory')) return;
                const res = await fetch(spec.endpoint, {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(spec.payload),
                });
                const d = await res.json();
                if (!res.ok || d.error) {
                    uiNotice('Intact could not run the workflow again: ' + (d.error || res.status), 'error');
                    return;
                }
                await this.load();
            } catch (e) {
                uiNotice('Intact could not run the workflow again: ' + e.message, 'error');
            } finally {
                this.rerunning = null;
            }
        },

        // Fetch results Velociraptor ALREADY HAS. Not a rerun.
        //
        // Deliberately a separate action with a separate word, because the two
        // differ enormously in cost and the difference is invisible from the
        // button: Rerun launches a fresh collection on the customer's endpoint;
        // this asks the Velociraptor server for rows it is already holding and
        // touches no endpoint at all.
        //
        // It exists because three ordinary things leave data behind: a
        // collection whose budget expired while the flow kept running
        // server-side, a hunt whose clients report over the following hours, and
        // runs collected before errored flows stopped being abandoned.
        async recollect(runId) {
            if (this.recollecting) return;
            this.recollecting = runId;
            try {
                const res = await fetch(`/api/dashboard/automation/${runId}/recollect`,
                                        { method: 'POST' });
                const d = await res.json();
                if (!res.ok || d.error) {
                    uiNotice(d.error || `Intact could not fetch the results (${res.status}).`, 'error');
                    return;
                }
                // The fetch runs in the background and logs into this same run,
                // so send them where they can watch it rather than leaving a
                // button that looks like it did nothing.
                this.viewLogs(runId, { follow: true });
            } catch (e) {
                uiNotice('Intact could not fetch the results: ' + e.message, 'error');
            } finally {
                this.recollecting = null;
            }
        },

        // A run's log window. Same cursor pattern as viewSystemLog() below: the
        // first read is the last RUN_LOG_KEEP lines, every poll after asks only
        // for lines past the cursor and appends them, keeping the last
        // RUN_LOG_KEEP. It used to refetch the WHOLE run every second, compare
        // the arrays by JSON.stringify and re-render every line -- a fleet run's
        // 3k-10k lines froze the tab. "Download Log" still gets the whole log.
        RUN_LOG_KEEP: 5000,
        // Every open of the window takes a new generation; a poll whose
        // generation is stale writes nothing. Two opens of one run at once (a
        // double-click, or two reattachToActiveRun() after the mid-upgrade
        // sign-out) each started a poller, both passed the run-id check, and
        // every new line showed twice -- forever, since the extra interval was
        // never cleared.
        _logGen: 0,
        TERMINAL_QUIET_POLLS: 5,
        // `follow`: keep polling after the run is over. Re-collect logs into a
        // run that is already completed, so its window must not stop on status.
        async viewLogs(runId, { follow = false } = {}) {
            this.stopAutoRefresh();
            const gen = ++this._logGen;
            const url = `/api/dashboard/automation/${encodeURIComponent(runId)}/logs`;
            this.selectedRun = { id: runId, name: 'Workflow log', logs: [] };
            this.modalOpen = true;
            this.currentRunId = runId;
            // Tolerate TRANSIENT failures. An offline upgrade RECREATES the
            // backend container mid-run, so these polls will briefly 502/timeout
            // for tens of seconds. Killing polling on the first failed fetch froze
            // the log view on "Upload complete / Package path" until the operator
            // refreshed. Instead: keep polling, show a reconnecting note, and only
            // give up after a SUSTAINED outage (well past a normal backend swap).
            const MAX_CONSECUTIVE_FAILURES = 120;   // ~120s of continuous failure
            let cursor = null, busy = false, failures = 0, idle = 0;
            const fail = (msg) => {
                // A failed FIRST read (404, bad id) is an answer, not a blip: say
                // so instead of the window's default "No log lines yet.".
                if (cursor === null || ++failures >= MAX_CONSECUTIVE_FAILURES) {
                    this.selectedRun = { ...this.selectedRun, reconnecting: false, fetchError: msg };
                    this.stopAutoRefresh();
                } else this.selectedRun = { ...this.selectedRun, reconnecting: true };
            };
            const poll = async () => {
                if (busy || document.hidden || !this.modalOpen || this._logGen !== gen) return;
                busy = true;
                try {
                    const r = await fetch(url + (cursor === null ? `?limit=${this.RUN_LOG_KEEP}`
                                                                 : `?since=${cursor}&limit=${this.RUN_LOG_KEEP}`));
                    const d = await r.json().catch(() => ({}));
                    if (this._logGen !== gen) return;
                    if (!r.ok) return fail(d.error || `HTTP ${r.status}`);
                    failures = 0;
                    // No cursor = a backend from before log paging (the minute of an
                    // upgrade): it ignores `since` and sends the whole log every time,
                    // so replace, never append, or every line repeats each second.
                    const first = cursor === null || d.cursor === undefined,
                          fresh = d.logs || [], prev = this.selectedRun;
                    // Stop already answered 'cancelled' (the server sets it before
                    // replying); a poll sent before that lands with 'running' and
                    // flipped the header CANCELLED -> RUNNING -> CANCELLED.
                    const status = prev.status === 'cancelled' && ['running', 'pending'].includes(d.status)
                        ? 'cancelled' : d.status;
                    cursor = d.cursor ?? cursor ?? 0;
                    if (first || fresh.length || prev.reconnecting || prev.status !== status ||
                        prev.progress !== d.progress) {
                        const all = first ? fresh : prev.logs.concat(fresh);
                        this.selectedRun = {
                            ...prev, name: d.name || prev.name, type: d.type, status,
                            progress: d.progress, error: d.error, error_count: d.error_count,
                            reconnecting: false, fetchError: undefined,
                            truncated: (first ? d.truncated : prev.truncated) || all.length > this.RUN_LOG_KEEP,
                            logs: all.slice(-this.RUN_LOG_KEEP),
                        };
                        if (this.autoScroll) this.scrollToBottom();
                    }
                    // A finished run gets no more lines. Allow a few quiet polls for
                    // the stop/cleanup lines that land just after the status, then
                    // stop asking once a second for as long as the window is open.
                    if (!follow && ['completed', 'failed', 'cancelled'].includes(status)) {
                        if (fresh.length) idle = 0;
                        else if (++idle >= this.TERMINAL_QUIET_POLLS) this.stopAutoRefresh();
                    } else idle = 0;
                } catch (e) {
                    fail(e.message);
                } finally { busy = false; }
            };
            await poll();
            this.scrollToBottom();
            if (this.modalOpen && this._logGen === gen && !this.selectedRun.fetchError) {
                this.stopAutoRefresh();
                this.refreshInterval = setInterval(poll, 1000);
            }
        },

        // Settings → Logs: a container's log in this same viewer. The first read is
        // the last 1000 lines; every poll after asks only for lines past the cursor
        // and appends them. Polls only while the window is open and the browser tab
        // is visible -- closeModal() stops it like a run's.
        SYSTEM_LOG_KEEP: 5000,
        async viewSystemLog(name) {
            this.stopAutoRefresh();
            const gen = ++this._logGen;    // one poller per window, see viewLogs()
            const url = `/api/system/logs/${encodeURIComponent(name)}`;
            this.selectedRun = { id: name, name, type: 'container_log', is_system_log: true, logs: [] };
            this.modalOpen = true;
            this.currentRunId = name;
            let cursor = '', busy = false, failures = 0;
            const poll = async () => {
                if (busy || document.hidden || !this.modalOpen || this._logGen !== gen) return;
                busy = true;
                try {
                    const r = await fetch(url + (cursor ? `?since=${encodeURIComponent(cursor)}` : ''));
                    const d = await r.json().catch(() => ({}));
                    if (this._logGen !== gen) return;
                    if (!r.ok) {
                        if (++failures >= 120 || r.status === 404) {
                            this.selectedRun = { ...this.selectedRun, reconnecting: false, fetchError: d.error || `HTTP ${r.status}` };
                            this.stopAutoRefresh();
                        } else this.selectedRun = { ...this.selectedRun, reconnecting: true };
                        return;
                    }
                    failures = 0;
                    cursor = d.cursor || cursor;
                    const logs = (this.selectedRun.logs || []).concat(d.logs || []).slice(-this.SYSTEM_LOG_KEEP);
                    if ((d.logs || []).length || this.selectedRun.reconnecting || this.selectedRun.status !== d.status) {
                        this.selectedRun = { ...this.selectedRun, status: d.status, reconnecting: false, logs };
                        if (this.autoScroll) this.scrollToBottom();
                    }
                } catch (e) {
                    if (++failures >= 120) {
                        this.selectedRun = { ...this.selectedRun, reconnecting: false, fetchError: e.message };
                        this.stopAutoRefresh();
                    } else this.selectedRun = { ...this.selectedRun, reconnecting: true };
                } finally { busy = false; }
            };
            await poll();
            this.scrollToBottom();
            if (this.modalOpen && this._logGen === gen) {
                this.stopAutoRefresh();
                this.refreshInterval = setInterval(poll, 1000);
            }
        },

        stopAutoRefresh() {
            if (this.refreshInterval) {
                clearInterval(this.refreshInterval);
                this.refreshInterval = null;
            }
        },

        scrollToBottom() {
            setTimeout(() => {
                const logsContainer = document.getElementById('workflow-logs-container');
                if (logsContainer) {
                    logsContainer.scrollTop = logsContainer.scrollHeight;
                }
            }, 50);
        },

        toggleAutoScroll() {
            this.autoScroll = !this.autoScroll;
            if (this.autoScroll) {
                this.scrollToBottom();
            }
        },

        async downloadLogs() {
            const run = this.selectedRun;
            // A container log: the server's longer tail (what a bundle holds), not
            // just the lines on screen.
            if (run?.is_system_log) {
                window.location.href = `/api/system/logs/${encodeURIComponent(run.id)}/download`;
                return;
            }
            if (!run?.logs?.length) return;
            // The window keeps only the last RUN_LOG_KEEP lines; the file gets
            // the whole log.
            let logs = run.logs;
            if (run.truncated) {
                try {
                    const r = await fetch(`/api/dashboard/automation/${encodeURIComponent(run.id)}/logs`);
                    if (r.ok) logs = (await r.json()).logs || logs;
                } catch (e) { /* the lines on screen beat no file at all */ }
            }

            const header = `# ${run.name || run.id} — workflow log\n# All times are in UTC.\n\n`;
            const content = header + logs.map(log =>
                `[${this.utcIso(log.timestamp)}] [${log.level.toUpperCase()}] ${log.message}`
            ).join('\n');

            const blob = new Blob([content], { type: 'text/plain' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `${run.name || run.id}-logs.txt`;
            a.click();
            URL.revokeObjectURL(url);
        },

        closeModal() {
            this.stopAutoRefresh();
            this._logGen++;     // a poll still in flight must not write into a closed window
            this.modalOpen = false;
            this.selectedRun = null;
            this.currentRunId = null;
        },

        // Generated offline collectors only (C-038): the server removes the
        // ZIP and the run, and refuses one that is still being generated.
        async deleteCollector(runId) {
            if (!await uiAsk(`Delete the offline collector "${this._nameOf(runId)}"?\n\nIntact deletes its file and removes the workflow from this list. Downloaded copies continue to operate.`,
                             { ok: 'Delete', danger: true })) return;
            try {
                const response = await fetch(`/api/dashboard/automation/${runId}`, { method: 'DELETE' });
                if (!response.ok) {
                    const data = await response.json().catch(() => ({}));
                    uiNotice('Intact could not delete the collector: ' + (data.error || data.message || response.status), 'error');
                    return;
                }
                await this.load();
            } catch (e) {
                uiNotice('Intact could not delete the collector: ' + e.message, 'error');
            }
        },

        _nameOf(runId) {
            const run = [this.selectedRun, ...this.runs].find(r => r && (r.id || r.run_id) === runId);
            return (run && run.name) || runId;
        },

        async stopWorkflow(runId) {
            if (!await uiAsk(`Stop the workflow "${this._nameOf(runId)}"?\n\nIntact also stops the operations that are in progress.`,
                             { ok: 'Stop', danger: true })) return;
            try {
                // Stop the UPLOAD too, when this run still has one streaming.
                // Stopping only the row leaves the browser sending chunks: the
                // tus hook then fires minutes later for a run that is already
                // over, and the backend does the work anyway (a stopped memory
                // upload still staged 1.5 GB and registered VolWeb evidence).
                // Harmless for every other run type — nothing is registered.
                try {
                    const run = (this.runs || []).find(r => (r.id || r.run_id) === runId);
                    const uploadId = run && (run.details || {}).upload_id;
                    if (uploadId && window.TusUploader && TusUploader.abortUpload(uploadId)) {
                        console.log('[workflows] aborted the in-flight upload for', runId);
                    }
                } catch (e) { /* the server-side stop below is what matters */ }
                const response = await fetch(`/api/dashboard/automation/${runId}/stop`, { method: 'POST' });
                if (response.ok) {
                    this.load();
                    if (this.selectedRun && this.selectedRun.id === runId) {
                        this.selectedRun.status = 'cancelled';
                    }
                } else {
                    const data = await response.json();
                    uiNotice('Intact could not stop the workflow: ' + (data.error || response.status), 'error');
                }
            } catch (e) {
                uiNotice('Intact could not stop the workflow: ' + e.message, 'error');
            }
        },

        getStatusColor(status) {
            const colors = { running: 'bg-blue-600', completed: 'bg-green-600', failed: 'bg-red-600', cancelled: 'bg-orange-600' };
            return colors[status] || 'bg-gray-600';
        },

        getLogColor(level) {
            const colors = { info: 'text-blue-400', success: 'text-green-400', error: 'text-red-400', warning: 'text-yellow-400' };
            return colors[level] || 'text-gray-400';
        },

        formatLogMessage(message) {
            // Escape FIRST, unconditionally — the URL branch below used to
            // return the raw message with only the URL substring replaced,
            // skipping escaping for the rest of the line whenever a download
            // URL was present (anything else HTML-significant in that same
            // log line rendered unescaped).
            const escapeHtml = (s) => {
                const div = document.createElement('div');
                div.textContent = s == null ? '' : String(s);
                // Quotes too: innerHTML leaves them, and the URL goes into href="...".
                return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
            };
            const escaped = escapeHtml(message);

            // Make download URLs clickable — extract from the original
            // message (the regex needs the real characters), then escape
            // the extracted URL the same way so the substring lookup below
            // matches the already-escaped full message.
            const urlMatch = (message || '').match(/(\/api\/velociraptor\/offline\/download\/[^\s]+)/);
            if (urlMatch) {
                const escapedUrl = escapeHtml(urlMatch[1]);
                if (escaped.includes(escapedUrl)) {
                    return escaped.replace(escapedUrl, () => `<a href="${escapedUrl}" class="text-purple-400 hover:text-purple-300 underline" download>Download collector</a>`);
                }
            }
            return escaped;
        },

        formatTime(timestamp) {
            // UTC, like the log of the workflow and the Scheduler: the columns say so.
            const d = this._asUtc(timestamp);
            return isNaN(d) ? 'Unknown' : d.toISOString().slice(0, 16).replace('T', ' ');
        },

        // Workflow log timestamps are stored NAIVE but in UTC (the backend runs
        // in UTC). new Date() would treat a naive string as LOCAL and shift it,
        // so we declare it UTC by appending 'Z' when it carries no timezone.
        // Forces every log time to render in UTC+00:00.
        _asUtc(ts) {
            if (!ts) return new Date(NaN);
            return new Date(/[zZ]|[+-]\d{2}:?\d{2}$/.test(ts) ? ts : ts + 'Z');
        },
        utcTime(ts) {           // 'HH:MM:SSZ' for the UI log column
            const d = this._asUtc(ts);
            return isNaN(d) ? '' : d.toISOString().substr(11, 8) + 'Z';
        },
        utcIso(ts) {            // full ISO (…Z) for the downloaded log
            const d = this._asUtc(ts);
            return isNaN(d) ? String(ts || '') : d.toISOString();
        },

        downloadPackage(runId) {
            // Download immediately - package validity checked server-side
            window.location.href = `/api/upgrade/prepare/${runId}/download`;
        }
    });
});
