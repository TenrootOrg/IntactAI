/* Memory Forensics — Alpine store
 *
 * Memory is a collector now: it acquires + extracts (Volatility 3 + YARA)
 * and persists findings for the case to analyze. No per-run LLM/report/chat.
 *
 * Wires the Memory tab to:
 *   POST /api/memory/run                — dispatch (acquire + extract; collect-only)
 *   GET  /api/memory/run/<id>/status    — poll until terminal
 *   POST /api/memory/run/<id>/stop      — cancel
 *   POST /api/memory/upload             — operator-supplied dump (ingest)
 *   GET  /api/memory/blueprints         — populate blueprint dropdown
 *   GET  /api/clients                   — populate client picker
 *
 * Reuses the existing $store.workflows.viewLogs() modal so we don't
 * duplicate the per-run log viewer + auto-scroll behaviour the
 * Workflows tab already gets right.
 */

// Shared faceted client picker (single-select). Kept OUTSIDE the Alpine store
// so its internal Set/state isn't wrapped in Alpine's reactive proxy. Its
// onChange mirrors the chosen client into $store.memory.selectedClient.
let memoryClientManager = null;

document.addEventListener('alpine:init', () => {
    Alpine.store('memory', {
        // --------------------------------------------------------------
        // Inputs
        // --------------------------------------------------------------
        // Blueprint picker — operator chooses which plugin set to run.
        // Mode (layered/yara/plugin) is derived from this + includeYara
        // at submit time, so the backend keeps its current 3-way schema.
        // Blank = pipeline uses CURATED_PLUGINS fallback.
        blueprintId: 'memory_layered_default',
        includeYara: true,        // independent of blueprint — adds yarascan layer
        // Symbol tables tab: the upload's state and the line under the button
        symUploading: false,
        symFileName: '',       // the file selected in the upload area
        symLib: null,          // GET /api/memory/symbols: packs (+ their own date), kernels, index
        symLibErr: '',
        symLibLoading: false,
        symMsg: '',
        symMsgOk: false,
        // Keep the .raw after the run so a re-run costs nothing. Off by
        // default — on is a standing ~9 GB/host disk cost, and TabReset puts
        // it back to off on tab re-entry, which is the behaviour we want.
        keepDump: false,
        // Images already on the shared dumps volume — any case's, since the
        // volume is not per-case. Loaded on tab entry and on Refresh.
        dumps: [],
        dumpsLoading: false,
        selectedDump: '',
        reuseStatus: '',
        // Pull another case's memory findings in by workflow id.
        adoptId: '',
        adoptStatus: '',
        adoptFailed: false,
        adopting: false,
        // Default case name: "Memory YYYY-MM-DD" so operators get a
        // sensible group out of the box without having to type one.
        caseName: 'Volatile Memory ' + new Date().toISOString().split('T')[0],
        selectedClient: '',
        // "Advanced settings" (closed by default). Operators increase the
        // timeouts for very large dumps or slow hardware. Blank or
        // zero → use server-side default.
        timeoutsOpen: false,
        acquireTimeoutS: null,
        pluginTimeoutS: null,
        yarascanTimeoutS: null,
        // This run's CPU cap for the acquisition. The panel fills it with the
        // blueprint's value whenever the blueprint changes; it stays editable.
        cpuLimit: null,
        /** "Reset to blueprint defaults" shows only while a field holds a value. */
        settingsChanged() {
            return [this.acquireTimeoutS, this.pluginTimeoutS, this.yarascanTimeoutS, this.cpuLimit]
                .some(v => v !== null && v !== undefined && v !== '');
        },
        blueprintCpu() {
            const bp = this.selectedBlueprint();
            return (bp && bp.settings && bp.settings.cpu_limit) || 50;
        },

        // --------------------------------------------------------------
        // Caches
        // --------------------------------------------------------------
        blueprints: [],
        blueprintsLoadedAt: 0,

        // --------------------------------------------------------------
        // In-flight run state
        // --------------------------------------------------------------
        currentRunId: '',
        dispatching: false,
        lastStatus: '',

        // --------------------------------------------------------------
        // Offline upload state
        // --------------------------------------------------------------
        uploadFile: null,            // File object selected via input
        uploading: false,            // double-submit guard only — there is no
                                     // upload UI on this page by design: the
                                     // run row owns progress, logs and the
                                     // outcome, and a second progress bar on a
                                     // tab nobody is watching only disagrees
                                     // with the first one.

        // --------------------------------------------------------------
        // Bootstrap
        // --------------------------------------------------------------
        async init() {
            // Build the shared picker once; mirror its single selection into
            // this.selectedClient so the Acquire button's :disabled binding and
            // startRun() keep working unchanged.
            if (!memoryClientManager) {
                memoryClientManager = new ClientManager('memory-client-list', 'memory-client-radio', {
                    singleSelect: true,
                    onChange: (ids) => { Alpine.store('memory').selectedClient = ids[0] || ''; },
                });
                window.memoryClientManager = memoryClientManager;
            }
            await Promise.all([this.refreshClients(), this.refreshBlueprints(), this.loadDumps()]);
        },

        /** The two upload areas. The page calls this once: its elements must exist. */
        initUploads() {
            initUploadArea('memory-dropzone', 'memory-upload-file', files => this.setUploadFile(files[0]));
            initUploadArea('memory-sym-dropzone', 'memory-sym-file', files => {
                this.symFileName = files[0] ? files[0].name : ''; this.symMsg = '';
            });
        },

        async refreshClients() {
            if (memoryClientManager) await memoryClientManager.load();
        },

        async refreshBlueprints() {
            try {
                const r = await fetch('/api/memory/blueprints');
                const j = await r.json();
                this.blueprints = j.items || j.blueprints || [];
                this.blueprintsLoadedAt = Date.now();
            } catch (_) { this.blueprints = []; }
        },

        // Look up the currently-selected blueprint object (so the UI
        // can display its description + plugin count next to the
        // dropdown without re-fetching).
        selectedBlueprint() {
            return this.blueprints.find(b => b.id === this.blueprintId) || null;
        },

        // Derive the backend `mode` field from (blueprint, includeYara).
        // The backend schema still uses the 3-way mode; we just compute
        // it here so the UI surfaces the cleaner blueprint + checkbox
        // model the operator actually thinks in.
        //
        //   empty plugin_set            → "yara"      (YARA-only triage)
        //   plugin_set + includeYara=t  → "layered"   (plugins + yara)
        //   plugin_set + includeYara=f  → "plugin"    (plugins only)
        derivedMode() {
            const bp = this.selectedBlueprint();
            const pluginSet = (bp && bp.settings && bp.settings.plugin_set) || [];
            if (pluginSet.length === 0) return 'yara';
            return this.includeYara ? 'layered' : 'plugin';
        },

        // --------------------------------------------------------------
        // Dumps already on the appliance
        // --------------------------------------------------------------
        async loadDumps() {
            this.dumpsLoading = true;
            try {
                const r = await fetch('/api/memory/dumps');
                const j = await r.json();
                this.dumps = (j && j.dumps) || [];
                // A dump can be purged between loads — don't leave a stale
                // selection pointing at a file that is gone.
                if (!this.dumps.some(d => d.name === this.selectedDump)) this.selectedDump = '';
            } catch (_) {
                this.dumps = [];
            } finally {
                this.dumpsLoading = false;
            }
        },

        // The columns of the table of kept images.
        dumpSize(d) {
            const gb = d.size_bytes / 1073741824;
            return gb >= 1 ? gb.toFixed(1) + ' GB' : Math.round(d.size_bytes / 1048576) + ' MB';
        },
        dumpDate(d) {
            // added_at is the date the image arrived (also in its file name)
            return d.added_at ? d.added_at.replace('_', ' ').replace(/(\d\d)(\d\d)(\d\d)$/, '$1:$2:$3') + ' UTC'
                 : d.mtime ? new Date(d.mtime * 1000).toLocaleString() : 'not available';
        },
        dumpMachine(d) {
            const o = d.origin || {}, name = o.client_name || o.run_id || 'not available';
            const how = { upload: 'uploaded', velociraptor: 'acquired', migrated: 'kept before the upgrade' }[d.source];
            return how ? `${name} (${how})` : name;
        },
        dumpNote(d) {
            return d.also_arrived ? `This image was uploaded ${d.also_arrived + 1} times. Intact keeps one copy.` : '';
        },

        // ---- Symbol tables (air-gapped analysis) ----------------------
        async loadSymbols() {
            this.symLibLoading = true; this.symLibErr = '';
            try {
                const r = await fetch('/api/memory/symbols');
                const j = await r.json().catch(() => ({}));
                if (!r.ok || j.error) { this.symLibErr = j.error || ('Intact could not read the library (HTTP ' + r.status + ').'); }
                else this.symLib = j;
            } catch (e) { this.symLibErr = 'No connection to the Intact server: ' + (e && e.message || e); }
            this.symLibLoading = false;
        },
        symDate(iso) {
            if (!iso) return '—';
            const d = new Date(iso.length === 10 ? iso + 'T00:00:00Z' : iso);
            return isNaN(d) ? iso : d.toLocaleDateString(undefined, { year: 'numeric', month: 'short', day: 'numeric' });
        },
        /** One word for both workers: "building" wins, then "missing", else "ready". */
        symIndexState() {
            const v = Object.values((this.symLib && this.symLib.index) || {}).map(x => x.state);
            return v.includes('building') ? 'building' : (v.length && v.every(x => x === 'ready')) ? 'ready'
                 : v.includes('missing') ? 'missing' : 'unknown';
        },
        symIndexLabel() {
            const st = this.symIndexState();
            if (st === 'building') return 'build in progress in the background. The next memory analysis can wait for it';
            if (st === 'missing') return 'not built yet. The first memory analysis builds it (this can take ~10 min with a full pack)';
            if (st === 'ready') {
                const b = Object.values(this.symLib.index).map(x => x.built).filter(Boolean).sort().pop();
                return 'ready' + (b ? ' (built ' + this.symDate(b) + ')' : '');
            }
            return 'unknown. No connection to the VolWeb workers';
        },
        /** Add a symbol file to the library — through the SAME resumable (tus)
         *  uploader every other upload uses, purpose 'memory_symbols'.
         *
         *  It used to be one plain POST: the button read "Uploading…" for the
         *  840 MB windows.zip with no progress and no run anywhere, so there was
         *  nothing to look at and no way to tell it had arrived — the pack was
         *  sent twice and stored twice. Now the tusd hook opens a run before the
         *  first byte ("Symbol table upload: <file>", a System action), logs
         *  "Uploading: N%", then every step of checking and installing it; and
         *  the page hands off to Settings → Actions, where that run is. */
        uploadSymbol(input) {
            const f = input && input.files && input.files[0];
            if (!f) { this.symMsgOk = false; this.symMsg = 'Select a file first.'; return; }
            if (typeof tus === 'undefined' || typeof TusUploader === 'undefined') {
                this.symMsgOk = false; this.symMsg = 'The upload component is not available. Reload the page.'; return;
            }
            this.symUploading = true; this.symMsg = '';
            const uploader = new TusUploader({
                purpose: 'memory_symbols',
                // a System action: which case is selected is irrelevant
                systemGuard: false,
                onProgress: () => {},          // the run carries the progress (see startUpload)
                onSuccess: () => {
                    this.symUploading = false; this.symMsgOk = true;
                    this.symMsg = 'Upload completed. Intact now examines and adds the file. See the progress in Settings → Actions.';
                    this.loadSymbols();
                },
                onError: (error) => {
                    this.symUploading = false; this.symMsgOk = false;
                    this.symMsg = 'Upload failed: ' + ((error && error.message) || error);
                },
                onCancel: () => { this.symUploading = false; this.symMsgOk = false; this.symMsg = 'Upload stopped.'; },
                // Only once the server took it: a refused file used to say "Upload
                // started" and leave for Settings, its refusal left behind (C-074).
                onAccepted: () => {
                    this.symMsgOk = true;
                    this.symMsg = 'Upload started. See the progress in Settings → Actions.';
                    setTimeout(() => { try { window.ActiveCase.gotoSystemWorkflows(); } catch (e) { /* stay here */ } }, 600);
                },
            });
            uploader.upload(f);
            input.value = '';
            this.symFileName = '';
            this.symMsgOk = true;
            this.symMsg = 'Upload in progress…';
        },

        async removeDump(d) {
            // Say WHICH case kept it: the volume is shared, and 19 images all named
            // kcore-slice.raw looked alike from every case (C-069).
            const o = d.origin || {};
            const active = (window.ActiveCase && window.ActiveCase.get()) || '';
            const owner = o.case_id ? `Kept by case "${o.case_name || o.case_id}"`
                                       + (o.case_id === active ? ' (the active case).' : ' (NOT the active case). Only an Admin can delete it.')
                                    : 'The case that kept it is not known. Only an Admin can delete it.';
            if (!await uiAsk(`Delete the image "${d.name}"?\n\nMachine: ${this.dumpMachine(d)}. Size: ${this.dumpSize(d)}. ${owner}\n\n`
                             + 'You cannot get the image back. Completed analyses keep their results.', { ok: 'Delete', danger: true })) return;
            try {
                const r = await fetch('/api/memory/dumps/' + encodeURIComponent(d.name), { method: 'DELETE' });
                const j = await r.json().catch(() => ({}));
                if (!r.ok) { uiNotice(automationError('delete the image', j.error || 'HTTP ' + r.status), 'error'); return; }
            } catch (e) { uiNotice('No connection to the Intact server: ' + (e && e.message || e), 'error'); return; }
            await this.loadDumps();
        },

        async startReuse() {
            if (!this.selectedDump) { this.reuseStatus = 'Select an image first.'; return; }
            const badTimeout = this.timeoutError();
            if (badTimeout) { this.reuseStatus = badTimeout; this.timeoutsOpen = true; return; }
            this.dispatching = true;
            if (!await confirmOtherModule('memory')) { this.dispatching = false; return; }
            this.reuseStatus = '';
            try {
                const r = await fetch('/api/memory/run', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        dump_path: this.selectedDump,
                        blueprint_id: this.blueprintId || undefined,
                        mode: this.derivedMode(),
                        case_name: this.caseName || ('Volatile Memory ' + new Date().toISOString().split('T')[0]),
                        plugin_timeout_s: Number(this.pluginTimeoutS) || undefined,       // undefined = the server's default
                        yarascan_timeout_s: Number(this.yarascanTimeoutS) || undefined,
                    }),
                });
                const j = await r.json();
                if (!r.ok || !j.run_id) {
                    this.reuseStatus = automationError('start the analysis', j.error || `HTTP ${r.status}`);
                    return;
                }
                if (Alpine.store('app')?.switchTab) Alpine.store('app').switchTab('workflows');
            } catch (e) {
                this.reuseStatus = automationError('start the analysis', e.message);
            } finally {
                this.dispatching = false;
            }
        },

        // --------------------------------------------------------------
        // Pull another case's findings
        // --------------------------------------------------------------
        async adoptRun() {
            const ident = (this.adoptId || '').trim();
            if (!ident) { this.adoptFailed = true; this.adoptStatus = 'Enter a workflow ID first.'; return; }
            this.adopting = true;
            this.adoptFailed = false;
            this.adoptStatus = '';
            try {
                const r = await fetch('/api/memory/adopt', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ run_id: ident }),
                });
                const j = await r.json();
                if (!r.ok || !j.run_id) {
                    this.adoptFailed = true;
                    this.adoptStatus = automationError('copy the findings', j.error || `HTTP ${r.status}`);
                    return;
                }
                this.adoptStatus = `Copied ${j.plugin_rows} plugin rows and ${j.yara_hits} YARA hits. Workflows opens now.`;
                this.adoptId = '';
                setTimeout(() => {
                    if (Alpine.store('app')?.switchTab) Alpine.store('app').switchTab('workflows');
                }, 1200);
            } catch (e) {
                this.adoptFailed = true;
                this.adoptStatus = automationError('copy the findings', e.message);
            } finally {
                this.adopting = false;
            }
        },

        // --------------------------------------------------------------
        // Dispatch
        // --------------------------------------------------------------
        // Out-of-range timeouts were dropped (-5) or sent as typed (999999) past the
        // field's own 60..86400 (C-065): refuse them like the CPU. '' = all correct.
        timeoutError(...also) {
            for (const [v, what] of [...also, [this.pluginTimeoutS, 'Plugin timeout'], [this.yarascanTimeoutS, 'YARA timeout']]) {
                if (v === null || v === undefined || v === '') continue;
                if (!Number.isInteger(Number(v)) || Number(v) < 60 || Number(v) > 86400) {
                    return `${what} must be a whole number of seconds between 60 and 86400 (or empty for the default).`;
                }
            }
            return '';
        },

        async startRun() {
            if (!this.selectedClient) { this.lastStatus = 'Select a machine first.'; return; }
            const cpu = (this.cpuLimit === null || this.cpuLimit === '') ? this.blueprintCpu() : Number(this.cpuLimit);
            if (!Number.isInteger(cpu) || cpu < 1 || cpu > 100) {
                this.lastStatus = 'CPU (%) must be a whole number between 1 and 100.';
                this.timeoutsOpen = true;
                return;
            }
            const badTimeout = this.timeoutError([this.acquireTimeoutS, 'Acquisition timeout']);
            if (badTimeout) { this.lastStatus = badTimeout; this.timeoutsOpen = true; return; }
            const c = (memoryClientManager && memoryClientManager.getClient(this.selectedClient)) || {};
            // Windows.Memory.Acquisition runs on Windows only: a Linux client was sent
            // the flow without a word and the run came back empty (C-064).
            if (c.os && !/windows/i.test(c.os)) {
                this.lastStatus = `${c.hostname || this.selectedClient} runs ${c.os}. Memory acquisition is Windows-only. Upload an image from that machine.`;
                return;
            }
            this.dispatching = true;
            if (!await confirmOtherModule('memory')) { this.dispatching = false; return; }
            this.lastStatus = '';
            try {
                // The selected row carries its hostname too — the lookup above came
                // back empty once and the run was named after the client id.
                const row = document.querySelector('#memory-client-list input:checked');
                const body = {
                    client_id: this.selectedClient,
                    client_name: c.hostname || (row && row.dataset.hostname !== 'Unknown' ? row.dataset.hostname : null) || null,
                    blueprint_id: this.blueprintId || undefined,
                    mode: this.derivedMode(),
                    case_name: this.caseName || ('Volatile Memory ' + new Date().toISOString().split('T')[0]),
                    keep_dump: !!this.keepDump,
                    cpu_limit: cpu,
                };
                // Only send timeouts the operator actually overrode —
                // sending nulls / zeros would defeat the server-side
                // "fall back to default" path.
                if (this.acquireTimeoutS) body.acquire_flow_timeout_s = Number(this.acquireTimeoutS);
                if (this.pluginTimeoutS) body.plugin_timeout_s = Number(this.pluginTimeoutS);
                if (this.yarascanTimeoutS) body.yarascan_timeout_s = Number(this.yarascanTimeoutS);

                const r = await fetch('/api/memory/run', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(body),
                });
                const j = await r.json();
                if (!r.ok || !j.run_id) {
                    this.lastStatus = automationError('start the acquisition', j.error || `HTTP ${r.status}`);
                    return;
                }
                this.currentRunId = j.run_id;
                // Run status lives on the Workflows page like every other
                // module; switchTab('workflows') reloads it.
                if (Alpine.store('app')?.switchTab) {
                    Alpine.store('app').switchTab('workflows');
                }
                if (j.warning) uiNotice(`The workflow started.\n${j.warning}.`, 'warning');
            } catch (e) {
                this.lastStatus = automationError('start the acquisition', e.message);
            } finally {
                this.dispatching = false;
            }
        },

        async stopRun() {
            if (!this.currentRunId) return;
            try {
                await fetch(`/api/memory/run/${this.currentRunId}/stop`, { method: 'POST' });
                this.lastStatus = 'Stop requested.';
            } catch (e) { this.lastStatus = String(e); }
        },

        // --------------------------------------------------------------
        // Offline upload — Velociraptor "Prepare Download" ZIP or raw image
        // --------------------------------------------------------------

        setUploadFile(f) {
            this.uploadFile = f || null;
        },

        uploadSizeLabel() {
            if (!this.uploadFile) return '';
            const b = this.uploadFile.size || 0;
            if (b >= 1024**3) return (b / 1024**3).toFixed(1) + ' GB';
            if (b >= 1024**2) return (b / 1024**2).toFixed(0) + ' MB';
            if (b >= 1024)    return (b / 1024).toFixed(0) + ' KB';
            return b + ' B';
        },

        /** Resumable upload, the same way Velociraptor imports a collector ZIP.
         *
         *  It used to be one giant XHR POST to /api/memory/upload, which nginx
         *  refuses above client_max_body_size (500M) with an HTML 413 page --
         *  so a 1.5 GB image died as "parse error: Unexpected token '<'", with
         *  no workflow row, no log line and nothing to retry, because the
         *  request never reached Flask at all.
         *
         *  tus chunks the file, survives a dropped connection or a page
         *  refresh, and the tusd hook opens the workflow row before the first
         *  byte lands -- so the upload itself is logged, has progress, and any
         *  failure is on the run where the operator is already looking. */
        async startUpload() {
            if (!this.uploadFile) return;                 // the button is disabled anyway
            if (typeof tus === 'undefined' || typeof TusUploader === 'undefined') {
                uiNotice('The upload component is not available. Reload the page.', 'error');
                return;
            }
            this.uploading = true;
            if (!await confirmOtherModule('memory')) { this.uploading = false; return; }

            const uploader = new TusUploader({
                purpose: 'memory',
                // Everything the pipeline needs, decided HERE while the
                // operator's choices are on screen. The hook reads them back at
                // post-finish; nothing has to be remembered in the browser.
                metadata: {
                    mode: this.derivedMode(),
                    blueprint_id: this.blueprintId || '',
                    case_name: this.caseName || ('Volatile Memory ' + new Date().toISOString().split('T')[0]),
                    keep_dump: this.keepDump ? '1' : '0',
                },
                // No progress UI here on purpose: we hand off to Workflows
                // immediately (below), and the tusd post-receive hook writes
                // "Uploading: N%" onto the run itself. Two progress bars for
                // one upload, one of them on a tab nobody is looking at, is
                // how they end up disagreeing.
                onProgress: () => {},
                onSuccess: () => {
                    this.uploading = false;
                    // The store has load(), not refresh(): the old call was a silent no-op.
                    Alpine.store('workflows')?.load?.();
                },
                onError: (error) => {
                    // A refusal (wrong file type) arrives before onAccepted, while the
                    // operator is still here; a later failure finds them on Workflows,
                    // where a message box is what reaches them. Same as the Velociraptor import.
                    this.uploading = false;
                    uiNotice(`Memory upload failed: ${(error && error.message) || error}`, 'error');
                },
                // System-guard block or Workflows Stop: neither reaches onError.
                onCancel: () => { this.uploading = false; },
                // Follow the work, like the Velociraptor import does -- once the
                // server accepted it (C-071: a refused .txt switched to Workflows and
                // the refusal came ~19 s later, after five retries). The upload keeps
                // running after the tab switch; the tusd hook's run row carries the
                // progress, the log and the terminal state.
                onAccepted: () => {
                    this.uploadFile = null;
                    if (Alpine.store('app')?.switchTab) Alpine.store('app').switchTab('workflows');
                },
            });
            uploader.upload(this.uploadFile);
        },

    });

    // Returning to the tab restores the defaults captured here. Exempt:
    // blueprints/blueprintsLoadedAt are an expensive cache, not operator
    // input; dispatching is the double-submit guard and
    // clearing it mid-dispatch would let a second run through.
    // `dumps` is a cache like `blueprints` — wiping it would blank the picker
    // on every tab switch. `selectedDump`/`reuseStatus` ARE operator input and
    // reset as normal. `keepDump` is a preference, not leftover input: Start
    // jumps to Workflows, so resetting it sent every next run from the same PC
    // out with keep off and it reclaimed its own image (2026-10-05).
    // The busy flags are kept too: the symbol upload hands off to Workflows
    // mid-flight, and coming back reset symUploading, re-enabling Upload for a
    // second copy of the same 840 MB pack. Their own callbacks clear them.
    TabReset.arm(Alpine.store('memory'), 'modules-memory',
                 { keep: ['blueprints', 'blueprintsLoadedAt',
                          'dispatching', 'dumps', 'keepDump',
                          'uploading', 'symUploading', 'symLibLoading',
                          'dumpsLoading', 'adopting'] });

    // Re-scan on entry so an image a run has just kept is listed without the
    // operator having to press Refresh.
    window.addEventListener('automation-tab-entered', (ev) => {
        if (ev.detail === 'modules-memory') Alpine.store('memory').loadDumps();
    });
});
