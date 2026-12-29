/**
 * Blueprints Forensics Module - Forensics tab functions for Velociraptor + Agentic
 * Split from blueprints.js for maintainability
 */

// ============================================================================
// Forensics Tab - Unified Velociraptor + Agentic
// ============================================================================

// Client picker for Collection mode — the shared faceted ClientManager (same
// component the scheduler/timesketch/memory pickers use). Selection lives in
// the manager's Set model; read it via getSelected() at submit time.
const forensicsClientManager = new ClientManager('forensics-client-list', 'forensics-client-cb');

async function initForensicsTab(mode = 'ai') {
    // Start the client list NOW, in parallel with the blueprints. It used to wait
    // for the blueprint list first, so "Loading clients..." sat there for however
    // long that took before the client request was even sent.
    const clientsLoading = forensicsClientManager.load();
    // Load unified blueprints (velociraptor + agentic combined)
    const blueprints = await loadBlueprints('forensics');

    // Populate blueprint dropdown
    const select = document.getElementById('forensics-blueprint-select');
    if (select) {
        select.innerHTML = '<option value="">-- Select Blueprint --</option>';

        // Two blueprints with one name read identically and the wrong one ran
        // (GUI audit D-034): such names also show their id. New duplicates are
        // refused by the backend; older boxes may still hold some.
        const nameCount = {};
        blueprints.forEach(bp => { const k = (bp.name || '').trim().toLowerCase(); nameCount[k] = (nameCount[k] || 0) + 1; });
        blueprints.forEach(bp => {
            const opt = document.createElement('option');
            opt.value = bp.id;
            const dup = nameCount[(bp.name || '').trim().toLowerCase()] > 1 ? ` [${bp.id}]` : '';
            opt.textContent = `${bp.name}${dup} (${bp.artifacts?.length || 0} artifacts)`;
            opt.dataset.type = bp.blueprint_type || (bp.name.startsWith('[Velociraptor]') ? 'velociraptor' : 'agentic');
            select.appendChild(opt);
        });

        // Set default based on mode
        setForensicsDefaultBlueprint(mode, blueprints);
    }

    // Clients (shared faceted picker) -- already loading since the top.
    await clientsLoading;
    // Load the hunt label-target options (raw/hunt mode)
    await loadForensicsHuntLabels();
}

// Hunt label-target dropdown (scope "By label"). Single-line trigger shows a
// selection summary; clicking reveals a checkbox list of the available labels.
// No label selected = the hunt does not start (it used to mean the entire fleet).
const _forensicsSelectedLabels = new Set();

async function loadForensicsHuntLabels() {
    const dd = document.getElementById('forensics-hunt-labels-dd');
    const menu = document.getElementById('forensics-hunt-labels-menu');
    const empty = document.getElementById('forensics-hunt-labels-empty');
    if (!dd || !menu) return;

    _forensicsSelectedLabels.clear();
    let labels = [];
    try {
        const r = await fetch('/api/velociraptor/labels');
        const d = await r.json();
        labels = (d && d.labels) || [];
    } catch (e) {
        labels = [];
    }

    const none = labels.length === 0;
    dd.classList.toggle('hidden', none);
    if (empty) empty.classList.toggle('hidden', !none);

    // Render one checkbox row per (unique, backend-deduped) label.
    menu.innerHTML = '';
    labels.forEach(l => {
        const row = document.createElement('label');
        row.className = 'flex items-center gap-2 px-2 py-1.5 rounded hover:bg-gray-700 cursor-pointer text-sm text-gray-200';
        const cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.value = l;
        cb.setAttribute('data-keep', '');      // the page reset must not untick a label that is still selected
        cb.className = 'w-4 h-4 rounded border-gray-600 bg-gray-700 text-blue-600 focus:ring-blue-500';
        cb.addEventListener('change', () => onForensicsLabelToggle(l, cb.checked));
        const span = document.createElement('span');
        span.textContent = l;
        row.appendChild(cb);
        row.appendChild(span);
        menu.appendChild(row);
    });
    updateForensicsLabelsSummary();
}

function onForensicsLabelToggle(label, checked) {
    if (checked) _forensicsSelectedLabels.add(label);
    else _forensicsSelectedLabels.delete(label);
    updateForensicsLabelsSummary();
}

function updateForensicsLabelsSummary() {
    const el = document.getElementById('forensics-hunt-labels-summary');
    if (!el) return;
    const n = _forensicsSelectedLabels.size;
    el.textContent = n === 0 ? 'Select a label'
        : n === 1 ? Array.from(_forensicsSelectedLabels)[0]
        : `${n} labels selected`;
}

function toggleForensicsLabelsDropdown(e) {
    if (e) e.stopPropagation();
    const menu = document.getElementById('forensics-hunt-labels-menu');
    if (menu) menu.classList.toggle('hidden');
}

// Close the dropdown on any outside click (bound once).
if (!window._forensicsLabelsOutsideBound) {
    window._forensicsLabelsOutsideBound = true;
    document.addEventListener('click', (e) => {
        const dd = document.getElementById('forensics-hunt-labels-dd');
        const menu = document.getElementById('forensics-hunt-labels-menu');
        if (dd && menu && !dd.contains(e.target)) menu.classList.add('hidden');
    });
}

/** The scope of the hunt: 'fleet', 'label' or '' (nothing selected). */
function forensicsHuntScope() {
    return document.querySelector('input[name="forensics-hunt-scope"]:checked')?.value || '';
}

// Set default blueprint based on mode
function setForensicsDefaultBlueprint(mode, blueprints = null) {
    const select = document.getElementById('forensics-blueprint-select');
    if (!select) return;

    // Use cached blueprints if not provided
    const bps = blueprints || window.forensicsBlueprintsCache || [];

    // Collection → Agentic QuickWins, Hunt → BestPractice. Matched on id: the old
    // match on '[Agentic] Quick Wins' / '[Velociraptor] BestPractice' names no
    // current blueprint has, so both modes fell to the first one (GUI audit C-005).
    const wantId = mode === 'ai' ? 'agentic_quick_wins' : 'velociraptor_best_practice';
    let defaultBp = bps.find(bp => bp.id === wantId);

    // Fall back to the first blueprint so the dropdown never sits on the empty
    // placeholder (e.g. a box where that default was removed).
    if (!defaultBp && bps.length) defaultBp = bps[0];
    if (defaultBp) {
        select.value = defaultBp.id;
        onForensicsBlueprintChange(defaultBp.id);
    }
}

// Backwards-compatible wrappers → shared faceted ClientManager.
function filterForensicsClients(query) { forensicsClientManager.filter(query); }

// Per-run expiry / timeout / CPU. Defaults are the selected blueprint's settings;
// the operator can adjust them for one run without editing the blueprint.
let _forensicsDefaults = { expire_minutes: 120, timeout_seconds: 3600, cpu_limit: 50 };
const _FORENSICS_RANGES = {
    expire_minutes: [1, 10080, 'Expiry (minutes)', 'forensics-bp-expiry'],
    timeout_seconds: [60, 86400, 'Timeout (seconds)', 'forensics-bp-timeout'],
    cpu_limit: [1, 100, 'CPU (%)', 'forensics-bp-cpu'],
};

/** "Reset to blueprint defaults" shows only while a field holds a value. */
function showForensicsReset() {
    const changed = Object.values(_FORENSICS_RANGES).some(([, , , id]) => document.getElementById(id)?.value);
    document.getElementById('forensics-bp-reset')?.classList.toggle('hidden', !changed);
}

// The blueprint's value shows as the field's placeholder; an empty field means it.
function resetForensicsRunSettings() {
    for (const [key, [, , , id]] of Object.entries(_FORENSICS_RANGES)) {
        const el = document.getElementById(id);
        if (!el) continue;
        el.value = '';
        el.placeholder = 'default ' + _forensicsDefaults[key];
    }
    showForensicsReset();
}

/** Read and validate the run settings. Returns {values} or {error, id}. */
function readForensicsRunSettings(keys) {
    const values = {};
    for (const key of keys) {
        const [lo, hi, label, id] = _FORENSICS_RANGES[key];
        const raw = (document.getElementById(id)?.value ?? '').toString().trim();
        const n = raw === '' ? _forensicsDefaults[key] : Number(raw);
        if (!Number.isInteger(n) || n < lo || n > hi) {
            return { id, error: `${label} must be a whole number between ${lo} and ${hi}.` };
        }
        values[key] = n;
    }
    return { values };
}

async function onForensicsBlueprintChange(blueprintId) {
    const countEl = document.getElementById('forensics-artifact-count');
    const infoDiv = document.getElementById('forensics-blueprint-info');

    if (!blueprintId) {
        if (countEl) countEl.textContent = '0 artifacts';
        if (infoDiv) infoDiv.classList.add('hidden');
        return;
    }

    // Use forensics cache to find the blueprint
    const bp = await getBlueprintById(blueprintId, 'forensics');
    if (!bp) return;

    if (countEl) countEl.textContent = `${bp.artifacts?.length || 0} artifacts`;

    // Update info panel
    const descEl = document.getElementById('forensics-bp-description');
    if (descEl) descEl.textContent = bp.description || '';
    // The blueprint supplies the DEFAULTS; the fields stay editable for this run.
    _forensicsDefaults = {
        expire_minutes: bp.settings?.hunt_expiry || 120,
        timeout_seconds: bp.settings?.timeout || 3600,
        cpu_limit: bp.settings?.cpu_limit || 50,
    };
    resetForensicsRunSettings();
    if (infoDiv) infoDiv.classList.remove('hidden');
}

// Re-entry guard: neither /api/agentic/run nor /api/velociraptor/bestpractice
// rejects duplicates, so a double-click started two collections (or two hunts,
// which on the entire fleet go to every client).
let _forensicsStarting = false;

// `mode` is the panel's Alpine forensicsMode ('ai' | 'raw'), passed by the
// button. It used to be sniffed from the mode tabs' border-* CSS classes, so a
// restyle would silently turn a Collection click into an all-clients hunt.
async function startForensicsCollection(mode) {
    if (mode !== 'ai' && mode !== 'raw') {
        uiNotice('Select Collection or Hunt first.', 'error');
        return;
    }
    if (_forensicsStarting) return;
    _forensicsStarting = true;
    const btn = document.getElementById('forensics-start-btn');
    if (btn) btn.disabled = true;
    try {
        await _startForensics(mode === 'ai');
    } finally {
        _forensicsStarting = false;
        if (btn) btn.disabled = false;
    }
}

async function _startForensics(isAiMode) {
    const el = id => document.getElementById(id);
    const btn = el('forensics-start-btn');
    if (btn && btn.parentNode) uiClearErrors(btn.parentNode);
    const blueprintId = el('forensics-blueprint-select')?.value;
    if (!blueprintId) {
        uiFieldError(el('forensics-blueprint-select'), 'Select a blueprint.');
        return;
    }

    // Collection mode requires at least one client.
    if (isAiMode) {
        const selectedClients = forensicsClientManager.getSelected();
        if (selectedClients.length === 0) {
            uiFieldError(el('forensics-client-list'), 'Select at least one machine.');
            return;
        }
    }

    // A collection uses timeout + CPU; a hunt also uses expiry.
    const runSettings = readForensicsRunSettings(
        isAiMode ? ['timeout_seconds', 'cpu_limit'] : ['expire_minutes', 'timeout_seconds', 'cpu_limit']);
    if (runSettings.error) {
        uiSettingError(runSettings.id, runSettings.error);
        return;
    }

    // An empty Collection Time silently meant 30 (GUI audit C-015): the field
    // shows 30 as its placeholder, and anything else must be 1-1440.
    let collectionTime = 30;
    if (isAiMode) {
        const raw = String(document.getElementById('forensics-collection-time')?.value ?? '').trim();
        collectionTime = raw === '' ? 30 : Number(raw);
        if (!Number.isInteger(collectionTime) || collectionTime < 1 || collectionTime > 1440) {
            uiSettingError('forensics-collection-time', 'Collection time must be a whole number of minutes between 1 and 1440.');
            return;
        }
        if (!await forensicsClientManager.confirmMany('Start the collection')) return;
    }

    // The scope of a hunt is a selection: nothing selected, or "By label" without a
    // label, must not start on the fleet. The fleet asks first: Hunt sent it on one
    // click (GUI audit C-022/D-039).
    const scope = isAiMode ? '' : forensicsHuntScope();
    const huntLabels = scope === 'label' ? Array.from(_forensicsSelectedLabels) : [];
    if (!isAiMode && scope !== 'fleet' && scope !== 'label') {
        uiFieldError(el('forensics-hunt-scope'), 'Select a scope: the entire fleet, or machines by label.');
        return;
    }
    if (scope === 'label' && huntLabels.length === 0) {
        uiFieldError(el('forensics-hunt-labels-dd'), 'Select at least one label.');
        return;
    }
    if (scope === 'fleet') {
        const sel = document.getElementById('forensics-blueprint-select');
        const bpLabel = sel?.options?.[sel.selectedIndex]?.textContent || blueprintId;
        const total = forensicsClientManager.totalClients;
        const who = total ? `the ENTIRE FLEET (${total} machines)` : 'the ENTIRE FLEET';
        if (!await uiAsk(`Run the hunt "${bpLabel}" on ${who} of this Velociraptor org?\n\nTo use only some machines, select Cancel. Then select "By label".`,
                         { ok: 'Run hunt' })) return;
    }

    const statusEl = document.getElementById('forensics-status');
    statusEl?.classList.remove('hidden');
    statusEl.textContent = isAiMode ? 'Intact starts the collection…' : 'Intact starts the hunt…';
    const failed = reason => {
        statusEl.classList.add('hidden');
        uiFormError(btn, automationError(isAiMode ? 'start the collection' : 'start the hunt', reason));
    };

    // Get blueprint details
    const blueprint = await getBlueprintById(blueprintId, 'forensics');
    if (!blueprint) {
        failed('The blueprint does not exist');
        return;
    }

    try {
        if (isAiMode) {
            // Collection mode — agentic endpoint as a pure collector.
            // report_types=[] means the pipeline gathers + persists raw data
            // but skips all LLM/report work; analysis happens at the case level.
            const selectedClients = forensicsClientManager.getSelected();

            const response = await fetch('/api/agentic/run', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    blueprint_id: blueprintId,
                    client_ids: selectedClients,
                    collection_minutes: collectionTime,
                    timeout_seconds: runSettings.values.timeout_seconds,
                    cpu_limit: runSettings.values.cpu_limit,
                    report_types: []
                })
            });

            const data = await response.json();
            if (response.ok) {
                statusEl.innerHTML = `<span class="text-green-400">Collection started. Workflow ID: ${escapeHtml(data.run_id)}</span><br>Workflows opens now.`;
                // Redirect to workflows tab after short delay
                setTimeout(() => {
                    if (window.Alpine && Alpine.store('app')) {
                        Alpine.store('app').switchTab('workflows');
                    }
                }, 1000);
            } else {
                failed(data.error);
            }
        } else {
            // Raw Velociraptor mode - use bestpractice endpoint with artifacts from blueprint
            const perArtifact = document.getElementById('forensics-per-artifact-toggle')?.checked || false;
            const response = await fetch('/api/velociraptor/bestpractice', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    artifacts: blueprint.artifacts || [],
                    blueprint_name: blueprint.name || 'Custom',
                    // So the blueprint's Max Rows / Logs / Upload caps apply; without it
                    // every hunt ran with the hard-coded ones (GUI audit C-025).
                    blueprint_id: blueprintId,
                    expire_minutes: runSettings.values.expire_minutes,
                    timeout_seconds: runSettings.values.timeout_seconds,
                    cpu_limit: runSettings.values.cpu_limit,
                    per_artifact: perArtifact,
                    // [] = the entire fleet, selected and confirmed above.
                    include_labels: huntLabels,
                })
            });

            const data = await response.json();
            if (response.ok) {
                // Bulk path returns {run_id}; per-artifact path returns
                // {run_ids: [...]}. Render either flavour cleanly.
                const ids = data.run_ids || (data.run_id ? [data.run_id] : []);
                const idsDisplay = ids.length > 1 ? `${ids.length} separate hunts.` : `Workflow ID: ${escapeHtml(ids[0] || '?')}`;
                statusEl.innerHTML = `<span class="text-green-400">Hunt started. ${idsDisplay}</span><br>Workflows opens now.`;
                // Redirect to workflows tab after short delay
                setTimeout(() => {
                    if (window.Alpine && Alpine.store('app')) {
                        Alpine.store('app').switchTab('workflows');
                    }
                }, 1000);
            } else {
                failed(data.error);
            }
        }
    } catch (error) {
        failed(error.message);
    }
}

// The Hunt form's labels are the selected Velociraptor org's.
window.addEventListener('velo-org-changed', () => {
    if (document.getElementById('forensics-hunt-labels-dd')) loadForensicsHuntLabels();
});
