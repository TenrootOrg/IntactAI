/**
 * Timesketch Module - Timesketch workflow management
 */

// Client manager instance (uses shared utility)
const timesketchClientManager = new ClientManager('timesketch-client-list', 'timesketch-client-checkbox');

// Load timesketch blueprints into dropdown
// One case, one sketch: the backend files every timeline under the run's case
// name (process_kape_upload). The page only shows which sketch that is.
async function showTimesketchCaseSketch() {
    const els = document.querySelectorAll('.ts-case-sketch');
    if (!els.length || !window.ActiveCase) return;
    const cases = await ActiveCase.listCases();
    const c = cases.find(x => x.case_id === ActiveCase.get()) || cases.find(x => x.is_default);
    if (c) els.forEach(el => { el.textContent = c.name; });
}
window.addEventListener('active-case-changed', showTimesketchCaseSketch);

async function loadTimesketchBlueprintsDropdown() {
    showTimesketchCaseSketch();
    const select = document.getElementById('timesketch-blueprint-select');
    if (!select) {
        console.error('timesketch-blueprint-select not found');
        return;
    }

    try {
        // Use centralized blueprint loading
        const blueprints = await loadBlueprints('timesketch');
        window.timesketchBlueprintsCache = blueprints || [];

        if (window.timesketchBlueprintsCache.length === 0) {
            select.innerHTML = '<option value="">No blueprints</option>';
            return;
        }

        select.innerHTML = window.timesketchBlueprintsCache.map(bp =>
            `<option value="${escapeHtml(bp.id)}">${escapeHtml(bp.name)}</option>`
        ).join('');

        // Select first blueprint and show its info
        if (window.timesketchBlueprintsCache.length > 0) {
            onTimesketchBlueprintChange();
        }
    } catch (error) {
        console.error('Error loading timesketch blueprints:', error);
        select.innerHTML = '<option value="">Failed to load the blueprints</option>';
    }
}

// Handle blueprint selection change: fill "Advanced settings".
//
// On "Upload a collection" the operator already has the artifacts. The kape_target
// of the blueprint matters only during a live collection, so its line hides there.
function onTimesketchBlueprintChange() {
    const select = document.getElementById('timesketch-blueprint-select');
    const infoDiv = document.getElementById('timesketch-blueprint-info');
    const kapeSpan = document.getElementById('ts-blueprint-kape');
    const plasoSpan = document.getElementById('ts-blueprint-plaso');

    if (!select || !infoDiv) return;

    const blueprintId = select.value;
    const blueprint = (window.timesketchBlueprintsCache || []).find(bp => bp.id === blueprintId);

    if (!blueprint || !blueprint.settings) {
        infoDiv.classList.add('hidden');
        return;
    }

    const modeEl = document.querySelector('input[name="ts-mode"]:checked');
    const isUpload = modeEl && modeEl.value === 'upload';

    if (isUpload) {
        kapeSpan.classList.add('hidden');
    } else {
        kapeSpan.classList.remove('hidden');
        kapeSpan.textContent = `Triage target of the blueprint: ${blueprint.settings.kape_target || 'not set'}`;
    }
    plasoSpan.textContent = `Plaso configuration of the blueprint: ${blueprint.settings.plaso_parser || 'not set'}`;
    // CPU applies to the collection, so Upload mode has none. A mode switch keeps
    // the operator's value; only a different blueprint resets it.
    document.getElementById('ts-run-settings')?.classList.toggle('hidden', isUpload);
    if (window._tsRunBlueprint !== blueprintId) {
        window._tsRunBlueprint = blueprintId;
        resetTimesketchRunSettings();
    }
    infoDiv.classList.remove('hidden');
}

function resetTimesketchRunSettings() {
    const s = getTimesketchBlueprintSettings() || {};
    for (const [id, value] of [['ts-run-timeout', s.collection_timeout || 10000], ['ts-run-cpu', s.cpu_limit || 50]]) {
        const el = document.getElementById(id);
        if (!el) continue;
        el.value = '';                               // empty = the blueprint's, shown as the placeholder
        el.placeholder = 'default ' + value;
    }
    showTimesketchReset();
}

/** "Reset to blueprint defaults" shows only while a field holds a value. */
function showTimesketchReset() {
    const changed = ['ts-run-timeout', 'ts-run-cpu'].some(id => document.getElementById(id)?.value);
    document.getElementById('ts-run-reset')?.classList.toggle('hidden', !changed);
}

// Get current blueprint settings
function getTimesketchBlueprintSettings() {
    const select = document.getElementById('timesketch-blueprint-select');
    if (!select) return null;

    const blueprintId = select.value;
    const blueprint = (window.timesketchBlueprintsCache || []).find(bp => bp.id === blueprintId);

    if (!blueprint) return null;

    return {
        kape_target: blueprint.settings?.kape_target || '_KapeTriage',
        plaso_parser: blueprint.settings?.plaso_parser || 'win7',
        plaso_workers: blueprint.settings?.plaso_workers || 2,
        plaso_hasher: blueprint.settings?.plaso_hasher || 'none',
        plaso_hasher_size: blueprint.settings?.plaso_hasher_size || 100,
        collection_timeout: blueprint.settings?.collection_timeout || 10000,
        cpu_limit: blueprint.settings?.cpu_limit || 50
    };
}

// Backwards-compatible wrapper functions for client management
function populateTimeSketchClients() { timesketchClientManager.load(); }
function filterTimesketchClients(searchTerm) { timesketchClientManager.filter(searchTerm); }

// Sketch mode toggle
function toggleSketchMode() {
    const mode = document.querySelector('input[name="sketch-mode"]:checked').value;
    const newSketchDiv = document.getElementById('new-sketch-input');
    const existingSketchDiv = document.getElementById('existing-sketch-select');

    if (mode === 'new') {
        newSketchDiv.classList.remove('hidden');
        existingSketchDiv.classList.add('hidden');
    } else {
        newSketchDiv.classList.add('hidden');
        existingSketchDiv.classList.remove('hidden');
        loadExistingSketches();
    }
}

async function loadExistingSketches() {
    const select = document.getElementById('sketch-id');
    select.innerHTML = '<option value="">Loading sketches...</option>';

    try {
        const response = await fetch('/api/timesketch/sketches');
        const data = await response.json();

        if (data.sketches && data.sketches.length > 0) {
            select.innerHTML = '<option value="">-- Select a sketch --</option>' +
                data.sketches.map(s =>
                    `<option value="${escapeHtml(s.id)}">${escapeHtml(s.name)} (ID: ${escapeHtml(s.id)})</option>`
                ).join('');
        } else {
            select.innerHTML = '<option value="">No sketches found</option>';
        }
    } catch (error) {
        select.innerHTML = '<option value="">Error loading sketches</option>';
        console.error('Error loading sketches:', error);
    }
}

// Run Timesketch workflow. The button is off until the start or a refusal, so that a
// second click does not start a second collection.
async function runTimeSketchWorkflow() {
    const btn = document.getElementById('ts-start-btn');
    if (btn.disabled) return;
    btn.disabled = true;
    try { await _runTimeSketchWorkflow(btn); } finally { btn.disabled = false; }
}

async function _runTimeSketchWorkflow(btn) {
    const el = id => document.getElementById(id);
    const failed = reason => uiFormError(btn, automationError('start the collection', reason));
    uiClearErrors(btn.closest('.bg-gray-800'));

    // The selection is the manager's Set, not the ticked boxes: a client hidden
    // by a filter (or past the rendered page) used to be silently dropped.
    const clientIds = timesketchClientManager.getSelected();

    if (clientIds.length === 0) {
        uiFieldError(el('timesketch-client-list'), 'Select at least one machine.');
        return;
    }

    // Get blueprint settings
    const blueprintSettings = getTimesketchBlueprintSettings();
    if (!blueprintSettings) {
        uiFieldError(el('timesketch-blueprint-select'), 'Select a blueprint.');
        return;
    }

    const sketchName = (document.querySelector('.ts-case-sketch')?.textContent || '').trim();   // display only: the backend files it under the run's case
    const kapeTarget = blueprintSettings.kape_target;
    // This run's timeout and CPU: an empty field means the blueprint's value.
    const runValue = (id, fallback) => {
        const raw = (document.getElementById(id)?.value ?? '').toString().trim();
        return raw === '' ? fallback : Number(raw);
    };
    const timeoutSeconds = runValue('ts-run-timeout', blueprintSettings.collection_timeout || 10000);
    if (!Number.isInteger(timeoutSeconds) || timeoutSeconds < 60 || timeoutSeconds > 604800) {
        uiSettingError('ts-run-timeout', 'Timeout must be a whole number between 60 and 604800 (7 days).');
        return;
    }
    const cpuLimit = runValue('ts-run-cpu', blueprintSettings.cpu_limit || 50);
    if (!Number.isInteger(cpuLimit) || cpuLimit < 1 || cpuLimit > 100) {
        uiSettingError('ts-run-cpu', 'CPU (%) must be a whole number between 1 and 100.');
        return;
    }
    const monitorTimeout = timeoutSeconds;   // wait as long as the collection may run

    // Plaso settings from blueprint
    const plasoParser = blueprintSettings.plaso_parser;
    const plasoWorkers = blueprintSettings.plaso_workers;
    const plasoHasher = blueprintSettings.plaso_hasher === 'none' ? '' : blueprintSettings.plaso_hasher;
    const plasoHasherSizeMb = blueprintSettings.plaso_hasher_size;

    const blueprintName = document.getElementById('timesketch-blueprint-select').selectedOptions[0]?.text || 'Unknown';

    // One question, always: it is the confirmMany guard too, and it holds the storage and
    // speed warning when VolWeb runs. The settings are on the page.
    const warning = await otherModuleWarning('timesketch');
    if (!await uiAsk(`Start the triage collection on ${timesketchClientManager.describeSelected()}?\n\n`
                     + `The timelines go to the sketch "${sketchName}".${warning ? '\n\n' + warning : ''}`, { ok: 'Start' })) return;

    try {
        const blueprintId = document.getElementById('timesketch-blueprint-select').value;

        // One backend call → one workflow row. The /api/timesketch/start-multi
        // endpoint creates a single run_id, starts the triage on all clients in
        // parallel, and serializes Plaso + Timesketch upload in
        // first-finished-first-processed order.
        const clientsPayload = clientIds.map(id => ({
            client_id: id,
            client_name: (timesketchClientManager.getClient(id) || {}).hostname || id
        }));

        const response = await fetch('/api/timesketch/start-multi', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                clients: clientsPayload,
                kape_target: kapeTarget,
                timeout_seconds: timeoutSeconds,
                cpu_limit: cpuLimit,
                blueprint_id: blueprintId,
                blueprint: blueprintName,
                sketch_name: sketchName,
                monitor_timeout: monitorTimeout,
                plaso_parser: plasoParser,
                plaso_workers: plasoWorkers,
                plaso_hasher: plasoHasher,
                plaso_hasher_size_mb: plasoHasherSizeMb
            })
        });

        const result = await response.json();
        if (!response.ok) {
            failed(result.error);
            return;
        }

        switchTab('workflows');
        if (result.warning) uiNotice(`The workflow started.\n${result.warning}.`, 'warning');

    } catch (error) {
        failed(error.message);
    }
}

// ============================================================================
// Upload Mode Functions
// ============================================================================

// Selected file for upload
let tsSelectedFile = null;

// Toggle between automation and upload modes
// The mode tabs (styled like the Velociraptor page) drive the hidden ts-mode radios.
const _TS_TAB_ON = ['border-b-2', 'border-blue-500', 'text-blue-400'];
const _TS_TAB_OFF = ['text-gray-400', 'hover:text-gray-200'];
const _TS_MODE_DESC = {
    automation: 'Run a triage collection on machines and import it into Timesketch as a timeline',
    upload: 'Import a triage collection or Velociraptor collection that you already have as a timeline',
};

function setTimesketchMode(mode) {
    const radio = document.querySelector(`input[name="ts-mode"][value="${mode}"]`);
    if (!radio) return;
    radio.checked = true;
    toggleTimesketchMode();
    Alpine.store('app').setSub('modules-timesketch', mode);
}

document.addEventListener('alpine:initialized', () => TabReset.address('modules-timesketch', ['automation', 'upload'],
    () => document.querySelector('input[name="ts-mode"]:checked')?.value, setTimesketchMode));

function toggleTimesketchMode() {
    const mode = document.querySelector('input[name="ts-mode"]:checked').value;
    const automationSection = document.getElementById('ts-automation-section');
    const uploadSection = document.getElementById('ts-upload-section');
    for (const m of ['automation', 'upload']) {
        const tab = document.getElementById(`ts-mode-${m}-tab`);
        if (!tab) continue;
        tab.classList.remove(...(m === mode ? _TS_TAB_OFF : _TS_TAB_ON));
        tab.classList.add(...(m === mode ? _TS_TAB_ON : _TS_TAB_OFF));
    }
    const desc = document.getElementById('ts-mode-desc');
    if (desc) desc.textContent = _TS_MODE_DESC[mode] || '';

    if (mode === 'automation') {
        automationSection.classList.remove('hidden');
        uploadSection.classList.add('hidden');
    } else {
        automationSection.classList.add('hidden');
        uploadSection.classList.remove('hidden');
        initTimesketchUploadDropzone();
    }
    document.getElementById('ts-automation-start').classList.toggle('hidden', mode !== 'automation');
    document.getElementById('ts-upload-start').classList.toggle('hidden', mode === 'automation');
    // "Advanced settings" shows other lines in each mode.
    onTimesketchBlueprintChange();
}

// Initialize upload dropzone
function initTimesketchUploadDropzone() {
    const dropzone = document.getElementById('ts-upload-dropzone');
    const fileInput = document.getElementById('ts-kape-file');
    const dropzoneText = document.getElementById('ts-dropzone-text');

    if (!dropzone || !fileInput) return;

    // Only initialize once
    if (dropzone.dataset.initialized) return;
    dropzone.dataset.initialized = 'true';

    // Click to browse
    dropzone.addEventListener('click', () => fileInput.click());

    // Drag events
    dropzone.addEventListener('dragover', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.add('border-blue-500', 'bg-blue-500/10');
    });

    dropzone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-blue-500', 'bg-blue-500/10');
    });

    dropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-blue-500', 'bg-blue-500/10');

        const files = e.dataTransfer.files;
        if (files.length > 0) {
            handleTimesketchFileSelect(files[0]);
        }
    });

    // File input change
    fileInput.addEventListener('change', (e) => {
        if (e.target.files.length > 0) {
            handleTimesketchFileSelect(e.target.files[0]);
        }
    });
}

// Handle file selection
function handleTimesketchFileSelect(file) {
    const dropzoneText = document.getElementById('ts-dropzone-text');
    const zone = document.getElementById('ts-upload-dropzone');

    uiClearErrors(zone.parentNode);
    if (!file.name.toLowerCase().endsWith('.zip')) {
        // Later: the change event still goes up to the area, and it clears the error.
        setTimeout(() => uiFieldError(zone, 'Select a ZIP file.'));
        return;
    }

    tsSelectedFile = file;

    // Update dropzone text. Built as DOM nodes with textContent rather than
    // innerHTML: file.name is attacker-chosen (a ZIP can be named anything,
    // including markup with an event handler) and interpolating it into
    // innerHTML executed it in the dashboard origin. Self-XSS — the operator
    // picks their own file — but there is no reason to render a filename as
    // HTML, and nothing here needs an escaping helper if nothing is parsed.
    const sizeStr = formatBytes(file.size);
    const nameEl = document.createElement('span');
    nameEl.className = 'text-blue-400 font-medium';
    nameEl.textContent = file.name;
    const sizeEl = document.createElement('span');
    sizeEl.className = 'text-xs';
    sizeEl.textContent = sizeStr;
    dropzoneText.replaceChildren(nameEl, document.createElement('br'), sizeEl);
}

// Upload triage file using tus protocol
async function uploadKapeToTimesketch() {
    uiClearErrors(document.getElementById('ts-upload-btn').closest('.bg-gray-800'));
    if (!tsSelectedFile) {
        uiFieldError(document.getElementById('ts-upload-dropzone'), 'Select a triage collection file.');
        return;
    }

    // Get blueprint settings
    const blueprintSettings = getTimesketchBlueprintSettings();
    if (!blueprintSettings) {
        uiFieldError(document.getElementById('timesketch-blueprint-select'), 'Select a blueprint.');
        return;
    }

    if (!await confirmOtherModule('timesketch')) return;

    const sketchName = (document.querySelector('.ts-case-sketch')?.textContent || '').trim();   // display only, as above

    // The button says that it works until the server took the file; Workflows
    // shows the progress of the upload.
    const uploadBtn = document.getElementById('ts-upload-btn');
    document.getElementById('ts-upload-label').textContent = 'In progress…';
    uploadBtn.disabled = true;
    uploadBtn.classList.add('opacity-50', 'cursor-not-allowed');

    // Create uploader - progress is tracked in Workflows tab via tus hooks
    const uploader = new TusUploader({
        purpose: 'timesketch',
        metadata: {
            sketch_name: sketchName,
            plaso_parser: blueprintSettings.plaso_parser || 'win7',
            plaso_workers: String(blueprintSettings.plaso_workers || 2),
            plaso_hasher: blueprintSettings.plaso_hasher === 'none' ? '' : (blueprintSettings.plaso_hasher || ''),
            plaso_hasher_size: String(blueprintSettings.plaso_hasher_size || 100)
        },
        onProgress: (info) => {
            // Progress is tracked in workflow logs, no need to update UI here
        },
        // The form was reset when the server took the file; it can hold the next one now.
        onSuccess: () => {},
        onError: (error) => {
            // The workflow logs it too. The user can be on a different page by now.
            uiNotice(`Upload failed: ${error.message}`, 'error');
            resetTimesketchUpload();
        },
        onCancel: () => resetTimesketchUpload(),   // the System-workspace guard, or Stop
        // Switch to Workflows to watch progress once the server took the file:
        // a refusal then shows here, not after the page has moved on (C-071).
        onAccepted: () => {
            resetTimesketchUpload();
            switchTab('workflows');
        }
    });

    uploader.upload(tsSelectedFile);
}

// Reset upload UI
function resetTimesketchUpload() {
    const label = document.getElementById('ts-upload-label');
    const dropzoneText = document.getElementById('ts-dropzone-text');
    const fileInput = document.getElementById('ts-kape-file');
    const uploadBtn = document.getElementById('ts-upload-btn');

    tsSelectedFile = null;
    // uploadKapeToTimesketch disables the button; nothing turned it back on,
    // so a second upload in the same session needed a page reload.
    if (uploadBtn) {
        uploadBtn.disabled = false;
        uploadBtn.classList.remove('opacity-50', 'cursor-not-allowed');
    }
    if (label) label.textContent = 'Upload and import';
    dropzoneText.textContent = 'Click to select a ZIP file, or drag it here';
    if (fileInput) fileInput.value = '';
}
