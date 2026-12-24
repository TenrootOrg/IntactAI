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

// Handle blueprint selection change.
//
// In Upload Triage mode the operator has already collected the
// artifacts (KAPE or Velociraptor offline) — the blueprint's
// kape_target setting only matters during live collection, so the
// "Triage: _KapeTriage" badge is misleading noise in upload mode.
// Hide it (and tweak the descriptor sentence above the badges)
// when the current mode is `upload`.
function onTimesketchBlueprintChange() {
    const select = document.getElementById('timesketch-blueprint-select');
    const infoDiv = document.getElementById('timesketch-blueprint-info');
    const kapeSpan = document.getElementById('ts-blueprint-kape');
    const plasoSpan = document.getElementById('ts-blueprint-plaso');
    const descP = select ? select.parentElement.querySelector('p.text-xs') : null;

    if (!select || !infoDiv) return;

    const blueprintId = select.value;
    const blueprint = window.timesketchBlueprintsCache.find(bp => bp.id === blueprintId);

    if (!blueprint || !blueprint.settings) {
        infoDiv.classList.add('hidden');
        return;
    }

    const modeEl = document.querySelector('input[name="ts-mode"]:checked');
    const isUpload = modeEl && modeEl.value === 'upload';

    if (isUpload) {
        kapeSpan.classList.add('hidden');
        if (descP) descP.textContent = 'Select a blueprint. It sets the Plaso configuration.';
    } else {
        kapeSpan.classList.remove('hidden');
        kapeSpan.textContent = `Triage: ${blueprint.settings.kape_target || 'not set'}`;
        if (descP) descP.textContent = 'Select a blueprint. It sets the triage target and the Plaso configuration.';
    }
    plasoSpan.textContent = `Plaso: ${blueprint.settings.plaso_parser || 'not set'}`;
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
}

// Get current blueprint settings
function getTimesketchBlueprintSettings() {
    const select = document.getElementById('timesketch-blueprint-select');
    if (!select) return null;

    const blueprintId = select.value;
    const blueprint = window.timesketchBlueprintsCache.find(bp => bp.id === blueprintId);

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
function selectAllTimeSketchClients() { timesketchClientManager.selectAll(true); }
function deselectAllTimeSketchClients() { timesketchClientManager.selectAll(false); }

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

// Run TimeSketch workflow
async function runTimeSketchWorkflow() {
    // The selection is the manager's Set, not the ticked boxes: a client hidden
    // by a filter (or past the rendered page) used to be silently dropped.
    const clientIds = timesketchClientManager.getSelected();

    if (clientIds.length === 0) {
        alert('Select at least one machine.');
        return;
    }

    // Get blueprint settings
    const blueprintSettings = getTimesketchBlueprintSettings();
    if (!blueprintSettings) {
        alert('Select a blueprint.');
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
        alert('Timeout (s) must be a whole number between 60 and 604800 (7 days).');
        return;
    }
    const cpuLimit = runValue('ts-run-cpu', blueprintSettings.cpu_limit || 50);
    if (!Number.isInteger(cpuLimit) || cpuLimit < 1 || cpuLimit > 100) {
        alert('CPU (%) must be a whole number between 1 and 100.');
        return;
    }
    const monitorTimeout = timeoutSeconds;   // wait as long as the collection may run

    // Plaso settings from blueprint
    const plasoParser = blueprintSettings.plaso_parser;
    const plasoWorkers = blueprintSettings.plaso_workers;
    const plasoHasher = blueprintSettings.plaso_hasher === 'none' ? '' : blueprintSettings.plaso_hasher;
    const plasoHasherSizeMb = blueprintSettings.plaso_hasher_size;

    const blueprintName = document.getElementById('timesketch-blueprint-select').selectedOptions[0]?.text || 'Unknown';

    if (!await confirmOtherModule('timesketch')) return;

    // This dialog always asks, so it is the confirmMany guard too. It names the
    // count and the first 10 hosts: listing all 1,000 (~15 KB) pushed the
    // settings below off-screen.
    if (!confirm(`Start triage collection and TimeSketch import for ${clientIds.length} machine(s)?\n\nBlueprint: ${blueprintName}\nMachines: ${timesketchClientManager.describeSelected()}\nTriage Target: ${kapeTarget}\nPlaso Parser: ${plasoParser}\nCollection Timeout: ${timeoutSeconds}s\nCPU Limit: ${cpuLimit}%\nSketch: ${sketchName} (sketch of the case; the first import creates it)`)) {
        return;
    }

    try {
        const blueprintId = document.getElementById('timesketch-blueprint-select').value;

        // One backend call → one workflow row. The /api/timesketch/start-multi
        // endpoint creates a single run_id, kicks off KAPE on all clients in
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
            alert(`The workflow did not start: ${result.error || 'Unknown error'}`);
            return;
        }

        switchTab('workflows');
        if (result.warning) alert(`The workflow started.\n\n${result.warning}.`);

    } catch (error) {
        alert(`The workflow did not start: ${error.message}`);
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
    automation: 'Run a triage collection on machines and import it into TimeSketch as a timeline',
    upload: 'Import a triage collection or Velociraptor collection that you already have as a timeline',
};

function setTimesketchMode(mode) {
    const radio = document.querySelector(`input[name="ts-mode"][value="${mode}"]`);
    if (!radio) return;
    radio.checked = true;
    toggleTimesketchMode();
}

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
    // Re-render the blueprint badges + descriptor so the KAPE-triage
    // badge appears/disappears the instant the operator switches modes.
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
        dropzone.classList.add('border-purple-500', 'bg-purple-500/10');
    });

    dropzone.addEventListener('dragleave', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-purple-500', 'bg-purple-500/10');
    });

    dropzone.addEventListener('drop', (e) => {
        e.preventDefault();
        e.stopPropagation();
        dropzone.classList.remove('border-purple-500', 'bg-purple-500/10');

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

    if (!file.name.toLowerCase().endsWith('.zip')) {
        alert('Select a ZIP file.');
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
    nameEl.className = 'text-purple-400 font-medium';
    nameEl.textContent = file.name;
    const sizeEl = document.createElement('span');
    sizeEl.className = 'text-xs';
    sizeEl.textContent = sizeStr;
    dropzoneText.replaceChildren(nameEl, document.createElement('br'), sizeEl);
}

// Upload triage file using tus protocol
async function uploadKapeToTimesketch() {
    if (!tsSelectedFile) {
        alert('Select a triage collection file.');
        return;
    }

    // Get blueprint settings
    const blueprintSettings = getTimesketchBlueprintSettings();
    if (!blueprintSettings) {
        alert('Select a blueprint.');
        return;
    }

    if (!await confirmOtherModule('timesketch')) return;

    const sketchName = (document.querySelector('.ts-case-sketch')?.textContent || '').trim();   // display only, as above

    // Show progress UI
    const progressDiv = document.getElementById('ts-upload-progress');
    const progressBar = document.getElementById('ts-upload-bar');
    const progressPercent = document.getElementById('ts-upload-percent');
    const progressStatus = document.getElementById('ts-upload-status');
    const filenameEl = document.getElementById('ts-upload-filename');
    const uploadBtn = document.getElementById('ts-upload-btn');

    progressDiv.classList.remove('hidden');
    filenameEl.textContent = tsSelectedFile.name;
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
        onSuccess: () => {
            // Upload complete - workflow will continue in background
            resetTimesketchUpload();
        },
        onError: (error) => {
            // Error will be logged in workflow, but show alert for immediate feedback
            alert(`Upload failed: ${error.message}`);
            resetTimesketchUpload();
        },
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
    const progressDiv = document.getElementById('ts-upload-progress');
    const progressBar = document.getElementById('ts-upload-bar');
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
    progressDiv.classList.add('hidden');
    progressBar.style.width = '0%';
    dropzoneText.textContent = 'Click to select a ZIP file, or drag it here';
    if (fileInput) fileInput.value = '';
}
