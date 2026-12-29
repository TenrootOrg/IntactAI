/**
 * Velociraptor Module - Artifacts, hunts, offline collectors
 */

// ============================================================================
// Offline Collector Functions
// ============================================================================

let offlineConfigs = [];
let selectedImportFile = null;

// Load offline collector blueprints from unified forensics API
async function loadOfflineBlueprints() {
    console.log('[Velociraptor] loadOfflineBlueprints starting...');
    try {
        const response = await fetch('/api/blueprints/forensics');
        console.log('[Velociraptor] Blueprint API response status:', response.status);
        const data = await response.json();
        console.log('[Velociraptor] Blueprint API data:', data);
        if (response.ok && data.blueprints) {
            // Transform to config format for compatibility with existing code
            offlineConfigs = data.blueprints.map(bp => ({
                config_id: bp.id,
                config_name: bp.name,
                description: bp.description,
                artifacts: bp.artifacts,
                parameters: bp.settings,
                is_template: bp.is_default,
                blueprint_type: bp.blueprint_type
            }));
            console.log('[Velociraptor] Loaded', offlineConfigs.length, 'forensics blueprints as configs');
        } else {
            console.warn('[Velociraptor] Blueprint API returned error or no blueprints:', data);
        }
    } catch (error) {
        console.error('[Velociraptor] Error loading forensics blueprints:', error);
    }
}

// #offline-gen-config has ONE loader: loadOfflineCollectorBlueprints (blueprints.js,
// Velociraptor + Timesketch KAPE groups). This refilled the same select with a
// forensics-only list and another default, so what the operator got depended on
// click order and the KAPE entries came and went (GUI audit C-032). The name
// stays: the app store calls it on tab switch.
function populateConfigDropdown() {
    return loadOfflineCollectorBlueprints();
}

// Show the field and the note of the selected encryption.
function onOfflineEncSchemeChange(scheme) {
    document.getElementById('offline-enc-password-wrap')?.classList.toggle('hidden', scheme !== 'password');
    document.getElementById('offline-enc-x509-note')?.classList.toggle('hidden', scheme !== 'x509');
}

async function generateOfflineCollector() {
    const btn = document.getElementById('offline-gen-btn');
    uiClearErrors(btn.closest('.bg-gray-800'));
    const configId = document.getElementById('offline-gen-config').value;
    // The radio group encodes both OS and variant in a single value
    // formatted "os:variant" (e.g. "linux:musl"). Six valid pairs
    // total — see "Target build" in partials/velociraptor.html. No JS filtering
    // is needed because the impossible combos simply aren't listed.
    const targetVal = document.querySelector('input[name="offline-gen-target"]:checked')?.value || 'windows:standard';
    const [os, variant] = targetVal.split(':');

    if (!configId) {
        uiFieldError(document.getElementById('offline-gen-config'), 'Select a blueprint.');
        return;
    }

    const statusEl = document.getElementById('offline-gen-status');
    statusEl.classList.remove('hidden');
    statusEl.innerHTML = `<span class="text-yellow-400">Collector generation for ${{ windows: 'Windows', linux: 'Linux', darwin: 'macOS' }[os]} in progress…</span>`;
    const failed = reason => {
        statusEl.classList.add('hidden');
        uiFormError(btn, automationError('generate the collector', reason));
    };

    try {
        // Always use the install.sh-bundled binary (source=offline). The
        // backend still accepts an `online` mode for power-users hitting
        // the API directly, but the UI doesn't expose it — operators kept
        // hitting the GitHub button by accident.
        const body = { config_id: configId, os: os };
        if (variant === 'legacy') {
            body.legacy = true;
            body.legacy_source = 'offline';
        } else if (variant === 'musl') {
            body.musl = true;
        }

        // Optional per-build no-progress watchdog (seconds)
        const ptRaw = (document.getElementById('offline-progress-timeout')?.value || '').trim();
        if (ptRaw) {
            const pt = parseInt(ptRaw, 10);
            if (isNaN(pt) || pt < 60 || pt > 86400) {
                uiFieldError(document.getElementById('offline-progress-timeout'), 'No-progress timeout must be between 60 and 86400 seconds (or empty for the default).');
                statusEl.classList.add('hidden'); return;
            }
            body.progress_timeout = pt;
        }

        // Optional container encryption
        const encScheme = document.getElementById('offline-enc-scheme')?.value || 'none';
        if (encScheme === 'password') {
            const pw = document.getElementById('offline-enc-password')?.value || '';
            if (!pw) { uiFieldError(document.getElementById('offline-enc-password'), 'Enter an encryption password (or set Encryption to None).'); statusEl.classList.add('hidden'); return; }
            body.encryption_scheme = 'password';
            body.encryption_password = pw;
        } else if (encScheme === 'x509') {
            // Always this server's certificate (the CA in data/velociraptor); the
            // server auto-decrypts on import. No key input.
            body.encryption_scheme = 'x509';
        }

        const response = await fetch('/api/velociraptor/offline/generate', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        });

        const data = await response.json();
        if (response.ok && data.success) {
            statusEl.innerHTML = `<span class="text-green-400">Generation started.</span><br><span class="text-gray-400">See the progress in Workflows. Click the completed workflow to see the download link.</span>`;
            // Switch to workflows view after a longer delay
            setTimeout(() => {
                Alpine.store('app').switchTab('workflows');
            }, 2500);
        } else {
            failed(data.error);
        }
    } catch (error) {
        failed(error.message);
    }
}

// Handle file selection for offline import
function handleOfflineFileSelect(event) {
    const file = event.target.files[0];
    if (file) {
        const zone = document.getElementById('offline-dropzone');
        uiClearErrors(zone.parentNode);
        if (!file.name.toLowerCase().endsWith('.zip')) {
            // Later: the change event still goes up to the area, and it clears the error.
            setTimeout(() => uiFieldError(zone, 'Select a ZIP file.'));
            return;
        }
        selectedImportFile = file;
        const dropzoneText = document.getElementById('offline-dropzone-text');
        const sizeStr = formatBytes(file.size);
        dropzoneText.innerHTML = `<span class="text-blue-400 font-medium">${escapeHtml(file.name)}</span><br><span class="text-xs">${sizeStr}</span>`;
        document.getElementById('offline-import-btn').disabled = false;
    }
}

// Initialize offline import dropzone with drag & drop
function initOfflineImportDropzone() {
    const dropzone = document.getElementById('offline-dropzone');
    const fileInput = document.getElementById('offline-import-file');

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
            // Set file input and trigger handler
            const dataTransfer = new DataTransfer();
            dataTransfer.items.add(files[0]);
            fileInput.files = dataTransfer.files;
            handleOfflineFileSelect({ target: { files: [files[0]] } });
        }
    });
}

// Import offline collector results using tus protocol
function importOfflineResults() {
    if (!selectedImportFile) {
        uiFieldError(document.getElementById('offline-dropzone'), 'Select a file to import.');
        return;
    }

    // The button says that it works until the server took the file; Workflows
    // shows the progress of the upload.
    document.getElementById('offline-import-status').classList.add('hidden');
    document.getElementById('offline-import-label').textContent = 'In progress…';
    document.getElementById('offline-import-btn').disabled = true;

    // Optional decryption password for an encrypted collection (sent via tus
    // metadata to the import hook). Empty for unencrypted collections.
    const importPw = document.getElementById('offline-import-password')?.value || '';
    const importMeta = importPw ? { password: importPw } : {};

    // Create uploader - progress is tracked in Workflows tab via tus hooks
    const uploader = new TusUploader({
        purpose: 'velociraptor',
        metadata: importMeta,
        onProgress: (info) => {
            // Progress is tracked in workflow logs, no need to update UI here
        },
        // The form was reset when the server took the file; it can hold the next one now.
        onSuccess: () => {},
        onError: (error) => {
            // The workflow logs it too. The user can be on a different page by now.
            uiNotice(`Upload failed: ${error.message}`, 'error');
            resetOfflineImport();
        },
        onCancel: () => resetOfflineImport(),      // the System-workspace guard, or Stop
        // To Workflows once the server took the file, like the Timesketch upload:
        // a refusal then shows here, not after the page has moved on (C-071).
        onAccepted: () => {
            resetOfflineImport();
            Alpine.store('app').switchTab('workflows');
        }
    });

    // Start upload
    uploader.upload(selectedImportFile);
}

// Reset offline import UI
function resetOfflineImport() {
    selectedImportFile = null;
    const label = document.getElementById('offline-import-label');
    const importBtn = document.getElementById('offline-import-btn');
    const dropzoneText = document.getElementById('offline-dropzone-text');
    const fileInput = document.getElementById('offline-import-file');

    if (label) label.textContent = 'Import results';
    if (importBtn) importBtn.disabled = false;
    if (dropzoneText) dropzoneText.textContent = 'Click to select a ZIP file, or drag it here';
    if (fileInput) fileInput.value = '';
}

// Initialize dropzone once the Velociraptor partial (which holds the offline
// import UI) has been injected into the DOM.
document.addEventListener('partials:ready', () => {
    setTimeout(initOfflineImportDropzone, 100);
});


// =============================================================================
// Add by ID — adopt an existing Velociraptor flow/hunt into the active case
// =============================================================================
//
// Starts no collection. The backend reads results the Velociraptor server
// already holds for this id, keeps only the artifacts fusion has mappers for,
// and files it as a normal workflow run tagged to the active case — so progress,
// the full per-artifact log and Stop all live in the Workflows tab like every
// other module, rather than in a second progress UI here.
async function adoptVelociraptorId() {
    const idInput = document.getElementById('adopt-id');
    const statusDiv = document.getElementById('adopt-status');
    const btn = document.getElementById('adopt-btn');

    const ident = (idInput?.value || '').trim();

    statusDiv.classList.remove('hidden');

    if (!ident) {
        statusDiv.classList.add('hidden');
        uiFieldError(idInput, 'Enter a flow ID, hunt ID or workflow ID.');
        return;
    }

    btn.disabled = true;
    statusDiv.innerHTML = '<span class="text-yellow-400">Start in progress…</span>';

    try {
        const response = await fetch('/api/velociraptor/adopt', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ id: ident })
        });

        const data = await response.json();

        if (response.ok) {
            let msg;
            if (Array.isArray(data.runs)) {
                // A workflow id: one adopt run per flow (or the hunt) it collected.
                const n = data.runs.length;
                const already = (data.skipped || []).length;
                msg = `Intact adds ${n} collection${n === 1 ? '' : 's'} from ${escapeHtml(data.from_run || ident)} to the case`
                    + (already ? ` (${already} already there)` : '') + '. Workflows opens now.';
            } else {
                const kind = data.kind === 'hunt' ? 'Hunt' : 'Flow';
                msg = `${kind} ${escapeHtml(data.id || ident)} added to the case. Workflows opens now.`;
            }
            statusDiv.innerHTML = `<span class="text-green-400">${msg}</span>`;
            idInput.value = '';
            setTimeout(() => {
                switchTab('workflows');
                loadWorkflows();
                statusDiv.classList.add('hidden');
                btn.disabled = false;
            }, 1200);
            return;
        }

        // 409 = already in this case. Say which run holds it rather than a bare
        // error, so the operator can go straight to Fetch results on that row.
        statusDiv.innerHTML = `<span class="text-${response.status === 409 ? 'yellow' : 'red'}-400">`
            + `${escapeHtml(data.error || 'Request failed')}</span>`;
        btn.disabled = false;
    } catch (error) {
        statusDiv.innerHTML = `<span class="text-red-400">${escapeHtml(automationError('add this ID', error.message))}</span>`;
        btn.disabled = false;
    }
}
