/**
 * Velociraptor Module - Artifacts, hunts, offline collectors
 */

// Artifact mapping
const artifactNames = {
    'bestpractice': 'Custom.Intact.AI.BestPractice'
};

// Run artifact hunt
async function runArtifact(artifactId) {
    const artifactName = artifactNames[artifactId] || artifactId;

    const hash = `#/hunts/new?artifact=${encodeURIComponent(artifactName)}`;
    const veloUrl = window.VeloOrg ? window.VeloOrg.guiUrl(hash)      // in the top-bar org
        : `https://${window.baseHost}/velociraptor/app/index.html${hash}`;

    if (confirm(`Intact opens Velociraptor to create a hunt for ${artifactName}.\n\nContinue?`)) {
        window.open(veloUrl, '_blank');

        const statusEl = document.getElementById(`${artifactId}-status`);
        statusEl.classList.remove('hidden');
        statusEl.innerHTML = '<span class="text-blue-400">→ Velociraptor opens the page for the new hunt.</span>';
    }
}


// BestPractice Hunt Functions
function toggleAllBestPractice(checked) {
    document.querySelectorAll('.bestpractice-checkbox').forEach(cb => cb.checked = checked);
    updateBestPracticeCount();
}

function updateBestPracticeCount() {
    const count = document.querySelectorAll('.bestpractice-checkbox:checked').length;
    document.getElementById('bestpractice-count').textContent = count;
}

async function runBestPracticeHunts() {
    const blueprintId = document.getElementById('bestpractice-blueprint-select').value;
    if (!blueprintId) {
        alert('Select a blueprint first.');
        return;
    }

    const blueprint = await getBlueprintById(blueprintId, 'velociraptor');
    if (!blueprint || !blueprint.artifacts || blueprint.artifacts.length === 0) {
        alert('The selected blueprint has no artifacts.');
        return;
    }

    const artifacts = blueprint.artifacts;
    const expireMinutes = blueprint.settings?.hunt_expiry || 120;
    const timeoutSeconds = blueprint.settings?.timeout || 3600;
    const cpuLimit = blueprint.settings?.cpu_limit || 50;

    if (!confirm(`Run "${blueprint.name}" (${artifacts.length} artifacts)?\n\nExpiry: ${expireMinutes} minutes\nTimeout: ${timeoutSeconds} seconds\nCPU Limit: ${cpuLimit}%`)) {
        return;
    }

    const statusDiv = document.getElementById('bestpractice-status');
    statusDiv.classList.remove('hidden');
    statusDiv.innerHTML = '<span class="text-yellow-400">Intact starts the hunts…</span>';

    try {
        const response = await fetch('/api/velociraptor/bestpractice', {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({
                artifacts: artifacts,
                blueprint_name: blueprint.name,
                expire_minutes: expireMinutes,
                timeout_seconds: timeoutSeconds,
                cpu_limit: cpuLimit
            })
        });

        const data = await response.json();
        if (response.ok) {
            const huntId = escapeHtml(data.hunt_id || '');
            statusDiv.innerHTML = `<span class="text-green-400">Bulk hunt created${huntId ? ': ' + huntId : ''} (${artifacts.length} artifacts). Workflows opens now.</span>`;

            setTimeout(() => {
                switchTab('workflows');
                loadWorkflows();
                statusDiv.classList.add('hidden');
            }, 1500);
        } else {
            statusDiv.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(data.error)}</span>`;
        }
    } catch (error) {
        statusDiv.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(error.message)}</span>`;
    }
}

async function showBestPracticeStatus() {
    const statusDiv = document.getElementById('bestpractice-status');
    statusDiv.classList.remove('hidden');
    statusDiv.innerHTML = '<span class="text-gray-400">Intact gets the hunt list…</span>';

    try {
        const response = await fetch('/api/velociraptor/hunts/status');
        const data = await response.json();
        if (response.ok && data.hunts) {
            const huntList = data.hunts.slice(0, 5).map(h =>
                `${escapeHtml(h.description || h.hunt_id)}: ${escapeHtml(h.state || 'unknown')}`
            ).join('<br>');
            statusDiv.innerHTML = huntList || '<span class="text-gray-400">No recent hunts</span>';
        } else {
            statusDiv.innerHTML = '<span class="text-gray-400">No hunt status available</span>';
        }
    } catch (error) {
        statusDiv.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(error.message)}</span>`;
    }
}

// ============================================================================
// Offline Collector Functions
// ============================================================================

let offlineConfigs = [];
let selectedImportFile = null;

async function switchOfflineTab(tabName) {
    console.log('[Velociraptor] switchOfflineTab:', tabName);
    document.querySelectorAll('.offline-tab-content').forEach(tab => {
        tab.classList.add('hidden');
    });
    // The markup's blue active style (purple was added and the blue never
    // removed, so Generate carried both after a switch, GUI audit C-033).
    document.querySelectorAll('[id^="offline-tab-btn-"]').forEach(btn => {
        btn.classList.remove('text-blue-400', 'border-b-2', 'border-blue-400', 'text-purple-400', 'border-purple-400');
        btn.classList.add('text-gray-400');
    });
    document.getElementById(`offline-tab-${tabName}`).classList.remove('hidden');
    const activeBtn = document.getElementById(`offline-tab-btn-${tabName}`);
    activeBtn.classList.add('text-blue-400', 'border-b-2', 'border-blue-400');
    activeBtn.classList.remove('text-gray-400');

    if (tabName === 'generate') await populateConfigDropdown();
}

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

// Toggle the encryption inputs + explainer based on the selected scheme.
function onOfflineEncSchemeChange(scheme) {
    const pwWrap = document.getElementById('offline-enc-password-wrap');
    const expl = document.getElementById('offline-enc-explain');
    const explText = document.getElementById('offline-enc-explain-text');
    const explain = {
        password: "Symmetric: one password encrypts and decrypts. This is the simplest option. You can import on any server with the same password. All persons who import use this password, so protect it.",
        x509: "Asymmetric: uses the certificate of THIS Intact server (the CA in data/velociraptor). The server decrypts automatically on import. No password is necessary. To import on a DIFFERENT server, copy data/velociraptor (the CA) to it, or use Password."
    };
    if (pwWrap) pwWrap.classList.toggle('hidden', scheme !== 'password');
    if (expl && explText) {
        if (explain[scheme]) { explText.textContent = explain[scheme]; expl.classList.remove('hidden'); }
        else expl.classList.add('hidden');
    }
}

async function generateOfflineCollector() {
    const configId = document.getElementById('offline-gen-config').value;
    // The radio group encodes both OS and variant in a single value
    // formatted "os:variant" (e.g. "linux:musl"). Six valid pairs
    // total — see the index.html "Target build" block. No JS filtering
    // is needed because the impossible combos simply aren't listed.
    const targetVal = document.querySelector('input[name="offline-gen-target"]:checked')?.value || 'windows:standard';
    const [os, variant] = targetVal.split(':');

    if (!configId) {
        alert('Select a blueprint.');
        return;
    }

    const statusEl = document.getElementById('offline-gen-status');
    statusEl.classList.remove('hidden');
    const variantTag = variant === 'standard'
        ? ''
        : ` <span class="text-${variant === 'legacy' ? 'purple' : 'orange'}-400">(${variant})</span>`;
    statusEl.innerHTML = `<span class="text-yellow-400">Collector generation for ${os} in progress...</span>${variantTag}`;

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
                alert('No-progress timeout must be between 60 and 86400 seconds (or empty for the default).');
                statusEl.classList.add('hidden'); return;
            }
            body.progress_timeout = pt;
        }

        // Optional container encryption
        const encScheme = document.getElementById('offline-enc-scheme')?.value || 'none';
        if (encScheme === 'password') {
            const pw = document.getElementById('offline-enc-password')?.value || '';
            if (!pw) { alert('Enter an encryption password (or set Encryption to None).'); statusEl.classList.add('hidden'); return; }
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
            statusEl.innerHTML = `<span class="text-green-400">✓ Generation started.</span><br><span class="text-gray-400">See the progress in Workflows. When the workflow is completed, click it to see the download link.</span>`;
            // Switch to workflows view after a longer delay
            setTimeout(() => {
                Alpine.store('app').switchTab('workflows');
            }, 2500);
        } else {
            statusEl.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(data.error || 'Generation failed')}</span>`;
        }
    } catch (error) {
        statusEl.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(error.message)}</span>`;
    }
}

// Handle file selection for offline import
function handleOfflineFileSelect(event) {
    const file = event.target.files[0];
    if (file) {
        if (!file.name.toLowerCase().endsWith('.zip')) {
            alert('Select a ZIP file.');
            return;
        }
        selectedImportFile = file;
        const dropzoneText = document.getElementById('offline-dropzone-text');
        const sizeStr = formatBytes(file.size);
        dropzoneText.innerHTML = `<span class="text-blue-400 font-medium">${escapeHtml(file.name)}</span><br><span class="text-xs">${sizeStr}</span>`;
        document.getElementById('offline-import-btn').disabled = false;
    }
}

// Legacy function for backward compatibility
function handleFileSelect(event) {
    handleOfflineFileSelect(event);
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
        alert('Select a file to import.');
        return;
    }

    // Show progress UI
    const progressDiv = document.getElementById('offline-upload-progress');
    const progressBar = document.getElementById('offline-upload-bar');
    const progressPercent = document.getElementById('offline-upload-percent');
    const progressSpeed = document.getElementById('offline-upload-speed');
    const filenameEl = document.getElementById('offline-upload-filename');
    const statusEl = document.getElementById('offline-import-status');
    const importBtn = document.getElementById('offline-import-btn');

    progressDiv.classList.remove('hidden');
    statusEl.classList.add('hidden');
    filenameEl.textContent = selectedImportFile.name;
    importBtn.disabled = true;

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
        onSuccess: () => {
            // Upload complete - workflow will continue in background
            resetOfflineImport();
        },
        onError: (error) => {
            // Error will be logged in workflow, but show alert for immediate feedback
            alert(`Upload failed: ${error.message}`);
            resetOfflineImport();
        }
    });

    // Start upload
    uploader.upload(selectedImportFile);

    // Immediately switch to Workflows tab to watch progress there
    resetOfflineImport();
    Alpine.store('app').switchTab('workflows');
}

// Reset offline import UI
function resetOfflineImport() {
    selectedImportFile = null;
    // Same ids importOfflineResults shows; the old offline-progress-* ids exist
    // nowhere, so the stale progress box never hid.
    const progressDiv = document.getElementById('offline-upload-progress');
    const progressBar = document.getElementById('offline-upload-bar');
    const importBtn = document.getElementById('offline-import-btn');
    const dropzoneText = document.getElementById('offline-dropzone-text');
    const fileInput = document.getElementById('offline-import-file');

    if (progressDiv) progressDiv.classList.add('hidden');
    if (progressBar) progressBar.style.width = '0%';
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
        statusDiv.innerHTML = '<span class="text-red-400">Enter a flow ID, hunt ID or workflow ID.</span>';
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
        statusDiv.innerHTML = `<span class="text-red-400">Error: ${escapeHtml(error.message)}</span>`;
        btn.disabled = false;
    }
}
