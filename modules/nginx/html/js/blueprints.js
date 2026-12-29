/**
 * Blueprints Module - Unified blueprint management for Velociraptor, Agentic, Timesketch, and Offline Collector
 */

// Unified cache for all blueprint types
window.blueprintsCache = {
    velociraptor: null,
    agentic: null,
    timesketch: null,
    forensics: null
};

// Legacy compatibility - keep old variables as getters
Object.defineProperty(window, 'velociraptorBlueprintsCache', {
    get: () => window.blueprintsCache.velociraptor,
    set: (v) => window.blueprintsCache.velociraptor = v
});
Object.defineProperty(window, 'agenticBlueprintsCache', {
    get: () => window.blueprintsCache.agentic,
    set: (v) => window.blueprintsCache.agentic = v
});
Object.defineProperty(window, 'timesketchBlueprintsCache', {
    get: () => window.blueprintsCache.timesketch,
    set: (v) => window.blueprintsCache.timesketch = v
});
Object.defineProperty(window, 'forensicsBlueprintsCache', {
    get: () => window.blueprintsCache.forensics,
    set: (v) => window.blueprintsCache.forensics = v
});

// Helper functions for cache access
function getBlueprintCache(type) {
    return window.blueprintsCache[type] || null;
}

function setBlueprintCache(type, data) {
    window.blueprintsCache[type] = data;
}

// Dynamic artifact list - fetched from Velociraptor
let ALL_AVAILABLE_ARTIFACTS = [];
let artifactsCacheTimestamp = 0;
const ARTIFACTS_CACHE_TTL = 300000; // 5 minutes in milliseconds

/**
 * Load available artifacts from Velociraptor server.
 * Results are cached for 5 minutes.
 */
async function loadAvailableArtifacts(forceRefresh = false) {
    const now = Date.now();

    // Return cached data if fresh
    if (!forceRefresh && ALL_AVAILABLE_ARTIFACTS.length > 0 && (now - artifactsCacheTimestamp) < ARTIFACTS_CACHE_TTL) {
        return ALL_AVAILABLE_ARTIFACTS;
    }

    try {
        const url = forceRefresh ? '/api/velociraptor/artifacts?refresh=true' : '/api/velociraptor/artifacts';
        const response = await fetch(url);
        const data = await response.json();

        if (response.ok && data.artifacts) {
            // Extract just artifact names for the list
            ALL_AVAILABLE_ARTIFACTS = data.artifacts.map(a => a.name);
            artifactsCacheTimestamp = now;
            console.log(`[Blueprints] Loaded ${ALL_AVAILABLE_ARTIFACTS.length} artifacts from Velociraptor`);
            return ALL_AVAILABLE_ARTIFACTS;
        }
    } catch (error) {
        console.error('[Blueprints] Error loading artifacts:', error);
    }

    // Return existing cache if fetch failed
    if (ALL_AVAILABLE_ARTIFACTS.length > 0) {
        console.warn('[Blueprints] Using stale artifact cache');
        return ALL_AVAILABLE_ARTIFACTS;
    }

    // No list at all. Not a short built-in one: it looked like the full list, and a
    // save from it dropped every artifact of the blueprint that was not in it.
    return null;
}

// ============================================================================
// Core API Functions
// ============================================================================

const blueprintLoadFailed = {};       // type -> the last request failed (an empty list is not the same)

async function loadBlueprints(type) {
    blueprintLoadFailed[type] = false;
    try {
        const response = await fetch(`/api/blueprints/${type}`);
        const data = await response.json();
        if (response.ok && data.blueprints) {
            setBlueprintCache(type, data.blueprints);
            return data.blueprints;
        }
        blueprintLoadFailed[type] = true;
        return [];
    } catch (error) {
        blueprintLoadFailed[type] = true;
        console.error(`Error loading ${type} blueprints:`, error);
        return [];
    }
}

function clearAllBlueprintCaches() {
    Object.keys(window.blueprintsCache).forEach(type => {
        window.blueprintsCache[type] = null;
    });
}

async function populateBlueprintDropdown(selectId, defaultValue, type) {
    const select = document.getElementById(selectId);
    if (!select) return;

    const blueprints = getBlueprintCache(type) || await loadBlueprints(type);

    // For timesketch, show settings info instead of artifact count
    if (type === 'timesketch') {
        select.innerHTML = '<option value="">-- Select Blueprint --</option>' +
            blueprints.map(bp => {
                const badge = bp.is_default ? '' : ' (Custom)';
                const kape = escapeHtml(bp.settings?.kape_target || 'no triage target');
                return `<option value="${escapeHtml(bp.id)}" ${defaultValue === bp.id ? 'selected' : ''}>${escapeHtml(bp.name)}${badge} [${kape}]</option>`;
            }).join('');
    } else {
        select.innerHTML = '<option value="">-- Select Blueprint --</option>' +
            blueprints.map(bp => {
                const badge = bp.is_default ? '' : ' (Custom)';
                const count = bp.artifacts ? bp.artifacts.length : 0;
                return `<option value="${escapeHtml(bp.id)}" ${defaultValue === bp.id ? 'selected' : ''}>${escapeHtml(bp.name)}${badge} (${count} artifacts)</option>`;
            }).join('');
    }
}

async function getBlueprintById(blueprintId, type) {
    if (!blueprintId) return null;

    const cache = getBlueprintCache(type);
    if (cache) {
        const found = cache.find(bp => bp.id === blueprintId);
        if (found) return found;
    }

    // For forensics type, fetch by blueprint_type stored in the blueprint
    if (type === 'forensics') {
        // Try from cache first
        const forensicsCache = window.forensicsBlueprintsCache || await loadBlueprints('forensics');
        const found = forensicsCache.find(bp => bp.id === blueprintId);
        if (found) return found;
    }

    try {
        const response = await fetch(`/api/blueprints/${type}/${encodeURIComponent(blueprintId)}`);
        if (response.ok) return await response.json();
    } catch (error) {
        console.error('Error fetching blueprint:', error);
    }
    return null;
}

// ============================================================================
// Blueprints Tab - Unified Management UI
// ============================================================================

// Cache for all blueprints
let allBlueprintsCache = [];

async function renderBlueprintsList() {
    const container = document.getElementById('blueprints-list');
    if (!container) return;

    // Load unified forensics blueprints (velociraptor + agentic combined) + timesketch + memory.
    // Memory blueprints expose a curated VolWeb plugin set per blueprint
    // (the operator picks one in the Memory page; YARA is a separate
    // checkbox there).
    const [forensicsBp, timesketchBp, memoryBp] = await Promise.all([
        loadBlueprints('forensics'),
        loadBlueprints('timesketch'),
        loadBlueprints('memory'),
    ]);

    // Combine all blueprints with type info and cache them
    // Forensics blueprints have blueprint_type set by API (velociraptor or agentic based on name)
    allBlueprintsCache = [
        ...forensicsBp.map(bp => ({
            ...bp,
            _type: 'velociraptor',
            _actualType: bp.blueprint_type || (bp.name?.includes('[Agentic]') ? 'agentic' : 'velociraptor')
        })),
        ...timesketchBp.map(bp => ({ ...bp, _type: 'timesketch', _actualType: 'timesketch' })),
        ...memoryBp.map(bp => ({ ...bp, _type: 'memory', _actualType: 'memory' })),
    ];

    // Apply current filter
    filterBlueprints();
}

function filterBlueprints() {
    const container = document.getElementById('blueprints-list');
    if (!container) return;

    const filterSelect = document.getElementById('blueprint-type-filter');
    const filterType = filterSelect ? filterSelect.value : 'all';

    const query = (document.getElementById('blueprint-search')?.value || '').toLowerCase().trim();

    // Filter blueprints based on selected type, then on the search text
    const filteredBlueprints = (filterType === 'all'
        ? allBlueprintsCache
        : filterType === 'agentic'
            ? allBlueprintsCache.filter(isAgenticBlueprint)
            : allBlueprintsCache.filter(bp => bp._type === filterType))
        .filter(bp => `${bp.name || ''} ${bp.description || ''}`.toLowerCase().includes(query));

    const failed = ['forensics', 'timesketch', 'memory'].some(t => blueprintLoadFailed[t])
        ? '<p class="text-red-400">Intact could not get the full blueprint list. Reload the page.</p>' : '';
    if (filteredBlueprints.length === 0) {
        container.innerHTML = failed || '<p class="text-gray-500">No blueprints found.</p>';
        return;
    }

    const group = (title, list) => list.length === 0 ? '' : `
        <section>
            <h3 class="font-semibold text-white mb-2" style="font-size:13px">${title}</h3>
            <div class="bg-gray-800 rounded-lg border border-gray-700 divide-y divide-gray-700">${list.map(bp => renderBlueprintCard(bp)).join('')}</div>
        </section>`;
    container.innerHTML = failed + group('Your blueprints', filteredBlueprints.filter(bp => !bp.is_default))
        + group('Default blueprints', filteredBlueprints.filter(bp => bp.is_default));
}

// The type filter is in the address: #blueprints/timesketch
function onBlueprintFilterChange() {
    const type = document.getElementById('blueprint-type-filter').value;
    Alpine.store('app').setSub('blueprints', type === 'all' ? '' : type);
    filterBlueprints();
}

function readBlueprintFilter() {
    const select = document.getElementById('blueprint-type-filter');
    if (!select) return;
    const type = Alpine.store('app').sub('blueprints');
    if (type && [...select.options].some(o => o.value === type)) select.value = type;
    onBlueprintFilterChange();
}

// Safely encode a value for interpolation into a single-quoted JS string
// literal that is itself embedded inside a double-quoted HTML attribute
// (e.g. onclick="fn('VALUE')"). bp.id is attacker-controlled (it can be set
// verbatim via POST /api/blueprints/<type>), so it must be neutralized
// against both the JS-string boundary (backslash/quote) and the outer HTML
// attribute boundary (", &, <, >) before being interpolated below.
function escapeJsAttr(value) {
    return String(value ?? '')
        .replace(/\\/g, '\\\\')
        .replace(/'/g, "\\'")
        .replace(/\n/g, '\\n')
        .replace(/\r/g, '\\r')
        .replace(/&/g, '&amp;')
        .replace(/"/g, '&quot;')
        .replace(/</g, '&lt;')
        .replace(/>/g, '&gt;');
}

// An agentic (collection) blueprint: the same rule as the backend's
// /api/blueprints/agentic. The old "[Agentic]" name prefix is gone, so the
// card and the filter could not tell them apart (GUI audit D-003).
function isAgenticBlueprint(bp) {
    return bp._type === 'velociraptor' && `${bp.name || ''} ${bp.id || ''}`.toLowerCase().includes('agentic');
}

// One row. Expiry, timeout and CPU are in the form. Every value from a blueprint is
// escaped: the API accepted any string in the settings once, and markup in
// kape_target ran in an Admin's session (GUI audit D-019). Old rows may hold it.
function renderBlueprintCard(bp) {
    const isDefault = bp.is_default;
    const actualType = bp._actualType || bp._type;  // Use actual type for API calls
    const count = (n, word) => `${n} ${word}${n === 1 ? '' : 's'}`;

    let typeLabel, content;
    if (bp._type === 'timesketch') {
        typeLabel = 'Timesketch';
        content = `Triage target: ${bp.settings?.kape_target || '_KapeTriage'}`;
    } else if (bp._type === 'memory') {
        const ps = bp.settings?.plugin_set || [];
        typeLabel = 'Volatile Memory';
        content = ps.length === 1 && ps[0] === '*' ? 'All available plugins'
            : ps.length === 0 ? 'YARA only' : count(ps.length, 'plugin');
    } else {
        typeLabel = isAgenticBlueprint(bp) ? 'Velociraptor Collection' : 'Velociraptor';
        content = count(bp.artifacts ? bp.artifacts.length : 0, 'artifact');
    }

    return `
    <div class="flex items-center justify-between gap-4 px-4 py-3">
        <div class="flex-1 min-w-0">
            <div class="flex flex-wrap items-center gap-3">
                <h4 class="font-semibold text-white break-all min-w-0"${bp.updated_by ? ` title="Last edited by ${escapeHtml(bp.updated_by)}"` : ''}>${escapeHtml(bp.name)}</h4>
                <span class="text-xs text-gray-400">${typeLabel}</span>
                <span class="text-xs text-gray-400 break-all">${escapeHtml(content)}</span>
            </div>
            ${bp.description ? `<p class="text-sm text-gray-400">${escapeHtml(bp.description)}</p>` : ''}
        </div>
        <div data-needs="write" class="flex gap-2 flex-shrink-0">
            ${!isDefault ? `<button onclick="editBlueprint('${escapeJsAttr(bp.id)}', '${actualType}')" class="text-xs bg-blue-700 hover:bg-blue-600 px-3 py-1.5 rounded">Edit</button>` : ''}
            <button onclick="editBlueprint('${escapeJsAttr(bp.id)}', '${actualType}', true)" ${isDefault ? `title="${DEFAULT_BLUEPRINT_READONLY_HINT}"` : ''} class="text-xs bg-gray-700 hover:bg-gray-600 px-3 py-1.5 rounded">Duplicate</button>
            ${!isDefault ? `<button onclick="deleteBlueprintById('${escapeJsAttr(bp.id)}', '${actualType}')" class="text-xs bg-red-700 hover:bg-red-600 px-3 py-1.5 rounded">Delete</button>` : ''}
        </div>
    </div>`;
}

// Defaults are re-synced from YAML on every backend start, so an edit to one
// reverted silently on the next restart (QA D9). The backend now refuses it;
// the card offers Duplicate instead, which opens the create form pre-filled.
const DEFAULT_BLUEPRINT_READONLY_HINT = 'You cannot edit a default blueprint. Duplicate it to make your own.';

// Track which type is being edited in the modal
window.currentBlueprintEditType = 'velociraptor';

// The blueprint form and the schedule form: ✕, Cancel and Escape ask only after an
// edit by the user. Values that the page fills in send no event, so they do not count,
// and a search or a view filter (data-view-only) is not an edit.
function markFormChanged(ev) {
    if (ev.target.closest('[data-view-only]')) return;
    if (ev.type === 'click' && !ev.target.closest('[data-act]')) return;      // the buttons that change a selection
    ev.currentTarget.dataset.changed = '1';
}

let _closeAsked = false;
async function mayCloseForm(id) {
    if (!document.getElementById(id).dataset.changed) return true;
    if (_closeAsked) return false;
    _closeAsked = true;
    try { return await uiAsk('Close the form?\n\nYou lose your changes.', { ok: 'Close', danger: true }); }
    finally { _closeAsked = false; }
}

// Open the form: no error and no "changed" mark from the last time.
function openBlueprintModal(title) {
    const modal = document.getElementById('blueprint-modal');
    delete modal.dataset.changed;
    uiClearErrors(modal);
    modal.classList.remove('hidden');
    document.getElementById('blueprint-modal-title').textContent = title;
}

// The API stores sizes in bytes; the form shows GB and MB. A division by a power of
// two is exact, so a value that the user did not change goes back as the same number.
const GB = 2 ** 30, MB = 2 ** 20;

// No field: Velociraptor ignores it. The stored value goes back unchanged.
let _blueprintMaxLogs = 1000000;

function showNewBlueprintModal() {
    window.currentBlueprintEditType = 'velociraptor';
    openBlueprintModal('New blueprint');
    _blueprintMaxLogs = 1000000;
    document.getElementById('blueprint-edit-id').value = '';
    document.getElementById('blueprint-name').value = '';
    document.getElementById('blueprint-description').value = '';

    // Clear search box
    const searchBox = document.getElementById('blueprint-artifact-search');
    if (searchBox) searchBox.value = '';
    // Reset the view filter too — a modal opened with "Selected only" left on
    // from the previous blueprint looks like an empty artifact list.
    const selOnly = document.getElementById('blueprint-artifact-selected-only');
    if (selOnly) selOnly.checked = false;

    // Show type selector for new blueprints
    const typeSelector = document.getElementById('blueprint-type-selector');
    if (typeSelector) {
        typeSelector.classList.remove('hidden');
        document.getElementById('blueprint-type').value = 'velociraptor';
    }

    // Show hunt settings, hide offline settings
    showSettingsForType('velociraptor');

    // Every field back to the markup's default. Only expiry/timeout/CPU were
    // reset, so the previous blueprint's Max Rows=1 or Timesketch target
    // silently went into the next new one (GUI audit D-015).
    document.querySelectorAll('#blueprint-modal input[type="number"], #blueprint-modal select').forEach(el => {
        if (el.tagName === 'SELECT') {
            el.querySelectorAll('option[data-added]').forEach(o => o.remove());
            const d = Array.from(el.options).findIndex(o => o.defaultSelected);
            el.selectedIndex = d < 0 ? 0 : d;
        } else {
            el.value = el.defaultValue;
        }
    });
    document.getElementById('blueprint-type').value = 'velociraptor';
    toggleHasherSize();

    populateModalArtifacts([]);
}

// Set a select to a stored value even when it is not one of the options: the
// select showed blank and Save silently replaced it with the first choice
// (GUI audit D-026). The extra option is removed on the next open.
function setBlueprintSelect(id, value, fallback) {
    const el = document.getElementById(id);
    if (!el) return;
    el.querySelectorAll('option[data-added]').forEach(o => o.remove());
    if (value && !Array.from(el.options).some(o => o.value === value)) {
        const o = document.createElement('option');
        o.value = value;
        o.textContent = value;
        o.dataset.added = '1';
        el.appendChild(o);
    }
    el.value = value || fallback;
}

function showSettingsForType(type) {
    const huntSettings = document.getElementById('blueprint-hunt-settings');
    const timesketchSettings = document.getElementById('blueprint-timesketch-settings');
    // Two new TS-only sections introduced for KAPE upload-cap fix.
    const tsFlowLimits = document.getElementById('blueprint-timesketch-flow-limits');
    const tsKapeEnv = document.getElementById('blueprint-timesketch-kape-env');
    const memorySettings = document.getElementById('blueprint-memory-settings');
    const artifactsSection = document.getElementById('blueprint-artifacts-section');

    // Hide all first
    if (huntSettings) huntSettings.classList.add('hidden');
    if (timesketchSettings) timesketchSettings.classList.add('hidden');
    if (tsFlowLimits) tsFlowLimits.classList.add('hidden');
    if (tsKapeEnv) tsKapeEnv.classList.add('hidden');
    if (memorySettings) memorySettings.classList.add('hidden');
    if (artifactsSection) artifactsSection.classList.remove('hidden');

    if (type === 'timesketch') {
        if (timesketchSettings) timesketchSettings.classList.remove('hidden');
        if (tsFlowLimits) tsFlowLimits.classList.remove('hidden');
        if (tsKapeEnv) tsKapeEnv.classList.remove('hidden');
        if (artifactsSection) artifactsSection.classList.add('hidden'); // No artifacts for timesketch
    } else if (type === 'memory') {
        if (memorySettings) memorySettings.classList.remove('hidden');
        if (artifactsSection) artifactsSection.classList.add('hidden'); // No Velociraptor artifacts for memory
    } else {
        if (huntSettings) huntSettings.classList.remove('hidden');
    }
}

function onBlueprintTypeChange() {
    const type = document.getElementById('blueprint-type').value;
    window.currentBlueprintEditType = type;
    showSettingsForType(type);
    blueprintArtifactsReady();

    // When switching INTO the memory type for a new blueprint, load the
    // plugin catalog into the checkbox grid with nothing pre-selected.
    // (editBlueprint() handles the pre-populated case.)
    const editId = document.getElementById('blueprint-edit-id').value;
    if (type === 'memory' && !editId) {
        document.getElementById('blueprint-memory-cpu').value = 80;
        document.getElementById('blueprint-memory-max-bytes').value = 64;
        const allToggle = document.getElementById('blueprint-memory-all-plugins');
        if (allToggle) allToggle.checked = false;
        const search = document.getElementById('blueprint-memory-plugin-search');
        if (search) search.value = '';
        populateMemoryPluginCheckboxes([]);
    }
}

function closeBlueprintModal() {
    document.getElementById('blueprint-modal').classList.add('hidden');
}

async function cancelBlueprintModal() {
    if (await mayCloseForm('blueprint-modal')) closeBlueprintModal();
}

// Escape closes the modal like Cancel.
if (!window._blueprintModalEscBound) {
    window._blueprintModalEscBound = true;
    document.addEventListener('keydown', (e) => {
        const m = document.getElementById('blueprint-modal');
        if (e.key === 'Escape' && m && !m.classList.contains('hidden')) cancelBlueprintModal();
    });
}

async function editBlueprint(blueprintId, type, duplicate = false) {
    window.currentBlueprintEditType = type || 'velociraptor';
    // Edit opens what is stored now, not the list as it loaded minutes ago: a
    // colleague may have saved since, and the form's version must be theirs.
    const fresh = duplicate ? null : await fetch(`/api/blueprints/${type}/${encodeURIComponent(blueprintId)}`)
        .then(r => (r.ok ? r.json() : null)).catch(() => null);
    const bp = (fresh && fresh.id === blueprintId) ? fresh : await getBlueprintById(blueprintId, type);
    if (!bp) { uiNotice('Intact could not open the blueprint. Reload the page.', 'error'); return; }

    // Duplicate = the same pre-filled form with no edit id, so Save POSTs a new
    // custom blueprint of the same type.
    openBlueprintModal((duplicate ? 'Duplicate blueprint: ' : 'Edit blueprint: ') + bp.name);
    _blueprintMaxLogs = bp.settings?.flow_max_logs ?? 1000000;
    document.getElementById('blueprint-edit-id').value = duplicate ? '' : bp.id;
    _blueprintEditVersion = bp.updated_at ?? null;
    document.getElementById('blueprint-name').value = duplicate ? `${bp.name || ''} (copy)` : (bp.name || '');
    document.getElementById('blueprint-description').value = bp.description || '';

    // Clear search box
    const searchBox = document.getElementById('blueprint-artifact-search');
    if (searchBox) searchBox.value = '';
    // Reset the view filter too — a modal opened with "Selected only" left on
    // from the previous blueprint looks like an empty artifact list.
    const selOnly = document.getElementById('blueprint-artifact-selected-only');
    if (selOnly) selOnly.checked = false;

    // Hide type selector when editing (can't change type)
    const typeSelector = document.getElementById('blueprint-type-selector');
    if (typeSelector) {
        typeSelector.classList.add('hidden');
    }

    // Show appropriate settings
    showSettingsForType(type);

    if (type === 'timesketch') {
        setBlueprintSelect('blueprint-ts-kape', bp.settings?.kape_target, '_KapeTriage');
        setBlueprintSelect('blueprint-ts-plaso', bp.settings?.plaso_parser, 'win7');
        document.getElementById('blueprint-ts-workers').value = bp.settings?.plaso_workers || 2;
        document.getElementById('blueprint-ts-timeout').value = bp.settings?.collection_timeout || 10000;
        document.getElementById('blueprint-ts-cpu').value = bp.settings?.cpu_limit || 50;
        setBlueprintSelect('blueprint-ts-hasher', bp.settings?.plaso_hasher, 'none');
        document.getElementById('blueprint-ts-maxsize').value = bp.settings?.plaso_hasher_size || 100;
        // Flow resource limits (TS path uses collect_client). Defaults match the
        // backend's settings.get(...) fallbacks so the UI surfaces the real values.
        document.getElementById('blueprint-ts-flow-max-rows').value = bp.settings?.flow_max_rows ?? 10000000;
        document.getElementById('blueprint-ts-flow-max-upload-mb').value = bp.settings?.flow_max_upload_mb ?? 51200;
        // KAPE artifact env params (env=dict() in the VQL).
        document.getElementById('blueprint-ts-kape-max-file-size').value = (bp.settings?.kape_max_file_size ?? 10 * GB) / GB;
        document.getElementById('blueprint-ts-kape-max-hash-size').value = (bp.settings?.kape_max_hash_size ?? 0) / MB;
        setBlueprintSelect('blueprint-ts-kape-collection-policy', bp.settings?.kape_collection_policy, 'ExcludeSigned');
        toggleHasherSize();
    } else if (type === 'memory') {
        const pluginSet = bp.settings?.plugin_set || [];
        document.getElementById('blueprint-memory-cpu').value = bp.settings?.cpu_limit ?? 50;
        document.getElementById('blueprint-memory-max-bytes').value = (bp.settings?.max_bytes ?? 64 * GB) / GB;
        await populateMemoryPluginCheckboxes(pluginSet);
    } else {
        document.getElementById('blueprint-expiry').value = bp.settings?.hunt_expiry || 120;
        document.getElementById('blueprint-timeout').value = bp.settings?.timeout || 3600;
        document.getElementById('blueprint-cpu').value = bp.settings?.cpu_limit || 50;
        // Flow resource limits (Velociraptor / Agentic — applied to hunt() VQL).
        document.getElementById('blueprint-flow-max-rows').value = bp.settings?.flow_max_rows ?? 10000000;
        document.getElementById('blueprint-flow-max-upload-mb').value = bp.settings?.flow_max_upload_mb ?? 51200;
    }

    populateModalArtifacts(bp.artifacts || []);
}

// ============================================================================
// Memory blueprint plugin catalog (used by the memory editor checkbox grid)
// ============================================================================

// Cached catalog (grouped by purpose). Loaded once per page session;
// the catalog ships with the backend so it doesn't change between
// blueprint edits.
let memoryPluginCatalogCache = null;

async function loadMemoryPluginCatalog() {
    if (memoryPluginCatalogCache) return memoryPluginCatalogCache;
    try {
        const r = await fetch('/api/memory/available_plugins');
        const j = await r.json();
        memoryPluginCatalogCache = j.groups || [];
    } catch (e) {
        console.error('Failed to load memory plugin catalog:', e);
        memoryPluginCatalogCache = [];
    }
    return memoryPluginCatalogCache;
}

async function populateMemoryPluginCheckboxes(selectedPlugins) {
    const container = document.getElementById('blueprint-memory-plugin-list');
    if (!container) return;

    const selected = new Set(selectedPlugins || []);
    const allToggle = document.getElementById('blueprint-memory-all-plugins');

    // The `['*']` marker means "every plugin VolWeb advertises" — flip
    // the dedicated toggle and clear the per-plugin checkboxes since
    // they'd be ignored at run time anyway.
    if (selected.size === 1 && selected.has('*')) {
        if (allToggle) allToggle.checked = true;
        selected.clear();
    } else if (allToggle) {
        allToggle.checked = false;
    }

    container.innerHTML = '<p class="text-gray-500 text-sm">Intact gets the plugin list…</p>';
    const groups = await loadMemoryPluginCatalog();

    if (!groups.length) {
        container.innerHTML = '<p class="text-red-400 text-sm">Error: the plugin catalog is not available.</p>';
        return;
    }

    container.innerHTML = groups.map(g => `
        <div class="memory-plugin-group">
            <div class="font-semibold mt-2 mb-1" style="font-size:13px">${escapeHtml(g.label)}</div>
            ${g.plugins.map(p => {
                const shortName = escapeHtml(p.split('.').slice(-1)[0]);  // last segment, e.g. "PsList"
                const safeP = escapeHtml(p);
                return `
                <label class="memory-plugin-row flex items-center gap-2 text-xs text-white hover:bg-gray-800 px-2 py-1 rounded cursor-pointer"
                       data-name="${escapeHtml(p.toLowerCase())}">
                    <input type="checkbox" class="blueprint-memory-plugin-cb" value="${safeP}"
                           ${selected.has(p) ? 'checked' : ''}
                           onchange="updateMemoryPluginCount()">
                    <span class="text-purple-200 font-mono">${shortName}</span>
                    <span class="text-gray-500 truncate">${safeP}</span>
                </label>
                `;
            }).join('')}
        </div>
    `).join('');

    onMemoryAllPluginsToggle();   // sets disabled state of per-row checkboxes
    updateMemoryPluginCount();
}

function updateMemoryPluginCount() {
    const checked = document.querySelectorAll('.blueprint-memory-plugin-cb:checked').length;
    const total = document.querySelectorAll('.blueprint-memory-plugin-cb').length;
    const checkedEl = document.getElementById('blueprint-memory-plugin-count');
    const totalEl = document.getElementById('blueprint-memory-plugin-total');
    if (checkedEl) checkedEl.textContent = checked;
    if (totalEl) totalEl.textContent = total;
}

function toggleAllMemoryPlugins(check) {
    // "All available" toggle wins — if it's on, individual checkboxes
    // are disabled and toggling them would be misleading.
    const allToggle = document.getElementById('blueprint-memory-all-plugins');
    if (allToggle && allToggle.checked) return;
    document.querySelectorAll('.blueprint-memory-plugin-cb').forEach(cb => {
        // Respect search-hidden rows — only toggle visible ones, so the
        // search box's filter doubles as a scope selector.
        const row = cb.closest('.memory-plugin-row');
        if (row && row.classList.contains('hidden')) return;
        cb.checked = check;
    });
    updateMemoryPluginCount();
}

function filterMemoryPluginList() {
    const q = (document.getElementById('blueprint-memory-plugin-search').value || '').toLowerCase().trim();
    document.querySelectorAll('.memory-plugin-row').forEach(row => {
        const name = row.dataset.name || '';
        row.classList.toggle('hidden', q !== '' && !name.includes(q));
    });
    // Hide group headers whose rows are all hidden so the list doesn't
    // show empty section labels.
    document.querySelectorAll('.memory-plugin-group').forEach(g => {
        const anyVisible = Array.from(g.querySelectorAll('.memory-plugin-row'))
            .some(row => !row.classList.contains('hidden'));
        g.classList.toggle('hidden', !anyVisible);
    });
}

function onMemoryAllPluginsToggle() {
    const allToggle = document.getElementById('blueprint-memory-all-plugins');
    const isAll = !!(allToggle && allToggle.checked);
    document.querySelectorAll('.blueprint-memory-plugin-cb').forEach(cb => {
        cb.disabled = isAll;
        // Visually grey out the row when the all-toggle is on.
        const row = cb.closest('.memory-plugin-row');
        if (row) row.classList.toggle('opacity-50', isAll);
    });
}


// Save is off while the artifact list is not complete. Only the types that have one.
let _blueprintArtifactsReady = true;
let _blueprintArtifactsSeq = 0;         // the newest form: a slow answer for an older one is dropped
function blueprintArtifactsReady(ready) {
    if (ready !== undefined) _blueprintArtifactsReady = ready;
    const btn = document.getElementById('blueprint-save-btn');
    if (btn) btn.disabled = !_blueprintArtifactsReady
        && !['timesketch', 'memory'].includes(window.currentBlueprintEditType);
}

async function populateModalArtifacts(selectedArtifacts) {
    const container = document.getElementById('blueprint-artifacts-list');
    const selectedSet = new Set(selectedArtifacts);

    // Show loading state
    container.innerHTML = '<p class="text-gray-400 text-sm">Intact gets the artifact list from Velociraptor…</p>';

    // Load artifacts dynamically from Velociraptor. No save before the list is
    // complete, and never after a failed one: the form saves what is ticked in it.
    blueprintArtifactsReady(false);
    const seq = ++_blueprintArtifactsSeq;
    const listed = await loadAvailableArtifacts();
    if (seq !== _blueprintArtifactsSeq) return;
    if (!listed) {
        container.innerHTML = '<p class="text-red-400 text-sm">Intact could not get the artifact list from Velociraptor. Close this form and try again.</p>';
        return;
    }
    // A selected artifact that Velociraptor does not list stays in the blueprint.
    const known = new Set(listed);
    const artifacts = [...selectedArtifacts.filter(a => !known.has(a)), ...listed];
    blueprintArtifactsReady(true);

    container.innerHTML = artifacts.map(artifact =>
        `<label class="flex items-center gap-2 text-xs text-white hover:bg-gray-800 px-2 py-1 rounded cursor-pointer">
            <input type="checkbox" class="blueprint-artifact-cb" value="${escapeHtml(artifact)}" ${selectedSet.has(artifact) ? 'checked' : ''}
                onchange="updateBlueprintArtifactCount(); filterBlueprintArtifacts()">
            ${escapeHtml(artifact)}${known.has(artifact) ? '' : ' <span class="text-yellow-400">(not in the Velociraptor list)</span>'}
        </label>`
    ).join('');

    // Update total count display
    const totalEl = document.getElementById('blueprint-artifact-total');
    if (totalEl) totalEl.textContent = artifacts.length;

    updateBlueprintArtifactCount();
}

function updateBlueprintArtifactCount() {
    const count = document.querySelectorAll('.blueprint-artifact-cb:checked').length;
    const el = document.getElementById('blueprint-artifact-count');
    if (el) el.textContent = count;
}

function toggleAllBlueprintArtifacts(checked) {
    // Only toggle visible (non-hidden) checkboxes
    document.querySelectorAll('.blueprint-artifact-cb').forEach(cb => {
        if (!cb.closest('label').classList.contains('hidden')) {
            cb.checked = checked;
        }
    });
    updateBlueprintArtifactCount();
    // "Uncheck All" with the toggle on empties the view; re-filter so the list
    // matches the ticks rather than showing rows that are no longer selected.
    filterBlueprintArtifacts();
}

function filterBlueprintArtifacts() {
    const searchInput = document.getElementById('blueprint-artifact-search');
    const searchTerm = searchInput ? searchInput.value.toLowerCase().trim() : '';
    const selectedOnlyEl = document.getElementById('blueprint-artifact-selected-only');
    const selectedOnly = !!(selectedOnlyEl && selectedOnlyEl.checked);
    const container = document.getElementById('blueprint-artifacts-list');
    const labels = container.querySelectorAll('label');

    let visibleCount = 0;
    labels.forEach(label => {
        const artifactName = label.textContent.toLowerCase();
        const cb = label.querySelector('.blueprint-artifact-cb');
        const matchesSearch = searchTerm === '' || artifactName.includes(searchTerm);
        // An artifact the operator just UNTICKED must disappear while the
        // toggle is on, which is why the checkbox's onchange re-runs this.
        const matchesSelected = !selectedOnly || (cb && cb.checked);
        if (matchesSearch && matchesSelected) {
            label.classList.remove('hidden');
            visibleCount++;
        } else {
            label.classList.add('hidden');
        }
    });

    // Show message if no results
    let noResultsEl = container.querySelector('.no-results-msg');
    if (visibleCount === 0 && (searchTerm !== '' || selectedOnly)) {
        if (!noResultsEl) {
            noResultsEl = document.createElement('p');
            noResultsEl.className = 'no-results-msg text-gray-500 text-sm py-2';
            container.appendChild(noResultsEl);
        }
        if (searchTerm !== '' && selectedOnly) {
            noResultsEl.textContent = `No selected artifacts match "${searchTerm}"`;
        } else if (selectedOnly) {
            noResultsEl.textContent = 'Nothing selected yet.';
        } else {
            noResultsEl.textContent = `No artifacts match "${searchTerm}"`;
        }
    } else if (noResultsEl) {
        noResultsEl.remove();
    }
}

function toggleHasherSize() {
    const hasher = document.getElementById('blueprint-ts-hasher')?.value;
    const container = document.getElementById('blueprint-ts-maxsize-container');
    if (container) {
        container.classList.toggle('hidden', hasher === 'none');
    }
}

// A double-click on Save (or a second click during a slow save) POSTed twice
// and created two identical blueprints (QA F13).
let _blueprintSaving = false;
// The version (updated_at) the edit form loaded: a save over a colleague's
// newer one is refused (409) instead of silently throwing their change away.
let _blueprintEditVersion = null;

// 409 {error:'conflict', by, at}: someone saved this blueprint after it was opened.
function blueprintConflictMessage(r, tail = 'Your changes are still in the form.') {
    const at = String(r.at || '').slice(11, 16);
    return `Changed by ${r.by || 'another user'}${at ? ` at ${at}` : ''} — reload to see it. ${tail}`;
}

// The reason from the server as one sentence of a longer message.
function blueprintReason(text) {
    return text ? String(text).replace(/[.\s]*$/, '. ') : '';
}

async function saveBlueprintFromModal() {
    if (_blueprintSaving) return;
    const editId = document.getElementById('blueprint-edit-id').value;
    const name = document.getElementById('blueprint-name').value.trim();
    const description = document.getElementById('blueprint-description').value.trim();
    const type = window.currentBlueprintEditType;

    uiClearErrors(document.getElementById('blueprint-modal'));
    if (!name) { uiFieldError(document.getElementById('blueprint-name'), 'Enter a name for the blueprint.'); return; }
    // The number inputs declare min/max but nothing enforced them, and
    // parseInt(...) || default turned 0 into the default (GUI audit D-014/D-027).
    const badField = Array.from(document.querySelectorAll('#blueprint-modal input[type="number"]'))
        .find(el => !el.closest('.hidden') && !el.checkValidity());
    if (badField) {
        const kind = badField.step === 'any' ? 'a number' : 'a whole number';
        uiFieldError(badField, badField.max ? `Enter ${kind} from ${badField.min} to ${badField.max}.` : `Enter ${kind} of ${badField.min} or more.`);
        return;
    }
    // A field's number, its default when empty. Anything else goes to the server
    // as typed, which refuses it with a message.
    const num = (id, d) => {
        const v = String(document.getElementById(id).value ?? '').trim();
        if (v === '') return d;
        return Number.isFinite(Number(v)) ? Number(v) : v;
    };
    const bytes = (id, d, unit) => {
        const v = num(id, d);
        return typeof v === 'number' ? Math.round(v * unit) : v;
    };

    let settings;
    let data;

    if (type === 'timesketch') {
        const hasher = document.getElementById('blueprint-ts-hasher').value || 'none';
        settings = {
            kape_target: document.getElementById('blueprint-ts-kape').value || '_KapeTriage',
            plaso_parser: document.getElementById('blueprint-ts-plaso').value || 'win7',
            plaso_workers: num('blueprint-ts-workers', 2),
            collection_timeout: num('blueprint-ts-timeout', 10000),
            cpu_limit: num('blueprint-ts-cpu', 50),
            plaso_hasher: hasher,
            plaso_hasher_size: hasher !== 'none' ? num('blueprint-ts-maxsize', 100) : null,
            // Flow resource limits — backend reads these via settings.get(...) in
            // run_kape_collection_grpc / executor.run_timesketch_pipeline.
            flow_max_rows: num('blueprint-ts-flow-max-rows', 10000000),
            flow_max_logs: _blueprintMaxLogs,
            flow_max_upload_mb: num('blueprint-ts-flow-max-upload-mb', 51200),
            // KAPE artifact env params (env=dict()).
            kape_max_file_size: bytes('blueprint-ts-kape-max-file-size', 10, GB),
            kape_max_hash_size: bytes('blueprint-ts-kape-max-hash-size', 0, MB),
            kape_collection_policy: document.getElementById('blueprint-ts-kape-collection-policy').value || 'ExcludeSigned'
        };
        data = { name, description, settings };  // No artifacts for timesketch
    } else if (type === 'memory') {
        // Collect plugin selection from the checkbox grid. The
        // "all-available" toggle stores the special ['*'] marker
        // which pipeline.py resolves at run time via
        // volweb.list_plugins(); otherwise we collect ticked
        // checkboxes (may be empty → YARA-only blueprint).
        const allToggle = document.getElementById('blueprint-memory-all-plugins');
        let pluginSet;
        if (allToggle && allToggle.checked) {
            pluginSet = ['*'];
        } else {
            pluginSet = Array.from(document.querySelectorAll('.blueprint-memory-plugin-cb:checked'))
                .map(cb => cb.value);
        }
        settings = {
            // `mode` is required by the backend schema today; we set it
            // to "plugin" here as a sane default. The Memory page
            // computes the effective mode at submit time from the
            // operator's blueprint choice + YARA checkbox, so this
            // baked-in value isn't actually consulted at run time.
            mode: 'plugin',
            plugin_set: pluginSet,
            yara_rulesets: [],
            compression: 'None',
            max_bytes: bytes('blueprint-memory-max-bytes', 64, GB),
            cpu_limit: num('blueprint-memory-cpu', 50),
        };
        data = { name, description, settings };
    } else {
        const artifacts = Array.from(document.querySelectorAll('.blueprint-artifact-cb:checked')).map(cb => cb.value);
        if (artifacts.length === 0) { uiFieldError(document.getElementById('blueprint-artifacts-list'), 'Select one or more artifacts.'); return; }
        settings = {
            hunt_expiry: num('blueprint-expiry', 120),
            timeout: num('blueprint-timeout', 3600),
            cpu_limit: num('blueprint-cpu', 50),
            // Flow resource limits — backend reads these via settings.get(...) in
            // executor.run_velociraptor_hunt and routes/velociraptor_routes.run_bestpractice_hunts.
            flow_max_rows: num('blueprint-flow-max-rows', 10000000),
            flow_max_logs: _blueprintMaxLogs,
            flow_max_upload_mb: num('blueprint-flow-max-upload-mb', 51200)
        };
        data = { name, description, artifacts, settings };
    }
    if (editId) data.version = _blueprintEditVersion;

    const buttons = document.getElementById('blueprint-buttons');
    const failed = why => uiFormError(buttons, `Intact could not save the blueprint. ${blueprintReason(why)}Try again.`);
    _blueprintSaving = true;
    try {
        const url = editId ? `/api/blueprints/${type}/${editId}` : `/api/blueprints/${type}`;
        const method = editId ? 'PUT' : 'POST';

        const response = await fetch(url, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(data)
        });

        const result = await response.json();
        if (response.ok) {
            closeBlueprintModal();
            clearAllBlueprintCaches();
            await renderBlueprintsList();
            // Refresh dropdowns in other modules
            populateBlueprintDropdown('bestpractice-blueprint-select', null, 'velociraptor');
            populateBlueprintDropdown('agentic-blueprint-select', null, 'agentic');
            populateBlueprintDropdown('timesketch-blueprint-select', null, 'timesketch');
            // Refresh forensics tab blueprints
            initForensicsTab();
        } else if (response.status === 409 && result.error === 'conflict') {
            // The modal stays open with the analyst's input. The cache held the
            // old version: drop it, so Edit after closing loads the new one.
            uiFormError(buttons, blueprintConflictMessage(result));
            clearAllBlueprintCaches();
            renderBlueprintsList();
        } else {
            failed(result.error);
        }
    } catch (error) {
        failed(error.message);
    } finally {
        _blueprintSaving = false;
    }
}

async function deleteBlueprintById(blueprintId, type) {
    const shown = allBlueprintsCache.find(bp => bp.id === blueprintId);
    if (!await uiAsk(`Delete the blueprint "${shown?.name || blueprintId}"?\n\nYou cannot get it back.`, { ok: 'Delete', danger: true })) return;

    try {
        const response = await fetch(`/api/blueprints/${type}/${encodeURIComponent(blueprintId)}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(shown ? { version: shown.updated_at ?? null } : {}),
        });
        const data = await response.json();
        if (response.ok && data.success) {
            clearAllBlueprintCaches();
            await renderBlueprintsList();
            populateBlueprintDropdown('timesketch-blueprint-select', null, 'timesketch');
            populateBlueprintDropdown('bestpractice-blueprint-select', null, 'velociraptor');
            populateBlueprintDropdown('agentic-blueprint-select', null, 'agentic');
            // Refresh forensics tab blueprints
            initForensicsTab();
        } else if (response.status === 409 && data.error === 'conflict') {
            uiNotice(blueprintConflictMessage(data, 'Nothing was deleted.'), 'error');
            clearAllBlueprintCaches();
            renderBlueprintsList();
        } else {
            uiNotice(`Intact could not delete the blueprint. ${blueprintReason(data.error)}Try again.`, 'error');
        }
    } catch (error) {
        uiNotice(`Intact could not delete the blueprint. ${blueprintReason(error.message)}Try again.`, 'error');
    }
}

// ============================================================================
// Velociraptor Tab - Blueprint Info Display
// ============================================================================

async function onVelociraptorBlueprintChange(blueprintId) {
    const infoDiv = document.getElementById('bestpractice-blueprint-info');
    if (!blueprintId) {
        if (infoDiv) infoDiv.classList.add('hidden');
        return;
    }

    const bp = await getBlueprintById(blueprintId, 'velociraptor');
    if (!bp) return;

    document.getElementById('bestpractice-bp-name').textContent = bp.name;
    document.getElementById('bestpractice-bp-description').textContent = bp.description || '';
    document.getElementById('bestpractice-bp-artifact-count').textContent = (bp.artifacts?.length || 0) + ' artifacts';
    document.getElementById('bestpractice-bp-expiry').textContent = (bp.settings?.hunt_expiry || 120) + ' min';
    document.getElementById('bestpractice-bp-timeout').textContent = (bp.settings?.timeout || 3600) + 's';
    document.getElementById('bestpractice-bp-cpu').textContent = (bp.settings?.cpu_limit || 50) + '%';
    if (infoDiv) infoDiv.classList.remove('hidden');
}

// ============================================================================
// Offline Collectors Tab
// ============================================================================

async function loadOfflineCollectorBlueprints() {
    const select = document.getElementById('offline-gen-config');
    if (!select) return;

    // Parallel fetch of forensics (velociraptor + agentic) AND timesketch
    // blueprints. Timesketch blueprints are KAPE-style triage collections
    // (Windows.Triage.Targets with the kape_* env); the backend collector
    // generator now accepts them and emits a Velociraptor offline ZIP that
    // runs the same triage the live Timesketch hunt would.
    const [forensicsBp, timesketchBp] = await Promise.all([
        loadBlueprints('forensics'),
        loadBlueprints('timesketch'),
    ]);

    select.innerHTML = '<option value="">-- Select Blueprint --</option>';

    // Group A: forensics (velociraptor + agentic) — artifact-count badge
    const forensicsGroup = document.createElement('optgroup');
    forensicsGroup.label = 'Velociraptor';
    let defaultBpId = null;
    let firstBpId = null;
    forensicsBp.forEach(bp => {
        const opt = document.createElement('option');
        opt.value = bp.id;
        opt.textContent = `${bp.name} (${bp.artifacts?.length || 0} artifacts)`;
        opt.dataset.type = bp.blueprint_type;
        forensicsGroup.appendChild(opt);
        if (!firstBpId) firstBpId = bp.id;
        // By id: the old match on '[Agentic] Full Triage' fit no current name (C-005).
        if (bp.id === 'agentic_quick_wins') defaultBpId = bp.id;
    });
    select.appendChild(forensicsGroup);

    // Group B: Timesketch — KAPE triage collections, badge by kape_target
    if (timesketchBp.length) {
        const tsGroup = document.createElement('optgroup');
        tsGroup.label = 'Timesketch (KAPE Triage)';
        timesketchBp.forEach(bp => {
            const target = bp.settings?.kape_target || '_KapeTriage';
            const opt = document.createElement('option');
            opt.value = bp.id;
            opt.textContent = `${bp.name} [KAPE: ${target}]`;
            opt.dataset.type = 'timesketch';
            tsGroup.appendChild(opt);
        });
        select.appendChild(tsGroup);
    }

    // Default selection: prefer Agentic QuickWins, fall back to first
    if (defaultBpId) select.value = defaultBpId;
    else if (firstBpId) select.value = firstBpId;
}

// ============================================================================
// Init - called when Blueprints tab is opened
// ============================================================================

function initBlueprints() {
    readBlueprintFilter();
    renderBlueprintsList();
}
