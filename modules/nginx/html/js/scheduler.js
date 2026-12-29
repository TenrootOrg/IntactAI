/**
 * Scheduler Module - Manages recurring blueprint execution schedules
 */

// Initialize when tab opens
async function initScheduler() {
    await loadSchedulerJobs();
    await loadSchedulerClients();
    onScheduleBlueprintTypeChange(); // Load initial blueprints
}

let _scheduleJobs = [];       // as listed: a question names the schedule

// Load and render all scheduled jobs
async function loadSchedulerJobs() {
    const listContainer = document.getElementById('scheduler-jobs-list');
    const emptyState = document.getElementById('scheduler-empty-state');
    const failed = '<p class="text-red-400 text-sm">Intact could not get the schedule list. Reload the page.</p>';

    try {
        const response = await fetch('/api/scheduler/jobs');
        if (!response.ok) {
            listContainer.innerHTML = failed;
            return;
        }

        const data = await response.json();
        const jobs = _scheduleJobs = data.jobs || [];
        document.getElementById('scheduler-new-btn')?.classList.toggle('hidden', jobs.length === 0);

        if (jobs.length === 0) {
            listContainer.innerHTML = '';
            emptyState.classList.remove('hidden');
            return;
        }

        emptyState.classList.add('hidden');
        await loadScheduleCases();
        listContainer.innerHTML = jobs.map(job => renderScheduleCard(job)).join('');

    } catch (error) {
        console.error('Failed to load the schedules:', error);
        listContainer.innerHTML = failed;
    }
}

// Render a single schedule card
// Cases a schedule can file its runs in (never the System workspace), by id.
let scheduleCases = [], scheduleDefaultCaseId = '';
async function loadScheduleCases() {
    const all = (window.ActiveCase && await ActiveCase.listCases()) || [];
    scheduleCases = all.filter(c => !c.is_system);
    scheduleDefaultCaseId = (scheduleCases.find(c => c.is_default) || scheduleCases[0] || {}).case_id || '';
}

function scheduleCaseName(caseId) {
    const c = scheduleCases.find(x => x.case_id === (caseId || scheduleDefaultCaseId));
    return c ? (c.name || c.case_id) : (caseId || 'Default');
}

// The form's Case list: the job's own case when editing, else the case the
// browser is in (unless that is the System workspace), else Default.
async function fillScheduleCases(selected) {
    await loadScheduleCases();
    const sel = document.getElementById('schedule-case');
    if (!sel) return;
    const active = window.ActiveCase ? ActiveCase.get() : '';
    const want = [selected, active, scheduleDefaultCaseId].find(id => id && scheduleCases.some(c => c.case_id === id)) || '';
    sel.innerHTML = scheduleCases.map(c =>
        `<option value="${escapeHtml(c.case_id)}"${c.case_id === want ? ' selected' : ''}>${escapeHtml(c.name || c.case_id)}</option>`).join('');
    // Another case can be another Velociraptor org: its own fleet, nothing picked.
    sel.onchange = () => { schedulerClientManager.setSelected([]); schedulerClientManager.load(); };
    await schedulerClientManager.load();
}

function renderScheduleCard(job) {
    const isEnabled = job.enabled == 1;
    let typeLabel, typeBadgeColor;
    if (job.blueprint_type === 'agentic') {
        typeLabel = 'Velociraptor Collection';
        typeBadgeColor = 'bg-purple-900 text-purple-300';
    } else if (job.blueprint_type === 'timesketch') {
        typeLabel = 'Timesketch';
        typeBadgeColor = 'bg-amber-900 text-amber-300';
    } else if (job.blueprint_type === 'memory') {
        typeLabel = 'Volatile Memory';
        typeBadgeColor = 'bg-rose-900 text-rose-300';
    } else if (job.blueprint_type === 'aws') {
        typeLabel = 'AWS (CloudTrail)';
        typeBadgeColor = 'bg-orange-900 text-orange-300';
    } else {
        typeLabel = 'Velociraptor Hunt';
        typeBadgeColor = 'bg-blue-900 text-blue-300';
    }
    // Format interval — every N days/weeks/months/years
    const unit = job.interval_unit || 'days';
    const n = parseInt(job.interval_value) || 1;
    const unitLabel = { days: 'day', weeks: 'week', months: 'month', years: 'year' }[unit] || 'day';
    const intervalText = n === 1 ? `Every ${unitLabel}` : `Every ${n} ${unitLabel}s`;

    // Format run time (already in UTC)
    let runTimeText = '';
    if (job.run_time) {
        runTimeText = ` at ${job.run_time} UTC`;
    }
    // Start-date anchor (first run / interval reference)
    if (job.start_at) {
        const d = String(job.start_at).slice(0, 10);
        runTimeText += `, from ${d}`;
    }

    // Helper to format date in UTC
    function formatUtcDate(date) {
        const d = new Date(date);
        const year = d.getUTCFullYear();
        const month = String(d.getUTCMonth() + 1).padStart(2, '0');
        const day = String(d.getUTCDate()).padStart(2, '0');
        const hours = String(d.getUTCHours()).padStart(2, '0');
        const mins = String(d.getUTCMinutes()).padStart(2, '0');
        return `${year}-${month}-${day} ${hours}:${mins} UTC`;
    }

    // Format next run (display in UTC)
    let nextRunText = 'Not scheduled';
    if (job.next_run_at) {
        nextRunText = formatUtcDate(job.next_run_at);
    }

    // Format last run (display in UTC)
    let lastRunText = 'Never';
    if (job.last_run_at) {
        lastRunText = formatUtcDate(job.last_run_at);
    }

    const targetText = scheduleTargetText(job);
    const history = [`Last: ${lastRunText}`, `Workflows: ${job.run_count || 0}`,
                     job.updated_by ? `Last edited by ${escapeHtml(job.updated_by)}` : ''].filter(Boolean).join('\n');
    const button = 'text-xs bg-gray-700 hover:bg-gray-600 px-3 py-1.5 rounded';

    return `
    <div class="bg-gray-800 rounded-lg p-5 border border-gray-700">
        <div class="flex items-start justify-between">
            <div class="flex-1">
                <div class="flex items-center gap-2 mb-1">
                    <h4 class="text-lg font-semibold text-white">${escapeHtml(job.name)}</h4>
                    <span class="text-xs ${typeBadgeColor} px-2 py-0.5 rounded">${typeLabel}</span>
                    ${isEnabled ? '' : '<span class="text-xs bg-gray-700 text-gray-300 px-2 py-0.5 rounded">Paused</span>'}
                </div>
                ${job.description ? `<p class="text-sm text-gray-400 mb-2">${escapeHtml(job.description)}</p>` : ''}
                <div class="flex flex-wrap gap-4 text-xs text-gray-400">
                    <span>${intervalText}${runTimeText}</span>
                    <span title="${history}">Next: ${nextRunText}</span>
                    ${targetText ? `<span title="${job.blueprint_type === 'aws' ? 'AWS regions' : 'Machines'}">${escapeHtml(targetText)}</span>` : ''}
                    <span title="Intact puts the workflows in this case">Case: ${escapeHtml(scheduleCaseName(job.case_id))}</span>
                </div>
            </div>
            <div data-needs="write" class="flex gap-2 ml-4">
                <button onclick="runScheduleNow('${job.id}')" class="${button}">Run</button>
                <button onclick="toggleSchedule('${job.id}', ${isEnabled ? 'false' : 'true'})" class="${button}">${isEnabled ? 'Pause' : 'Resume'}</button>
                <button onclick="editSchedule('${job.id}')" class="${button}">Edit</button>
                <button onclick="deleteSchedule('${job.id}', ${Number(job.version) || 0})" class="text-xs bg-red-700 hover:bg-red-600 px-3 py-1.5 rounded">Delete</button>
            </div>
        </div>
    </div>`;
}

// Where a schedule runs. A hunt and an AWS scan have no machine list: "0 machine(s)"
// read as a schedule that does nothing.
function scheduleTargetText(job) {
    const parse = (v, d) => { try { return JSON.parse(v || '') || d; } catch (e) { return d; } };
    const opts = parse(job.options, {});
    if (job.blueprint_type === 'velociraptor') {
        const labels = opts.include_labels || [];
        return labels.length ? 'By label: ' + labels.join(', ') : 'Entire fleet';
    }
    if (job.blueprint_type === 'aws') return (opts.regions || []).join(', ');
    const n = parse(job.client_ids, []).length;
    return n === 1 ? '1 machine' : n + ' machines';
}

// Client manager instance (uses shared utility)
// A schedule targets clients for LATER runs, so offline ones are listed too (QA
// 2026-11-08: with every client offline the picker showed none, and nothing could
// be scheduled). Each offline row says, in red, what that means for the run.
const SCHEDULE_NO_CLIENTS = 'No Velociraptor machines exist yet, online or offline. '
    + 'You cannot save this type of schedule. Enroll a machine first, or schedule a Velociraptor Hunt. '
    + 'A hunt runs on the entire fleet, also on machines that you enroll later.';
const schedulerClientManager = new ClientManager('schedule-client-list', 'schedule-client-cb', {
    onlineOnly: false,
    offlineNote: 'Offline now. The schedule works for this machine only if it is online when the schedule runs.',
    emptyNote: SCHEDULE_NO_CLIENTS,
    // Its clients are in the org of the case the schedule files its runs in.
    caseId: () => (document.getElementById('schedule-case') || {}).value || '',
});

// Backwards-compatible wrapper functions
function loadSchedulerClients() { schedulerClientManager.load(); }
function filterScheduleClients(searchTerm) { schedulerClientManager.filter(searchTerm); }
function getSelectedScheduleClients() { return schedulerClientManager.getSelected(); }

// The blueprints listed for the selected type, so the CPU field can show the
// selected one's default.
let _scheduleBlueprints = [];

function resetScheduleCpu() {
    const id = document.getElementById('schedule-blueprint-select').value;
    const bp = _scheduleBlueprints.find(b => b.id === id);
    const el = document.getElementById('schedule-cpu');
    if (!el) return;
    el.value = '';                                   // empty = the blueprint's, shown as the placeholder
    el.placeholder = 'default ' + ((bp && bp.settings && bp.settings.cpu_limit) || 50);
}

// Handle blueprint type change
async function onScheduleBlueprintTypeChange() {
    const type = document.getElementById('schedule-blueprint-type').value;
    const select = document.getElementById('schedule-blueprint-select');
    const blueprintSelectContainer = select.parentElement;
    const clientSection = document.getElementById('schedule-client-section');

    // Hide every per-type options block; the active one is revealed below (Timesketch has none).
    ['memory', 'collector', 'hunt', 'aws'].forEach(k => {
        const el = document.getElementById('schedule-' + k + '-options');
        if (el) el.classList.add('hidden');
    });

    // Client picker: shown for client-targeted types (Collector/Timesketch/Memory),
    // HIDDEN for env-wide types (Velociraptor Hunt, AWS).
    const envWide = (type === 'velociraptor' || type === 'aws');
    if (clientSection) clientSection.classList.toggle('hidden', envWide);

    // Reveal this type's options block.
    const optKey = { agentic: 'collector', velociraptor: 'hunt', memory: 'memory', aws: 'aws' }[type];
    const optEl = optKey && document.getElementById('schedule-' + optKey + '-options');
    if (optEl) optEl.classList.remove('hidden');
    document.getElementById('schedule-cpu-row')?.classList.toggle('hidden', type === 'aws');
    select.onchange = resetScheduleCpu;

    blueprintSelectContainer.classList.remove('hidden');

    // Blueprint list source: AWS has its own endpoint; everything else (agentic
    // collector / velociraptor hunt / timesketch / memory) is /api/blueprints/<type>.
    // Collector lists every Velociraptor blueprint, as the Collection page does:
    // /api/blueprints/agentic keeps only names with "agentic", so custom and
    // duplicated collection blueprints could not be scheduled (GUI audit D-054).
    // The executor runs any Velociraptor blueprint id for this type.
    const url = (type === 'aws') ? '/api/aws/blueprints'
        : (type === 'agentic') ? '/api/blueprints/forensics' : `/api/blueprints/${type}`;
    try {
        const response = await fetch(url);
        if (!response.ok) {
            select.innerHTML = '<option value="">Intact could not get the blueprints</option>';
            return;
        }
        const data = await response.json();
        const blueprints = data.blueprints || (Array.isArray(data) ? data : []);

        select.innerHTML = blueprints.map(bp => {
                const n = bp.artifacts ? bp.artifacts.length : 0;
                const name = escapeHtml(bp.name);
                const label = n ? `${name} (${n} artifacts)` : name;  // memory/aws bps have no artifacts
                return `<option value="${escapeHtml(bp.id)}">${label}</option>`;
            }).join('') || '<option value="">No blueprints</option>';
        // Default to the first blueprint (no "-- Select --" placeholder).
        if (blueprints.length) select.value = blueprints[0].id;
        _scheduleBlueprints = blueprints;
        resetScheduleCpu();

    } catch (error) {
        select.innerHTML = '<option value="">Intact could not get the blueprints</option>';
    }
}

// Open the form: no error and no "changed" mark from the last time.
function openScheduleModal(title) {
    const modal = document.getElementById('schedule-modal');
    delete modal.dataset.changed;
    uiClearErrors(modal);
    modal.classList.remove('hidden');
    document.getElementById('schedule-modal-title').textContent = title;
}

// Show modal for new schedule
function showNewScheduleModal() {
    openScheduleModal('New schedule');
    document.getElementById('schedule-edit-id').value = '';
    document.getElementById('schedule-name').value = '';
    document.getElementById('schedule-description').value = '';
    document.getElementById('schedule-interval-value').value = 1;
    document.getElementById('schedule-interval-unit').value = 'days';
    document.getElementById('schedule-blueprint-type').value = 'agentic';  // Velociraptor Collection (default)

    // Default start date = today (UTC); default run time 02:00
    document.getElementById('schedule-start-date').value = new Date().toISOString().slice(0, 10);
    document.getElementById('schedule-run-time').value = '02:00';

    // Reset selection (new job starts with nothing selected)
    schedulerClientManager.setSelected([]);
    fillScheduleCases(null);

    // Reset per-type option fields to their defaults
    const setVal = (id, v) => { const el = document.getElementById(id); if (el) { if (el.type === 'checkbox') el.checked = v; else el.value = v; } };
    setVal('schedule-memory-yara', true); setVal('schedule-memory-case', '');
    setVal('schedule-memory-acq-timeout', ''); setVal('schedule-memory-plugin-timeout', ''); setVal('schedule-memory-yara-timeout', '');
    setVal('schedule-collector-minutes', '30');
    setVal('schedule-hunt-labels', '');
    setVal('schedule-aws-scope', 'account_wide'); setVal('schedule-aws-regions', ''); setVal('schedule-aws-max-events', '');

    onScheduleBlueprintTypeChange();
}

// The form is a page-level overlay (index.html), not part of the Scheduler panel,
// so switching section left it open over the next one (QA 2026-11-08). Leaving
// the Scheduler cancels it; nothing is saved.
window.addEventListener('automation-tab-entered', (ev) => {
    const modal = document.getElementById('schedule-modal');
    if (ev.detail !== 'scheduler' && modal && !modal.classList.contains('hidden')) closeScheduleModal();
});

// Close modal
function closeScheduleModal() {
    document.getElementById('schedule-modal').classList.add('hidden');
}

// ✕, Cancel and Escape: with changes in the form they ask first (blueprints.js).
async function cancelScheduleModal() {
    if (await mayCloseForm('schedule-modal')) closeScheduleModal();
}
document.addEventListener('keydown', (e) => {
    const modal = document.getElementById('schedule-modal');
    if (e.key === 'Escape' && modal && !modal.classList.contains('hidden')) cancelScheduleModal();
});

// Edit existing schedule
async function editSchedule(jobId) {
    try {
        const response = await fetch(`/api/scheduler/jobs/${jobId}`);
        if (!response.ok) {
            uiNotice('Intact could not open the schedule. Reload the page.', 'error');
            return;
        }

        const job = await response.json();
        _scheduleEditVersion = Number(job.version) || 0;

        openScheduleModal('Edit schedule');
        document.getElementById('schedule-edit-id').value = job.id;
        document.getElementById('schedule-name').value = job.name || '';
        document.getElementById('schedule-description').value = job.description || '';
        document.getElementById('schedule-interval-value').value = job.interval_value || 1;
        document.getElementById('schedule-interval-unit').value = job.interval_unit || 'days';
        document.getElementById('schedule-blueprint-type').value = job.blueprint_type || 'velociraptor';

        // Start date anchor (from stored start_at datetime) + run time
        document.getElementById('schedule-start-date').value =
            (job.start_at ? String(job.start_at).slice(0, 10) : new Date().toISOString().slice(0, 10));
        document.getElementById('schedule-run-time').value = job.run_time || '02:00';
        await fillScheduleCases(job.case_id || scheduleDefaultCaseId);

        // Load blueprints then set selected
        await onScheduleBlueprintTypeChange();
        document.getElementById('schedule-blueprint-select').value = job.blueprint_id || '';
        resetScheduleCpu();

        // Restore the saved client selection (Set model survives facet filtering)
        try {
            const clientIds = JSON.parse(job.client_ids || '[]');
            schedulerClientManager.setSelected(clientIds);
        } catch (e) {}

        // Restore per-type run options
        let opts = {};
        try { opts = JSON.parse(job.options || '{}') || {}; } catch (e) {}
        const setV = (id, v) => { const el = document.getElementById(id); if (el && v !== undefined && v !== null) { if (el.type === 'checkbox') el.checked = !!v; else el.value = v; } };
        if ('include_yara' in opts) setV('schedule-memory-yara', opts.include_yara);
        setV('schedule-memory-case', opts.case_name);
        setV('schedule-memory-acq-timeout', opts.acquire_flow_timeout_s);
        setV('schedule-memory-plugin-timeout', opts.plugin_timeout_s);
        setV('schedule-memory-yara-timeout', opts.yarascan_timeout_s);
        setV('schedule-collector-minutes', opts.collection_minutes);
        setV('schedule-hunt-labels', (opts.include_labels || []).join(', '));
        setV('schedule-aws-scope', opts.scope_mode);
        setV('schedule-aws-max-events', opts.max_events_per_region);
        setV('schedule-aws-regions', (opts.regions || []).join(', '));
        setV('schedule-cpu', opts.cpu_limit);

    } catch (error) {
        uiNotice('Intact could not open the schedule: ' + error.message, 'error');
    }
}

// A double-click on Save (or a second click during a slow save) POSTed twice,
// and the duplicate job ran every collection or hunt twice (QA F13).
let _scheduleSaving = false;
// The version the edit form loaded: a save over a colleague's newer one is
// refused (409) instead of silently throwing their change away.
let _scheduleEditVersion = 0;

// 409 {error:'conflict', by, at}: someone saved this schedule after it was opened.
function scheduleConflictMessage(r, tail = 'Your changes are still in the form.') {
    const at = String(r.at || '').slice(11, 16);
    return `Changed by ${r.by || 'another user'}${at ? ` at ${at} UTC` : ''} — reload to see it. ${tail}`;
}

// The reason from the server as one sentence of a longer message.
function scheduleReason(text) {
    return text ? String(text).replace(/[.\s]*$/, '. ') : '';
}

function scheduleName(jobId) {
    return (_scheduleJobs.find(j => String(j.id) === String(jobId)) || {}).name || jobId;
}

// Save schedule from modal
async function saveScheduleFromModal() {
    if (_scheduleSaving) return;
    _scheduleSaving = true;           // before the questions: they wait for the user
    try { await _saveSchedule(); } finally { _scheduleSaving = false; }
}

async function _saveSchedule() {
    const field = id => document.getElementById(id);
    uiClearErrors(field('schedule-modal'));
    const editId = document.getElementById('schedule-edit-id').value;
    const name = document.getElementById('schedule-name').value.trim();
    let description = document.getElementById('schedule-description').value.trim();
    const blueprintType = document.getElementById('schedule-blueprint-type').value;
    // 0 silently became 1 (parseInt(...) || 1) and was saved (GUI audit B-070).
    const intervalRaw = String(document.getElementById('schedule-interval-value').value ?? '').trim();
    const intervalValue = intervalRaw === '' ? 1 : Number(intervalRaw);
    if (!Number.isInteger(intervalValue) || intervalValue < 1) {
        uiFieldError(field('schedule-interval-value'), 'Enter a whole number of 1 or more.');
        return;
    }
    const intervalUnit = document.getElementById('schedule-interval-unit').value || 'days';
    const startDate = document.getElementById('schedule-start-date').value || new Date().toISOString().slice(0, 10);
    const runTime = document.getElementById('schedule-run-time').value || '02:00';
    const clientIds = getSelectedScheduleClients();

    // Env-wide types run across every enrolled client / account (no picker):
    // Velociraptor Hunt, AWS.
    const envWide = (blueprintType === 'velociraptor' || blueprintType === 'aws');

    // Get blueprint ID based on type
    let blueprintId;
    blueprintId = document.getElementById('schedule-blueprint-select').value;

    // Per-type run options (stored as the job's `options` JSON blob).
    const num = (id) => { const v = parseInt((document.getElementById(id) || {}).value); return isNaN(v) ? null : v; };
    const csv = (id) => ((document.getElementById(id) || {}).value || '').split(',').map(s => s.trim()).filter(Boolean);
    let options = {};
    if (blueprintType === 'memory') {
        options = { include_yara: document.getElementById('schedule-memory-yara').checked,
                    case_name: (document.getElementById('schedule-memory-case').value || '').trim() || null,
                    acquire_flow_timeout_s: num('schedule-memory-acq-timeout'),
                    plugin_timeout_s: num('schedule-memory-plugin-timeout'),
                    yarascan_timeout_s: num('schedule-memory-yara-timeout') };
    } else if (blueprintType === 'agentic') {
        options = { collection_minutes: num('schedule-collector-minutes') || 30 };
    } else if (blueprintType === 'velociraptor') {
        options = { include_labels: csv('schedule-hunt-labels') };
    } else if (blueprintType === 'aws') {
        options = { scope_mode: document.getElementById('schedule-aws-scope').value,
                    regions: csv('schedule-aws-regions'),
                    max_events_per_region: num('schedule-aws-max-events') };
    }
    // Every type but AWS runs on endpoints: its CPU is saved with the schedule.
    if (blueprintType !== 'aws') {
        const raw = ((document.getElementById('schedule-cpu') || {}).value || '').trim();
        const cpu = raw === '' ? null : Number(raw);
        if (cpu !== null && (!Number.isInteger(cpu) || cpu < 1 || cpu > 100)) {
            uiFieldError(field('schedule-cpu'), 'Enter a whole number from 1 to 100.');
            return;
        }
        if (cpu !== null) options.cpu_limit = cpu;
    }

    // Validation
    if (!name) {
        uiFieldError(field('schedule-name'), 'Enter a name for the schedule.');
        return;
    }
    if (!blueprintId) {
        uiFieldError(field('schedule-blueprint-select'), 'Select a blueprint.');
        return;
    }
    // Client selection required only for client-targeted types.
    if (!envWide && clientIds.length === 0) {
        uiFieldError(field('schedule-client-list'), schedulerClientManager.totalClients === 0 ? SCHEDULE_NO_CLIENTS
                     : 'Select one or more machines (online or offline).');
        return;
    }
    if (!envWide && !await schedulerClientManager.confirmMany('Save this schedule to run')) return;
    // A new schedule starting in the past is accepted (it runs at the next
    // occurrence), but say so: 2020-01-01 was taken without a word (B-070).
    if (!editId && startDate < new Date().toISOString().slice(0, 10)
        && !await uiAsk(`Save the schedule "${name}"?\n\nThe start date ${startDate} is in the past. The schedule runs for the first time at the next ${runTime} UTC of its interval.`,
                        { ok: 'Save' })) return;

    // Build payload
    const payload = {
        name,
        description,
        blueprint_id: blueprintId,
        blueprint_type: blueprintType,
        interval_value: intervalValue,
        interval_unit: intervalUnit,      // days | weeks | months | years
        start_date: startDate,            // anchor the interval to this date
        run_time: runTime,
        client_ids: clientIds,
        options: options,                 // per-type run options
        case_id: (document.getElementById('schedule-case') || {}).value || ''   // where its runs are filed
    };

    if (editId) payload.version = _scheduleEditVersion;

    // Agentic runs are collection-only — no LLM report at the module level.
    if (blueprintType === 'agentic') {
        payload.report_types = [];
    }

    try {
        const url = editId ? `/api/scheduler/jobs/${editId}` : '/api/scheduler/jobs';
        const method = editId ? 'PUT' : 'POST';

        const response = await fetch(url, {
            method,
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(payload)
        });

        const result = await response.json();

        if (response.ok) {
            closeScheduleModal();
            await loadSchedulerJobs();
        } else if (response.status === 409 && result.error === 'conflict') {
            // The modal stays open with the analyst's input; the list behind it
            // shows the colleague's version.
            uiFormError(field('schedule-buttons'), scheduleConflictMessage(result));
            loadSchedulerJobs();
        } else {
            uiFormError(field('schedule-buttons'), `Intact could not save the schedule. ${scheduleReason(result.error)}Try again.`);
        }

    } catch (error) {
        uiFormError(field('schedule-buttons'), `Intact could not save the schedule. ${scheduleReason(error.message)}Try again.`);
    }
}

// Toggle schedule enabled/disabled
async function toggleSchedule(jobId, enabled) {
    try {
        const response = await fetch(`/api/scheduler/jobs/${jobId}/toggle`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ enabled: enabled === 'true' || enabled === true })
        });

        if (response.ok) {
            await loadSchedulerJobs();
        } else {
            const data = await response.json();
            uiNotice(`Intact could not change the schedule. ${scheduleReason(data.error)}Try again.`, 'error');
        }

    } catch (error) {
        uiNotice(`Intact could not change the schedule. ${scheduleReason(error.message)}Try again.`, 'error');
    }
}

// Run schedule immediately
async function runScheduleNow(jobId) {
    const job = _scheduleJobs.find(j => String(j.id) === String(jobId));
    const target = job && scheduleTargetText(job);
    if (!await uiAsk(`Run the schedule "${scheduleName(jobId)}" now?` + (target ? `\n\nScope: ${target}.` : ''), { ok: 'Run' })) return;

    try {
        const response = await fetch(`/api/scheduler/jobs/${jobId}/run`, {
            method: 'POST'
        });

        const data = await response.json();

        if (response.ok) {
            uiNotice('The workflow started.');
            await loadSchedulerJobs();
        } else {
            uiNotice(`The workflow did not start. ${scheduleReason(data.error)}Try again.`, 'error');
        }

    } catch (error) {
        uiNotice(`The workflow did not start. ${scheduleReason(error.message)}Try again.`, 'error');
    }
}

// Delete schedule
async function deleteSchedule(jobId, version) {
    if (!await uiAsk(`Delete the schedule "${scheduleName(jobId)}"?\n\nYou cannot get it back.`, { ok: 'Delete', danger: true })) return;

    try {
        const response = await fetch(`/api/scheduler/jobs/${jobId}`, {
            method: 'DELETE',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(version === undefined ? {} : { version })
        });

        if (response.ok) {
            await loadSchedulerJobs();
        } else {
            const data = await response.json();
            uiNotice(response.status === 409 && data.error === 'conflict'
                ? scheduleConflictMessage(data, 'Nothing was deleted.')
                : `Intact could not delete the schedule. ${scheduleReason(data.error)}Try again.`, 'error');
            if (response.status === 409) loadSchedulerJobs();
        }

    } catch (error) {
        uiNotice(`Intact could not delete the schedule. ${scheduleReason(error.message)}Try again.`, 'error');
    }
}
