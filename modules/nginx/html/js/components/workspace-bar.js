/* Active-workspace top bar — extracted from inline <script> in index.html.
 * Renders the active case name into #workspace-bar and keeps it in sync when
 * the Case Management view (separate frame) changes the active workspace.
 */

function escWs(s) {
    return (s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;');
}

let _wsRenderSeq = 0, _wsRetry = null;
async function renderTopWorkspace(bar) {
    // Three listeners can start overlapping renders: a slower earlier /api/cases
    // finishing last named the previous case (B-029). Only the newest one writes.
    const seq = ++_wsRenderSeq;
    const { id, cases } = await window.ActiveCase.ensureActiveCase();
    if (seq !== _wsRenderSeq) return;
    const active = (cases || []).find(c => c.case_id === id);
    // The case list could not be read (busy box): try again rather than leave
    // "Case: —" up for the rest of the visit (B-063).
    clearTimeout(_wsRetry);
    if (!active && id) _wsRetry = setTimeout(() => renderTopWorkspace(bar), 10000);
    const name = active ? (active.name || active.case_id) : '—';
    const org = (active && active.velo_org) || 'root';
    bar.innerHTML =
        `<span style="font-size:12px;color:#8b949e">Case:</span>
         <a href="#cases" id="ws-link" style="color:#58a6ff;font-weight:600">${active && active.restricted ? '<span title="Restricted: only the users on its list and the Super-admin can see this case"><svg role="img" aria-label="Restricted" width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" style="display:inline;vertical-align:-2px;margin-right:4px"><path d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z"/></svg></span>' : ''}${escWs(name)}</a>
         <span style="font-size:12px;color:#8b949e;margin-left:8px">Org:</span>
         <a href="#cases" id="ws-org-link" style="color:#58a6ff;font-weight:600" title="All work of this case in Velociraptor runs in this org. To change it, edit the case.">${escWs(org)}</a>`;
    if (window.VeloOrg) window.VeloOrg.nameOf(org).then(n => {
        const a = bar.querySelector('#ws-org-link'); if (a) a.textContent = n;
    });
    // Both open Case Management: the org is set on the case there.
    bar.querySelectorAll('#ws-link, #ws-org-link').forEach(el => el.addEventListener('click', function (e) {
        e.preventDefault();
        if (window.Alpine) Alpine.store('app').switchTab('cases');
    }));
}

(function initWorkspaceBar() {
    const run = async () => {
        const bar = document.getElementById('workspace-bar');
        if (bar && window.ActiveCase) {
            await renderTopWorkspace(bar);
            // Refresh the name when the Case Management view changes the active
            // workspace — localStorage fires 'storage' cross-frame.
            window.addEventListener('storage', function (e) {
                if (e.key === 'activeCaseId') renderTopWorkspace(bar);
            });
            // Same-tab changes (e.g. ActiveCase auto-switching a module launch
            // from System -> Default) don't fire 'storage'; ActiveCase.set()
            // dispatches this instead. Keep the bar in sync so the operator sees
            // the workspace they were moved to.
            window.addEventListener('active-case-changed', function () {
                renderTopWorkspace(bar);
            });
            // The case's org was edited (Case Management saves -> re-sync).
            window.addEventListener('velo-org-changed', function () {
                renderTopWorkspace(bar);
            });
        }
    };
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', run);
    } else {
        run();
    }
})();
