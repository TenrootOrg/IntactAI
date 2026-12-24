/**
 * Intact.AI Platform - Alpine.js Application
 * Consolidates: main.js, services.js, settings.js, workflows.js
 */

// Global configuration
window.baseHost = window.location.hostname;
window.services = {
    velociraptor: { path: '/velociraptor/', protocol: 'https' },
    // Behind the main nginx and the Intact login, each on its own port so the
    // tool runs in a separate origin from the dashboard. These are the
    // defaults; the operator can move them in config.yaml (modules.*), and
    // loadServicePorts() picks the real ones up after login.
    timesketch: { port: 5443, protocol: 'https' },
    kibana: { port: 5602, protocol: 'https' },
    // /__intact_sso (nginx -> backend) signs IRIS in through its own form: its pages
    // need IRIS's session, not just the key nginx injects.
    iris: { port: 8444, protocol: 'https', entry: '__intact_sso' },
    portainer: { port: 9444, protocol: 'https' },
    // /__intact_sso (nginx) primes VolWeb's SPA so it skips its own login: nginx
    // signs every VolWeb request in as the dashboard user.
    volweb: { port: 8002, protocol: 'https', entry: '__intact_sso' }
};

window.defaultConfig = {
    agentic: {
        llm_mode: "offline",
        offline_llm: { provider: "ollama", model: "llama3.3:70b", url: "http://localhost:11434" },
        online_llm: { provider: "claude", api_key: "", model: "claude-sonnet-latest" },
    }
};

// Utility functions
function escapeHtml(text) {
    // Quotes too: the text-node trick leaves " and ' as they are, so a value put in
    // an ATTRIBUTE (data-hostname="...", value="...") could close it and add an
    // event handler -- and hostnames, OS and labels come from the endpoints.
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML.replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}

// Any failure keeps the defaults above: a stale port beats no link at all.
async function loadServicePorts() {
    try {
        const r = await fetch('/api/system/service-ports');
        if (!r.ok) return;
        const ports = await r.json();
        for (const id of ['kibana', 'portainer', 'iris', 'timesketch', 'volweb']) {
            if (Number.isInteger(ports[id]) && window.services[id]) window.services[id].port = ports[id];
        }
    } catch (e) { /* keep defaults */ }
}

function openService(serviceId) {
    const service = window.services[serviceId];
    if (serviceId === 'velociraptor' && window.VeloOrg) {    // open it in the top-bar org
        window.open(window.VeloOrg.guiUrl(''), '_blank');
        return;
    }
    const url = service.path
        ? `${service.protocol}://${window.baseHost}${service.path}`
        : `${service.protocol}://${window.baseHost}:${service.port}/${service.entry || ''}`;
    window.open(url, '_blank');
}

// Alpine.js initialization
document.addEventListener('alpine:init', () => {
    // App store - tab switching and navigation
    Alpine.store('app', {
        currentTab: 'dashboard',
        // Iframe tabs (Case Analysis, Case Management) entered once: every later
        // entry reloads the iframe instead. Declared here rather than sprung into
        // existence in switchTab so it is reactive state like everything else.
        _framesLoaded: {},
        modulesOpen: false,
        sidebarCollapsed: localStorage.getItem('sidebarCollapsed') === 'true',

        toggleSidebar() {
            this.sidebarCollapsed = !this.sidebarCollapsed;
            localStorage.setItem('sidebarCollapsed', this.sidebarCollapsed);
        },

        // Wipe the "run started / redirecting…" banners an automation page
        // leaves behind. Starting a run shows one, then navigates to Workflows
        // 600ms later — but nothing ever cleared it, so coming back to
        // Velociraptor (or TimeSketch) showed the PREVIOUS run's
        // message as if it had just happened. Worst case the operator reads a
        // stale run id and goes looking for the wrong workflow.
        //
        // Driven by the js-run-status class rather than a hardcoded id list,
        // so a new automation page gets this by adding the class — a list here
        // would silently rot the first time someone forgets to update it.
        // Store-backed banners have no element to find, so they are reset
        // explicitly; each guard is independent because these stores are
        // registered by separately-loaded partials and may not exist yet.
        _clearRunStatus() {
            // Banners are plain DOM (getElementById + innerHTML), so they are
            // invisible to the snapshot reset in TabReset. Driven by a class
            // rather than a hardcoded id list: a new automation page gets this
            // by adding js-run-status, whereas a list here rots silently the
            // first time someone forgets to update it.
            try {
                document.querySelectorAll('.js-run-status').forEach(el => {
                    el.innerHTML = '';
                    el.classList.add('hidden');
                });
            } catch (e) { /* pre-Alpine / headless */ }
        },

        // Restore plain form controls in the entered panel to their markup
        // defaults. Velociraptor and TimeSketch drive their forms with
        // getElementById rather than Alpine, so TabReset's snapshot cannot see
        // them — a client filter, a selection, a changed collection time all
        // survived a tab switch.
        //
        // x-model inputs are SKIPPED deliberately: Alpine owns those, and
        // writing .value behind its back desyncs the two (Alpine overwrites on
        // the next reactive tick, so the reset would appear to work and then
        // silently undo itself). Those panels are armed with TabReset instead.
        _resetPanelInputs(tab) {
            try {
                const panel = document.querySelector(`[data-automation-tab="${tab}"]`);
                if (!panel) return;
                panel.querySelectorAll('input, select, textarea').forEach(el => {
                    if (el.hasAttribute('x-model')) return;
                    // data-keep: a value the page fills ONCE and means to keep (the AWS /
                    // Azure time window, "remembered for the next scan"). Resetting it to
                    // its empty markup default left "pick date + time…" after any tab
                    // switch, since the page does not fill it again (2026-11-17).
                    if (el.hasAttribute('data-keep')) return;
                    if (el.type === 'checkbox' || el.type === 'radio') {
                        el.checked = el.defaultChecked;
                    } else if (el.tagName === 'SELECT') {
                        // defaultSelected is per-option; fall back to the first
                        // option when the markup marks none.
                        let restored = false;
                        Array.from(el.options).forEach(o => {
                            o.selected = o.defaultSelected;
                            restored = restored || o.defaultSelected;
                        });
                        if (!restored) el.selectedIndex = 0;
                    } else if (el.type !== 'file') {
                        el.value = el.defaultValue;
                    } else {
                        el.value = '';        // file inputs reject any other value
                    }
                });
            } catch (e) { /* headless */ }
        },

        // Leaving Settings with edits not saved: entering Settings again reloads
        // its store from the server, so they were dropped without a word (F-074).
        _confirmLeaveSettings() {
            const s = Alpine.store('settings');
            const tabs = (s && s.unsavedTabs) ? s.unsavedTabs() : [];
            if (!tabs.length) return true;
            const names = tabs.map(t => ({ agentic: 'Agentic', timesketch: 'Timesketch', cloud: 'Cloud' }[t] || t));
            if (!confirm('You have unsaved changes on Settings → ' + names.join(', ') +
                         '.\n\nIf you leave, you lose these changes. Leave this page?')) return false;
            s.discardUnsaved();
            return true;
        },

        switchTab(tab) {
            if (this.currentTab === 'settings' && tab !== 'settings' && !this._confirmLeaveSettings()) {
                // Back/forward or an edited URL already moved the hash: put it back
                // without firing hashchange again.
                if (window.location.hash !== '#settings') history.replaceState(null, '', '#settings');
                return;
            }
            // Clear before the tab renders, so the incoming panel never paints
            // the previous run's banner, even for a frame.
            this._clearRunStatus();
            this._resetPanelInputs(tab);
            this.currentTab = tab;
            window.location.hash = tab;
            // Panels armed with TabReset.arm() restore their defaults here.
            // Fired AFTER currentTab so a panel's own x-init/$watch (which
            // repopulates dropdowns) runs against already-reset state rather
            // than being undone by it.
            try {
                window.dispatchEvent(new CustomEvent('automation-tab-entered',
                                                     { detail: tab }));
            } catch (e) { /* headless */ }
            if (tab.startsWith('modules-')) {
                this.modulesOpen = true;
            }
            // Case Analysis lives in an IFRAME, which is a separate document that
            // keeps whatever it fetched when it first loaded. Leaving the tab and
            // coming back re-SHOWED that document without re-fetching, so the
            // report, cost badge and config rail could be arbitrarily old — a
            // Rescan or a model change made elsewhere was invisible until the
            // operator hit browser-refresh, and nothing on screen said so.
            //
            // Skipped on the first entry: the frame is loading its initial
            // document already, and reloading it there just fetches everything
            // twice — and a report fetch is not cheap.
            //
            // Case Management is the same kind of iframe and had no reload: after a
            // purge (or a case deleted / created from the other tab) it still listed
            // the old cases until browser-refresh.
            const frameId = { 'case-analysis': 'analysis-frame', 'cases': 'cases-frame' }[tab];
            if (frameId) {
                const frame = document.getElementById(frameId);
                if (frame) {
                    if (this._framesLoaded[frameId]) {
                        // Fresh data in place (cases.html refreshOnEntry), not a
                        // reload of the whole frame; a reload only when the page
                        // is not ready to take it.
                        try {
                            const w = frame.contentWindow;
                            // Still about:blank = its page is not loaded yet (the Case
                            // Analysis frame loads lazily, B-014). One sidebar click runs
                            // switchTab twice (the click, then hashchange -> applyHash), and
                            // reloading about:blank here aborted the real load: the tab
                            // stayed a blank panel (re-test NEW-R1-001). Leave it loading.
                            if (w.location.href === 'about:blank') { /* loading */ }
                            else if (typeof w.refreshOnEntry === 'function') w.refreshOnEntry();
                            else w.location.reload();
                        }
                        catch (e) { frame.src = frame.src; }   // cross-origin fallback
                    } else {
                        this._framesLoaded[frameId] = true;
                    }
                }
            }
            // Module-specific initializations
            if (tab === 'modules-timesketch') { populateTimeSketchClients(); loadTimesketchBlueprintsDropdown(); }
            if (tab === 'blueprints') initBlueprints();
            if (tab === 'workflows') Alpine.store('workflows').load();
            if (tab === 'settings') Alpine.store('settings').load();
        },

        toggleModules() {
            this.modulesOpen = !this.modulesOpen;
        },

        isActive(tab) {
            return this.currentTab === tab;
        }
    });
});

// Initialize after Alpine has started (partial-loader starts Alpine only once all
// partials are injected, so we hook 'alpine:initialized' rather than DOMContentLoaded).
document.addEventListener('alpine:initialized', () => {
    {
        // Initial load
        loadServicePorts();
        const firstCheck = Alpine.store('services').checkAll();
        Alpine.store('services').loadClients();

        // Handle URL hash on initial load + on any subsequent change
        // (manual edit in URL bar, browser back/forward between hashes).
        // switchTab() writes the same hash value (line 54) so this never
        // loops.
        // A tab the page has, and this user may open: an unknown hash (#bogus-tab)
        // gave a blank page (B-022), a module that is not installed opened anyway
        // (B-023), a role without the tab got an empty panel (G-055). Its sidebar
        // item hidden -- by data-needs or by "not installed" -- means not reachable.
        const tabOk = (tab) => {
            if (tab === 'dashboard') return true;
            const want = `'${tab}'`;
            const panel = [...document.querySelectorAll('.tab-panel')]
                .find(p => (p.getAttribute('x-show') || '').includes(want));
            if (!panel) return false;
            if (panel.hasAttribute('data-automation-tab')
                && document.documentElement.getAttribute('data-can-write') === '0') return false;
            const nav = [...document.querySelectorAll('.nav-item')].find(n =>
                ((n.getAttribute('@click') || '') + (n.getAttribute('@click.stop') || '')).includes(`switchTab(${want})`));
            return !nav || getComputedStyle(nav).display !== 'none';
        };
        const applyHash = () => {
            const tab = window.location.hash.replace('#', '') || 'dashboard';
            Alpine.store('app').switchTab(tabOk(tab) ? tab : 'dashboard');
        };
        if (window.location.hash) applyHash();
        window.addEventListener('hashchange', applyHash);
        // The role and the installed modules arrive after the first applyHash:
        // check the open tab again once both are known.
        Promise.all([window.IntactAccess && window.IntactAccess.ready, firstCheck]).then(() => {
            const cur = Alpine.store('app').currentTab;
            if (!tabOk(cur)) Alpine.store('app').switchTab('dashboard');
        }).catch(() => {});

        // Load blueprints for all modules
        loadBlueprints('velociraptor').then(() => {
            populateBlueprintDropdown('bestpractice-blueprint-select', 'best_practice', 'velociraptor');
        });
        // Load timesketch blueprints
        loadBlueprints('timesketch').then(() => {
            loadTimesketchBlueprintsDropdown();
        });
        // Load unified forensics blueprints for offline collector
        loadBlueprints('forensics').then(() => {
            if (typeof loadOfflineBlueprints === 'function') {
                loadOfflineBlueprints().then(() => populateConfigDropdown());
            }
        });

        // Workflows list refresh. 5 s, not 1 s: each poll is a page of run
        // summaries, and run status/progress move on a scale of seconds to hours.
        // An open log window follows its own run at 1 s (workflows.js).
        setInterval(() => {
            if (Alpine.store('app').currentTab === 'workflows' && !document.hidden) {
                Alpine.store('workflows').load();
            }
        }, 5000);

        // Slower refresh for services and clients (10 seconds). The Timesketch
        // client picker is NOT redrawn here: on a fleet it is ~1,000 rows, and a
        // redraw every 10 s jumped the operator's scroll and selection. It loads
        // when the tab opens; its ↻ button reloads it on demand.
        setInterval(() => {
            if (document.hidden) return;      // a hidden browser tab polls nothing (B-013)
            Alpine.store('services').checkAll();
            Alpine.store('services').loadClients();
        }, 10000);
    }
});
