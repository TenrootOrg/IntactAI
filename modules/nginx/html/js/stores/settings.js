// Settings store (config + maintenance + upgrade) — registered on Alpine init.
document.addEventListener('alpine:init', () => {
    // Settings store
    Alpine.store('settings', {
        config: {
            agentic: {
                // Must match DEFAULT_CONFIG in routes/config_routes.py. These
                // two disagreed on llm_mode and on the online provider/model,
                // so before a saved config existed the page showed Offline
                // while the backend would have run Online against OpenRouter —
                // the screen described a setup that was not the one in force.
                // Off by default: nothing goes to a model until it is ticked.
                ai_enabled: false,
                llm_mode: 'online',
                offline_llm: { provider: 'ollama', model: 'llama3.3:70b', url: 'http://localhost:11434' },
                online_llm: { provider: 'openrouter', api_key: '', model: '~anthropic/claude-haiku-latest' },
                ollama_context_size: 65536,
                ollama_timeout: 600,
                // The decision model — must match DEFAULTS in services/fusion/decision_model.py
                decision_model: { enabled: false, mode: '', provider: 'openrouter', model: 'jev-latest', url: '', azure_endpoint: '', context_tokens: 0, min_confidence: 0.2, api_key: '', uses: { disposition: true, relevance: true, grounding: true, identity: true, chat_intent: true, injection: true, chat_confidence: true, scopes: true, compromise: true, report: true } }
            },
            timesketch: {
                // OpenRouter by default, like Agentic: the two share one key
                // (services/openrouter_key.py). Must match DEFAULT_LLM_MODE in
                // routes/timesketch_llm_routes.py.
                llm_mode: 'openrouter',
                google_ai_key: '',
                google_ai_key_pending: false,
                google_ai_model: 'gemini-2.5-flash',
                ollama_url: 'http://localhost:11434',
                ollama_model: 'llama3.1:8b',
                // openrouter and litellm_proxy are contrib providers IntactAI
                // installs into the Timesketch container at start-up — see
                // modules/timesketch/llm_providers/README.md.
                openrouter_key: '',
                openrouter_key_pending: false,
                openrouter_model: '~anthropic/claude-sonnet-latest',   // Timesketch default (timesketch_llm_routes.DEFAULT_OPENROUTER_MODEL)
                litellm_url: '',
                litellm_model: '',
                litellm_key: ''
            },
            cloud: {
                provider: 'aws',
                // Credentials are deleted this many days after they are saved
                // (0 = never); the dates come from GET /api/config/cloud.
                credentials_ttl_days: 30, credentials_saved_at: '', credentials_expire_at: '', credentials_expired_at: '',
                aws: {
                    access_key_id: '',
                    secret_access_key: '',
                    session_token: ''          // region: chosen on the AWS page, remembered by the scan
                },
                azure: {
                    tenant_id: '',
                    client_id: '',
                    client_secret: '',
                    subscription_id: ''
                }
            },
        },
        saving: false,
        // Offline model list, fetched live from whichever server the operator
        // points at. Not cached: a different URL is a different machine.
        offlineModels: [],
        offlineModelsLoading: false,
        offlineModelsError: '',
        offlineBase: '',   // where the OpenAI-compatible API was found (shown under the URL)
        llmTesting: false,
        llmTestResult: null,
        tsLlmTesting: false,
        tsLlmTestResult: null,
        // The online provider + (masked) key as last loaded/saved, so switching
        // the provider away and back in the picker gives the saved key back.
        _savedOnline: {},
        // Per provider: the masked key and the model last saved for it.
        _savedKeys: {},
        _savedModels: {},
        // Per provider: the key and model on screen when another one was picked, saved or
        // not. _shownProvider is the one on screen now (the select has already changed
        // when onProviderChange runs).
        _picked: {},
        _shownProvider: '',
        // Per provider: the last text in the Model box that was a real model of its list
        // (the box sets it). "son", typed to search and left there, is not one.
        _realModel: {},
        velo: null,
        veloLoading: false,
        veloRefreshing: false,
        veloError: '',
        veloUpgrade: {},
        veloPilot: null,
        veloShowUnknown: false,
        veloAction: null,
        veloRefreshMsg: null,           // the last Prepare / Upgrade result, shown next to the buttons     // clients with no version (usually offline collections) start collapsed
        veloPilotQ: '',
        veloPilotHits: [],
        veloFilter: { state: '', os: '', version: null, online: '', q: '', reason: '', page: 1, sort: '', dir: '' },
        decisionTesting: false,
        decisionTestResult: null,
        decisionCatalog: { providers: {}, models: [] },
        updatingDecisionCatalog: false,
        updatingCatalog: false,

        // Settings → Actions tab: system-operation run history (maintenance,
        // upgrades, package prepare/import, purge, support bundle, settings saves).
        // Served by GET /api/system/actions — System is no longer a workspace.
        actions: [],
        actionsLoading: false,

        // Settings tabs the operator typed in since their last Save (F-074):
        // leaving for another sidebar tab reloads the store from the server, and
        // a reload drops the page, so both silently lost edits. Set by the
        // panels' own input/change events, never by comparing with the store:
        // load() and the background refreshes rewrite config themselves, and a
        // diff read those as edits.
        unsaved: { agentic: false, timesketch: false, cloud: false },
        markUnsaved(tab) {
            // A field still focused when Settings is left blurs only after the
            // switch, and its change event re-marked the tab whose edits the
            // operator had just discarded (NEW-R3-003). Edits happen on Settings only.
            if (Alpine.store('app')?.currentTab !== 'settings') return;
            // Timesketch saves are Super-admin only (F-061): an Admin's fields are
            // read-only, so nothing there can be an unsaved edit (NEW-R3-004).
            const can = window.IntactAccess && window.IntactAccess.status && window.IntactAccess.status.can;
            if (tab === 'timesketch' && can && !can.host) return;
            this.unsaved[tab] = true;
        },
        // The open Settings tab, mirrored from the partial's settingsTab, so the
        // codex detect poll can run on Agentic only (NEW-R3-007).
        tab: 'general',
        unsavedTabs() { return Object.keys(this.unsaved).filter(k => this.unsaved[k]); },
        discardUnsaved() { for (const k in this.unsaved) this.unsaved[k] = false; },

        async load() {
            try {
                // Load agentic config
                const agenticResponse = await fetch('/api/config');
                if (agenticResponse.ok) {
                    const data = await agenticResponse.json();
                    this.config.agentic = {
                        // Listed here or Save drops it. The backend sends the setting in
                        // force for a config saved before the switch existed.
                        ai_enabled: data.agentic?.ai_enabled === true,
                        llm_mode: data.agentic?.llm_mode || 'online',
                        offline_llm: { ...this.config.agentic.offline_llm, ...data.agentic?.offline_llm },
                        online_llm: { ...this.config.agentic.online_llm, ...data.agentic?.online_llm },
                        ollama_context_size: data.agentic?.ollama_context_size || 65536,
                        ollama_timeout: data.agentic?.ollama_timeout || 600,
                        // Listed here or Save drops it: saveAgentic() PUTs this whole block.
                        decision_model: { ...this.config.agentic.decision_model, ...data.agentic?.decision_model,
                               uses: { ...this.config.agentic.decision_model.uses, ...data.agentic?.decision_model?.uses } }
                    };
                    this._savedKeys = data.agentic?.saved_keys || {};
                    const { provider, model } = this.config.agentic.online_llm;
                    this._savedModels = { ...data.agentic?.online_models, [provider]: model };
                    this._picked = {};
                    this._realModel = {};
                    this._shownProvider = provider;
                    // Saved before the decision model had its own mode: it followed the
                    // AI model's. Show that, so a Save keeps the box where it was.
                    const dmc = this.config.agentic.decision_model;
                    if (!dmc.mode) dmc.mode = this.config.agentic.llm_mode === 'online' ? 'online' : 'offline';
                    // 'custom' existed briefly (2026-10-11): the backend reads it as OpenRouter.
                    if (dmc.provider === 'custom') dmc.provider = 'openrouter';
                    this._savedDecisionKey = dmc.api_key || '';
                    this._loadedDecision = { ...dmc };
                    this.loadDecisionCatalog();
                }

                // Load Timesketch LLM config from dedicated endpoint
                const tsResponse = await fetch('/api/timesketch/config/llm');
                if (tsResponse.ok) {
                    const tsData = await tsResponse.json();
                    this.config.timesketch = {
                        llm_mode: tsData.llm_mode || 'openrouter',
                        // Shared with Agentic's Google (API) too, like OpenRouter's.
                        google_ai_key: tsData.google_ai_key || '',
                        google_ai_key_pending: !!tsData.google_ai_key_pending,
                        google_ai_model: tsData.google_ai_model || 'gemini-2.5-flash',
                        ollama_url: tsData.ollama_url || '',
                        ollama_model: tsData.ollama_model || '',
                        // The OpenRouter key shared with Agentic (masked);
                        // listed here or this page would drop the flag.
                        openrouter_key: tsData.openrouter_key || '',
                        openrouter_key_pending: !!tsData.openrouter_key_pending,
                        openrouter_model: tsData.openrouter_model || '~anthropic/claude-sonnet-latest',
                        litellm_url: tsData.litellm_url || '',
                        litellm_model: tsData.litellm_model || '',
                        litellm_key: tsData.litellm_key || ''
                    };
                }

                // Load Cloud config
                const cloudResponse = await fetch('/api/config/cloud');
                if (cloudResponse.ok) {
                    const cloudData = await cloudResponse.json();
                    this.config.cloud = {
                        provider: cloudData.provider || 'aws',
                        aws: { ...this.config.cloud.aws, ...cloudData.aws },
                        azure: { ...this.config.cloud.azure, ...cloudData.azure },
                        ...this._cloudDates(cloudData)
                    };
                }

                this._savedOnline = { ...this.config.agentic.online_llm };
                window.currentConfig = this.config;

                // If the saved provider is a subscription (CLI) one, begin the
                // detect poll straight away so the panel is accurate on first paint.
                if (this.isSubscription()) this.cliStartPolling();
            } catch (e) {
                console.error('Failed to load settings:', e);
            }
        },

        // Ask the configured self-hosted server which models it has.
        //
        // The list used to be four hardcoded names in the markup, so an
        // operator could pick a model their server had never pulled and only
        // find out mid-case, when the report failed with model-not-found.
        //
        // Errors are shown, not swallowed: "unreachable" and "server has no
        // models" need completely different fixes (check the URL vs pull a
        // model), so the reason from the backend is surfaced verbatim.
        async loadOfflineModels() {
            const off = this.config.agentic.offline_llm || {};
            const url = (off.url || '').trim();
            this.offlineModelsError = '';
            this.offlineBase = '';
            if (!url) { this.offlineModels = []; return; }
            this.offlineModelsLoading = true;
            try {
                const qs = new URLSearchParams({ url, kind: off.provider || 'ollama' });
                // The key in a header, never the URL: query strings land in nginx's access log.
                // Percent-encoded: after a Save the field holds the mask ("••••1234"), and a
                // browser refuses a non-Latin-1 header value outright, so the list was never
                // asked (2026-12-15). The backend decodes it; the mask means "the saved key".
                const headers = (off.provider === 'openai-compatible' && off.api_key)
                    ? { 'X-LLM-Api-Key': encodeURIComponent(off.api_key) } : {};
                const r = await fetch('/api/config/ollama/models?' + qs.toString(), { headers });
                const d = await r.json();
                if (d && d.ok) {
                    this.offlineModels = d.models || [];
                    this.offlineBase = d.base || '';
                    if (!this.offlineModels.length) {
                        this.offlineModelsError = 'That server has no models.';
                    }
                } else {
                    this.offlineModels = [];
                    this.offlineModelsError = (d && d.error) || 'Intact could not get the list of models.';
                }
            } catch (e) {
                this.offlineModels = [];
                this.offlineModelsError = 'The browser could not connect to Intact: ' + e.message;
            }
            this.offlineModelsLoading = false;
        },

        // Prove the LLM answers, before a report depends on it.
        //
        // Tests what is ON SCREEN rather than what is saved, so a key or URL
        // can be checked before committing it. A catalog refresh only ever
        // proved a key could LIST models — not that a completion works, that
        // the chosen model is one this key may use, or anything at all for a
        // self-hosted server.
        async testLlmConnection() {
            if (this.llmTesting) return;
            this.llmTesting = true;
            this.llmTestResult = null;
            // Search text is not a model: "gem" typed into the picker and tested as is
            // came back "the provider does not offer the selected model" (2026-10-21).
            // When the catalog knows models like it but none by that exact id, say so.
            const notAModel = await this._notACatalogModel();
            if (notAModel) {
                this.llmTestResult = { success: false, error: notAModel };
                this.llmTesting = false;
                return;
            }
            try {
                const r = await fetch('/api/config/llm/test', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ agentic: this.config.agentic }),
                });
                this.llmTestResult = await r.json();
            } catch (e) {
                this.llmTestResult = { success: false, error: e.message };
            }
            this.llmTesting = false;
        },

        // The online model field holds text that is not a model id of the provider's
        // catalog, while the catalog has models matching it: the operator typed a
        // search and did not pick from the list. Returns the message, or '' when the
        // field is a real id, blank, or the catalog cannot tell (empty, offline, error).
        async _notACatalogModel() {
            const a = this.config.agentic || {}, ol = a.online_llm || {};
            const id = (ol.model || '').trim();
            if (a.llm_mode === 'offline' || !id) return '';
            const route = { claude: 'anthropic', 'codex-subscription': 'codex' }[ol.provider] || ol.provider;
            try {
                const r = await fetch('/api/config/' + encodeURIComponent(route) + '/models?limit=50&q=' + encodeURIComponent(id));
                if (!r.ok) return '';
                const list = (await r.json()).models || [];
                if (!list.length || list.some(m => m.id === id || m.canonical_id === id)) return '';
                return '"' + id + '" is not a model name. Select one from the list under the Model field. Closest: '
                       + list.slice(0, 3).map(m => m.id).join(', ') + (list.length > 3 ? ', …' : '');
            } catch (e) { return ''; }
        },

        // Settings → Velociraptor. Built for fleets of thousands: the server sends a
        // summary + ONE filtered page (50), never the whole fleet.
        async loadVelociraptor() {
            // Filter/search/page calls overlap with the 30 s tick; only the
            // newest may write, or a slow older reply shows the wrong page.
            const seq = this._veloSeq = (this._veloSeq || 0) + 1;
            this.veloLoading = true;
            this.veloError = '';
            try {
                const f = this.veloFilter, qs = new URLSearchParams({ page: f.page, per: 50 });
                for (const k of ['state', 'os', 'online', 'q', 'reason', 'sort', 'dir']) if (f[k]) qs.set(k, f[k]);
                if (f.version !== null) qs.set('version', f.version);
                if (!this.veloShowUnknown) qs.set('hide', 'unknown');
                const r = await fetch('/api/velociraptor/clients/versions?' + qs);
                const d = await r.json().catch(() => ({}));
                if (seq !== this._veloSeq) return;
                if (r.ok) this.velo = d;
                else this.veloError = d.error || ('HTTP ' + r.status);
                const u = await fetch('/api/velociraptor/clients/upgrade-state');
                const ud = u.ok ? await u.json() : null;
                if (seq !== this._veloSeq) return;
                if (ud) this.veloUpgrade = ud;
            } catch (e) {
                if (seq !== this._veloSeq) return;
                this.veloError = e.message;
            }
            this.veloLoading = false;
        },

        setVeloFilter(change) {
            this.veloFilter = { ...this.veloFilter, ...change, page: 1 };
            this.loadVelociraptor();
        },

        // click a header: sort by it; click again: reverse
        setVeloSort(k) {
            const f = this.veloFilter;
            this.setVeloFilter({ sort: k, dir: f.sort === k && f.dir !== 'desc' ? 'desc' : '' });
        },

        toggleVeloUnknown() {
            this.veloShowUnknown = !this.veloShowUnknown;
            this.veloFilter.page = 1;
            this.loadVelociraptor();
        },

        veloGoPage(p) {
            this.veloFilter.page = p;
            this.loadVelociraptor();
        },

        async searchVeloPilot() {
            this.veloPilot = null;
            try {
                const r = await fetch('/api/velociraptor/clients/pilot-candidates?q=' + encodeURIComponent(this.veloPilotQ || ''));
                this.veloPilotHits = r.ok ? (await r.json()).clients : [];
            } catch (e) { this.veloPilotHits = []; }
        },

        // What "Upgrade all" will do: the backend sizes the download window by megabytes
        // (a Linux client downloads ~3x a Windows one), 1 min to 4 h, and says it.
        veloWaveText() {
            const n = this.veloUpgrade.eligible || 0;
            if (!n) return 'There is no client to upgrade from here now.';
            const min = Math.round((this.veloUpgrade.spread_seconds || Math.min(4 * 3600, Math.max(60, 2 * n))) / 60);
            return 'Intact divides the downloads over approximately ' + min + ' min.';
        },


        async startVeloUpgrade(stage) {
            const ver = this.velo.summary.server_version;
            let body, who;
            if (stage === 'pilot') {
                body = { stage, client_ids: [this.veloPilot.client_id] };
                who = this.veloPilot.hostname;
            } else {
                body = { stage };
                // One run: every Velociraptor org's clients, each with its own org's package.
                who = (this.veloUpgrade.eligible || 0).toLocaleString() + ' client(s) in every Velociraptor org';
                // The pilot is optional: it is the cheap way to catch a bad package on
                // one machine, not a lock on the fleet. Without one, say so once.
                if (!this.veloUpgrade.pilot_passed) {
                    if (!await uiAsk('Upgrade ' + who + ' without a pilot?\n\nNo pilot completed correctly for ' + ver + '. Without a pilot, a bad package goes to every client at the same time.',
                                     { ok: 'Upgrade without a pilot', danger: true })) return;
                    body.without_pilot = true;
                }
            }
            if (!await uiAsk('Upgrade the Velociraptor client on ' + who + ' to ' + ver + '?\n\nEach client restarts during the upgrade.'
                + (stage === 'rest' ? ' Intact follows it in Settings → Actions for 24 hours.' : ''), { ok: 'Upgrade' })) return;
            const r = await fetch('/api/velociraptor/clients/upgrade', {
                method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
            });
            const d = await r.json().catch(() => ({}));
            if (!r.ok) return (this.veloAction = { ok: false, text: (stage === 'pilot' ? 'Pilot' : 'Upgrade') + ' not started: ' + (d.error || 'HTTP ' + r.status) });
            this.veloAction = { ok: true, text: (stage === 'pilot' ? 'Pilot' : 'Upgrade') + ' started. See Settings → Actions.' };
            setTimeout(() => window.ActiveCase.gotoSystemWorkflows(), 600);
        },


        async refreshVeloClientInfo() {
            // A hunt on the whole fleet from one small link (QA C-093 / F-067): ask first.
            if (!await uiAsk('Ask every Velociraptor client to report again?\n\nThis starts a Generic.Client.Info hunt on the entire fleet. ' +
                'It only reads data, and stays open for days for the offline clients.', { ok: 'Start the hunt' })) return;
            this.veloRefreshing = true;
            try {
                const r = await fetch('/api/velociraptor/clients/refresh-info', { method: 'POST' });
                const d = await r.json().catch(() => ({}));
                this.veloRefreshMsg = r.ok
                    ? { ok: true, text: 'Intact asked the clients. Online clients answer in a few minutes, offline clients when they connect again (' + d.open_days + ' days).' }
                    : { ok: false, text: 'Intact could not ask the clients: ' + (d.error || 'HTTP ' + r.status) };
            } catch (e) {
                this.veloRefreshMsg = { ok: false, text: 'Intact could not ask the clients: ' + e.message };
            }
            this.veloRefreshing = false;
        },

        async loadDecisionCatalog() {
            try {
                const r = await fetch('/api/config/decision_model/models');
                if (r.ok) this.decisionCatalog = await r.json();
            } catch (e) { /* suggestions only: typing a model still works */ }
        },

        // The last catalog test of an OpenRouter model, in words, for the AI model pickers.
        decisionProbeMark(m) {
            const p = m && m.probe;
            if (!p) return '';
            return p.ok ? 'tested' : (p.kind === 'policy' ? 'blocked by policy' : 'failed');
        },
        // The check boxes that the page shows; the store also has "relevance" and "scopes".
        DECISION_USES: ['disposition', 'identity', 'chat_intent', 'chat_confidence', 'compromise', 'report', 'grounding', 'injection'],
        decisionUsesText() {
            const all = this.DECISION_USES.length, on = this.DECISION_USES.filter(u => this.config.agentic.decision_model.uses[u]).length;
            return on === all ? 'all ' + all + ' functions' : on ? on + ' of ' + all + ' functions' : 'no functions';
        },
        decisionModels() {
            const prov = this.config.agentic.decision_model.provider;
            return (this.decisionCatalog.models || []).filter(m => m.provider === prov);
        },
        decisionLabel() {
            const p = this.config.agentic.decision_model.provider;
            return ((this.decisionCatalog.providers || {})[p] || {}).label || (p === 'openrouter' ? 'OpenRouter' : p);
        },
        // Picking another provider: its own model and key. The old provider's key never
        // stays in the box; OpenRouter's is the box's one shared key, so that one is shown.
        _loadedDecision: {},
        decisionProviderChanged() {
            const d = this.config.agentic.decision_model, was = this._loadedDecision;
            const back = d.provider === was.provider;
            d.model = back ? was.model : '';
            d.api_key = this._savedDecisionKey = back ? was.api_key
                : (d.provider === 'openrouter' && (this.decisionCatalog.saved_keys || {}).openrouter) || '';
            this.decisionTestResult = null;
        },
        // Is there a key for the chosen provider, and which one is used.
        decisionKeyStatus() {
            const d = this.config.agentic.decision_model, label = this.decisionLabel();
            const key = d.api_key || '', masked = key.startsWith('••••');
            const keys = this.decisionCatalog.saved_keys;
            // OpenRouter's box holds the saved key itself, masked.
            const saved = (keys || {})[d.provider] || (d.provider === 'openrouter' && masked ? key : '');
            if (!keys && !key) return { ok: true, text: '' };      // not loaded yet: say nothing, not "no key"
            if (d.provider === 'openrouter' && key && !masked)
                return { ok: true, text: 'Save makes this the OpenRouter key of the whole system.' };
            if (d.provider !== 'openrouter' && key)
                return { ok: true, text: 'Intact uses the key entered here' + (masked ? ' (ends in ' + key.slice(-4) + ').' : '.') };
            if (d.provider === 'azure-openai' && (d.azure_endpoint || '') !== (this._loadedDecision.azure_endpoint || ''))
                return { ok: false, text: 'A saved key works only with its own endpoint. Enter the key of this endpoint, or save to test it.' };
            if (saved === 'entra') return { ok: true, text: 'Intact uses your saved Azure Entra ID sign-in.' };
            // A key of four characters or fewer is masked whole: no ending to show.
            if (saved) return { ok: true, text: `Intact uses your saved ${label} key` + (saved.endsWith('•') ? '.' : ` (ends in ${saved.slice(-4)}).`) };
            return { ok: false, text: `No ${label} API key is saved. Enter one here.` };
        },

        async updateDecisionCatalog() {
            this.updatingDecisionCatalog = true;
            try {
                const r = await fetch('/api/config/decision_model/refresh', { method: 'POST' });
                const d = await r.json().catch(() => ({}));
                if (d.success) this.showMessage('Decision-model catalog updated: ' + d.model_count + ' models from OpenRouter', 'success');
                else this.showMessage('Decision-model catalog not updated (Intact keeps the previous list): ' + (d.error || 'HTTP ' + r.status), 'error');
            } catch (e) {
                this.showMessage('Decision-model catalog not updated: ' + e.message, 'error');
            }
            await this.loadDecisionCatalog();
            this.updatingDecisionCatalog = false;
        },

        // Mirrors why_inactive() in services/fusion/decision_model.py.
        decisionWhyInactive() {
            const a = this.config.agentic, d = a.decision_model;
            const shared = (p) => a.llm_mode === 'online' && a.online_llm.provider === p && a.online_llm.api_key;
            if (d.mode !== 'online') return d.url ? '' : 'Enter the URL of a decision-model server on your network.';
            if (d.provider === 'azure-openai' && !(d.azure_endpoint || a.online_llm.azure_endpoint)) return 'Enter the https:// endpoint of your Azure OpenAI resource.';
            if (d.provider === 'azure-openai' && !d.model) return 'Enter the name of your GPT-6 Luna deployment in Azure.';
            return d.api_key || shared(d.provider) || !this.decisionCatalog.saved_keys || this.decisionCatalog.saved_keys[d.provider]
                ? '' : `No ${this.decisionLabel()} API key is saved. Enter one here.`;
        },

        // Where masked case data goes -- said plainly, per provider.
        decisionDisclosure() {
            const d = this.config.agentic.decision_model;
            if (d.mode !== 'online') return 'Masked case data stays on your network (the server above).';
            if (d.provider !== 'openrouter') return `Intact sends masked case data to ${this.decisionLabel()}.`;
            return 'Intact sends masked case data to OpenRouter and to the vendor of the model (TypeSafe for Jev, Cloudflare for Clef).';
        },

        // One made-up question to what is ON SCREEN (saved or not) -- no case data.
        async testDecisionModel() {
            if (this.decisionTesting) return;
            this.decisionTesting = true;
            this.decisionTestResult = null;
            try {
                const r = await fetch('/api/config/decision_model/test', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ agentic: this.config.agentic }),
                });
                const d = await r.json();
                // OpenRouter's own words are an 80-character link; they stay as the tooltip.
                if (/key limit exceeded/i.test(d.error || '')) {
                    d.detail = d.error;
                    d.error = 'Your OpenRouter key is at its spending limit. Increase the limit at openrouter.ai, or use a different key.';
                }
                this.decisionTestResult = d;
            } catch (e) {
                this.decisionTestResult = { success: false, error: e.message };
            }
            this.decisionTesting = false;
        },

        // Save always saves, then tests: a model that cannot answer (not served, refused
        // by the account's data policy, no internet, key rejected) says so in red beside
        // the button. It used to test first and ask, and a "no" lost the key just typed
        // (2026-12-23). Switched off -> nothing to test.
        async saveDecisionModel() {
            // The input's min/max are not applied on Save (QA F-072): a 5 hid every suggestion.
            const mc = this.config.agentic.decision_model.min_confidence;
            if (mc != null && !(typeof mc === 'number' && mc >= 0.1 && mc <= 0.99)) {
                const text = 'Enter a minimum confidence between 0.1 and 0.99. Intact did not save the settings.';
                // The field is on the page only while the decision model is on.
                if (this.config.agentic.decision_model.enabled) uiFieldError(document.getElementById('decision-min-confidence'), text);
                else this.showMessage(text, 'error');
                return;
            }
            this.decisionTestResult = null;
            if (await this.saveAgentic() && this.config.agentic.decision_model.enabled) {
                await this.testDecisionModel();
                this.decisionTestResult.saved = true;
            }
        },

        // Same for the AI model: one cheap call to what was just saved.
        // Not when no AI model is set up at all -- running without one is a supported
        // way to use the appliance, not a mistake to warn about on every save -- and not
        // when the AI switch is off: nothing is sent to a model then, so a save that
        // switches it off must not call one (it did, 2026-12-15).
        async saveLlmSettings() {
            const a = this.config.agentic;
            const on = a.online_llm || {};
            // A half-filled Azure form is refused before saving (QA F-071): it is not
            // "no AI set up" (that skips the test below), it switches the box to a
            // provider that cannot work.
            if (a.llm_mode !== 'offline' && on.provider === 'azure-openai') {
                const missing = [];
                const ep = (on.azure_endpoint || '').trim();
                const entra = on.azure_auth === 'entra';
                const fields = entra ? [ep, on.azure_tenant_id, on.azure_client_id, on.azure_client_secret] : [ep, on.api_key];
                if (fields.some(v => (v || '').trim())) {
                    if (!ep) missing.push('the endpoint');
                    else if (!/^https?:\/\/[^\s/]+/i.test(ep)) missing.push('an endpoint that is a URL (https://<resource>.openai.azure.com)');
                    if (entra) {
                        if (!(on.azure_tenant_id || '').trim()) missing.push('the tenant ID');
                        if (!(on.azure_client_id || '').trim()) missing.push('the client ID');
                        if (!(on.azure_client_secret || '').trim()) missing.push('the client secret');
                    } else if (!(on.api_key || '').trim()) missing.push('the API key');
                }
                if (missing.length) {
                    this.showMessage('AI model settings not saved: Azure OpenAI needs ' + missing.join(', '), 'error');
                    return;
                }
            }
            // Same for Amazon Bedrock with an access key: the key id and the secret go together.
            if (a.llm_mode !== 'offline' && on.provider === 'bedrock') {
                const missing = [];
                if (!(on.model || '').trim()) missing.push('the model ID');
                if (on.bedrock_auth !== 'default' && !!(on.bedrock_access_key_id || '').trim() !== !!(on.api_key || '').trim())
                    missing.push((on.api_key || '').trim() ? 'the access key ID' : 'the secret access key');
                if (missing.length) {
                    this.showMessage('AI model settings not saved: Amazon Bedrock needs ' + missing.join(', '), 'error');
                    return;
                }
            }
            // Vertex AI: a project and (unless the box's own Google sign-in) the key file.
            if (a.llm_mode !== 'offline' && on.provider === 'vertex') {
                const missing = [];
                if (!(on.vertex_project || '').trim()) missing.push('the project ID');
                if (!(on.model || '').trim()) missing.push('the model ID');
                if (on.vertex_auth !== 'default' && !(on.vertex_sa_json || '').trim()) missing.push('the service-account key');
                if (missing.length && (on.vertex_project || on.vertex_sa_json || on.model)) {
                    this.showMessage('AI model settings not saved: Google Vertex AI needs ' + missing.join(', '), 'error');
                    return;
                }
            }
            const setUp = a.llm_mode === 'offline'
                ? !!(a.offline_llm.url || '').trim()
                : on.provider === 'vertex'
                    ? !!((on.vertex_project || '').trim() && (on.vertex_auth === 'default' || on.vertex_sa_json))
                : on.provider === 'bedrock'
                    ? (on.bedrock_auth === 'default' || !!((on.bedrock_access_key_id || '').trim() && on.api_key))
                : on.provider === 'azure-openai'
                    ? !!((on.azure_endpoint || '').trim() && (on.azure_auth === 'entra'
                        ? (on.azure_tenant_id && on.azure_client_id && on.azure_client_secret)
                        : on.api_key))
                    : !!(on.api_key || this.isSubscription());
            this.llmTestResult = null;
            if (!await this.saveAgentic()) return;
            if (setUp && a.ai_enabled) {
                await this.testLlmConnection();
                this.llmTestResult.saved = true;
            }
        },

        // The decision model's key box as it was loaded. It shares the OpenRouter key, and
        // an empty box means "remove the key" to the server: one that was already empty is
        // not that, and is left out of the Save (QA 2026-12-22: it deleted the key).
        _savedDecisionKey: '',
        _agenticToSave() {
            const a = { ...this.config.agentic }, dm = a.decision_model;
            if (dm && dm.provider === 'openrouter' && !dm.api_key && !this._savedDecisionKey) {
                const { api_key, ...rest } = dm;
                a.decision_model = rest;
            }
            return a;
        },

        // The reason that the server gives for a refused save, as a sentence, or ''.
        async _why(response) {
            const d = await response.json().catch(() => ({})), why = String(d.error || d.message || '').trim();
            return why ? why.replace(/[.\s]*$/, '. ') : '';
        },

        // -> true when the settings were stored.
        async saveAgentic() {
            let saved = false;
            this.saving = true;
            try {
                const response = await fetch('/api/config', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ agentic: this._agenticToSave() })
                });
                if (response.ok) {
                    saved = true;
                    window.currentConfig = this.config;
                    this.unsaved.agentic = false;
                    this._savedDecisionKey = this.config.agentic.decision_model.api_key || '';
                    this._loadedDecision = { ...this.config.agentic.decision_model };
                    this.loadDecisionCatalog();          // which saved key the box uses now
                    this.showMessage('Agentic settings saved', 'success');
                    // The shared OpenRouter key is in force here now; Timesketch
                    // may now be behind it (its tab says so).
                    this.config.agentic.online_llm.key_from_shared = false;
                    this._savedOnline = { ...this.config.agentic.online_llm };
                    this._refreshTimesketchKey();
                    // Deliberately does NOT touch Case Analysis. Reloading it made
                    // saving a model kick a report generation on every case whose
                    // report was a template — minutes of model time and real tokens
                    // for someone who came here to type an API key. Saving saves.
                    const { provider, model, api_key } = this.config.agentic.online_llm;
                    this._savedModels[provider] = model;
                    if (this._KEPT_KEYS.includes(provider)) this._savedKeys[provider] = api_key;
                    // The saved provider's own list, for its model picker. The save is
                    // done whether or not this works.
                    if (this._CATALOGS[provider]) await this._refreshCatalog(provider);
                } else {
                    this.showMessage('Intact could not save the Agentic settings. ' + await this._why(response) + 'Try again.', 'error');
                }
            } catch (e) {
                this.showMessage('Intact could not save the Agentic settings: ' + e.message + '. Try again.', 'error');
            }
            this.saving = false;
            return saved;
        },

        // Providers whose key the backend keeps while another one is selected
        // (services/llm_keys.py PROVIDERS).
        _KEPT_KEYS: ['claude', 'openai', 'ollama-cloud', 'azure-openai', 'bedrock', 'bedrock-openai'],

        // Providers with a model list to fetch: [name, /api/maintenance/refresh-<x>-models].
        // Azure, Bedrock and Vertex have none here: the operator types the name from
        // their own cloud. Claude's subscription resolves sonnet / opus / haiku itself.
        _CATALOGS: {
            openrouter: ['OpenRouter', 'openrouter'], claude: ['Anthropic', 'anthropic'],
            openai: ['OpenAI', 'openai'], gemini: ['Google', 'gemini'],
            'codex-subscription': ['Codex', 'codex'], 'ollama-cloud': ['Ollama Cloud', null],
        },

        // Fetch ONE provider's model list with the key on screen, saved or not.
        // -> { count } or { error }. The backend keeps the old list when a fetch fails
        // or comes back empty (CatalogStore.write).
        async _refreshCatalog(provider, key = this.config.agentic.online_llm.api_key || '') {
            const post = async (route, body = {}) => {
                try {
                    const r = await fetch('/api/maintenance/refresh-' + route + '-models', {
                        method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
                    const d = await r.json().catch(() => ({}));
                    return d.success ? { count: d.model_count } : { error: d.error || 'HTTP ' + r.status };
                } catch (e) { return { error: e.message }; }
            };
            const route = this._CATALOGS[provider][1];
            let out;
            if (!route) {                 // Ollama Cloud: asked live, nothing is stored
                try {
                    const r = await fetch('/api/config/ollama-cloud/models?limit=1',
                                          { headers: { 'X-LLM-Api-Key': encodeURIComponent(key) } });
                    const d = await r.json();
                    out = d.error || !d.total ? { error: d.error || 'it has no models' } : { count: d.total };
                } catch (e) { out = { error: e.message }; }
            } else {
                // The vendors' own lists carry no prices: OpenRouter's public list does, so
                // it comes first. Without it only the prices stay as they were.
                if (['claude', 'openai', 'gemini'].includes(provider)) await post('openrouter');
                out = await post(route, ['openrouter', 'codex-subscription'].includes(provider) ? {} : { api_key: key });
            }
            window.dispatchEvent(new CustomEvent('llm-catalog-refreshed', { detail: { provider } }));
            return out;
        },

        // Update catalog: the selected provider's list only. It used to fetch all five, one
        // after the other, and report "skipped" for every provider without a key.
        async updateCatalog(provider = this.config.agentic.online_llm.provider, key) {
            const entry = this._CATALOGS[provider];
            if (!entry) {
                this.showMessage('This provider has no model list. Type the name as it is in your own account.', 'info');
                return;
            }
            this.updatingCatalog = true;
            const res = await this._refreshCatalog(provider, key);
            if (res.error) {
                this.showMessage(entry[0] + ' catalog not updated (Intact keeps the previous list): '
                    + (res.error === 'no API key' ? 'enter the API key first.' : res.error), 'error');
                this.updatingCatalog = false;
                return;
            }
            // Then TEST the big vendors' OpenRouter models in the background (one
            // 1-token call each): the picker marks and orders them once it is done.
            // Never blocks the update or fails it -- it is a separate job.
            let testing = '';
            // Paid: one call per model on the OpenRouter key, so ask (QA F-056, decision 6).
            if (provider === 'openrouter' &&
                await uiAsk('Also test the OpenRouter models of the large vendors now?\n\nIntact makes one paid 1-token call for each model with your OpenRouter key ' +
                        '(see Settings → Actions). Then the model list shows which models answer.', { ok: 'Test the models', cancel: 'Do not test' })) {
                try {
                    const t = await fetch('/api/maintenance/test-openrouter-models', { method: 'POST' });
                    const td = await t.json().catch(() => ({}));
                    testing = td.success ? ' The test of ' + td.models + ' models started. See Settings → Actions.'
                        : ' Intact did not test the models: ' + (td.error || 'HTTP ' + t.status);
                } catch (e) { testing = ' Intact did not test the models: ' + e.message; }
            }
            this.showMessage(entry[0] + ' catalog updated: ' + res.count + ' models.' + testing, 'success');
            this._refreshCaseAnalysis();
            this.updatingCatalog = false;
        },

        // Case Analysis runs in an IFRAME (cases.html?view=analysis), so it is a
        // separate document holding whatever it fetched when it loaded. Its cost
        // badge and "model max" default are priced from the CONFIGURED model, so
        // after the model changes here they describe the old one until something
        // reloads that frame — and nothing did. The operator saw Haiku pricing
        // while Sonnet was selected, with no indication it was stale.
        //
        // Reloaded only on an actual save, not on every tab switch: a reload
        // discards the frame's own state (open sub-tab, chat scroll position),
        // which is a poor trade for a value that only changes when settings do.
        // Same-origin, so this is a direct call rather than postMessage.
        _refreshCaseAnalysis() {
            try {
                const frame = document.getElementById('analysis-frame');
                if (frame && frame.contentWindow) frame.contentWindow.location.reload();
            } catch (e) { /* cross-origin or not loaded — nothing to refresh */ }
        },

        // Agentic and Timesketch share ONE OpenRouter key (the models stay
        // separate). Typing it in either field shows it in the other at once,
        // not only after a save and a reload -- the QA ticket was exactly
        // "entered it in Agentic, Timesketch asked for it again".
        // Google's key is shared the same way (Agentic "Google (API)" = Timesketch
        // "Google AI Studio"). `provider` is the Agentic name a Timesketch field is for.
        _SHARED_KEYS: { openrouter: 'openrouter_key', gemini: 'google_ai_key' },
        shareOpenrouterKey(value, from, provider = 'openrouter') {
            const on = this.config.agentic.online_llm;
            const p = from === 'agentic' ? on.provider : provider;
            const field = this._SHARED_KEYS[p];
            if (!field) return;                                   // another vendor's key
            this.config.timesketch[field] = value;
            if (on.provider === p) on.api_key = value;
        },

        // The key an online provider should show when picked: OpenRouter's is
        // the shared one; another provider's is the one saved for it (the backend
        // applies the same rule to a masked key, so what is shown is what Save keeps).
        _onlineKeyFor(provider) {
            const field = this._SHARED_KEYS[provider];
            if (field) return this.config.timesketch[field] || '';
            return this._savedOnline.provider === provider ? (this._savedOnline.api_key || '')
                                                           : (this._savedKeys[provider] || '');
        },

        async _refreshTimesketchKey() {
            try {
                const r = await fetch('/api/timesketch/config/llm');
                if (!r.ok) return;
                const d = await r.json();
                for (const f of Object.values(this._SHARED_KEYS)) {
                    this.config.timesketch[f] = d[f] || '';
                    this.config.timesketch[f + '_pending'] = !!d[f + '_pending'];
                }
            } catch (e) { /* the tab shows the last value; a reload fixes it */ }
        },

        // Settings -> Timesketch's Test: the same one-token probe as Agentic's
        // (/api/config/llm/test), pointed at this tab's OpenRouter key and model.
        // OpenRouter only -- the backend calls the provider itself, and the other
        // Timesketch providers are addressed from inside the Timesketch container.
        async testTimesketchLlm() {
            if (this.tsLlmTesting) return;
            const ts = this.config.timesketch;
            this.tsLlmTesting = true;
            this.tsLlmTestResult = null;
            try {
                const r = await fetch('/api/config/llm/test', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ agentic: { llm_mode: 'online',
                        online_llm: { provider: 'openrouter', api_key: ts.openrouter_key, model: ts.openrouter_model } } }),
                });
                this.tsLlmTestResult = await r.json();
            } catch (e) {
                this.tsLlmTestResult = { success: false, error: e.message };
            }
            this.tsLlmTesting = false;
        },

        async saveTimesketch() {
            this.saving = true;
            try {
                const response = await fetch('/api/timesketch/config/llm', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.config.timesketch)
                });
                if (response.ok) {
                    window.currentConfig = this.config;
                    this.unsaved.timesketch = false;
                    this.showMessage('Timesketch settings saved. The containers restart…', 'success');
                    if (this.config.timesketch.llm_mode === 'openrouter') this.config.timesketch.openrouter_key_pending = false;
                    if (this.config.timesketch.llm_mode === 'google') this.config.timesketch.google_ai_key_pending = false;
                    // Same fire-and-forget catalog refresh saveAgentic() does, so
                    // the model combobox on this tab works for an operator who has
                    // never opened Agentic. The OpenRouter catalog is shared and
                    // its /models endpoint needs no key, so this is safe to call
                    // whether or not one was just entered.
                    if (this.config.timesketch?.llm_mode === 'openrouter') {
                        try {
                            await fetch('/api/maintenance/refresh-openrouter-models', { method: 'POST' });
                        } catch (e) { /* best-effort */ }
                        window.dispatchEvent(new CustomEvent('llm-catalog-refreshed',
                            { detail: { provider: 'openrouter' } }));
                    }
                    setTimeout(() => {
                        window.ActiveCase.gotoSystemWorkflows();
                    }, 1000);
                } else {
                    this.showMessage('Intact could not save the Timesketch settings. ' + await this._why(response) + 'Try again.', 'error');
                }
            } catch (e) {
                this.showMessage('Intact could not save the Timesketch settings: ' + e.message + '. Try again.', 'error');
            }
            this.saving = false;
        },

        // Keep the cloud provider selector pointed at a module that exists.
        // A box with only Azure enabled still had 'aws' saved as the provider,
        // which rendered an AWS credential form for a module that isn't
        // installed — and saving it would persist credentials nothing reads.
        // Called from x-effect so it re-runs when service statuses land
        // (they arrive asynchronously, after this panel first renders).
        normalizeCloudProvider() {
            try {
                const svc = Alpine.store('services');
                const p = this.config.cloud.provider;
                if (p === 'aws' && !svc.has('aws_sigma') && svc.has('o365rc')) {
                    this.config.cloud.provider = 'azure';
                } else if (p === 'azure' && !svc.has('o365rc') && svc.has('aws_sigma')) {
                    this.config.cloud.provider = 'aws';
                }
            } catch (e) { /* services store not registered yet */ }
        },

        // The credential dates GET /api/config/cloud reports (no credential).
        _cloudDates(d) {
            d = d || {};
            const n = parseInt(d.credentials_ttl_days, 10);
            return { credentials_ttl_days: Number.isFinite(n) ? n : 30,
                     credentials_saved_at: d.credentials_saved_at || '',
                     credentials_expire_at: d.credentials_expire_at || '',
                     credentials_expired_at: d.credentials_expired_at || '' };
        },

        async saveCloud() {
            this.saving = true;
            try {
                const response = await fetch('/api/config/cloud', {
                    method: 'PUT',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify(this.config.cloud)
                });
                if (response.ok) {
                    window.currentConfig = this.config;
                    this.unsaved.cloud = false;
                    this.showMessage('Cloud settings saved', 'success');
                    // the save restarted or cleared the credential clock: show it
                    try { const r = await fetch('/api/config/cloud');
                          if (r.ok) Object.assign(this.config.cloud, this._cloudDates(await r.json())); } catch (e) { /* dates only */ }
                } else {
                    this.showMessage('Intact could not save the cloud keys. ' + await this._why(response) + 'Try again.', 'error');
                }
            } catch (e) {
                this.showMessage('Intact could not save the cloud keys: ' + e.message + '. Try again.', 'error');
            }
            this.saving = false;
        },

        // The one message box of the dashboard (js/components/dialogs.js): above open windows,
        // and an error stays until the user closes it.
        showMessage(msg, type) { uiNotice(msg, type); },

        // --- Settings → Actions (system-operation run history) ----------------
        ACTION_TYPES: { upgrade: 'Upgrade', online_upgrade: 'Online upgrade', prepare_package: 'Upgrade package', upgrade_package_upload: 'Package import',
            maintenance: 'Maintenance', system_purge: 'Purge', support_bundle: 'Support bundle', settings: 'Settings',
            case_import: 'Case import', case_export: 'Case export', decision_relevance: 'Decision-model scores', jev_relevance: 'Decision-model scores',
            memory_symbols_upload: 'Symbol tables', velociraptor_client_package: 'Client packages', velociraptor_client_upgrade: 'Client upgrade' },
        ACTION_STATUS: { running: 'In progress', pending: 'Waiting', completed: 'Completed', failed: 'Failed', cancelled: 'Stopped' },
        // A value that is not in the list: its own name, readable.
        _words(v) { const s = String(v || 'unknown').replace(/_/g, ' '); return s.charAt(0).toUpperCase() + s.slice(1); },
        actionType(t) { return this.ACTION_TYPES[t] || this._words(t || 'system'); },
        actionStatus(s) { return this.ACTION_STATUS[s] || this._words(s); },
        actionsInitialLoad: true,
        async loadActions() {
            // The 5 s tick doesn't wait for a slow reply; don't stack them.
            if (this._actionsBusy) return;
            this._actionsBusy = true;
            // Only show the loading spinner on the very first load — the 5 s
            // auto-refresh poll otherwise flips actionsLoading true/false
            // every tick, which flashed the spinner and made the whole
            // panel look like it was "ticking"/jittering constantly.
            if (this.actionsInitialLoad) this.actionsLoading = true;
            try {
                const r = await fetch('/api/system/actions');
                const d = await r.json();
                // Without the logs (QA F-040): every action came with its whole log,
                // ~0.5 MB a poll, and nothing here shows it -- the Logs button reads
                // it on demand ($store.workflows.viewLogs). Polled every 5 s.
                const newActions = ((d && d.actions) || []).map(({ logs, ...a }) => a);
                // Same guard as $store.workflows.load(): only reassign (and
                // trigger a re-render) when the data actually changed, so a
                // no-op poll doesn't visibly redraw/jitter the whole table.
                if (this.actionsInitialLoad || JSON.stringify(this.actions) !== JSON.stringify(newActions)) {
                    this.actions = newActions;
                }
                this.actionsInitialLoad = false;
            } catch (e) {
                if (this.actionsInitialLoad) this.actions = [];
            } finally {
                this.actionsLoading = false;
                this._actionsBusy = false;
            }
        },

        // --- Settings → Logs (each container's log) ------------------------
        // Read when the tab is opened or ↻ Refresh is pressed -- never polled. The
        // log itself updates only while its viewer is open ($store.workflows).
        systemLogs: [],
        systemLogsLoading: false,
        systemLogsError: '',
        async loadSystemLogs() {
            this.systemLogsLoading = true;
            try {
                const r = await fetch('/api/system/logs');
                const d = await r.json();
                this.systemLogs = (d && d.logs) || [];
                this.systemLogsError = r.ok ? '' : (d.error || ('HTTP ' + r.status));
            } catch (e) {
                this.systemLogsError = e.message;
            } finally {
                this.systemLogsLoading = false;
            }
        },

        async generateSupportBundle() {
            this.saving = true;
            this.showMessage('Intact starts the support bundle…', 'info');
            try {
                const response = await fetch('/api/support-bundle/prepare', { method: 'POST' });
                const result = await response.json();
                if (response.ok && result.success) {
                    this.showMessage('Support bundle started. See Settings → Actions.', 'success');
                    setTimeout(() => { window.ActiveCase.gotoSystemWorkflows(); }, 500);
                } else {
                    this.showMessage('The support bundle did not start: ' + (result.error || 'unknown error'), 'error');
                }
            } catch (e) {
                this.showMessage('The support bundle did not start: ' + e.message, 'error');
            } finally {
                this.saving = false;
            }
        },

        // ===== Section-aware purge =====
        // Two-step UX: (1) operator clicks "Purge…" → modal opens,
        // we GET /api/maintenance/purge/sections to populate per-section
        // sizes + counts. Operator ticks the sections they want gone.
        // (2) operator clicks "Purge selected" → the window asks (purgeAsk);
            // "Delete the data" → POST with the chosen IDs.
        purgeModalOpen: false,
        purgeAsk: false,            // the window shows the question
        _purgeAskAt: 0,
        // One button asks and then deletes. A double click (or Enter two times) must not
        // answer the question: the focus goes to "Back", and a click in the first second is ignored.
        purgeClick() {
            const asked = this.purgeAsk && Date.now() - this._purgeAskAt;  // local-clock-ok: time between two clicks in this browser
            if (asked > 1000) return this.runPurgeSelected();
            if (!this.purgeAsk) { this.purgeAsk = true; this._purgeAskAt = Date.now(); }
            document.getElementById('purge-back')?.focus();
        },
        purgeSections: [],
        purgeSelected: {},          // {section_id: bool}
        purgeScanning: false,
        purgeRunning: false,
        purgeError: '',

        /** Open the modal and scan sizes. */
        async openPurgeModal() {
            this.purgeModalOpen = true;
                this.purgeAsk = false;
            this.purgeError = '';
            this.purgeSelected = {};
            await this.refreshPurgeSizes();
        },

        async refreshPurgeSizes() {
            this.purgeScanning = true;
            this.purgeError = '';
            try {
                const r = await fetch('/api/maintenance/purge/sections');
                const j = await r.json();
                if (!r.ok) throw new Error(j.error || `HTTP ${r.status}`);
                this.purgeSections = j.sections || [];
                // Default-checked: nothing. Operator must pick explicitly.
                if (Object.keys(this.purgeSelected).length === 0) {
                    for (const s of this.purgeSections) this.purgeSelected[s.id] = false;
                }
            } catch (e) {
                this.purgeError = 'Intact could not calculate the sizes: ' + e.message;
            } finally {
                this.purgeScanning = false;
            }
        },

        /** Sum of currently-checked sections — shown live in the footer. */
        /** Ids already accounted for by another SELECTED section. Docker Deep
         *  Prune reports Images + Build Cache reclaimable — the same bytes those
         *  two rows show — so ticking all three promised the same disk twice. A
         *  live purge estimated ~41GB and freed 24GB, and Deep Prune's own line
         *  read "Freed 0 B" because the rows above it had already taken it. */
        _purgeCovered(selectedOnly) {
            const covered = new Set();
            for (const s of (this.purgeSections || [])) {
                if (selectedOnly && !this.purgeSelected[s.id]) continue;
                for (const id of (s.covers || [])) covered.add(id);
            }
            return covered;
        },

        _purgeSum(rows, covered) {
            return rows.reduce(
                (acc, s) => acc + (covered.has(s.id) ? 0 : (s.size_bytes || 0)), 0);
        },

        purgeSelectedTotalBytes() {
            const rows = (this.purgeSections || []).filter(s => this.purgeSelected[s.id]);
            return this._purgeSum(rows, this._purgeCovered(true));
        },

        _fmtBytes(b) {
            if (b >= 1024**3) return (b / 1024**3).toFixed(1) + ' GB';
            if (b >= 1024**2) return (b / 1024**2).toFixed(1) + ' MB';
            if (b >= 1024)    return (b / 1024).toFixed(1) + ' KB';
            return b + ' B';
        },

        purgeSelectedTotalLabel() {
            return this._fmtBytes(this.purgeSelectedTotalBytes());
        },

        /** Grand total of every section's size — shown in the modal
         *  header strip so the operator sees the "if I purge
         *  everything" number before they tick anything. */
        purgeGrandTotalLabel() {
            // Same de-duplication as the selected total: this is the "if I purge
            // everything" number, so every overlap applies.
            return this._fmtBytes(
                this._purgeSum(this.purgeSections || [], this._purgeCovered(false)));
        },

        purgeSelectedCount() {
            return Object.values(this.purgeSelected).filter(Boolean).length;
        },

        purgeSelectAll(value) {
            // "Select all" never ticks sections the backend flags as
            // exclude_from_all (e.g. System Operation History — an audit trail
            // that must be removed deliberately, one tick at a time). "None"
            // (value=false) still clears everything.
            for (const s of this.purgeSections) {
                this.purgeSelected[s.id] = (value && s.exclude_from_all) ? false : !!value;
            }
        },

        async runPurgeSelected() {
            const ids = (this.purgeSections || [])
                .filter(s => this.purgeSelected[s.id])
                .map(s => s.id);
            if (!ids.length) {
                this.purgeError = 'Select at least one section.';
                return;
            }

            this.purgeRunning = true;
            this.purgeError = '';
            try {
                const r = await fetch('/api/maintenance/purge/sections', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ sections: ids }),
                });
                const j = await r.json();
                if (!r.ok || !j.run_id) throw new Error(j.error || `HTTP ${r.status}`);
                this.showMessage(`Purge of ${ids.length} section(s) started. See Settings → Actions.`, 'info');
                this.purgeModalOpen = false;
                setTimeout(() => { window.ActiveCase.gotoSystemWorkflows(); }, 500);
            } catch (e) {
                this.purgeError = 'The purge did not start: ' + e.message;
            } finally {
                this.purgeRunning = false;
            }
        },

        // Kept for backwards compat — old callsites (if any) still work.
        // The button itself now invokes `openPurgeModal`.
        async runPurge() { await this.openPurgeModal(); },

        // Fresh install flags (per module) - removes DB volumes for new schema
        dbOverwriteTimesketch: false,
        dbOverwriteIris: false,
        dbOverwriteElk: false,

        // Helper to get db_overwrite object
        getDbOverwrite() {
            return {
                timesketch: this.dbOverwriteTimesketch,
                iris: this.dbOverwriteIris,
                elk: this.dbOverwriteElk
            };
        },

        // ===== PREPARE UPGRADE PACKAGE =====
        showPreparePackageModal: false,
        prepareLoading: false,
        prepareRunId: null,
        // 'prepare' → POST /api/upgrade/prepare (offline flow, produces tar.gz)
        // 'online'  → POST /api/upgrade/online (combined prepare + apply)
        prepareModalMode: 'prepare',

        // ─── Apply Uploaded Package state ────────────────────────────
        // Lists pending tarballs from /api/upgrade/list-packages.
        // Clicking one opens a review modal that lets the operator
        // pick which modules from the manifest to actually apply.
        uploadedPackages: [],
        loadingPackages: false,
        showApplyPackageModal: false,
        applyPackage: null,         // {path, name, size_bytes, mtime, source}
        applyPackageFiles: [],      // all selected local assets (per-module import)
        applyManifest: null,        // result of /api/upgrade/package-info
        applySelectedModules: [],   // ticked module IDs (operator unchecks to skip)
        applyDbOverwrite: {},       // per-module fresh-install flags
        loadingApplyInfo: false,
        applying: false,
        // Map of module-name → current installed version, fetched in
        // parallel with the manifest when the apply modal opens. Drives
        // the "current → target [UPGRADE/NO CHANGE/INSTALL]" row
        // rendering and the same-version warning so the operator can
        // see at a glance whether the package would actually change
        // anything before clicking Apply (2026-06-15 incident: operator
        // re-applied an identical-versions package by mistake).
        applyCurrentVersions: {},

        async loadUploadedPackages() {
            this.loadingPackages = true;
            try {
                const r = await fetch('/api/upgrade/list-packages', {method: 'POST'});
                const d = await r.json();
                if (d && d.success) {
                    this.uploadedPackages = d.packages || [];
                } else {
                    this.showMessage('Intact could not list the packages: ' + (d.error || 'unknown'), 'error');
                }
            } catch (e) {
                this.showMessage('Intact could not list the packages: ' + e.message, 'error');
            }
            this.loadingPackages = false;
        },

        async openApplyPackageModal(pkg) {
            this.applyPackage = pkg;
            this.applyManifest = null;
            this.applySelectedModules = [];
            this.applyDbOverwrite = {};
            this.applyCurrentVersions = {};
            this.showApplyPackageModal = true;
            this.loadingApplyInfo = true;
            try {
                // Fetch in parallel — manifest (what the package WILL
                // install) and current-versions (what's installed RIGHT
                // NOW). Both feed the side-by-side comparison rendered
                // in the modal. Current-versions is best-effort: on
                // failure we render rows with "?" as the current,
                // which is better than blocking the apply for a
                // cosmetic read.
                const [manifestRes, currentRes] = await Promise.all([
                    fetch('/api/upgrade/package-info', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({package_path: pkg.path}),
                    }),
                    fetch('/api/upgrade/current-versions', {method: 'GET'}),
                ]);
                const d = await manifestRes.json();
                if (d && (d.success || d.manifest)) {
                    this.applyManifest = d.manifest || d;
                } else {
                    this.showMessage('Intact could not read the manifest: ' + (d.error || 'unknown'), 'error');
                }
                try {
                    const cur = await currentRes.json();
                    if (cur && cur.success) {
                        this.applyCurrentVersions = cur.versions || {};
                    }
                } catch (_) { /* current-versions is best-effort */ }
                // Now that BOTH the manifest and current-versions have
                // landed, seed the selection per the three rules:
                //   - upgrade / downgrade → forced (in selection, no opt-out)
                //   - install (module absent locally) → opt-in (NOT seeded)
                //   - no-change (already at target) → excluded (NOT seeded)
                // The HTML disables checkboxes for upgrade/no-change so
                // the operator can only toggle install rows.
                const versions = (this.applyManifest && this.applyManifest.versions) || {};
                this.applySelectedModules = [];
                for (const [name, target] of Object.entries(versions)) {
                    const action = this.applyModuleAction(name, target);
                    if (action === 'upgrade' || action === 'downgrade' || action === 'unknown') {
                        this.applySelectedModules.push(name);
                    }
                }
            } catch (e) {
                this.showMessage('Intact could not read the manifest: ' + e.message, 'error');
            }
            this.loadingApplyInfo = false;
        },

        // Classify a packaged module against what's installed locally.
        // Returns one of: 'no-change' (same version), 'upgrade' (target
        // differs), 'install' (module not currently installed),
        // 'unknown' (current-versions probe failed). Drives both row
        // styling and the apply-button warning.
        applyModuleAction(module, target) {
            const cur = this.applyCurrentVersions[module];
            // A module the backend never reported at all is one it does not
            // know about — exactly what happens when a NEWER release's package
            // introduces a module this older backend has never heard of. That
            // is an INSTALL, not an unknown: it belongs in the opt-in section
            // (default unticked), not silently in the forced list showing "?".
            if (cur === undefined || cur === null) return 'install';
            if (!cur || cur === 'unknown') return 'unknown';
            if (cur === 'Not installed') return 'install';
            const curStr = String(cur).trim();
            const tgtStr = String(target).trim();
            if (curStr === tgtStr) return 'no-change';
            // Best-effort semver-ish ordering. Falls back to string
            // compare for non-numeric tags (timesketch's '20260326' vs
            // '20260611' compares correctly under both paths). Used
            // only for the UI chip label — backend doesn't gate.
            const tryNumeric = (s) => s.replace(/^v/, '').split(/[.\-]/).map(p => parseInt(p, 10));
            const a = tryNumeric(curStr), b = tryNumeric(tgtStr);
            if (a.every(n => !isNaN(n)) && b.every(n => !isNaN(n))) {
                for (let i = 0; i < Math.max(a.length, b.length); i++) {
                    const x = a[i] || 0, y = b[i] || 0;
                    if (x < y) return 'upgrade';
                    if (x > y) return 'downgrade';
                }
            }
            return curStr < tgtStr ? 'upgrade' : 'downgrade';
        },

        // Count of ticked modules that would actually do work. Used to
        // warn the operator when they're about to apply a package that
        // changes nothing (the 2026-06-15 same-version mishap).
        applyChangingCount() {
            const versions = (this.applyManifest?.versions) || {};
            let n = 0;
            for (const mod of this.applySelectedModules) {
                const action = this.applyModuleAction(mod, versions[mod]);
                if (action === 'upgrade' || action === 'install') n++;
            }
            return n;
        },

        closeApplyPackageModal() {
            this.showApplyPackageModal = false;
            this.applyPackage = null;
            this.applyPackageFiles = [];
            this.applyManifest = null;
        },

        toggleApplyModule(moduleId) {
            // Togglable: INSTALL (opt in to a module this host does not have)
            // and NO-CHANGE (opt in to a reinstall at the same version — the
            // row renders a checkbox titled "Reinstall this module..." and
            // relabels itself "reinstall" when ticked, so refusing the toggle
            // here made that control a decoration).
            //
            // NOT togglable: upgrade / downgrade / unknown. Those are forced,
            // matching the online-upgrade convention, and the markup gives
            // them a spacer instead of a checkbox — so this is belt-and-braces
            // for them, not the mechanism.
            //
            // Why the old `action !== 'install'` guard was worse than a dead
            // control: a click still flips the native checkbox in the DOM, but
            // returning early meant applySelectedModules never changed, so
            // Alpine had no reason to re-render and the tick STAYED on screen
            // while being absent from the selection. The next real mutation
            // (ticking an install row) re-evaluated every
            // :checked="...includes(name)" binding and those phantom ticks
            // vanished at once — which reads as "picking iris cleared my other
            // choices", when in truth they were never selected.
            const target = (this.applyManifest?.versions || {})[moduleId];
            const action = this.applyModuleAction(moduleId, target);
            if (action !== 'install' && action !== 'no-change') return;
            const idx = this.applySelectedModules.indexOf(moduleId);
            if (idx >= 0) {
                this.applySelectedModules.splice(idx, 1);
            } else {
                this.applySelectedModules.push(moduleId);
            }
        },

        async applyUploadedPackage() {
            if (!this.applyPackage) return;
            if (!this.applySelectedModules.length) {
                this.showMessage('Select at least one module to apply', 'error');
                return;
            }
            this.applying = true;

            // Two code paths share this function:
            //  1. peek-flow — applyPackage.path is null because the
            //     local file hasn't been uploaded yet. Upload now via
            //     tus, then call /api/upgrade/offline with the
            //     resulting /data/uploads/<id> path.
            //  2. legacy-flow — applyPackage.path is already set
            //     (post-upload review). Skip straight to apply.
            let packagePath = this.applyPackage.path;
            if (!packagePath && this.applyPackage._localFile) {
                // Capture EVERYTHING from the Alpine state BEFORE
                // closing the modal — close() nulls applyPackage and
                // applyManifest, so any subsequent read on them throws
                // and the upload silently never starts. That's why the
                // operator saw "Apply" close the modal but no workflow
                // appeared.
                const file = this.applyPackage._localFile;
                // The whole multi-asset set, read now: close() empties
                // applyPackageFiles, and reading it after that uploaded only
                // the first asset (an apply naming modules it lacked).
                const files = (this.applyPackageFiles && this.applyPackageFiles.length)
                    ? Array.from(this.applyPackageFiles) : [file];
                const selected = this.applySelectedModules.slice();
                // Split the ticks the backend cannot re-derive: which of these
                // are already at the target version and are being re-applied
                // on purpose. Only this modal knows -- it is the same call
                // that renders the row as 'reinstall' rather than 'upgrade'.
                const reinstall = selected.filter(
                    (n) => this.applyModuleAction(n, (this.applyManifest?.versions || {})[n]) === 'no-change');
                const db_overwrite = Object.assign({}, this.applyDbOverwrite);
                console.log('[Import] Starting tus upload for', file.name,
                            '(', file.size, 'bytes), modules:', selected);
                // Create the workflow row NOW so it's visible the instant we
                // navigate to Workflows — instead of waiting for tusd's
                // post-create hook (which is why the operator "saw nothing" for
                // a while). The hook reuses this run_id (passed in metadata),
                // and as an upgrade_package_upload it lands in the SAME System
                // workspace as the apply — one row, one workspace.
                let uploadRunId = '';
                try {
                    const rr = await fetch('/api/upgrade/upload-run', {
                        method: 'POST',
                        headers: {'Content-Type': 'application/json'},
                        body: JSON.stringify({filename: file.name, size_bytes: file.size}),
                    });
                    const rj = await rr.json();
                    if (rj && rj.success) uploadRunId = rj.run_id;
                } catch (_) { /* best-effort — hook still creates the run */ }
                this.showMessage('The upload of the package started. See Settings → Actions.', 'info');
                this.closeApplyPackageModal();
                window.ActiveCase.gotoSystemWorkflows();
                this.applying = false;
                // A release publishes one asset per module as well as a single
                // bundle, and an operator carrying assets into an air-gapped
                // site should be able to hand over the whole set rather than
                // reassembling it first. Upload each file under the SAME
                // upload_run_id so they land in one workflow, then apply them
                // together — the backend merges them into one package.
                const uploadedPaths = [];
                let failed = false;

                const uploadOne = (f) => new Promise((resolve) => {
                    const up = new tus.Upload(f, {
                        endpoint: '/api/uploads/',
                        retryDelays: [0, 1000, 3000, 5000],
                        chunkSize: 32 * 1024 * 1024,  // see js/upload.js for why 32
                        // Clear the resume fingerprint once done so re-importing
                        // the same file later doesn't silently re-open /
                        // re-upload a stale entry (the "it uploaded again"
                        // artifact).
                        removeFingerprintOnSuccess: true,
                        metadata: {
                            filename: f.name,
                            filetype: f.type || 'application/gzip',
                            purpose: 'upgrade_package',
                            upload_run_id: uploadRunId,
                        },
                        onError: (error) => {
                            console.error('Upload error:', error);
                            this.showMessage('Upload failed (' + f.name + '): '
                                             + error.message, 'error');
                            failed = true;
                            resolve();
                        },
                        onSuccess: () => {
                            const parts = (up.url || '').split('/').filter(Boolean);
                            const id = parts.length ? parts[parts.length - 1] : null;
                            if (id) uploadedPaths.push('/data/uploads/' + id);
                            else failed = true;
                            resolve();
                        },
                    });
                    up.start();
                });

                (async () => {
                    // Sequential: N concurrent multi-GB uploads compete for the
                    // same uplink and make every one slower.
                    for (const f of files) {
                        await uploadOne(f);
                        if (failed) break;
                    }
                    if (failed || !uploadedPaths.length) {
                        if (!failed) this.showMessage('Upload completed, but the server gave no ID. Upload the file again.', 'error');
                        return;
                    }
                    try {
                        const body = {
                            selected_modules: selected,
                            reinstall_modules: reinstall,
                            db_overwrite: db_overwrite,
                        };
                        // Tell the backend WHICH workflow row this apply
                        // belongs to. We created it ourselves above, so there
                        // is nothing to deduce — and deduction is what failed:
                        // the backend used to recover the row from a sidecar
                        // the upload hook writes, and this POST fires from the
                        // tus success path in the same second the hook runs, so
                        // it lost the race and opened a SECOND run while the
                        // upload row sat at 10% forever (2026-08-05). Sent only
                        // when we actually have one; the backend still falls
                        // back to its old inference for callers that don't.
                        if (uploadRunId) body.upload_run_id = uploadRunId;
                        // One file keeps the scalar shape every existing caller
                        // and every older backend understands.
                        if (uploadedPaths.length === 1) body.package_path = uploadedPaths[0];
                        else body.package_paths = uploadedPaths;
                        const r = await fetch('/api/upgrade/offline', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify(body),
                        });
                        const d = await r.json();
                        if (r.ok && d.success) {
                            this.showMessage('The upgrade started. See Settings → Actions.', 'success');
                        } else {
                            this.showMessage('The upgrade did not start: ' + (d.error || 'unknown error'), 'error');
                        }
                    } catch (e) {
                        this.showMessage('The upgrade did not start: ' + e.message, 'error');
                    }
                })();
                return;
            }

            // Legacy-flow: tarball already on disk, just apply. No
            // upload_run_id goes with it — this path never uploaded anything,
            // so there is no upload row to continue. (A tarball uploaded in an
            // EARLIER session and picked from the list still has its .run
            // sidecar / details.upload_id, which the backend can find on its
            // own; sending a made-up id would be worse than sending none.)
            try {
                const r = await fetch('/api/upgrade/offline', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({
                        package_path: packagePath,
                        selected_modules: this.applySelectedModules,
                        reinstall_modules: this.applySelectedModules.filter(
                            (n) => this.applyModuleAction(n, (this.applyManifest?.versions || {})[n]) === 'no-change'),
                        db_overwrite: this.applyDbOverwrite,
                    }),
                });
                const d = await r.json();
                if (r.ok && d.success) {
                    this.closeApplyPackageModal();
                    this.showMessage('The upgrade started. See Settings → Actions.', 'success');
                    setTimeout(() => { window.ActiveCase.gotoSystemWorkflows(); }, 500);
                } else {
                    this.showMessage('The upgrade did not start: ' + (d.error || 'unknown error'), 'error');
                }
            } catch (e) {
                this.showMessage('The upgrade did not start: ' + e.message, 'error');
            }
            this.applying = false;
        },

        async openPreparePackageModal() {
            this.prepareModalMode = 'prepare';
            await this._openModuleModal();
        },

        async openOnlineUpgradeModal() {
            this.prepareModalMode = 'online';
            await this._openModuleModal();
        },

        // ─── Track-based upgrade flow state ──────────────────────────
        // The operator picks ONE Intact release, system derives the
        // per-module work list. See services/upgrade/resolver.py.
        upgradeRefs: [],            // populated by fetchUpgradeRefs()
        selectedRef: '',            // the ref the operator picked in the dropdown
        upgradePlan: null,          // ONLINE mode: forced/optional table from /api/upgrade/plan
        optedInOptional: [],        // ONLINE mode: module IDs the operator ticked in the optional table
        optedInReinstall: [],       // ONLINE mode: no-change module IDs ticked to FORCE a reinstall (bug recovery)
        fetchingRefs: false,
        computingPlan: false,
        // Current installed Intact tag, fetched on modal open. Used
        // by the dropdown filter so older releases are NOT selectable
        // — prevents the operator from accidentally picking a
        // downgrade target. Unknown → no filter (permissive fallback).
        currentIntactVersion: '',
        // GitHub API rate-limit snapshot fetched on modal open. Drives
        // the in-modal banner — "X calls remaining, resets at HH:MM" —
        // and the warning when the quota is low enough that the next
        // workflow might 429.  Shape mirrors /api/upgrade/quota.
        githubQuota: null,

        showTopToast(msg, type = 'info') { this.showMessage(msg, type); },

        // ─── Fetch with timeout ──────────────────────────────────────
        // Default 60 s — matches GitHub's worst-case response time on
        // a cold cache. The upgrade modal's three fetches (refs / plan
        // / prepare-list) all want this generous a budget; the
        // operator hit silent timeouts at the browser default
        // (~30 s) on slow upstream days.
        async _fetchWithTimeout(url, opts = {}, timeoutMs = 60000) {
            const controller = new AbortController();
            const timer = setTimeout(() => controller.abort(), timeoutMs);
            try {
                const r = await fetch(url, { ...opts, signal: controller.signal });
                // When the backend is down, nginx answers with an HTML error
                // page. Callers immediately do `await r.json()`, which throws
                // "Unexpected token '<', "<html>... is not valid JSON" — so a
                // backend outage is reported to the operator as malformed JSON.
                //
                // That is actively misleading. Observed 2026-08-03: every
                // /api/ call on the box was 502ing, and the Prepare Package
                // modal said "Fetch releases failed: Unexpected token '<'",
                // which reads like GitHub changed something and sent the
                // operator looking for a scraper that does not exist (we use
                // the REST API, not HTML).
                //
                // Label it here rather than at each call site: every caller
                // already funnels through this helper and surfaces e.message,
                // so one throw fixes the message everywhere at once.
                if (r.status === 502 || r.status === 503 || r.status === 504) {
                    throw new Error(
                        `the backend does not answer (HTTP ${r.status}). `
                        + 'This is a local error, not a GitHub error. '
                        + 'Examine `docker ps` and `docker logs intact_backend`.');
                }
                return r;
            } finally {
                clearTimeout(timer);
            }
        },

        // ─── GitHub quota probe ──────────────────────────────────────
        // Hits the backend's cached rate_limit snapshot — no GitHub
        // round-trip. Stores the result on `githubQuota` so the modal
        // banner can render "X/Y remaining (resets HH:MM)" and the
        // auto-fetch chain can warn before spending the budget.
        // Fetch the running Intact version (VERSION file). Cheap
        // GET that doesn't touch GitHub. Drives the dropdown filter
        // so the operator can't pick an older release.
        async fetchCurrentIntactVersion() {
            try {
                const r = await this._fetchWithTimeout('/api/version', { method: 'GET' }, 5000);
                const d = await r.json();
                this.currentIntactVersion = (d && d.version) ? d.version : '';
            } catch (_) {
                this.currentIntactVersion = '';
            }
        },

        // Classify a ref relative to currentIntactVersion. Returns
        // 'newer' | 'same' | 'older' | 'rolling' | 'unknown'.
        //
        // Strategy: extract the YYYYMMDD date portion from
        // `intact-<date>[-suffix]` tag names and compare dates.
        // - same date + same name → 'same' (allow refresh)
        // - same date + different suffix (e.g. -old-modules) → 'older'
        //   (these are baseline / companion releases, not upgrade
        //   targets, so we hide them)
        // - different dates → numeric date compare
        // - `development` branch → always 'rolling' (allow)
        // - unparseable → 'unknown' (allow, permissive fallback)
        classifyUpgradeRef(ref) {
            if (!ref || !ref.name) return 'unknown';
            if (ref.kind === 'branch') return 'rolling';
            const cur = this.currentIntactVersion || '';
            const dateRx = /^intact-(\d{8})/;
            const curMatch = cur.match(dateRx);
            const refMatch = ref.name.match(dateRx);
            if (!curMatch || !refMatch) return 'unknown';
            const curDate = curMatch[1];
            const refDate = refMatch[1];
            if (refDate > curDate) return 'newer';
            if (refDate < curDate) return 'older';
            // Same date — only the EXACT same tag name counts as
            // "same release", not a companion variant.
            return ref.name === cur ? 'same' : 'older';
        },

        // Dropdown source: filter out 'older' refs so the operator
        // can't pick a downgrade target. Online mode applies the
        // filter; prepare mode keeps everything (the operator may
        // legitimately want to build a package for an older air-gap
        // host). `development` always survives the filter.
        // Is the installed version actually one of the published releases?
        //
        // Distinguishes the two reasons the online list can come back empty,
        // which the modal used to conflate into one (wrong) sentence:
        //   true  — level with the newest release, nothing published beyond it
        //   false — running something never published (a locally built tag, or
        //           a box ahead of GitHub), so there is nothing to move TO
        // Only the second case needs Import Package suggested instead.
        installedIsPublished() {
            const cur = this.currentIntactVersion || '';
            if (!cur) return true;   // unknown: keep the milder wording
            return this.upgradeRefs.some(r => r.name === cur);
        },

        // Newest published release by tag date, for context when the installed
        // version is not among them. Same date-from-the-tag rule the one-hop
        // filter uses, so the two can never disagree about ordering.
        newestPublishedRef() {
            const dateOf = (r) => {
                const m = (r.name || '').match(/(\d{8})/);
                return m ? m[1] : null;
            };
            const dated = this.upgradeRefs.filter(dateOf);
            if (!dated.length) return '';
            return dated.reduce((a, b) => (dateOf(a) >= dateOf(b) ? a : b)).name;
        },

        filteredUpgradeRefs() {
            if (this.prepareModalMode !== 'online') return this.upgradeRefs;
            // EVERY NEWER RELEASE, newest first. The target release's own engine
            // runs the upgrade, config migrations apply in order and each module
            // moves straight to its pin, so a box several releases behind jumps
            // directly (2026-10-20: "open current and all the future versions").
            // Ordered by the tag's own date (intact-YYYYMMDD sorts as a plain
            // string), not by GitHub's ordering. Older releases stay hidden: no
            // downgrade path exists.
            //
            // The CURRENT release stays on the list deliberately: re-applying
            // it is how an operator picks up a fix or adds a module they
            // skipped, which is not a downgrade.
            const dateOf = (r) => {
                const m = (r.name || '').match(/(\d{8})/);
                return m ? m[1] : null;
            };
            const same = this.upgradeRefs.filter(r => this.classifyUpgradeRef(r) === 'same');
            const newer = this.upgradeRefs
                .filter(r => this.classifyUpgradeRef(r) === 'newer' && dateOf(r))
                .sort((a, b) => dateOf(b).localeCompare(dateOf(a)));
            // Undated entries (e.g. the synthetic `development` ref) have no
            // date to order by; pass them through untouched.
            const undated = this.upgradeRefs.filter(
                r => !dateOf(r) && this.classifyUpgradeRef(r) !== 'older');
            return [...newer, ...same, ...undated];
        },

        quotaTip() {
            const q = this.githubQuota;
            return 'Get the list of releases from GitHub again.' + (q && q.success
                ? ' ' + q.remaining + ' of ' + (q.limit || 60) + ' GitHub calls are available until ' + (q.reset_hm || 'the next reset') + '.'
                  + (q.authed ? '' : ' Without a token, the maximum is 60 calls each hour.') : '');
        },

        async fetchGithubQuota() {
            try {
                const r = await this._fetchWithTimeout('/api/upgrade/quota', { method: 'GET' }, 10000);
                const d = await r.json();
                if (d && d.success) {
                    this.githubQuota = d;
                    return d;
                }
                this.githubQuota = null;
                return null;
            } catch (e) {
                this.githubQuota = null;
                return null;
            }
        },

        async fetchUpgradeRefs() {
            // Hits GitHub's releases endpoint (one anonymous call).
            // Backend caches for 30 min — auto-triggered on modal
            // open + reusable by the operator clicking the manual
            // refresh affordance. 60s timeout to ride out slow
            // GitHub days. selectedRef intentionally left empty —
            // the operator picks one, and the @change handler fires
            // the next step. No auto-pick + no auto-plan.
            // Reopening the modal mid-fetch starts a second one; only the newest may land.
            const seq = this._refsSeq = (this._refsSeq || 0) + 1;
            this.fetchingRefs = true;
            this.upgradeRefs = [];
            this.selectedRef = '';
            this.upgradePlan = null;
            // Any plan still loading is for a release that is no longer picked.
            this.computingPlan = false;
            try {
                // force: always ask GitHub. Both callers are explicit operator
                // actions (opening the modal, pressing refresh), and the 30-min
                // cache made a release whose CI package had only just finished
                // invisible — with a refresh button that read the same cache and
                // so could not break out of it.
                const r = await this._fetchWithTimeout('/api/upgrade/refs', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ force: true }),
                });
                const d = await r.json();
                if (seq !== this._refsSeq) return;
                if (d && d.success) {
                    this.upgradeRefs = d.refs || [];
                    // The backend serves the last known list when a live fetch
                    // fails, rather than emptying the picker. Say so -- a list
                    // presented as current when it is an hour old is how an
                    // operator misses a release that exists.
                    if (d.stale) {
                        const mins = Math.round((d.stale_age_s || 0) / 60);
                        this.showTopToast(
                            'This is the last known release list'
                            + (mins ? ` (${mins} min old)` : '')
                            + '. ' + (d.error || 'Intact could not refresh it from GitHub.'),
                            'error');
                    }
                } else if (d && d.offline) {
                    this.showTopToast('Intact has no internet and cannot get the releases from GitHub. '
                                    + 'Connect it to the internet and click refresh.', 'error');
                } else {
                    this.showTopToast('Intact could not get the releases: ' + (d.error || 'unknown'), 'error');
                }
            } catch (e) {
                if (seq !== this._refsSeq) return;
                const msg = e.name === 'AbortError'
                    ? 'Intact did not get the releases in 60 s. Try again in one minute.'
                    : 'Intact could not get the releases: ' + e.message;
                this.showTopToast(msg, 'error');
            }
            this.fetchingRefs = false;
        },

        // Modules whose LAST upgrade attempt failed: {module: why}. The plan compares
        // versions only, so one that was rolled back at an unchanged version read
        // "(no change)" right after it failed (QA 2026-12-22, volweb). Read from the
        // upgrade reports in the run logs; no answer means no hint, never an error.
        upgradeFailed: {},
        async loadUpgradeFailures() {
            this.upgradeFailed = {};
            const seen = {};
            try {
                // Settings -> Actions' list: upgrades run in the System workspace, which the
                // case-scoped lists do not show.
                const get = async (u) => (await fetch(u)).json();
                const runs = ((await get('/api/system/actions')).actions || [])
                    .filter(r => r.type === 'upgrade' && !['running', 'pending'].includes(r.status)).slice(0, 5);
                for (const run of runs) {                     // newest first: the first word on a module stands
                    const lines = (await get('/api/dashboard/automation/' + encodeURIComponent(run.id) + '/logs?limit=200')).logs || [];
                    for (const l of lines) {
                        const m = /^\s*([✔↩✘])\s+([a-z0-9_]+)\s*(?:—\s*)?(.*)$/.exec(String((l && l.message) || l || ''));
                        if (m && !(m[2] in seen)) seen[m[2]] = m[1] === '✔' ? '' : (m[3] || 'failed');
                    }
                }
            } catch (e) { /* no hint */ }
            this.upgradeFailed = Object.fromEntries(Object.entries(seen).filter(([, why]) => why));
        },

        // Why the row's module failed last time, or ''. Not when it has moved since (an
        // upgrade from the command line leaves no run here): the failure names the version
        // it was put back to.
        upgradeFailure(row) {
            const why = row.action === 'noop' && this.upgradeFailed[row.module] || '';
            const back = /restored to (\S+)/.exec(why);
            return back && back[1] !== row.current ? '' : why;
        },

        // What a row of the online upgrade window says. The same version on both sides is
        // not an upgrade: Velociraptor's image carries Intact's own files, so every upgrade
        // re-applies it (lib/upgrade/plan.sh).
        upgradeRowLabel(row) {
            if (row.action !== 'noop') return row.current === row.target ? 'refresh' : 'upgrade';
            const failed = this.upgradeFailure(row);
            if (this.optedInReinstall.includes(row.module)) return failed ? 'retry' : 'reinstall';
            return failed ? 'failed last time: select to retry' : '(no change)';
        },
        upgradeRowTitle(row) {
            if (row.action !== 'noop' && row.current === row.target)
                return 'Same version, but every upgrade applies this module again. It restarts and clients connect again.';
            const failed = this.upgradeFailure(row);
            return failed ? 'Its last upgrade failed: ' + failed + '. It runs as before. Select it to try again.' : '';
        },

        async computeUpgradePlan() {
            if (!this.selectedRef) {
                this.showTopToast('Select a release first', 'error');
                return;
            }
            const ref = this.selectedRef;
            this.computingPlan = true;
            this.upgradePlan = null;
            this.optedInOptional = [];
            this.optedInReinstall = [];
            try {
                const r = await this._fetchWithTimeout('/api/upgrade/plan', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({target: ref}),
                });
                const d = await r.json();
                // The operator picked another release while this loaded: a late
                // reply would show the old release's plan under the new pick.
                if (this.selectedRef !== ref) return;
                if (d && d.success) {
                    this.upgradePlan = d.plan;
                    this.loadUpgradeFailures();
                } else {
                    this.showTopToast('Intact could not make the plan: ' + (d.error || 'unknown'), 'error');
                }
            } catch (e) {
                if (this.selectedRef !== ref) return;
                const msg = e.name === 'AbortError'
                    ? 'Intact did not make the plan in 60 s. Try again.'
                    : 'Intact could not make the plan: ' + e.message;
                this.showTopToast(msg, 'error');
            }
            this.computingPlan = false;
        },

        toggleOptionalModule(moduleId) {
            const idx = this.optedInOptional.indexOf(moduleId);
            if (idx >= 0) {
                this.optedInOptional.splice(idx, 1);
            } else {
                this.optedInOptional.push(moduleId);
            }
        },

        // Toggle a no-change (noop) module's forced-reinstall opt-in. Unchecked
        // by default (unchanged modules are skipped); ticking one re-applies it
        // even though it's already at the target version — the recovery path
        // for a module that broke at its current version.
        toggleReinstallModule(moduleId) {
            const idx = this.optedInReinstall.indexOf(moduleId);
            if (idx >= 0) {
                this.optedInReinstall.splice(idx, 1);
            } else {
                this.optedInReinstall.push(moduleId);
            }
        },

        // DOWNLOAD-ONLY: /api/upgrade/refs lists only releases that ship a
        // CI-built package and carries its size, so the modal can state exactly
        // what will be downloaded with no extra round-trip. There is no module
        // selection any more — the whole package comes down, and the operator
        // picks what to install when they import it.
        get selectedRefPackageMb() {
            const r = this.upgradeRefs.find(x => x.name === this.selectedRef);
            return r ? (r.package_mb || 0) : 0;
        },

        async startTrackUpgrade() {
            const isOnline = this.prepareModalMode === 'online';
            if (isOnline && !this.upgradePlan) {
                this.showMessage('Select a release and wait for its plan', 'error');
                return;
            }
            if (!isOnline && !this.selectedRef) {
                this.showMessage('Select a release first', 'error');
                return;
            }
            // Zero ticks is intentionally allowed: the backend always
            // adds 'intact' to selected_set in upgrade_routes.py
            // (_modules_for_prepare), so a no-tick prepare ships an
            // intact-only package — useful for operators bundling a
            // platform-code-only refresh for an air-gap target.
            const endpoint = isOnline ? '/api/upgrade/online' : '/api/upgrade/prepare';
            const successMsg = isOnline
                ? 'Online upgrade started. See Settings → Actions.'
                : 'The package download started. See Settings → Actions.';
            const body = isOnline
                ? {target: this.selectedRef, opted_in_optional: this.optedInOptional,
                   opted_in_reinstall: this.optedInReinstall}
                : {target: this.selectedRef};
            this.prepareLoading = true;
            try {
                const r = await fetch(endpoint, {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify(body),
                });
                const d = await r.json();
                if (r.ok && d.success) {
                    this.prepareRunId = d.run_id;
                    this.closePreparePackageModal();
                    this.showMessage(successMsg, 'success');
                    setTimeout(() => { window.ActiveCase.gotoSystemWorkflows(); }, 500);
                } else {
                    this.showMessage((isOnline ? 'The online upgrade' : 'The package download') + ' did not start: ' + (d.error || 'unknown error'), 'error');
                }
            } catch (e) {
                this.showMessage((isOnline ? 'The online upgrade' : 'The package download') + ' did not start: ' + e.message, 'error');
            }
            this.prepareLoading = false;
        },

        async _openModuleModal() {
            this.showPreparePackageModal = true;
            this.prepareLoading = false;
            this.prepareRunId = null;
            this.upgradeRefs = [];
            this.selectedRef = '';
            this.upgradePlan = null;
            this.optedInOptional = [];
            this.optedInReinstall = [];
            this.githubQuota = null;
            this.currentIntactVersion = '';
            // Fire-and-forget — independent of the refs fetch. Used by
            // the dropdown filter to hide older releases. Slow result
            // just means the filter falls back to permissive ("show
            // all") until it lands.
            this.fetchCurrentIntactVersion();

            // Minimal auto-chain on open: load the quota snapshot (for
            // the in-modal banner) and the release list (so the
            // dropdown is populated). The plan/module-list only fires
            // when the operator actually picks a release in the
            // dropdown — see onSelectedRefChange. A low quota shows in the
            // window itself, once.
            await this.fetchGithubQuota();
            await this.fetchUpgradeRefs();
        },

        // Operator picked a different release in the dropdown — re-plan
        // automatically in online mode. Prepare mode needs no step: it
        // downloads the whole package for the picked release.
        async onSelectedRefChange() {
            if (this.selectedRef && this.prepareModalMode === 'online') {
                await this.computeUpgradePlan();
            }
        },

        closePreparePackageModal() {
            this.showPreparePackageModal = false;
            this.prepareRunId = null;
        },

        // ===== OFFLINE UPGRADE =====
        async importUpgradePackage(event) {
            const files = event.target.files;
            if (!files || files.length === 0) return;
            // A release ships one asset per module AND a single bundle. Both are
            // valid to import: the bundle because one file is easier to carry
            // into an air-gapped site, the module assets because they are what
            // the release is actually made of. Selecting several uploads them
            // into one workflow and the backend merges them.
            const selectedFiles = Array.from(files);
            const file = selectedFiles[0];
            event.target.value = '';

            // `.tar` BELONGS HERE. prepare_package.sh emits a plain
            // intact-upgrade-<tag>.tar -- the wrapper holds already-compressed
            // per-module assets, so the outer gzip bought 0.55% for a full
            // deflate pass over 5.4 GB and was dropped. Every reader downstream
            // was widened for it (upload_routes.py's pre-create hook,
            // peek-manifest's 'r|*' mode, wrapper_package_members, install.sh's
            // tar -xf), but this one client-side check was missed -- so the
            // browser refused the file before any of that could run and the
            // import path was dead for freshly prepared packages. Releases cut
            // before the change are still .tar.gz sitting on USB sticks, so all
            // three suffixes stay accepted forever.
            const bad = selectedFiles.filter(
                f => !f.name.endsWith('.tar.gz')
                  && !f.name.endsWith('.tgz')
                  && !f.name.endsWith('.tar'));
            if (bad.length) {
                this.showMessage(
                    'Not a .tar / .tar.gz / .tgz file: ' + bad[0].name, 'error');
                return;
            }

            // ─── DISK PREFLIGHT ─────────────────────────────────────────
            // Ask the appliance whether it can take this file BEFORE pushing
            // several GB at it. The apply refuses on low disk, and finding
            // that out afterwards means the operator spent the upload (and,
            // at an air-gapped site, a hand-carried copy) to be told no.
            // Also surfaces leftovers, so "free 4 GB" comes with "here is
            // where 6 GB of it already went".
            const totalBytes = selectedFiles.reduce((n, f) => n + f.size, 0);
            try {
                const pf = await (await fetch('/api/upgrade/upload-preflight', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/json'},
                    body: JSON.stringify({size_bytes: totalBytes}),
                })).json();
                const gb = (n) => (n / 1024 ** 3).toFixed(1) + ' GB';
                if (pf && pf.success) {
                    const stale = (pf.leftovers || []);
                    if (stale.length) {
                        console.info('[upgrade] package dirs already hold:',
                                     stale.map(l => `${l.dir}${l.name} (${gb(l.size_bytes)}, ${l.kind})`));
                    }
                    if (!pf.ok) {
                        // reclaimable_ok: clearing the leftovers alone would
                        // be enough, so name that rather than "free disk".
                        const advice = pf.reclaimable_ok && stale.length
                            ? `If you remove these old files, ${gb(pf.leftover_bytes)} becomes free, which is sufficient:\n  `
                              + stale.map(l => `${l.name} — ${gb(l.size_bytes)} (${l.kind})`).join('\n  ')
                            : 'Make free disk space on the Intact server and try again.';
                        this.showMessage(
                                `Not enough disk space on the Intact server.\n`
                                + `Package: ${gb(totalBytes)}\n`
                                + `Necessary: approximately ${gb(pf.needed_bytes)} (upload and unpack)\n`
                                + `Free now: ${gb(pf.free_bytes)}\n\n`
                                + advice, 'error');
                        return;
                    }
                    if (stale.length) {
                        this.showMessage(
                            `Note: ${stale.length} old file(s) use ${gb(pf.leftover_bytes)} `
                            + `in the package folders. ${gb(pf.free_bytes)} is free, which is sufficient.`,
                            'info');
                    }
                }
            } catch (e) {
                // The check is an early warning, not a gate — a broken probe
                // must not stop an upload that would have worked.
                console.warn('upload preflight skipped:', e);
            }

            // ─── PEEK PHASE ─────────────────────────────────────────────
            // Read just the first 5 MB of the local file, POST it to
            // /api/upgrade/peek-manifest, get the manifest back, open
            // the review modal. The full 5 GB upload only happens after
            // the operator clicks Apply. If the operator cancels, no
            // upload bytes get sent at all.
            //
            // Why 5 MB: manifest.json lives in the first ~10 KB of any
            // tarball built by the new prepare flow (tar --files-from
            // ordering). 5 MB is a generous margin that covers
            // alignment, headers, and any pre-manifest entries. Costs
            // ~0.5 s on a typical link.
            this.showMessage('Intact reads the manifest from the local file…', 'info');
            const slice = file.slice(0, 5 * 1024 * 1024);
            let peek = null;
            try {
                const resp = await fetch('/api/upgrade/peek-manifest', {
                    method: 'POST',
                    headers: {'Content-Type': 'application/octet-stream'},
                    body: slice,
                });
                peek = await resp.json();
            } catch (e) {
                console.error('peek-manifest request failed:', e);
                this.showMessage('Intact could not read the manifest: ' + e.message, 'error');
                return;
            }
            if (!peek || !peek.success) {
                // Older tarballs (manifest at end) land here. Operator
                // can still upload + review post-upload, but warn them
                // the upload will run with no preview.
                if (!await uiAsk('Upload the full package before you examine it?\n\nIntact could not read the manifest from the start of ' + file.name +
                    '. It is possibly an older package. Intact shows the modules after the upload.', { ok: 'Upload' })) return;
                return this._legacyUploadThenReview(file);
            }

            // Open the review modal with the peeked manifest. The
            // package_path stays NULL until the actual upload finishes
            // (Apply button is what triggers the upload).
            this.applyPackage = {
                _localFile: file,                          // kept for the upload step
                name: (selectedFiles.length > 1
                       ? `${selectedFiles.length} release assets`
                       : file.name),
                size_bytes: selectedFiles.reduce((n, f) => n + f.size, 0),
                source: 'local-pending',
                path: null,                                // filled in after upload
            };
            // The full set, so the apply step uploads every one of them. The
            // manifest above is peeked from the FIRST asset only -- enough to
            // show the operator what release this is, while the backend
            // assembles and re-validates the complete set before applying.
            this.applyPackageFiles = selectedFiles;
            this.applyManifest = peek.manifest || peek;
            this.applyDbOverwrite = {};
            this.applyCurrentVersions = {};
            this.showApplyPackageModal = true;
            // Fetch what's installed NOW so the modal shows current → target
            // and seeds the selection the SAME way the pending-package path
            // does: installed-module upgrades are forced, new modules are
            // opt-in, and no-change modules are skipped (grayed, tick to
            // reinstall). Without this the peek path showed "?" for every
            // module and pre-selected all of them.
            try {
                const cres = await fetch('/api/upgrade/current-versions', {method: 'GET'});
                const cur = await cres.json();
                if (cur && cur.success) this.applyCurrentVersions = cur.versions || {};
            } catch (_) { /* best-effort — modal still works, shows "?" */ }
            const versions = (this.applyManifest && this.applyManifest.versions) || {};
            this.applySelectedModules = [];
            for (const [name, target] of Object.entries(versions)) {
                const action = this.applyModuleAction(name, target);
                if (action === 'upgrade' || action === 'downgrade' || action === 'unknown') {
                    this.applySelectedModules.push(name);
                }
            }
            this.loadingApplyInfo = false;
        },

        // Legacy fallback for tarballs where the peek can't find
        // manifest.json in the first 5 MB. Uploads first, opens the
        // modal on tus success (matches the previous behavior).
        _legacyUploadThenReview(file) {
            this.showMessage(`Upload of ${file.name} in progress…`, 'info');
            const upload = new tus.Upload(file, {
                endpoint: '/api/uploads/',
                retryDelays: [0, 1000, 3000, 5000],
                chunkSize: 32 * 1024 * 1024,  // see js/upload.js for why 32
                removeFingerprintOnSuccess: true,
                metadata: {
                    filename: file.name,
                    filetype: file.type || 'application/gzip',
                    purpose: 'upgrade_package',
                },
                onError: (error) => {
                    console.error('Upload error:', error);
                    this.showMessage('Upload failed: ' + error.message, 'error');
                },
                onSuccess: () => {
                    const parts = (upload.url || '').split('/').filter(Boolean);
                    const uploadId = parts.length ? parts[parts.length - 1] : null;
                    if (!uploadId) {
                        this.showMessage('Upload completed, but the server gave no ID. Upload the file again.', 'error');
                        return;
                    }
                    this.openApplyPackageModal({
                        path: '/data/uploads/' + uploadId,
                        name: file.name,
                        size_bytes: file.size,
                        source: 'uploads',
                    });
                },
            });
            upload.start();
        },

        // ---- Subscription (CLI) providers -------------------------------
        // These spend an existing Codex/ChatGPT subscription through the vendor
        // CLI instead of a metered API key, so they have no key field.
        //
        // THE APPLIANCE NO LONGER INSTALLS OR SIGNS IN. It used to do both — an
        // Install CLI button that ran the vendor installer into a directory of
        // ours, and a device-code sign-in whose credential we stored. That is
        // gone. The operator installs codex on the host and runs `codex login`
        // the ordinary way; the backend finds it (mounted read-only into the
        // container) and uses their credential where it already is.
        //
        // Which leaves this panel with exactly one job: say whether the box can
        // see it, whether somebody is signed in, and whether it actually works.
        // Everything below is a read.
        SUBSCRIPTION_PROVIDERS: ['codex-subscription', 'claude-subscription'],
        // What differs per vendor CLI in the panel below. Claude Code follows the codex
        // rule (installed and signed in on the host); its sign-in is a setup-token that
        // scripts/connect_claude.sh stores for the backend (services/agentic/claude_cli.py).
        CLI_VENDORS: {
            'codex-subscription': {
                name: 'Codex', home: '~/.codex', logout: 'codex logout',
                where: "Intact reads the sign-in of that user from",
                docs: 'https://developers.openai.com/codex/cli/',
                install: 'curl -fsSL https://chatgpt.com/codex/install.sh | sh\n' +
                         'export PATH="$HOME/.local/bin:$PATH"\n' +
                         'codex login --device-auth',
                login: 'export PATH="$HOME/.local/bin:$PATH" && codex login --device-auth' },
            'claude-subscription': {
                name: 'Claude Code', home: '~/.local/share/claude',
                where: "Intact reads Claude Code of that user from",
                logout: 'sudo ./scripts/connect_claude.sh --disconnect',
                docs: 'https://code.claude.com/docs/en/setup',
                // The token goes in the field below the command (cliSaveToken). The
                // script ({dir}: the backend's INTACT_HOST_PATH) is only for a backend
                // that cannot see an installed Claude Code: it re-points and recreates it.
                install: 'curl -fsSL https://claude.ai/install.sh | bash\n' +
                         'export PATH="$HOME/.local/bin:$PATH"\n' +
                         'claude setup-token        # then paste its token in this panel\n' +
                         '# installed but still not found? cd {dir} && sudo ./scripts/connect_claude.sh',
                login: 'claude setup-token' },
        },
        cliVendor() {
            return this.CLI_VENDORS[this.config?.agentic?.online_llm?.provider] || this.CLI_VENDORS['codex-subscription'];
        },
        cli: { installed: false, authenticated: false, expired: false, detail: '', label: '',
               version: null, path: null, source: null, host_path: '' },
        cliBusy: false,
        cliTesting: false,
        // Claude Code's setup-token as typed: cleared after every save attempt, so the
        // page never keeps it (POST /api/agentic/cli/token stores it encrypted).
        cliTokenInput: '',
        _cliTimer: null,

        isSubscription() {
            return this.SUBSCRIPTION_PROVIDERS.includes(
                this.config?.agentic?.online_llm?.provider);
        },

        // The size of a model in a picker row: "1M context, 128K output" (exact: full numbers).
        modelSize(m, exact) {
            const n = v => exact ? Number(v).toLocaleString() + ' tokens' : this.fmtTokens(v);
            return [m.context_length && n(m.context_length) + ' context', m.max_output_tokens && n(m.max_output_tokens) + ' output'].filter(Boolean).join(', ');
        },

        // Where the user finds the value of a field: the tooltip of its label.
        modelIdTip() {
            return { 'claude-subscription': 'sonnet, opus and haiku are always the latest versions. You can also type a full model ID.',
                     vertex: 'Find it in Vertex AI, in Model Garden (publisher/model).',
                     bedrock: 'Find it in Amazon Bedrock, in Cross-region inference.' }[this.config.agentic.online_llm.provider] || '';
        },
        apiKeyTip() {
            const p = this.config.agentic.online_llm.provider;
            if (p === 'bedrock-openai') return 'Find it in the Amazon Bedrock console, in API keys. For Claude, select "Amazon Bedrock – Claude" and use an IAM access key.';
            return ['openrouter', 'gemini'].includes(p) ? 'Settings → Timesketch uses the same key.' : '';
        },

        // Compact a token count so a dropdown row can carry the context window
        // AND the output cap without wrapping: 1000000 -> 1M, 128000 -> 128K.
        //
        // The picker used to show only max_output_tokens, labelled 'max'. On a
        // model with a 1,000,000-token context window and a 128,000-token
        // output cap that displayed '128,000' -- the SMALLER of the two numbers,
        // and the one nobody chooses a model on. Operators pick for context
        // window; showing the output cap alone under a bare 'max' reads as the
        // model's capacity and quietly understates it eightfold.
        fmtTokens(n) {
            n = Number(n) || 0;
            if (n >= 1000000) return (n / 1000000).toFixed(n % 1000000 ? 1 : 0) + 'M';
            if (n >= 1000) return Math.round(n / 1000) + 'K';
            return String(n);
        },

        cliStatusText() {
            if (!this.cli.installed) return 'Not found on the Intact server';
            if (this.cli.expired) return 'Sign-in expired';
            if (this.cli.authenticated) return 'Ready' + (this.cli.version ? ', ' + this.cli.version : '');
            return 'Found, not signed in';
        },

        // The one-liners an operator runs on the host. Kept here rather than in
        // the markup so the copy button has a single source for the text.
        // ONE command, the one the vendor's own page gives. The npm route was
        // offered alongside it and taken out again: two ways to install invites
        // an operator to pick the one we have exercised less, and detection is
        // strictly better on this one — the standalone installer publishes a
        // `current` marker naming the live release, so the appliance READS which
        // binary to run instead of inferring it from file timestamps.
        //
        // Detection still finds an npm install; it is just not what we tell
        // people to do.
        // Install AND sign in, in one block with one Copy. They are two steps of
        // one job — the appliance is no use after the first without the second —
        // and splitting them gave the operator two boxes and two buttons for
        // something they were always going to paste together.
        // The installer puts codex in ~/.local/bin and only puts that on the PATH of
        // NEW shells ("Current terminal: export PATH=..."). A bare `codex login` in
        // the terminal the operator just installed from -- or any shell older than
        // the install -- is "command not found", while this page already says
        // "Found". So the commands carry the PATH themselves.
        // --device-auth always: plain `codex login` opens a browser sign-in that
        // calls back to localhost:1455 on the machine running it -- the appliance --
        // and the operator's browser is on another machine, so it never completes.
        cliInstallCommands() { return this._cliDir(this.cliVendor().install); },
        cliLoginCommand() { return this._cliDir(this.cliVendor().login); },
        _cliDir(cmd) { return cmd.split('{dir}').join(this.cli.host_path || '<the Intact folder>'); },
        cliDocsUrl() { return this.cliVendor().docs; },

        async cliRefresh() {
            if (!this.isSubscription()) return;
            // Each detect spawns two codex processes on the backend; the panel
            // only lives on Settings, so skip ticks while it can't be seen.
            // Agentic is the only tab that shows it (NEW-R3-007: it polled on every tab).
            if (Alpine.store('app')?.currentTab !== 'settings' || this.tab !== 'agentic' || document.hidden) return;
            const provider = this.config.agentic.online_llm.provider;
            try {
                const r = await fetch('/api/agentic/cli/status?provider=' + encodeURIComponent(provider));
                if (!r.ok) return;
                const d = await r.json();
                const wasAuthed = this.cli.authenticated;
                this.cli = {
                    installed: !!d.installed, authenticated: !!d.authenticated,
                    detail: d.detail || '', label: d.label || '',
                    version: d.version || null, path: d.path || null,
                    source: d.credential_source || null,
                    host_path: d.host_path || '',
                    expired: !!d.expired          // signed in, but the provider refused it
                };
                // Signed in since the last poll → the catalog can finally be
                // listed (the CLI only knows the account's models once it is
                // authenticated). Fired on the TRANSITION, not on every poll.
                // (codex only: Claude Code has no catalog command; its aliases always resolve)
                if (this.cli.authenticated && !wasAuthed && provider === 'codex-subscription') {
                    fetch('/api/maintenance/refresh-codex-models', { method: 'POST' })
                        .then(() => window.dispatchEvent(new CustomEvent('llm-catalog-refreshed',
                              { detail: { provider } })))
                        .catch(() => {});
                }
            } catch (e) { /* transient — the poll will retry */ }
        },

        // Called from the tab's x-init and whenever the provider changes.
        cliStartPolling() {
            this.cliStopPolling();
            if (!this.isSubscription()) return;
            this.cliRefresh();
            this._cliTimer = setInterval(() => this.cliRefresh(), 3000);
        },

        cliStopPolling() {
            if (this._cliTimer) { clearInterval(this._cliTimer); this._cliTimer = null; }
        },

        // Re-check is just cliRefresh with a message, so an operator who has
        // finished installing on the host gets an answer immediately instead of
        // waiting out the poll interval and wondering whether it is looking.
        async cliRecheck() {
            this.cliBusy = true;
            try {
                await this.cliRefresh();
                const n = this.cliVendor().name;
                this.showMessage(this.cli.installed
                    ? (this.cli.authenticated ? n + ' is ready' : n + ' found, not signed in')
                    : 'Intact cannot find ' + n + ' yet', 
                    this.cli.authenticated ? 'success' : 'info');
            } finally { this.cliBusy = false; }
        },

        cliCopy(text, what) {
            navigator.clipboard.writeText(text)
                .then(() => this.showMessage((what || 'Copied') + ' copied', 'success'))
                .catch(() => this.showMessage('The copy failed. Select the text and copy it manually.', 'error'));
        },

        // Test runs as a `settings` workflow so its full log — the exact failure,
        // no internet, blocked proxy, expired login — is inspectable in
        // Settings → Actions like every other system operation.
        async _cliStartAction(path, label) {
            const provider = this.config.agentic.online_llm.provider;
            this.cliBusy = true;
            try {
                const r = await fetch(path, {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider })
                });
                const d = await r.json();
                if (r.ok && d.success) {
                    this.showMessage(label + ' started. See Settings → Actions.', 'success');
                    window.ActiveCase.gotoSystemWorkflows();
                } else {
                    this.showMessage(label + ' could not start: ' + (d.error || 'unknown error'), 'error');
                }
                return d;
            } catch (e) {
                this.showMessage(label + ' could not start: ' + e.message, 'error');
                return null;
            } finally {
                this.cliBusy = false;
                this.cliRefresh();
            }
        },

        async cliSaveToken() {
            const token = (this.cliTokenInput || '').trim();
            if (!token) return;
            this.cliBusy = true;
            try {
                const r = await fetch('/api/agentic/cli/token', {
                    method: 'POST', headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({ provider: this.config.agentic.online_llm.provider, token })
                });
                const d = await r.json().catch(() => ({}));
                if (r.ok && d.success) this.showMessage('Token saved. Click Test connection to make sure that it works.', 'success');
                else this.showMessage(d.error || ('Token not saved (HTTP ' + r.status + ')'), 'error');
            } catch (e) {
                this.showMessage('Token not saved: ' + e.message, 'error');
            } finally {
                this.cliTokenInput = '';
                this.cliBusy = false;
                await this.cliRefresh();
            }
        },

        async cliForgetToken() {
            if (!await uiAsk('Remove the saved Claude token?\n\nThen Case Analysis does not use the Claude subscription.', { ok: 'Remove', danger: true })) return;
            this.cliBusy = true;
            try {
                const r = await fetch('/api/agentic/cli/token', { method: 'DELETE' });
                this.showMessage(r.ok ? 'Token removed' : 'Token not removed (HTTP ' + r.status + ')', r.ok ? 'success' : 'error');
            } catch (e) {
                this.showMessage('Token not removed: ' + e.message, 'error');
            } finally {
                this.cliBusy = false;
                await this.cliRefresh();
            }
        },

        async cliTest() {
            this.cliTesting = true;
            try {
                await this._cliStartAction('/api/agentic/cli/test', 'Test ' + this.cliVendor().name + ' CLI');
            } finally {
                this.cliTesting = false;
            }
        },

        // Bash equivalent of Prepare Package, for an operator to run on a
        // machine that is not the appliance -- an air-gapped site's laptop,
        // or a box whose backend cannot reach GitHub.
        //
        // This emits a command that FETCHES AND RUNS scripts/prepare_package.sh
        // rather than embedding a copy of it. The appliance's own Prepare
        // Package runs that same script (routes/upgrade_routes.py shells out to
        // it), so there is exactly one implementation of "download the release
        // assets and wrap them into one file" -- no second copy here to drift
        // out of step with it.
        prepareManualScript() {
            // Always pulls prepare_package.sh from main (not the tag's own
            // copy) so every packaging run picks up the latest script fixes
            // (e.g. the download-resume/retry tuning) regardless of which
            // release is being packaged. tag falls back to the last known
            // release when selectedRef hasn't loaded (e.g. no connection).
            //
            // Deliberately a single plain-curl script, not a "simple vs
            // fast (aria2c)" choice -- that variant was tried and reverted.
            // GitHub's release assets redirect to a time-limited signed
            // URL; aria2c resolves it once and splits it into parallel
            // segments, so a long transfer or a stalled segment has no way
            // to get a fresh URL and everything hangs at once (reproduced
            // live against this release's own ELK asset). Plain curl's
            // --retry re-follows the redirect from the original URL on
            // every attempt, minting a fresh signed URL each time, which
            // is the actual correct fix -- see scripts/prepare_package.sh.
            const tag = this.selectedRef || 'intact-20260806';
            return [
                'curl -fsSL -o prepare_package.sh https://raw.githubusercontent.com/TenrootOrg/IntactAI/main/scripts/prepare_package.sh',
                'bash prepare_package.sh ' + tag + ' .',
            ].join('\n');
        },

        cliCopy(text, what) {
            if (!text) return;
            const done = () => this.showMessage((what || 'Value') + ' copied', 'success');
            if (navigator.clipboard?.writeText) {
                navigator.clipboard.writeText(text).then(done).catch(() => {});
                return;
            }
            // http:// origins have no clipboard API — fall back to a temp textarea
            try {
                const ta = document.createElement('textarea');
                ta.value = text; document.body.appendChild(ta); ta.select();
                document.execCommand('copy'); document.body.removeChild(ta); done();
            } catch (e) { /* operator can select the text shown below */ }
        },

        async onProviderChange() {
            // Each provider has its own key and model: put away the ones on screen, bring
            // back this provider's (last picked here, else saved, else its default model).
            // Going back to OpenRouter used to choose a model again, sometimes one the
            // account may not use, and a key stayed in the next provider's box, which
            // would have sent an Anthropic key to OpenAI (QA 2026-12-23).
            const shown = this.config.agentic.online_llm;
            const provider = shown.provider;
            if (this._shownProvider && this._shownProvider !== provider)
                this._picked[this._shownProvider] = {
                    // a provider without a list (Azure, Bedrock, Vertex): the name as typed
                    model: this._CATALOGS[this._shownProvider] ? this._realModel[this._shownProvider] : shown.model,
                    api_key: shown.api_key };
            this._shownProvider = provider;
            const mine = this._picked[provider] || {};
            const savedModel = mine.model || this._savedModels[provider] || '';
            shown.api_key = mine.api_key || this._onlineKeyFor(provider);
            this.llmTestResult = null;

            // Subscription providers have no model catalog endpoint (there is no
            // key to enumerate models with), so skip the fetch entirely — it
            // would 404 and leave the field stale — and start the detect poll.
            if (this.isSubscription()) {
                // Blank = let the CLI choose a model the subscription is actually
                // entitled to. Pinning one here broke ChatGPT-account logins:
                // "The 'gpt-5-codex' model is not supported when using Codex
                // with a ChatGPT account." The catalog the combobox reads comes
                // from `codex debug models` (the CLI's own list, which the CLI
                // actually accepts), not from the vendor's web /models endpoint.
                this.config.agentic.online_llm.model = savedModel;
                this.cliStartPolling();
                // populate the CLI-backed catalog (no-op until connected)
                try { await fetch('/api/maintenance/refresh-codex-models', { method: 'POST' }); } catch (e) {}
                window.dispatchEvent(new CustomEvent('llm-catalog-refreshed', { detail: { provider } }));
                return;
            }
            this.cliStopPolling();

            // Azure OpenAI: the "model" is the operator's own deployment name in
            // Azure -- nothing to fetch. Default to API-key sign-in.
            if (provider === 'azure-openai') {
                const on = this.config.agentic.online_llm;
                if (!on.azure_auth) on.azure_auth = 'key';
                // Another provider's model id is not a deployment name: show the saved one or nothing.
                on.model = savedModel;
                return;
            }

            // Amazon Bedrock: a model / inference-profile id from the customer's AWS
            // account -- nothing to fetch. Default to access-key sign-in in us-east-1.
            // Same for Bedrock's other models (OpenAI API) and Vertex AI.
            if (['bedrock', 'bedrock-openai', 'vertex'].includes(provider)) {
                const on = this.config.agentic.online_llm;
                if (!on.bedrock_auth) on.bedrock_auth = 'keys';
                if (!on.bedrock_region) on.bedrock_region = 'us-east-1';
                if (!on.vertex_auth) on.vertex_auth = 'key';
                if (!on.vertex_region) on.vertex_region = 'us-central1';
                on.model = savedModel;
                return;
            }

            // Each default is a name that provider really answers to. Anthropic and OpenAI
            // have no "latest" of their own: the backend turns these into the newest model
            // of their own list (llm_catalogs/base.py NewestChoices). OpenRouter and Google
            // resolve theirs. Until 2026-12-23 OpenRouter's names were given to all four,
            // and a new Anthropic key failed its first test with "model not found".
            const preferred = {
                'claude':     'claude-sonnet-latest',
                'openai':     'gpt-sol-latest',
                'gemini':     'gemini-flash-latest',
                'openrouter': '~anthropic/claude-sonnet-latest'
            }[provider];
            if (savedModel || preferred) {
                this.config.agentic.online_llm.model = savedModel || preferred;
                return;
            }
            // Ollama Cloud: its line-up is set by Ollama and the operator's plan, so any id
            // written here would be a guess. The first model the account has, or an empty
            // box to fill: the previous provider's model kept there looked chosen and
            // failed every call with "model not found" (2026-11-22).
            try {
                const resp = await fetch('/api/config/' + provider + '/models?limit=30');
                const data = await resp.json();
                this.config.agentic.online_llm.model = (data.models || [])[0]?.id || '';
            } catch (e) {
                this.config.agentic.online_llm.model = '';
            }
        }
    });

    // Closing or reloading the page with unsaved Settings edits: the browser's
    // own "leave site?" prompt (F-074). Leaving for another sidebar tab asks in
    // $store.app.switchTab.
    if (window.addEventListener) window.addEventListener('beforeunload', (e) => {
        const s = Alpine.store('settings');
        if (s && s.unsavedTabs().length) { e.preventDefault(); e.returnValue = ''; }
    });
});
