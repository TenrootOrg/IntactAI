"""Settings → Agentic, subscription providers, on the real store (js/stores/settings.js).

Pinned here:
  - Codex: the poll that first sees "signed in" refreshes the model catalog from the
    CLI and tells the Model dropdown to re-query (llm-catalog-refreshed) -- once, on
    the transition, not on every poll;
  - Claude Code: no catalog to refresh (the CLI has no models command; the field takes
    sonnet / opus / haiku or a full id), and the same transition calls nothing more;
  - the connect command names the appliance directory the backend reported, so it
    pastes as-is; Codex keeps its own wording (the credential lives in ~/.codex).
"""
import json
import os
import unittest

from test_settingsui_pollers import PRELUDE, run

SCRIPT = PRELUDE + r"""
const s = stores.settings, out = {};
const events = [];
global.window.dispatchEvent = (e) => events.push(e);
global.CustomEvent = function (name, init) { this.name = name; this.detail = (init || {}).detail; };
(async () => {
  s.tab = 'agentic';
  for (const provider of ['codex-subscription', 'claude-subscription']) {
    calls.length = 0; events.length = 0;
    let authed = false;
    global.fetch = async (url) => {
      calls.push(url);
      const body = url.startsWith('/api/agentic/cli/status')
        ? { installed: true, authenticated: authed, host_path: '/opt/intact', label: provider } : {};
      return { ok: true, json: async () => body };
    };
    s.config.agentic.online_llm.provider = provider;
    s.cli = { installed: false, authenticated: false };
    await s.cliRefresh();                       // found, not signed in
    authed = true;
    await s.cliRefresh();                       // signed in: the transition
    await s.cliRefresh();                       // and once more: no second refresh
    await new Promise(r => setImmediate(r));
    out[provider] = {
      refreshes: calls.filter(u => u.startsWith('/api/maintenance/refresh-')),
      events: events.filter(e => e.name === 'llm-catalog-refreshed').map(e => e.detail.provider),
      install: s.cliInstallCommands(), login: s.cliLoginCommand(), where: s.cliVendor().where,
    };
  }
  // the pasted token: POSTed once, then the field is empty whatever the answer
  calls.length = 0;
  const posted = [];
  global.fetch = async (url, opt) => {
    calls.push(url); if (opt && opt.body) posted.push(JSON.parse(opt.body));
    const ok = !(opt && opt.method === 'POST' && JSON.parse(opt.body).token === 'bad');
    return { ok, status: ok ? 200 : 400, json: async () => (ok ? { success: true } : { success: false, error: 'not a setup-token' }) };
  };
  global.confirm = () => true; global.uiAsk = async m => confirm(m);
  s.showMessage = (m, kind) => { (out.messages = out.messages || []).push(kind); };
  s.cliTokenInput = '  sk-ant-oat01-FAKE-xyz  '; await s.cliSaveToken();
  out.afterGood = s.cliTokenInput; out.postedToken = posted[0] && posted[0].token;
  s.cliTokenInput = 'bad'; await s.cliSaveToken();
  out.afterBad = s.cliTokenInput;
  await s.cliForgetToken();
  out.tokenCalls = calls.filter(u => u === '/api/agentic/cli/token').length;
  console.log = console.info;
  process.stdout.write(JSON.stringify(out));
})().catch(e => { process.stdout.write(JSON.stringify({ crash: String(e) })); });
"""


class SubscriptionModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.got = run(SCRIPT, "js/stores/settings.js")

    def test_no_crash(self):
        self.assertNotIn("crash", self.got)

    def test_codex_refreshes_its_catalog_once_when_signed_in(self):
        c = self.got["codex-subscription"]
        self.assertEqual(c["refreshes"], ["/api/maintenance/refresh-codex-models"])
        self.assertEqual(c["events"], ["codex-subscription"])

    def test_claude_has_no_catalog_to_refresh(self):
        c = self.got["claude-subscription"]
        self.assertEqual((c["refreshes"], c["events"]), ([], []))

    def test_the_connect_command_pastes_as_is(self):
        c = self.got["claude-subscription"]
        self.assertIn("claude setup-token", c["install"])
        self.assertIn("cd /opt/intact && sudo ./scripts/connect_claude.sh", c["install"])   # only if not found
        self.assertEqual(c["login"], "claude setup-token")                               # token: the field
        self.assertNotIn("{dir}", c["install"] + c["login"])

    def test_codex_keeps_its_wording(self):
        self.assertEqual(self.got["codex-subscription"]["where"], "Intact reads the sign-in of that user from")
        self.assertNotIn("connect_claude", self.got["codex-subscription"]["install"])


class TokenField(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.got = run(SCRIPT, "js/stores/settings.js")

    def test_saved_trimmed_and_never_kept(self):
        self.assertEqual(self.got["postedToken"], "sk-ant-oat01-FAKE-xyz")
        self.assertEqual((self.got["afterGood"], self.got["afterBad"]), ("", ""))
        self.assertEqual(self.got["messages"][:3], ["success", "error", "success"])
        self.assertEqual(self.got["tokenCalls"], 3)                    # save, refused save, remove


class ClaudeModelField(unittest.TestCase):
    def test_the_aliases_are_offered_only_for_claude(self):
        html = open(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                                 "modules/nginx/html/partials/settings.html"), encoding="utf-8").read()
        self.assertIn(":list=\"$store.settings.config.agentic.online_llm.provider === 'claude-subscription' "
                      "? 'claude-sub-models' : null\"", html)
        dl = html[html.index('<datalist id="claude-sub-models">'):]
        dl = dl[:dl.index("</datalist>")]
        self.assertEqual([v for v in ("sonnet", "opus", "haiku") if f'value="{v}"' in dl], ["sonnet", "opus", "haiku"])


if __name__ == "__main__":
    unittest.main()
