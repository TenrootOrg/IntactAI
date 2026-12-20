"""Claude Code subscription (services/agentic/claude_cli.py), with a fake `claude`.

Pinned here:
  - the newest release under the mounted versions/ is the one run;
  - only a setup-token counts as connected (an API key or junk is refused);
  - every call: no built-in tools, no session saved, only the MCP servers given, the
    prompt on stdin, a throwaway HOME that is gone afterwards, the token in the
    environment and no ANTHROPIC_API_KEY (it would bill the API);
  - an error reply raises; tokens are counted with the cache;
  - subscription_cli hands "claude-subscription" over, EXTRA_ARGS included;
  - a deep-investigation helper gets our MCP server as its only tool source.
"""
import json
import os
import stat
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
for _p in (_HERE, os.path.join(_ROOT, "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
from services.agentic import claude_cli, subscription_cli  # noqa: E402
from services.fusion import agent_mcp  # noqa: E402

TOKEN = "sk-ant-oat01-" + "a" * 40

# The fake CLI: records argv, the environment and stdin, then answers like
# `claude -p --output-format json`.
FAKE = textwrap.dedent(f"""\
    #!{sys.executable}
    import json, os, sys
    rec = {{"argv": sys.argv[1:], "env": dict(os.environ), "stdin": sys.stdin.read() if "-p" in sys.argv else ""}}
    with open(os.environ.get("FAKE_LOG", "/dev/null"), "a") as f:
        f.write(json.dumps(rec) + "\\n")
    if "--version" in sys.argv:
        print("2.1.319 (Claude Code)"); sys.exit(0)
    if os.environ.get("FAKE_FAIL"):
        print(json.dumps({{"type": "result", "is_error": True, "result": "Invalid API key · Please run /login"}}))
        sys.exit(1)
    print(json.dumps({{"type": "result", "is_error": False, "result": "OK",
                      "usage": {{"input_tokens": 10, "cache_read_input_tokens": 5, "output_tokens": 2}}}}))
    """)


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.pkg = os.path.join(self.tmp, "claude")
        os.makedirs(os.path.join(self.pkg, "versions"))
        for v in ("2.1.9", "2.1.319", "2.1.40"):
            self._binary(v)
        with open(os.path.join(self.pkg, "versions", "notes.txt"), "w") as f:
            f.write("not a release")
        self.secrets = os.path.join(self.tmp, "secrets")
        os.makedirs(self.secrets)
        self.token_file = os.path.join(self.secrets, "claude_oauth_token")
        self.log = os.path.join(self.tmp, "log.jsonl")
        for name, val in (("PKG_DIR", self.pkg), ("TOKEN_FILE", self.token_file)):
            p = mock.patch.object(claude_cli, name, val)
            p.start()
            self.addCleanup(p.stop)
        # no real database: a stored (pasted) token is PastedToken's concern
        db = mock.patch("services.storage.secret_store.get_secret", lambda k: None)
        db.start()
        self.addCleanup(db.stop)
        env = mock.patch.dict(os.environ, {"FAKE_LOG": self.log, "ANTHROPIC_API_KEY": "sk-ant-api03-x"})
        env.start()
        self.addCleanup(env.stop)

    def _binary(self, v):
        p = os.path.join(self.pkg, "versions", v)
        with open(p, "w") as f:
            f.write(FAKE)
        os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR)

    def connect(self, token=TOKEN):
        with open(self.token_file, "w") as f:
            f.write(token + "\n")

    def calls(self):
        with open(self.log) as f:
            return [json.loads(x) for x in f if x.strip()]


class Detect(Base):
    def test_the_newest_release_is_run(self):
        self.assertEqual(os.path.basename(claude_cli.binary_path()), "2.1.319")

    def test_states(self):
        d = claude_cli.detect()
        self.assertEqual((d["installed"], d["authenticated"]), (True, False))
        self.assertIn("setup-token", d["detail"])
        self.connect()
        d = claude_cli.detect()
        self.assertEqual((d["authenticated"], d["version"]), (True, "2.1.319 (Claude Code)"))
        with mock.patch.object(claude_cli, "PKG_DIR", os.path.join(self.tmp, "none")), \
                mock.patch("shutil.which", lambda *a, **k: None):
            self.assertFalse(claude_cli.detect()["installed"])

    def test_only_a_setup_token_counts(self):
        for bad in ("sk-ant-api03-" + "b" * 40, "paste here", ""):
            self.connect(bad)
            self.assertFalse(claude_cli.has_credentials(), bad)
        self.connect()
        self.assertTrue(claude_cli.has_credentials())


class Run(Base):
    def test_every_call_is_sealed(self):
        self.connect()
        out = claude_cli.run_prompt("the case question", system_prompt="be brief", model="sonnet",
                                    extra_args=["--mcp-config", "{}"])
        self.assertEqual(out, {"text": "OK", "in_tokens": 15, "out_tokens": 2})
        c = self.calls()[-1]
        a = c["argv"]
        for flag in ("-p", "--no-session-persistence", "--strict-mcp-config", "--disable-slash-commands"):
            self.assertIn(flag, a)
        self.assertEqual(a[a.index("--tools") + 1], "")
        self.assertEqual(a[a.index("--output-format") + 1], "json")
        self.assertEqual(a[a.index("--system-prompt") + 1], "be brief")
        self.assertEqual(a[a.index("--model") + 1], "sonnet")
        self.assertEqual(a[-2:], ["--mcp-config", "{}"])
        self.assertNotIn("--bare", a)                          # it refuses subscription logins
        self.assertEqual(c["stdin"], "the case question")
        self.assertEqual(c["env"]["CLAUDE_CODE_OAUTH_TOKEN"], TOKEN)
        self.assertNotIn("ANTHROPIC_API_KEY", c["env"])
        self.assertEqual(c["env"]["DISABLE_AUTOUPDATER"], "1")
        self.assertFalse(os.path.exists(c["env"]["HOME"]))     # the throwaway home is gone

    def test_an_error_reply_raises(self):
        self.connect()
        with mock.patch.dict(os.environ, {"FAKE_FAIL": "1"}):
            with self.assertRaises(subscription_cli.SubscriptionCLIError) as e:
                claude_cli.run_prompt("q")
        self.assertIn("Invalid API key", str(e.exception))

    def test_not_connected_says_how(self):
        with self.assertRaises(subscription_cli.SubscriptionCLIError) as e:
            claude_cli.run_prompt("q")
        self.assertEqual(e.exception.reason, "cli_not_authenticated")
        self.assertIn("Settings -> Agentic", str(e.exception))


class PastedToken(Base):
    """A token pasted in Settings: stored encrypted, read back, the host file wins."""
    def setUp(self):
        super().setUp()
        from services.storage import cloud_secrets
        self.db = {}
        key = os.path.join(self.tmp, "state", "cloud_secrets.key")
        for p in (mock.patch.dict(os.environ, {"INTACT_CLOUD_KEY_PATH": key}),
                  mock.patch.object(cloud_secrets, "_FERNET", [None]),
                  mock.patch("services.storage.secret_store.set_secret", lambda k, v: self.db.__setitem__(k, v) or True),
                  mock.patch("services.storage.secret_store.get_secret", lambda k: self.db.get(k)),
                  mock.patch("services.storage.secret_store.delete_secret", lambda k: self.db.pop(k, None) is not None)):
            p.start()
            self.addCleanup(p.stop)

    def test_stored_encrypted_and_used(self):
        self.assertIn("error", claude_cli.save_token("sk-ant-api03-" + "b" * 40))
        self.assertEqual(self.db, {})
        self.assertEqual(claude_cli.save_token("  " + TOKEN + "\n"), {"ok": True})
        raw = self.db[claude_cli.SECRET_KEY]
        self.assertTrue(raw.startswith("enc:v1:"))
        self.assertNotIn(TOKEN[13:], raw)
        d = claude_cli.detect()
        self.assertEqual((d["authenticated"], d["credential_source"]), (True, "store"))
        claude_cli.run_prompt("q")
        self.assertEqual(self.calls()[-1]["env"]["CLAUDE_CODE_OAUTH_TOKEN"], TOKEN)

    def test_the_host_file_wins_and_forget_disconnects(self):
        claude_cli.save_token(TOKEN)
        other = "sk-ant-oat01-" + "c" * 40
        self.connect(other)
        self.assertEqual(claude_cli._token_source(), (other, "host"))
        os.remove(self.token_file)
        self.assertTrue(claude_cli.forget_token())
        self.assertFalse(claude_cli.has_credentials())

    def test_a_lost_key_reads_as_not_connected(self):
        self.db[claude_cli.SECRET_KEY] = "enc:v1:not-a-fernet-token"
        self.assertFalse(claude_cli.has_credentials())


class Wiring(Base):
    def test_subscription_cli_hands_it_over_with_the_helpers_mcp_args(self):
        self.connect()
        self.assertTrue(subscription_cli.is_subscription_provider("claude-subscription"))
        self.assertTrue(subscription_cli.is_installed("claude-subscription"))
        self.assertEqual(subscription_cli.detect("claude-subscription")["provider"], "claude-subscription")
        tok = subscription_cli.EXTRA_ARGS.set(("--allowedTools", "mcp__intact"))
        try:
            subscription_cli.run_prompt("claude-subscription", "q", system_prompt="s")
        finally:
            subscription_cli.EXTRA_ARGS.reset(tok)
        self.assertEqual(self.calls()[-1]["argv"][-2:], ["--allowedTools", "mcp__intact"])

    def test_a_helper_gets_our_server_as_its_only_tools(self):
        with agent_mcp.Bridge([("pivot", "x")], lambda n, a: "") as b:
            args = b.cli_args("claude-subscription")
        cfg = json.loads(args[args.index("--mcp-config") + 1])
        srv = cfg["mcpServers"]["intact"]
        self.assertEqual((srv["command"], srv["args"]), (sys.executable, [agent_mcp.__file__]))
        self.assertEqual(set(srv["env"]), {"INTACT_MCP_SOCKET", "INTACT_MCP_TOKEN"})
        self.assertEqual(args[args.index("--allowedTools") + 1], "mcp__intact")
        self.assertIn("--strict-mcp-config", claude_cli.BASE_ARGS)


if __name__ == "__main__":
    unittest.main()
