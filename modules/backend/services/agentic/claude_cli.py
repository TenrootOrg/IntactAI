"""Claude Code (subscription) through the operator's own install on the host.

The same contract as codex (subscription_cli.py): the appliance never installs the
CLI and never signs in. The operator installs Claude Code on the host the ordinary
way and runs `claude setup-token`, then pastes the token in Settings -> Agentic
(save_token: encrypted with the box's key, in the secret store, which no backup or
export carries) -- or on the host, scripts/connect_claude.sh writes it to
modules/backend/secrets/ (0600, gitignored); the host file wins when both exist.
subscription_cli hands every "claude-subscription" call to this module.

  /host/claude-pkg       the operator's ~/.local/share/claude: every release the
                         installer fetched, as versions/<x.y.z>. Version-free, so
                         an update on the host needs no re-stamp. ~/.local/bin/claude
                         is an ABSOLUTE symlink into it and cannot be followed here.
  /host/backend-secrets  modules/backend/secrets/; claude_oauth_token is the token.

Why a setup-token and not the operator's normal `claude` login: that login's access
token expires within hours, and refreshing it from here could invalidate the host's
own copy. A setup-token is long-lived and made for servers; nothing here refreshes it.

Every call runs with a fresh HOME on tmpfs (no settings, plugins, hooks, memory or
CLAUDE.md of anyone's), no built-in tools (--tools ""), no session saved, and only
the MCP servers it is given (--strict-mcp-config).
"""
import glob
import json
import os
import re
import shutil
import subprocess
import tempfile

PROVIDER = "claude-subscription"
PKG_DIR = "/host/claude-pkg"
TOKEN_FILE = "/host/backend-secrets/claude_oauth_token"
_VERSION_RE = re.compile(r"^\d+\.\d+\.\d+")
# What `claude setup-token` prints: sk-ant-oat01-<base64url>. Checked so a pasted
# prompt, a blank line or an API key (sk-ant-api...) is refused with a reason.
TOKEN_RE = re.compile(r"^sk-ant-oat\d\d-[A-Za-z0-9_-]{20,}$")
SECRET_KEY = "claude_cli_token"
_ENC = "enc:v1:"


def _fernet():
    # the cloud credentials' per-box key (data/state/backend/cloud_secrets.key): never
    # in the database, an export, git or a support bundle
    from services.storage import cloud_secrets
    return cloud_secrets._fernet()


def save_token(token) -> dict:
    """Settings -> Agentic: store a pasted setup-token. {ok} or {error}; never echoes it."""
    t = str(token or "").strip()
    if not TOKEN_RE.match(t):
        return {"error": "that is not a setup-token: run `claude setup-token` on the host and paste "
                         "the line it prints, which starts with sk-ant-oat01-"}
    from services.storage.secret_store import set_secret
    if not set_secret(SECRET_KEY, _ENC + _fernet().encrypt(t.encode()).decode()):
        return {"error": "could not store the token"}
    return {"ok": True}


def forget_token() -> bool:
    from services.storage.secret_store import delete_secret
    return bool(delete_secret(SECRET_KEY))


def _stored_token():
    from services.storage.secret_store import get_secret
    v = get_secret(SECRET_KEY) or ""
    if not v.startswith(_ENC):
        return None
    try:
        return _fernet().decrypt(v[len(_ENC):].encode()).decode()
    except Exception:                                    # noqa: BLE001 -- a lost key reads as not connected
        return None



def _sub():
    from services.agentic import subscription_cli
    return subscription_cli


def _vkey(path):
    v = os.path.basename(path)
    return tuple(int(x) for x in re.findall(r"\d+", v)[:3]) if _VERSION_RE.match(v) else (-1,)


def binary_path():
    """The newest release under the mounted versions/, else a `claude` on PATH."""
    hits = [p for p in glob.glob(os.path.join(PKG_DIR, "versions", "*"))
            if os.path.isfile(p) and os.access(p, os.X_OK) and _VERSION_RE.match(os.path.basename(p))]
    if hits:
        return max(hits, key=_vkey)
    return shutil.which("claude") or os.path.join(PKG_DIR, "versions", "claude")


def is_installed() -> bool:
    p = binary_path()
    return os.path.isfile(p) and os.access(p, os.X_OK)


def _token_source():
    """(token, "host" | "store") or (None, None)."""
    try:
        with open(TOKEN_FILE, encoding="utf-8") as f:
            t = f.read().strip()
        if TOKEN_RE.match(t):
            return t, "host"
    except OSError:
        pass
    try:
        t = _stored_token()
    except Exception:                                    # noqa: BLE001 -- no database: not connected
        t = None
    return (t, "store") if t and TOKEN_RE.match(t) else (None, None)


def _token():
    return _token_source()[0]


def has_credentials() -> bool:
    return _token() is not None


def _env(home, token):
    env = _sub()._scrubbed_environ()                 # no ANTHROPIC_API_KEY: it would bill the API
    env.update(HOME=home, CLAUDE_CODE_OAUTH_TOKEN=token, CI="1", NO_COLOR="1", TERM="dumb",
               DISABLE_AUTOUPDATER="1", DISABLE_TELEMETRY="1", DISABLE_ERROR_REPORTING="1",
               CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC="1")
    return env


def _run(args, timeout, stdin_data=None):
    """One CLI run with a throwaway HOME on tmpfs. Raises SubscriptionCLIError."""
    sub = _sub()
    token = _token()
    if not token:
        raise sub.SubscriptionCLIError(
            "Claude: not connected. On the host run `claude setup-token`, then paste the token "
            "in Settings -> Agentic.", "cli_not_authenticated")
    parent = "/dev/shm" if os.path.isdir("/dev/shm") else None
    home = tempfile.mkdtemp(prefix="intact-claude-home-", dir=parent)
    os.chmod(home, 0o700)
    try:
        return subprocess.run([binary_path()] + list(args), env=_env(home, token), cwd=home,
                              input=stdin_data, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise sub.SubscriptionCLIError(f"Claude CLI timed out after {timeout}s", "timeout")
    finally:
        shutil.rmtree(home, ignore_errors=True)


# The flags every call carries: nothing of the CLI's own reaches the model or the box.
BASE_ARGS = ("-p", "--output-format", "json", "--no-session-persistence", "--tools", "",
             "--strict-mcp-config", "--disable-slash-commands")


def run_prompt(prompt, system_prompt=None, model=None, timeout=None, extra_args=()) -> dict:
    """{"text", "in_tokens", "out_tokens"}. The prompt goes on stdin (reports reach
    hundreds of KB). `extra_args`: the MCP server of a deep-investigation helper."""
    sub = _sub()
    if not is_installed():
        raise sub.SubscriptionCLIError(
            "Claude CLI is not visible to the appliance: install Claude Code on the host, then "
            "run `sudo ./scripts/connect_claude.sh`.", "cli_not_installed")
    from services.agentic.constants import ONLINE_LLM_TIMEOUT_SECONDS
    args = list(BASE_ARGS)
    if system_prompt:
        args += ["--system-prompt", system_prompt]
    if model:
        args += ["--model", str(model)]
    args += list(extra_args or ())
    picture = sub.IMAGE_INPUT.get()
    if picture:
        import base64
        # The CLI takes a picture only as a stream, and then answers only as one (its last line is the result).
        args[args.index("json")] = "stream-json"
        args += ["--input-format", "stream-json", "--verbose"]
        blocks = [{"type": "image", "source": {"type": "base64", "media_type": "image/png",
                   "data": base64.b64encode(picture[1]).decode("ascii")}}, {"type": "text", "text": prompt}]
        prompt = json.dumps({"type": "user", "message": {"role": "user", "content": blocks}}) + "\n"
    r = _run(args, int(timeout or ONLINE_LLM_TIMEOUT_SECONDS), stdin_data=prompt)
    out = (r.stdout or "").strip()
    if picture:
        out = next((x for x in reversed(out.splitlines()) if '"type":"result"' in x.replace(" ", "")), out)
    try:
        data = json.loads(out[out.find("{"):]) if "{" in out else {}
    except ValueError:
        data = {}
    text = str(data.get("result") or "").strip()
    if r.returncode != 0 or data.get("is_error") or not text:
        why = text or sub._plain(r.stderr or out)[-400:] or f"exit {r.returncode}"
        raise sub.SubscriptionCLIError(f"Claude CLI failed: {why}", sub._classify(why))
    u = data.get("usage") or {}
    return {"text": text,
            "in_tokens": int(u.get("input_tokens") or 0) + int(u.get("cache_read_input_tokens") or 0)
            + int(u.get("cache_creation_input_tokens") or 0),
            "out_tokens": int(u.get("output_tokens") or 0)}


def detect() -> dict:
    """{provider, label, installed, version, authenticated, detail, path}. No model call."""
    out = {"provider": PROVIDER, "label": _sub().PROVIDERS[PROVIDER]["label"], "installed": False, "version": None,
           "authenticated": False, "auth_mode": None, "detail": "",
           # the appliance directory on the host, so the panel's connect command pastes as-is
           "host_path": os.environ.get("INTACT_HOST_PATH") or ""}
    if not is_installed():
        out["searched"] = [os.path.join(PKG_DIR, "versions", "*")]
        out["detail"] = ("Claude Code is not visible to the appliance. Install it on the host; if it is "
                         "installed and still not found, run `sudo ./scripts/connect_claude.sh` in the "
                         "appliance directory: it re-points the backend at it and recreates the backend.")
        return out
    out.update(installed=True, path=binary_path())
    try:
        v = subprocess.run([binary_path(), "--version"], capture_output=True, text=True, timeout=20,
                           env={**_sub()._scrubbed_environ(), "DISABLE_AUTOUPDATER": "1"})
        out["version"] = (v.stdout or v.stderr or "").strip()[:60] or None
    except Exception:                                    # noqa: BLE001
        pass
    if not has_credentials():
        out["detail"] = ("Found, but not connected: run `claude setup-token` on the host and paste "
                         "the token it prints below.")
        return out
    # A token's validity is known only by using it: Test connection makes that call.
    out.update(authenticated=True, auth_mode="setup-token", credential_source=_token_source()[1],
               detail="Connected with a setup-token. Test connection proves a live call.")
    return out


def list_models() -> list:
    """No catalog command in the CLI: these aliases always resolve to the plan's current
    models; a full model id typed in Settings works too."""
    return [{"slug": a, "display_name": n} for a, n in
            (("sonnet", "Claude Sonnet (latest)"), ("opus", "Claude Opus (latest)"), ("haiku", "Claude Haiku (latest)"))]


def mcp_args(command, script, env) -> list:
    """claude -p arguments for a deep-investigation helper: our MCP server is the only
    tool source and its tools run unasked (they read the case or make cards)."""
    cfg = {"mcpServers": {"intact": {"type": "stdio", "command": command, "args": [script], "env": env}}}
    return ["--mcp-config", json.dumps(cfg), "--allowedTools", "mcp__intact"]
