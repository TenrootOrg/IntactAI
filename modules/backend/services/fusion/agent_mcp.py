"""Case tools for a vendor agent CLI (Codex today, Claude Code the same way), over MCP.

In subscription mode a helper is not our JSON tool loop: the vendor CLI runs its own
agent (its own context handling, compaction and tool-call parsing) and reaches the case
through this MCP server. Two halves, one file:

  * Bridge (in the backend process): a Unix socket in a private 0700 dir, alive for one
    helper. Every tool call lands in `on_call(name, args) -> text`, which the helper runs
    in ITS context -- so masking, the analyst's turn (cards), the step cap, the injection
    guard and password hiding are exactly what our own loop applies (agents._tool_step).
  * main() (the stdio process the CLI starts): a thin MCP server that forwards
    tools/list and tools/call to the bridge. It holds no case data and imports nothing
    from the backend, so the CLI's process never touches the database.

Why a bridge and not tools in the MCP process: a second process would need its own copy
of the mask (pseudonyms must match the helper's), the turn's proposals and the locks.
"""
import json
import os
import secrets
import shutil
import socket
import socketserver
import sys
import tempfile
import threading

PROTOCOL = "2025-06-18"
_MAX_LINE = 4 * 1024 * 1024


class Bridge:
    """with Bridge(specs, on_call) as b: b.cli_args() -> MCP config for the CLI.
    `specs` = [(name, description)]; on_call(name, args) -> str (the tool result text)."""

    def __init__(self, specs, on_call):
        self.specs, self.on_call = list(specs), on_call
        self.token = secrets.token_hex(16)
        self._lock = threading.Lock()                       # one call at a time: the helper's state is not shared-safe
        parent = "/dev/shm" if os.path.isdir("/dev/shm") else None
        self.dir = tempfile.mkdtemp(prefix="intact-mcp-", dir=parent)
        os.chmod(self.dir, 0o700)
        self.path = os.path.join(self.dir, "s")
        bridge = self

        class _H(socketserver.StreamRequestHandler):
            def handle(self):
                try:
                    req = json.loads(self.rfile.readline(_MAX_LINE) or b"{}")
                except ValueError:
                    return
                if not secrets.compare_digest(str(req.get("token") or ""), bridge.token):
                    out = {"error": "bad token"}
                elif req.get("op") == "list":
                    out = {"tools": [{"name": n, "description": d} for n, d in bridge.specs]}
                else:
                    with bridge._lock:
                        try:
                            out = {"text": str(bridge.on_call(str(req.get("name") or ""),
                                                              req.get("arguments") if isinstance(req.get("arguments"), dict) else {}))}
                        except Exception as e:              # noqa: BLE001 -- the model gets an error it can recover from
                            out = {"text": json.dumps({"error": f"{type(e).__name__}: {e}"[:300]}), "is_error": True}
                self.wfile.write((json.dumps(out, default=str) + "\n").encode())

        self._srv = socketserver.ThreadingUnixStreamServer(self.path, _H)
        self._srv.daemon_threads = True
        os.chmod(self.path, 0o600)

    def __enter__(self):
        threading.Thread(target=self._srv.serve_forever, daemon=True, name="intact-mcp-bridge").start()
        return self

    def __exit__(self, *exc):
        self._srv.shutdown()
        self._srv.server_close()
        shutil.rmtree(self.dir, ignore_errors=True)

    def cli_args(self, provider="codex-subscription"):
        """The vendor CLI's arguments: this server as the ONLY tool source. The CLI's own
        shell, file, browser and web tools are off, so the model can read the case only
        through the masked tools -- its sandbox could otherwise cat the database (unmasked)."""
        env = {"INTACT_MCP_SOCKET": self.path, "INTACT_MCP_TOKEN": self.token}
        if provider == "claude-subscription":
            # built-in tools are already off for every Claude call (claude_cli.BASE_ARGS)
            from services.agentic import claude_cli
            return claude_cli.mcp_args(sys.executable, os.path.abspath(__file__), env)
        args = ["-c", "mcp_servers.intact.command=" + json.dumps(sys.executable),
                "-c", "mcp_servers.intact.args=" + json.dumps([os.path.abspath(__file__)]),
                "-c", "mcp_servers.intact.env={" + ",".join(f"{k}={json.dumps(v)}" for k, v in env.items()) + "}",
                "-c", "mcp_servers.intact.tool_timeout_sec=300",
                # exec has no one to ask: our tools are read-only or make cards, so they
                # run unasked; nothing else is reachable to approve.
                "-c", 'mcp_servers.intact.default_tools_approval_mode="approve"',
                "-c", 'approval_policy="never"',
                "-c", 'web_search="disabled"']
        for feat in CLI_FEATURES_OFF:
            args += ["--disable", feat]
        return args


# Everything that would give the model a way around the case tools (a shell, files,
# a browser, the vendor's own apps and plugins) or a second agent loop we do not see.
CLI_FEATURES_OFF = ("shell_tool", "unified_exec", "apps", "browser_use", "browser_use_external",
                    "computer_use", "in_app_browser", "image_generation", "plugins", "remote_plugin",
                    "view_image", "multi_agent", "hooks", "memories", "skill_mcp_dependency_install",
                    "tool_suggest", "goals", "sleep_tool")


# --- the stdio side (run by the CLI) -------------------------------------------------

def _ask_bridge(req):
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.settimeout(320)
    try:
        s.connect(os.environ["INTACT_MCP_SOCKET"])
        s.sendall((json.dumps({**req, "token": os.environ.get("INTACT_MCP_TOKEN", "")}) + "\n").encode())
        buf = b""
        while not buf.endswith(b"\n"):
            chunk = s.recv(65536)
            if not chunk:
                break
            buf += chunk
        return json.loads(buf or b"{}")
    finally:
        s.close()


def _handle(msg):
    """One JSON-RPC message -> the reply object, or None for a notification."""
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:
        return None
    if method == "initialize":
        ver = (msg.get("params") or {}).get("protocolVersion") or PROTOCOL
        res = {"protocolVersion": ver, "capabilities": {"tools": {}},
               "serverInfo": {"name": "intact-case", "version": "1"}}
    elif method == "tools/list":
        tools = (_ask_bridge({"op": "list"}).get("tools")) or []
        res = {"tools": [{"name": t["name"], "description": t["description"],
                          "inputSchema": {"type": "object", "additionalProperties": True}} for t in tools]}
    elif method == "tools/call":
        p = msg.get("params") or {}
        out = _ask_bridge({"op": "call", "name": p.get("name"), "arguments": p.get("arguments") or {}})
        if "error" in out and "text" not in out:
            return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32000, "message": str(out["error"])}}
        res = {"content": [{"type": "text", "text": out.get("text") or ""}], "isError": bool(out.get("is_error"))}
    elif method == "ping":
        res = {}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": f"no method {method}"}}
    return {"jsonrpc": "2.0", "id": mid, "result": res}


def main():
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        try:
            out = _handle(msg) if isinstance(msg, dict) else None
        except Exception as e:                              # noqa: BLE001 -- the bridge is gone or slow
            out = {"jsonrpc": "2.0", "id": msg.get("id"), "error": {"code": -32000, "message": f"{type(e).__name__}: {e}"}}
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
