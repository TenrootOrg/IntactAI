"""Kibana, IRIS, Portainer and Timesketch on their own well-known ports.

Each tool holds its port (5601, 8443, 9443, 5000) on 127.0.0.1: the install, upgrade
and rollback probes of every release call it there. A port held on 127.0.0.1 cannot
also be published on 0.0.0.0, but it can on one address of the host. So each tool gets
a small nginx, started from here with intact_nginx's own image and files (same
nginx.conf, same Intact login), published on each address the host has now.

Not in compose, and not in intact_nginx: an address that is gone makes Docker refuse to
start the container that names it, and that must never be the one serving the dashboard.
"""
import hashlib
import json
import os
import re
import socket
import subprocess
import threading
import time

MAIN = "intact_nginx"
PREFIX = "intact_port_"
ALIAS = "intact_tool_ports"      # every one of them, for auth_service's X-Real-IP check
NETWORK = "intact_network"
LABEL = "intact.tool_port"
EVERY = 60
# tool -> (the container behind it, the port its server block listens on in nginx.conf)
TOOLS = {
    "kibana": ("intact_kibana", 5602),
    "portainer": ("intact_portainer", 9444),
    "iris": ("intact_iris_nginx", 8444),
    "timesketch": ("intact_timesketch_nginx", 5443),
}
# Bridges to containers and VMs on this host, not addresses a browser uses.
_INTERNAL = re.compile(r"^(lo$|docker|br-[0-9a-f]{12}$|veth|virbr|lxc|lxdbr|cni|flannel|podman)")
_said = {}


def _docker(*args):
    return subprocess.run(["docker", *args], capture_output=True, text=True, timeout=60)


def _inspect(name):
    r = _docker("inspect", name)
    return json.loads(r.stdout)[0] if r.returncode == 0 else None


def parse_addresses(text):
    """IPv4 addresses in `ip -4 -o addr show`, without the internal bridges.
    shortcut: IPv4 only, add -6 when an appliance is reached over IPv6."""
    found = re.findall(r"^\d+:\s+(\S+)\s+inet\s+(\d+(?:\.\d+){3})", text or "", re.M)
    return sorted({ip for iface, ip in found if not _INTERNAL.match(iface)})


def _addresses(image):
    r = _docker("run", "--rm", "--pull", "never", "--network", "host",
                "--entrypoint", "ip", image, "-4", "-o", "addr", "show")
    return parse_addresses(r.stdout) if r.returncode == 0 else []


def _files_digest(mounts):
    """Changes when nginx.conf, a snippet in config/local or the certificate does: nginx
    reads them only when it starts. The pages are left out, they are read per request."""
    h = hashlib.sha256()
    for m in sorted(mounts, key=lambda m: m["Destination"]):
        if m["Destination"].startswith("/usr/share/nginx"):
            continue
        src = m["Source"]
        names = [os.path.join(src, n) for n in sorted(os.listdir(src))] if os.path.isdir(src) else [src]
        for path in names:
            h.update(path.encode())
            if os.path.isfile(path):
                with open(path, "rb") as fh:
                    h.update(fh.read())
    return h.hexdigest()


def _say(tool, text):
    if _said.get(tool) != text:         # once per change, not each minute
        _said[tool] = text
        print(f"[TOOL-PORTS] {text}", flush=True)


def sync():
    """Bring the tool ports to what config.yaml and the host's addresses say."""
    from services import network_settings, upgrade_lock
    # An upgrade, and a rollback above all, recreates the tools with the ports of an
    # older release, which published them on every address: do not hold one then.
    if upgrade_lock.current():
        return
    main = _inspect(MAIN)
    if not main:
        return
    addresses = _addresses(main["Image"])
    if not addresses:                   # the lookup failed, or the host is offline: keep what runs
        _say("", "no network address of this host was found, the tool ports stay as they are")
        return
    ports = network_settings.current()["ports"]
    usable = [p for p in ports.values() if list(ports.values()).count(p) == 1
              and (p not in network_settings.RESERVED or p in network_settings.BOX_ONLY)]
    mounts = [m for m in main["Mounts"] if m["Type"] == "bind"]
    files = _files_digest(mounts)
    for tool, (behind, inside) in TOOLS.items():
        name, have = PREFIX + tool, _inspect(PREFIX + tool)
        if not _inspect(behind):        # not installed on this box
            if have:
                _docker("rm", "-f", name)
            continue
        # config.yaml is edited by hand. A port of intact_nginx, taken here in the moment it
        # restarts, would keep the dashboard down.
        if ports[tool] not in usable:
            if have:
                _docker("rm", "-f", name)
            _say(tool, f"{tool}: port {ports[tool]} in config.yaml belongs to another service, "
                       "select a different one")
            continue
        publish = [f"{ip}:{ports[tool]}:{inside}" for ip in addresses]
        want = hashlib.sha256(json.dumps([main["Image"], publish, files]).encode()).hexdigest()
        if have and have["State"]["Running"] and have["Config"]["Labels"].get(LABEL) == want:
            continue
        if have:
            _docker("rm", "-f", name)
        args = ["run", "-d", "--pull", "never", "--name", name, "--restart", "unless-stopped",
                "--network", NETWORK, "--network-alias", ALIAS, "--label", f"{LABEL}={want}"]
        for p in publish:
            args += ["-p", p]
        for m in mounts:
            args += ["-v", f"{m['Source']}:{m['Destination']}:ro"]
        r = _docker(*args, main["Image"], "nginx", "-g", "daemon off;")
        if r.returncode == 0:
            _say(tool, f"{tool} is open on port {ports[tool]} ({', '.join(addresses)})")
        else:
            _docker("rm", "-f", name)   # Docker leaves it behind, created but not started
            _say(tool, f"{tool}: port {ports[tool]} did not open, trying again each minute: "
                       # the container's id differs each time, and the line would never repeat
                       + re.sub(r" \([0-9a-f]{64}\)", "", r.stderr).strip()[-300:])


def _is_the_backend():
    """A second backend started for a test has the Docker socket too, and the two would
    take the ports from each other."""
    r = _docker("inspect", "-f", "{{.Id}}", "intact_backend")
    return r.returncode == 0 and r.stdout.startswith(socket.gethostname())


def start():
    def loop():
        while True:
            try:
                if _is_the_backend():
                    sync()
            except Exception as e:  # noqa: BLE001 -- the next pass tries again
                _say("", f"skipped: {type(e).__name__}: {e}")
            time.sleep(EVERY)
    threading.Thread(target=loop, daemon=True, name="tool-ports").start()
