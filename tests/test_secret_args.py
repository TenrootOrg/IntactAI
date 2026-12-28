"""Passwords typed on command lines never reach the model or a report.

2026-12-01: the APT29 Day 1 report printed `-p <domain password>` from a PsExec
command line six times, including "rotate <password>" in its next steps.
"""
import importlib.util
import os
import unittest

_P = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                  "modules/backend/services/fusion/secret_args.py")
_s = importlib.util.spec_from_file_location("secret_args", _P)
sa = importlib.util.module_from_spec(_s)
_s.loader.exec_module(sa)
H = sa.HIDDEN


class Hide(unittest.TestCase):
    def test_the_shapes_that_carry_a_password(self):
        for cmd, secret in (
                (r"PsExec64.exe \\10.0.1.6 -u corp\ann -p Fl0nk3rt0n!T0by -accepteula -d x", "Fl0nk3rt0n!T0by"),
                (r'"C:\Program Files\WinRAR\Rar.exe" a -hpfGzq5yKw "working.zip" f', "fGzq5yKw"),
                ("7z.exe a -pSecret123 out.7z", "Secret123"),
                ("kerberos::golden /user:k /rc4:7b8b3e7cdab4b2ea85d7a5a59c1a4e2a /ptt", "7b8b3e7cdab4b2ea85d7a5a59c1a4e2a"),
                ("net user toby pamBeesly<3 /add", "pamBeesly<3"),
                (r'"C:\windows\system32\net.exe" user /add toby pamBeesly<3', "pamBeesly<3"),
                (r"net use \\srv\c$ Passw0rd /user:corp\admin", "Passw0rd"),
                (r"schtasks /create /tn x /ru corp\a /rp Hunter2", "Hunter2"),
                ("schtasks /create /p:Hunter2", "Hunter2"),
                ('ConvertTo-SecureString "Winter2020!" -AsPlainText -Force', "Winter2020!")):
            out, n = sa.hide(cmd)
            self.assertNotIn(secret, out, cmd)
            self.assertIn(H, out, cmd)
            self.assertEqual(1, n, cmd)

    def test_ports_switches_and_names_stay(self):
        for cmd in ("nc.exe -l -p 4444", "ssh -p 22 host", "Get-ChildItem -Path C:\\x -PassThru",
                    "net user administrator /domain", "powershell -nop -w hidden -p", "copy a b /y"):
            self.assertEqual((cmd, 0), sa.hide(cmd))
        self.assertIn("toby", sa.hide("net user /add toby pw1")[0], "the user name is not the password")

    def test_the_forms_of_linux_and_of_scripts(self):
        """2026-12-28: a report printed the password that a script took after the account's name. Eleven more
        usual forms stood in clear too."""
        pw = "Made-Up-Pass1!"
        for cmd in (r"python3 /tmp/a.py 10.0.0.1:636 'DC=x' 'CORP\ann' '%s' | tr -d x", r'a.py "CORP\\ann" "%s"', r"tool.exe CORP\ann %s", "tool.py ann@corp.example.org '%s'",
                    "psexec.py corp/ann:%s@10.0.0.1", "smbclient //srv/c -U ann%%%s", "curl -k -u ann:%s https://x/", "PGPASSWORD=%s psql -h db", "export PGPASSWORD='%s'; psql",
                    "mysql -u root -p%s db", "psql postgresql://app:%s@db:5432/x", "tool --password=%s x", "tool --password %s x", "$pass = '%s'", "tool.exe \"mod::act /user:k /authuser:ann /authpassword:%s\" exit", "tool.exe /NewPasswd:%s /x",
                    "Server=db;User Id=sa;Password=%s;Encrypt=yes", "Server=db;Uid=sa;Pwd=%s;", "client_secret=%s&grant_type=x", "$env:DB_PASSWORD='%s'"):
            out, n = sa.hide(cmd % pw)
            self.assertEqual((pw in out, n), (False, 1), cmd)
            self.assertEqual((out, 0), sa.hide(out), cmd)

    def test_what_only_looks_like_one_stays(self):
        for cmd in (r"icacls C:\data /grant CORP\bob:F", r"User: CORP\bob · Command: whoami", r"CORP\bob WS01-PROD", r"'CORP\bob' 'Domain Admins'",
                    "docker pull repo/img:1.2.3@sha256:abcd", "https://host:8080/a@b", "cd x; PWD=/home/bob ls", "LimitBlankPasswordUse=1", "password=$DB_PASS",
                    "--password=*** x", "mysql -P3306 -h db", "mailto:bob@example.org", "bob@example.org ann@example.org", "curl -u $U:$P https://x",
                    "curl --user-agent 'Mozilla/5.0: x' https://y", "ms-Mcs-AdmPwd=*", "SELECT password FROM users", r"runas /user:CORP\bob cmd.exe"):
            self.assertEqual((cmd, 0), sa.hide(cmd))

    def test_running_twice_changes_nothing_more(self):
        """The prompt is hidden, then the finished report (which quotes the model) again."""
        for cmd in (r"x -u a\b -p Secret1 -d", "net user toby pw1 /add", "7z a -pS3cret o.7z"):
            once = sa.hide(cmd)[0]
            self.assertEqual((once, 0), sa.hide(once))

    def test_switch_or_separator_after_p_is_not_a_password(self):
        for cmd in ("svchost.exe -k DcomLaunch -p · SHA256: abc", "svchost.exe -k netsvcs -p -s Schedule"):
            self.assertEqual((cmd, 0), sa.hide(cmd))

    def test_script_key_literal_hidden(self):
        """An implant's staging key turned into bytes is key material (round-3 review #88)."""
        out, n = sa.hide("$K=[Text.Encoding]::ASCII.GetBytes('0]rX3Y4:()JchAbCd');$R=GetBytes('abc')")
        self.assertEqual(n, 1)
        self.assertNotIn("0]rX3Y4", out)
        self.assertIn("GetBytes('abc')", out)


if __name__ == "__main__":
    unittest.main()
