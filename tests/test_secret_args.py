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
