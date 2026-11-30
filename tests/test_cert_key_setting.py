"""Post-quantum readiness (docs/CRYPTO_POST_QUANTUM.md).

- Every certificate the appliance makes takes its key type from ONE setting
  (lib/common.sh INTACT_CERT_KEY), so the later move to post-quantum
  certificates is one change, not a hunt for hard-coded `rsa:2048`.
- nginx keeps offering the hybrid X25519MLKEM768 key exchange: no group list
  pinned without it, and an nginx image no older than the one verified with
  OpenSSL 3.5 (1.31.2 -> OpenSSL 3.5.9).
"""
import os
import re
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _shell_files():
    for base in ("lib", "scripts"):
        for d, _, fs in os.walk(os.path.join(ROOT, base)):
            for f in fs:
                if f.endswith(".sh"):
                    yield os.path.join(d, f)
    yield os.path.join(ROOT, "install.sh")


class CertKeyIsOneSetting(unittest.TestCase):
    def test_common_defines_the_setting(self):
        src = open(os.path.join(ROOT, "lib/common.sh")).read()
        self.assertRegex(src, r'INTACT_CERT_KEY="\$\{INTACT_CERT_KEY:-rsa:2048\}"')

    def test_no_hard_coded_key_type(self):
        offenders = []
        for p in _shell_files():
            for i, line in enumerate(open(p, errors="replace"), 1):
                if re.search(r"-newkey\s+(rsa|ec|ed25519)[:\s]", line):
                    offenders.append(f"{os.path.relpath(p, ROOT)}:{i}: {line.strip()}")
        self.assertEqual(offenders, [], "use -newkey \"${INTACT_CERT_KEY:-rsa:2048}\":\n" + "\n".join(offenders))


class NginxKeepsHybridKeyExchange(unittest.TestCase):
    def test_no_group_list_without_ml_kem(self):
        for name in ("nginx.conf", "nginx-safe.conf"):
            src = open(os.path.join(ROOT, "modules/nginx/config", name)).read()
            for m in re.finditer(r"^\s*(ssl_ecdh_curve|ssl_conf_command\s+Groups)\s+([^;]+);", src, re.M):
                self.assertIn("MLKEM", m.group(2), f"{name}: a pinned group list must keep X25519MLKEM768")

    def test_nginx_image_has_openssl_3_5(self):
        src = open(os.path.join(ROOT, "modules/nginx/docker-compose.yaml")).read()
        m = re.search(r"NGINX_VERSION:-(\d+)\.(\d+)", src)
        self.assertTrue(m, "nginx image version not found")
        self.assertGreaterEqual((int(m.group(1)), int(m.group(2))), (1, 31),
                                "older than the nginx verified with OpenSSL 3.5 (1.31.2, OpenSSL 3.5.9) -- check ML-KEM first")


if __name__ == "__main__":
    unittest.main()
