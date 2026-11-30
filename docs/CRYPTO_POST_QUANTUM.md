# Post-quantum readiness

Decided 2026-11-30: two changes, years apart, no step in between.

## Change 1 — key exchange (done)
Traffic recorded today could be decrypted by a future quantum computer ("harvest
now, decrypt later"); that depends on the key exchange, not the certificate.
nginx ships OpenSSL 3.5, whose default TLS 1.3 groups prefer the hybrid
X25519MLKEM768 (classic X25519 + ML-KEM; secure while either holds). Checked
2026-11-30 with Chromium: dashboard (443, and Timesketch/VolWeb/Kibana behind the
same nginx) and Portainer (9443) negotiate X25519MLKEM768; older clients fall
back to X25519. Deliberately NOT pinned with `ssl_ecdh_curve`: an nginx rolled
back to an older OpenSSL would refuse to start on the unknown group.
tests/test_cert_key_setting.py fails if the nginx config starts pinning groups
without it, or the nginx image goes below 1.31 (1.31.2 verified: OpenSSL 3.5.9).
Velociraptor's own client channel (8000, P-256) and its internal RSA are
upstream code — take their post-quantum update when it ships.

## Change 2 — certificates (to do later)
Our self-made certificates are RSA-2048 (lib/common.sh INTACT_CERT_KEY). A
certificate only proves identity while a connection is made, so recorded
traffic does not help an attacker later: no rush, and no move to ECDSA/RSA-3072
in between (ECDSA is just as quantum-vulnerable).
Trigger: Chrome, Edge and Firefox accept ML-DSA certificates and our OpenSSL can
issue them — or 2030 at the latest (NIST deprecation of RSA-2048).
Then: set INTACT_CERT_KEY to the ML-DSA key spec, regenerate certs
(FORCE_CERT_REGEN=1 on install; the upgrade module regenerates missing ones).
