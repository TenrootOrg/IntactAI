# Using your own TLS certificate

1. **The organisation generates the certificate.** Their CA issues a Web
   Server certificate for the name users type, e.g. `intact.sample-org.local`.
   A `.pfx` is fine.
2. **We install it on the box:**

   ```bash
   # only for a .pfx (asks for its password)
   openssl pkcs12 -in cert.pfx -clcerts -nokeys -out cert.pem
   openssl pkcs12 -in cert.pfx -cacerts -nokeys -out chain.pem
   openssl pkcs12 -in cert.pfx -nocerts -nodes  -out key.pem && chmod 600 key.pem

   sudo bash scripts/install-cert.sh --check cert.pem key.pem chain.pem
   sudo bash scripts/install-cert.sh cert.pem key.pem chain.pem
   ```

That's all. Their PCs already trust their own CA, so users see the padlock.

---

## If the customer needs help

- **Covers** the dashboard (443), Kibana (5602), IRIS (8444), Timesketch
  (5443), Portainer (9444) and VolWeb (8002). Velociraptor agents (8000) are
  not affected.
- **Script refuses:** the key doesn't match or has a password, the
  certificate is expired or doesn't name the box. Add `--force-name` if the box
  can't resolve its own DNS name.
- **Undo:** `sudo bash scripts/install-cert.sh --rollback`.
- **Upgrades and IP changes** keep the certificate. After an IP change, it
  must name the new address, unless users use the DNS name.
- **Renew** before it expires, usually after 1–2 years, by repeating steps 1
  and 2.
- **Their CA wants a request (CSR):** list every name and IP users type, then
  install the signed result with the same `key.pem`:
  ```bash
  openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out intact.csr -subj "/CN=intact.sample-org.local" \
    -addext "subjectAltName=DNS:intact.sample-org.local,IP:10.0.0.50" -addext "extendedKeyUsage=serverAuth"
  ```
- **A PC outside their domain** imports their root, then runs
  `chrome://restart`:
  `Import-Certificate -FilePath .\rootCA.crt -CertStoreLocation Cert:\CurrentUser\Root`
- **Still "Not secure":** click it and read the error. A name error means the
  typed address isn't in the certificate. An authority error means the PC
  doesn't trust the root. A date error means a wrong clock or an expired
  certificate.

---

## The test we ran (2026-12-06)

Full steps to repeat it: [CUSTOM_CERTIFICATE_TEST.md](CUSTOM_CERTIFICATE_TEST.md).

1. Made our own test CA, a root plus an issuing CA, and a certificate for the
   box's IPs.
2. Installed it with `install-cert.sh`. All six ports verified (`openssl
   s_client ... Verify return code: 0 (ok)`).
3. On a Windows PC outside any domain:
   - imported the root with `Import-Certificate ... Cert:\CurrentUser\Root`.
     The LocalMachine store gave `Access is denied` without admin;
   - ran `chrome://restart`;
   - the padlock appeared, and the certificate viewer showed the box's
     certificate issued by our test CA:

     ![Certificate viewer: issued to 192.168.120.11 by Intact Lab Test Issuing CA](images/custom-certificate-chain.png)
4. Lesson: remove the test root only after the demo. Removing it brings the
   warning back.
