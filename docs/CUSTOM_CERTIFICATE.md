# Using your own TLS certificate

The box ships with a self-signed certificate, so browsers warn. Install the
organisation's own certificate to remove the warning. One certificate serves
every web UI: the dashboard (443), Kibana (5602), IRIS (8444), Timesketch
(5443), Portainer (9444) and VolWeb (8002). Velociraptor agents (port 8000)
keep their own CA, so they are not affected.

## The short version

The example organisation is **sample_org**. Like most organisations, it has
its own Windows CA and domain-joined PCs.

1. **Ask for the certificate.** *"A Web Server certificate for
   `intact.sample-org.local` from your internal CA. A PFX is fine."* Use a DNS
   name, not an IP: if the IP changes, the certificate stays valid.
2. **Install it on the box** (below). This means about a minute of downtime.
3. **That's it.** Domain PCs already trust sample_org's CA, so analysts see
   the padlock. Only PCs outside the domain need the root imported
   ([below](#pcs-outside-the-domain)).
4. **Renew before it expires.** Typically after 1–2 years. Put the date in a
   calendar.

## Install

The script needs PEM files: the certificate, its key (without a password) and
the intermediate chain. If you received a `.pfx`, split it first (openssl asks
for the PFX password):

```bash
openssl pkcs12 -in cert.pfx -clcerts -nokeys -out cert.pem
openssl pkcs12 -in cert.pfx -cacerts -nokeys -out chain.pem
openssl pkcs12 -in cert.pfx -nocerts -nodes  -out key.pem && chmod 600 key.pem
```

Then check the files (changes nothing) and install:

```bash
sudo bash scripts/install-cert.sh --check cert.pem key.pem chain.pem
sudo bash scripts/install-cert.sh cert.pem key.pem chain.pem
```

The script refuses, changing nothing, when the key does not match, has a
password, or a file is not PEM. It also refuses an expired certificate, or one
that does not name the box. Add `--force-name` if users reach the box by a DNS
name that the box itself cannot resolve. Afterwards it restarts the web
containers and checks that port 443 serves the new certificate. Delete the
`.pfx` and `key.pem` copies afterwards.

**Rather create the request on the box?** The key then never leaves it.
Have sample_org's CA sign `intact.csr` with its Web Server template:

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out intact.csr \
  -subj "/CN=intact.sample-org.local" \
  -addext "subjectAltName=DNS:intact.sample-org.local,IP:10.0.0.50" \
  -addext "extendedKeyUsage=serverAuth"
```

List every name and IP users will type: browsers ignore the Common Name. To
convert the CA's reply: `openssl x509 -inform der -in cert.cer -out cert.pem`
for a binary `.cer`, and `openssl pkcs7 -print_certs -in certnew.p7b -out chain.pem`
for a `.p7b`.

## Check it

From the box, with the organisation's root CA certificate. Every port should
print `Verify return code: 0 (ok)`:

```bash
for p in 443 5602 8444 5443 9444 8002; do printf '%s: ' $p
  openssl s_client -connect intact.sample-org.local:$p -verify_hostname intact.sample-org.local \
    -CAfile rootCA.crt </dev/null 2>/dev/null | grep 'Verify return code'; done
```

From a PC: open `https://intact.sample-org.local`. Click the padlock to see the
chain, sample_org's root > its issuing CA > the box.

## PCs outside the domain

Import sample_org's **root** certificate. It is public and safe to copy. Then
run `chrome://restart` (or `edge://restart`): closing the tab is not enough.

```powershell
# Windows, this user only (no admin needed)
Import-Certificate -FilePath .\rootCA.crt -CertStoreLocation Cert:\CurrentUser\Root
# Windows, all users (Administrator PowerShell)
Import-Certificate -FilePath .\rootCA.crt -CertStoreLocation Cert:\LocalMachine\Root
# Remove it again (after a demo)
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like "*sample_org*" | Remove-Item
```

Firefox keeps its own list. Set `security.enterprise_roots.enabled` to `true`
in `about:config`. On macOS, run `sudo security add-trusted-cert -d -r trustRoot -k
/Library/Keychains/System.keychain rootCA.crt`.

## Still "Not secure"?

Click "Not secure" > Certificate details:

- **Name invalid:** the address typed is not in the certificate. Browse by a
  listed name, or reissue with it.
- **Authority invalid:** the PC does not trust the root. An Administrator
  PowerShell signed in as a *different* account imports into that account, so
  import again in a normal window. `Access is denied` means LocalMachine was
  used without admin.
- **Date invalid:** the PC's clock is wrong, or the certificate expired.
- **Incomplete chain** (`unable to get local issuer certificate` in the check
  above): install again with `chain.pem`.

## Roll back, upgrades, IP changes

`sudo bash scripts/install-cert.sh --rollback` restores the previous
certificate. Each install backs up the certificate it replaces to
`data/state/nginx/secrets/cert-backup-<time>/`, and each further `--rollback`
goes one install further back.

Upgrades keep the certificate, and so do `install.sh` and `change_ip.sh`: while
`data/state/custom-cert` exists, they never regenerate it. After an IP change,
install a certificate that names the new address, unless users use the DNS
name.
