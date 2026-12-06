# Using your own TLS certificate

Out of the box, the appliance serves a self-signed certificate. Browsers warn
about it. To get rid of the warning, install a certificate from your own CA
or from a public CA.

The same certificate serves every web UI: the dashboard (443), the Kibana,
IRIS, Timesketch, Portainer and VolWeb ports, and IRIS's own copy. The
Velociraptor agent port (8000) is not affected. It has its own CA, and
changing that CA would disconnect every deployed agent.

## In a real organisation

The examples use an organisation called **sample_org** with its own Windows
CA (AD Certificate Services) and domain-joined PCs. That is the usual case:
public CAs do not issue certificates for internal names or private
addresses, so the certificate comes from the organisation's own CA. DNS names
cannot contain `_`, so its domain is written `sample-org.local`.

1. **Pick the name.** sample_org's IT gives the box a DNS name, for example
   `intact.sample-org.local`, and creates its DNS record. Use a name, not the
   IP. If the box's address changes later, only the DNS record changes and
   the certificate stays valid.
2. **Get the certificate from sample_org's CA.** Either create a request on
   the box and have their CA admin sign it with a Web Server template (see
   [Getting a certificate from your CA](#getting-a-certificate-from-your-ca)),
   or receive a `.pfx` from the CA admin (see
   [If you received a PFX / .p12 file](#if-you-received-a-pfx--p12-file)).
3. **Install it on the box** with `install-cert.sh` (see [Install](#install)).
   The web UIs are unavailable for about a minute, once.
4. **Users' PCs: usually nothing to do.** sample_org's domain-joined PCs
   already trust its root CA, because Active Directory or Group Policy hands
   it out. Analysts open `https://intact.sample-org.local` and see the
   padlock. Importing the root by hand is only for PCs outside the domain,
   such as an external consultant's laptop (see
   [Make users' PCs trust it](#make-users-pcs-trust-it)).
5. **Renew before it expires.** Internal certificates typically last one to
   two years. When one expires, every browser warns again. `install-cert.sh`
   warns within 30 days of expiry, but only when someone runs it, so put the
   date in sample_org's calendar. Renewing repeats steps 2 and 3.

What to ask sample_org for, in one line: *"A Web Server certificate for
`intact.sample-org.local` from your internal CA (a PFX is fine). Your domain
PCs already trust it."*

## What you need

- **The certificate in PEM format**, with the full chain: your certificate
  first, then the intermediate certificates. They can be in one file or in a
  separate chain file.
- **The private key in PEM format, without a password.** If your key has a
  password, remove it first: `openssl pkey -in key.pem -out key-plain.pem`.
- **The name users type in the browser**, either as a subjectAltName in the
  certificate or as the address set in `domain:` in `config.yaml`. The script
  checks this. It also accepts a DNS name that resolves to one of the box's
  IP addresses.

Browsers also require the certificate to be for a server (Extended Key Usage
"TLS Web Server Authentication") and to list every name in the
subjectAltName. The Common Name alone is ignored. An IP address must be
listed as an IP entry, not a DNS entry.

### Getting a certificate from your CA

Each site does this differently. A common path is to create the key and a
request (CSR) on the box, have the CA sign it, and install the result. The
examples use `intact.sample-org.local` and `10.0.0.50`. Put in your own names and
every address users will type.

```bash
openssl req -new -newkey rsa:2048 -nodes -keyout key.pem -out intact.csr \
  -subj "/CN=intact.sample-org.local" \
  -addext "subjectAltName=DNS:intact.sample-org.local,IP:10.0.0.50" \
  -addext "extendedKeyUsage=serverAuth"
chmod 600 key.pem
```

The private key never leaves the box. Send only `intact.csr` to the CA.

- **Windows AD Certificate Services**, from a domain PC that can reach the CA.
  The template name varies; ask your CA admin:
  ```powershell
  certreq -submit -attrib "CertificateTemplate:WebServer" intact.csr cert.cer
  ```
  Or paste the CSR into the CA's web page (`https://<ca-server>/certsrv`) >
  Request a certificate > advanced request. Download the result as **Base 64
  encoded**, with the chain (`.p7b`) if offered. Convert a `.p7b` with
  `openssl pkcs7 -print_certs -in certnew.p7b -out chain-all.pem`.
- **A public CA:** submit the CSR on their site. They return the certificate
  and the intermediate bundle.

If the CA hands back DER (binary) files, convert them:
`openssl x509 -inform der -in cert.cer -out cert.pem`.

### If you received a PFX / .p12 file

Windows CAs usually hand out one `.pfx` (certificate, chain and key, protected by
a password). Split it into the three PEM files first; openssl asks for the PFX
password:

```bash
openssl pkcs12 -in cert.pfx -clcerts -nokeys -out cert.pem
openssl pkcs12 -in cert.pfx -cacerts -nokeys -out chain.pem
openssl pkcs12 -in cert.pfx -nocerts -nodes -out key.pem
chmod 600 key.pem
```

Then `--check` them and install as below. Delete `key.pem` and the PFX copy from
wherever you converted them once the install is done.

## Install

Check the files first. This step changes nothing:

```bash
sudo bash scripts/install-cert.sh --check cert.pem key.pem [chain.pem]
```

Then install:

```bash
sudo bash scripts/install-cert.sh cert.pem key.pem [chain.pem]
```

The script refuses, and changes nothing, in any of these cases:

- the key does not match the certificate
- the certificate has expired
- the key has a password
- a file is not in PEM format
- the certificate does not name this box

It warns when:

- the certificate expires within 30 days
- the chain cannot be verified offline, which is normal for a private CA

If the name check fails because users reach the box by a DNS name that the
box itself cannot resolve, add `--force-name`.

After it writes the certificate, the script restarts the containers that
serve it. Expect about a minute of "can't connect" on the web UIs. It then
checks that port 443 serves the new certificate and says so loudly if it does
not.

### Check it from the box

Give `-CAfile` your root CA certificate. Use `-verify_ip` for an address and
`-verify_hostname` for a name:

```bash
for p in 443 5602 8444 5443 9444 8002; do
  printf '%s: ' $p
  openssl s_client -connect 10.0.0.50:$p -verify_ip 10.0.0.50 -CAfile rootCA.crt \
    </dev/null 2>/dev/null | grep 'Verify return code'
done
```

Every port should print `Verify return code: 0 (ok)`. The ports are 443
(dashboard), 5602 (Kibana), 8444 (IRIS), 5443 (Timesketch), 9444 (Portainer)
and 8002 (VolWeb). Skip the ones whose module is disabled.

## Make users' PCs trust it

A certificate from a public CA is trusted already. A certificate from your
own CA is trusted only by PCs that trust that CA's **root** certificate. On a
domain, Group Policy usually deploys the root already. Open the dashboard on
one PC first. If it shows the padlock, nothing more is needed.

Otherwise, give the PCs the root certificate: the CA admin's root `.crt`, or
the last certificate in the chain file. It is public and safe to copy. Never
copy `key.pem`.

**Windows, one PC (PowerShell).** No admin is needed for the current user.
Windows asks for confirmation:

```powershell
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\rootCA.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

For every user of the PC, run this in an **Administrator** PowerShell instead:

```powershell
Import-Certificate -FilePath "C:\path\rootCA.crt" -CertStoreLocation Cert:\LocalMachine\Root
```

`Access is denied (E_ACCESSDENIED)` means the LocalMachine store was used
without admin. Use the CurrentUser line, or run as Administrator.

The same through the UI: double-click the `.crt` > Install Certificate >
Current User or Local Machine > Place all certificates in the following store
> **Trusted Root Certification Authorities**.

**Windows, the whole domain.** In Group Policy Management, edit a GPO linked to
the PCs: Computer Configuration > Policies > Windows Settings > Security
Settings > Public Key Policies > Trusted Root Certification Authorities >
Import. PCs pick it up at the next `gpupdate /force` or reboot.

**macOS:**
`sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain rootCA.crt`

**Linux (Debian/Ubuntu):**
`sudo cp rootCA.crt /usr/local/share/ca-certificates/ && sudo update-ca-certificates`

**Firefox** keeps its own list. Either import the root under Settings > Privacy
& Security > Certificates > View Certificates > Authorities > Import, or set
`security.enterprise_roots.enabled` to `true` in `about:config` so Firefox
uses the Windows store.

### Then restart the browser

Chrome and Edge remember a failed check until they restart. Closing the tab is
not enough. Open `chrome://restart` or `edge://restart`, then browse to
`https://<the name in the certificate>`. The padlock should appear. Click it >
Connection is secure > Certificate is valid to see the chain: your root > your
issuing CA > the box.

Check what the PC trusts (PowerShell):

```powershell
Get-ChildItem Cert:\CurrentUser\Root, Cert:\LocalMachine\Root | Where-Object Subject -like "*<your CA name>*"
```

### If the browser still says "Not secure"

Click "Not secure" > Certificate details. The error says what is wrong:

- **The name does not match** (`NET::ERR_CERT_COMMON_NAME_INVALID`): the
  address in the browser is not in the subjectAltName. Example: the
  certificate lists `10.0.0.50` and the user typed `intact.sample-org.local`, or
  the reverse. Browse by a listed name, or reissue with every name.
- **The authority is not trusted** (`NET::ERR_CERT_AUTHORITY_INVALID`): the PC
  does not trust the root. Check the store as above. An elevated PowerShell
  that runs as a **different account** puts a CurrentUser import into that
  account's store, not the browsing user's. Import again in a normal window,
  or use LocalMachine.
- **The date is invalid** (`NET::ERR_CERT_DATE_INVALID`): the PC's clock is
  wrong, or the certificate expired.
- The chain is incomplete: the box was installed without the intermediate.
  Install again with `chain.pem`. The `openssl s_client` check above shows
  `unable to get local issuer certificate` in that case.

### Remove a test root afterwards

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like "*<your CA name>*" | Remove-Item
```

Run it only when you are done: once the root is removed, the browser warns
again.

## Roll back

```bash
sudo bash scripts/install-cert.sh --rollback
```

This puts back the certificate that was in place before the last install. Each
install first backs up the current pair to
`data/state/nginx/secrets/cert-backup-<UTC time>/`. A rollback renames the
backup it used to `rolled-back-…`, so running `--rollback` again goes back one
more install. Before it writes anything, a rollback also backs up the pair it
replaces, to `before-rollback-<UTC time>/`. A later `--rollback` never picks
that backup. It is only there for restoring by hand.

Installing and rolling back need root. `--check` does not.

## Upgrades and IP changes

The certificate lives under `data/state/`, which upgrades never replace. The
file `data/state/custom-cert` marks the certificate as yours. While that file
exists, neither `install.sh` nor `scripts/change_ip.sh` regenerates the
certificate.

After an IP change, `change_ip.sh` warns that it kept your certificate. If the
certificate does not name the new address, install one that does.
