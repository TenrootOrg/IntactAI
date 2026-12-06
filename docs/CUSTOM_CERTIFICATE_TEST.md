# Testing a custom certificate end to end

How we proved, on 2026-12-06, that an organisation's own certificate removes
the browser warning. We had no real organisation, so we played
**sample_org** and its CA ourselves. Repeat this to demo it or to re-test
after a change. For the real procedure, see [CUSTOM_CERTIFICATE.md](CUSTOM_CERTIFICATE.md).

## 1. Make sample_org's CA and the box's certificate

Like a Windows CA, the chain has two levels: a root, an issuing CA, and the
box's certificate. Run this on any Linux machine, outside the repo. Replace
`10.0.0.50` with the box's address:

```bash
openssl req -x509 -newkey rsa:4096 -nodes -days 3650 -keyout rootCA.key -out rootCA.crt \
  -subj "/O=sample_org/CN=sample_org Root CA" \
  -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign"

openssl req -newkey rsa:4096 -nodes -keyout issuing.key -out issuing.csr -subj "/O=sample_org/CN=sample_org Issuing CA"
openssl x509 -req -in issuing.csr -CA rootCA.crt -CAkey rootCA.key -CAcreateserial -days 1825 -out chain.pem \
  -extfile <(printf 'basicConstraints=critical,CA:TRUE,pathlen:0\nkeyUsage=critical,keyCertSign,cRLSign')

openssl req -newkey rsa:2048 -nodes -keyout key.pem -out server.csr -subj "/O=sample_org/CN=10.0.0.50"
openssl x509 -req -in server.csr -CA chain.pem -CAkey issuing.key -CAcreateserial -days 397 -out cert.pem \
  -extfile <(printf 'subjectAltName=IP:10.0.0.50\nextendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\nbasicConstraints=CA:FALSE')

openssl verify -CAfile rootCA.crt -untrusted chain.pem cert.pem      # expect: cert.pem: OK
```

## 2. Install it on the box

```bash
sudo bash scripts/install-cert.sh --check cert.pem key.pem chain.pem
sudo bash scripts/install-cert.sh cert.pem key.pem chain.pem
for p in 443 5602 8444 5443 9444 8002; do printf '%s: ' $p
  openssl s_client -connect 10.0.0.50:$p -verify_ip 10.0.0.50 -CAfile rootCA.crt </dev/null 2>/dev/null | grep 'Verify return code'; done
```

**Result:** every port printed `Verify return code: 0 (ok)`. The web UIs were
down for about a minute during the install.

## 3. Trust sample_org's root on a Windows PC

A domain PC of a real organisation already trusts its root. Our PC did not,
so we imported it by hand:

```powershell
scp <user>@10.0.0.50:<path>/rootCA.crt $env:USERPROFILE\Downloads\
Import-Certificate -FilePath "$env:USERPROFILE\Downloads\rootCA.crt" -CertStoreLocation Cert:\CurrentUser\Root
```

- **The first attempt used `Cert:\LocalMachine\Root`** and failed with `Access
  is denied (E_ACCESSDENIED)`, because the shell was not run as admin.
  `CurrentUser` needs no admin. Windows asks for confirmation.
- **The thumbprint Windows printed matched** `openssl x509 -in rootCA.crt
  -noout -fingerprint -sha1`.

## 4. Open the dashboard

After `chrome://restart`, `https://10.0.0.50` showed the padlock. Click it
> Connection is secure > Certificate is valid shows the chain: sample_org
Root CA > sample_org Issuing CA > 10.0.0.50.

What we saw on the test box (its CA was named "Intact Lab Test", the box
192.168.120.11): issued to the box by the issuing CA, valid for 13 months.

![The browser's certificate viewer on the dashboard: issued to 192.168.120.11 by Intact Lab Test Issuing CA](images/custom-certificate-chain.png)

**What went wrong on the way:** we ran the removal command (step 5) right
after the import, and the browser said "Not secure" again. Importing again
and restarting fixed it.

## 5. Undo

```powershell
Get-ChildItem Cert:\CurrentUser\Root | Where-Object Subject -like "*sample_org*" | Remove-Item
```

```bash
sudo bash scripts/install-cert.sh --rollback      # on the box: back to the previous certificate
```

Keep `rootCA.key` and `issuing.key` off the box, and delete them when done.
