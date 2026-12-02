# Using your own TLS certificate

Out of the box, the appliance serves a self-signed certificate. Browsers warn
about it. To get rid of the warning, install a certificate from your own CA
or from a public CA.

The same certificate serves every web UI: the dashboard (443), the Kibana,
IRIS, Timesketch, Portainer and VolWeb ports, and IRIS's own copy. The
Velociraptor agent port (8000) is not affected. It has its own CA, and
changing that CA would disconnect every deployed agent.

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
serve it. It then checks that port 443 serves the new certificate and says so
loudly if it does not.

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
