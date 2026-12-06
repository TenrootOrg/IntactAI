# Directory login (Active Directory over LDAPS)

People can sign in to the Intact.AI dashboard with their Active Directory
account. Their AD groups decide their role (Read-only, Operator or Admin), and
the role is read again at every sign-in. The connection is always LDAPS, and
the domain controller's certificate is always checked against the CA
certificate you upload.

The Super-admin is always a local account. It still works when no domain
controller can be reached.

## What the customer must provide

| Item | Example | Notes |
|---|---|---|
| Domain controller address(es) | `dc1.corp.example.com` | The DC's DNS name, as it appears in its certificate. IP addresses are refused: the certificate is checked against the name. If you give more than one, they are tried in order. |
| Port 636 open | appliance → DC, TCP 636 | LDAPS only. Port 389 (plain LDAP or StartTLS) is never used. |
| LDAPS enabled on the DCs | | Each DC needs a server certificate (normally issued by AD CS). |
| The internal CA certificate (PEM) | `corp-root-ca.pem` | This is the CA that signed the DCs' certificates. Include any intermediate CA in the same file. A `.cer` in DER format must be converted first: `openssl x509 -inform der -in ca.cer -out ca.pem`. |
| Base DN | `DC=corp,DC=example,DC=com` | Users are searched under this DN. |
| NetBIOS domain | `CORP` | Required. A bare name signs in as `CORP\user`, a typed `OTHER\user` is refused, and every sign-in is checked to be an account of this domain. |
| UPN suffix (optional) | `corp.example.com` | Shown as the login hint. Typed `user@domain` names are accepted as long as AD says the account belongs to the NetBIOS domain. |
| Group → role list | `IR-Admins` → Admin | The group's name in AD (its pre-Windows 2000 name, unique in the domain). It is found anywhere in the domain. A full DN also works. Nested membership counts. |
| Name resolution | | The backend container must be able to resolve the DC name. Docker uses the host's resolvers. A slow resolver is not bounded by the timeout, so use a resolver that answers quickly or list the DCs in the host's `/etc/hosts`. |

No service account is needed. The appliance binds as the person signing in and
reads their own entry and the mapped groups, which any authenticated AD user
may do by default. No directory password is stored on the appliance.

## How sign-in works

1. A name that belongs to a **local** user always signs in locally. The
   directory is never asked about it, so AD can never take over a local
   account. That includes the Super-admin.
2. Any other name is checked against the directory. The user can type
   `user@corp.example.com`, `CORP\user` or just `user`. A bare name binds as
   `CORP\user`. A `DOMAIN\user` for any domain other than the configured one
   is refused without contacting AD.
3. The appliance binds as that user over LDAPS, then asks AD who the bind
   really was ("who am I"). Only an account of the configured domain is
   accepted. Its entry is looked up by that identity, never by what was typed:
   a UPN, or a name from another domain of the forest, could otherwise bind as
   one account and pick up another's groups. The sign-in is then refused if:
   - the account is disabled (`userAccountControl` bit 2);
   - the account is in none of the mapped groups. Groups are checked with AD's
     nested-membership rule (`member:1.2.840.113556.1.4.1941:`), and the
     highest mapped role wins.
4. The first sign-in creates a local **shadow** user named after the
   `sAMAccountName` (lower case). It is marked `directory` in Settings → Users
   and records the account's `objectGUID`. If a later sign-in with the same
   name comes from a different AD object (the account was renamed, or the name
   reused), it is refused and audited (`identity_changed`). The shadow user
   has no usable local password. Its role is updated at every sign-in, and at
   every password re-prompt (step-up).
5. **Admins from AD wait for approval.** A user whose groups map to Admin, on
   their first sign-in or when AD promotes them to Admin, is created or set
   *disabled, waiting for approval*. They see "Your account is waiting for
   approval by an administrator". That message appears only after the
   password and the group check passed, so it does reveal that the password
   was right. Each such answer therefore counts a strike, like a wrong
   password, and is audited at warning severity. The Super-admin approves
   them in Settings → Users with **Approve**, or rejects them with **Reject**
   (the row then stays disabled like any other). A waiting user stays waiting
   until the Super-admin decides, even if AD later moves them below Admin.
   Operator and Read-only users need no approval.
6. After that, everything is the same as for a local user: two-step login
   (required for Admins), sessions, the audit log and tool accounts.

### How long access lasts after a change in AD

- **Every directory session ends after the re-check interval** (default 8
  hours, set by the Super-admin, 1–12). The user must sign in again, which
  asks AD again. A password re-prompt (step-up) also asks AD and restarts the
  interval. Every session also ends after 60 minutes idle and 12 hours in
  total, as for local users.
- If a user is removed from the groups or disabled in AD, their next sign-in
  or step-up is refused and their open sessions end. If they are only locked
  out in AD (which anyone can cause by guessing), their sessions are kept.
- **Changing the directory settings ends every directory session.** That
  applies to the servers, the CA, the base DN, the domain, the UPN suffix,
  the re-check interval and the group mappings, and to turning directory
  login off.
- **Directory users cannot use API tokens.** They cannot create them, and a
  token one of them already holds is refused. A token would otherwise outlive
  the user's removal from AD.
- If they come back into a group later, they can sign in again. An Admin can
  also disable a directory user in Settings → Users. That local switch always
  wins over AD.

Directory users change their password in AD, not on the appliance. "Reset
password" is not offered for them, and they cannot become Super-admin.

## Configure and test

Settings → Users → **Directory login (LDAP)** (Admins and up):

1. Enter the servers (one per line, `ldaps://dc1.corp.example.com:636`), the
   base DN, the NetBIOS domain, the optional UPN suffix, the timeout (5 s by
   default, at most 10) and the re-check interval.
2. Upload or paste the CA certificate. After saving, the page shows only its
   subject, expiry and fingerprint. The certificate is never sent back.
3. Add a row per group: type the group's name as in AD and pick its role.
   A name that matches no group grants nothing.
4. Click **Test connection**. This makes a TLS connection to every server and
   checks the certificate and host name. If you also enter an AD user name and
   password, it does a full test sign-in and shows the role that user would
   get, and for each mapped group: member, not a member, or not found in AD
   (a typo in a name shows here). Nothing is stored and no user is created. Failed test sign-ins are
   throttled by the same lockout machinery as the login page, but under their
   own counter (the Admin's address plus that name), so an Admin's tests never
   lock the real user out. The page shows only a short
   reason; the full error is in the backend log.
5. Tick **Allow directory sign-in**, then click **Save**.

Saving needs your password again (step-up), like user management. Only the
Super-admin can change the servers, CA certificate, base DN, NetBIOS domain,
UPN suffix or re-check interval. Otherwise an Admin could point sign-in at a
server of their own and collect everyone's passwords. The rank rule applies
too: an Admin can map groups only to Operator or Read-only, and cannot change
anything while any group maps to Admin. Admins may change the timeout and the
mappings below their own role. Only the Super-admin can grant Admin through a
group. Every change is audited as
`directory_login_changed`, and every test as `directory_login_tested`.

## Break-glass

The Super-admin is local and never asks the directory. If the DCs are down,
the CA certificate expires or the settings are wrong, sign in as the
Super-admin and fix or turn off directory login. If the Super-admin password
itself is lost, run `sudo scripts/reset-login.sh` on the appliance as usual.

When directory login is turned off, directory users cannot sign in. Their
shadow rows have no usable local password.

## Audit

- `directory_login`: a successful directory check, with the mapped role, the
  old role, whether the shadow user was created, the UPN and the DN.
- `directory_login_failed`: a refused check, with `reason` set to one of
  `wrong`, `disabled`, `locked`, `refused` (for example password expired, or
  the bind was an account of another domain), `not_found`, `no_group`,
  `unreachable`, `unavailable`, `name_is_local_user`, `name_unusable`,
  `identity_changed` or `disabled_here`, plus a detail line.
- `user_enabled` with `approved: true`: the Super-admin approved an Admin from
  AD.
- The usual `login_ok` / `login_failed` lines with the client address.

## Security notes

- **TLS cannot be turned off.** Only `ldaps://` URIs are accepted, and
  StartTLS is never used, so nothing can fall back to clear text. The
  certificate must chain to the uploaded CA (`CERT_REQUIRED`), and the host
  name must match it. Connecting by IP address works only if the certificate
  lists that IP.
- **Empty passwords are refused before any bind.** AD treats a simple bind
  with an empty password as an anonymous bind, and that "succeeds" for any
  name.
- **The UI cannot be used to find valid names or passwords.** "Wrong
  password", "not in a group", "disabled in AD" and "DC unreachable" all get
  the same "Incorrect username or password." with the same response body. The
  login page no longer shows "N attempts left", for local users too, because a
  count that did not move would reveal a right password. The audit log
  records the real reason. The only exception is "waiting for approval". It
  appears only after a right password and an Admin group, so it does confirm
  the password, and it is throttled like a miss.
- **A password ldap3 cannot prepare** (RFC 4013 SASLprep; for example, one made
  only of invisible characters) is treated as a wrong password. It is never
  sent, and it never marks a DC as down.
- **Lockout.** Every directory refusal counts as a strike: wrong password, no
  group, not found, expired, a clash with a local name, waiting for approval.
  The exceptions are:
  - a DC that cannot be reached (nothing was tested);
  - a shadow user disabled on the appliance;
  - AD placing the account in a different domain from the configured NetBIOS
    domain. If the setting is mistyped, every correct sign-in lands here, so
    it neither counts a strike nor ends sessions. The backend logs a warning,
    and **Test connection** says "AD says your domain is X". Strikes count under one name for every typed
  form (`alice`, `CORP\alice` and `alice@corp.example.com` are one counter).
  The per-address, per-name and global brakes apply as for local users, and
  AD's own lockout policy applies as well.
- **A DC that is down is not asked again for 30 seconds,** and one sign-in
  never waits longer than 10 seconds over all servers. That stops failed
  sign-ins from tying up the backend. Name resolution is not covered by this
  limit (see the table above).
- **No service account** is stored. The appliance binds as the person signing
  in.
- **Where the settings live.** They are stored in the appliance database's
  `secrets` table, which DB exports leave out. A backup restored on another box
  therefore does not bring over who may become an Admin there.
- **Admins still need two-step login.** It is required for directory users
  mapped to Admin, the same as for local Admins.

## Limits

- Membership through the **primary group** (normally "Domain Users") is not
  in the `member` attribute, so it does not count. Map a normal security group
  instead.
- If the signing-in user cannot read a mapped group (unusual ACLs), that group
  counts as "not a member".
- A user name is used only if it is 2–32 characters of `a-z 0-9 . _ -` and
  does not clash with a local user. Otherwise the sign-in is refused and
  audited.
- When no DC answers, the first sign-in waits up to 10 seconds. For the next
  30 seconds, directory sign-ins (and step-ups of directory users) are refused
  straight away. Local users are not affected.
- Python 3.12 builds of ldap3 can match a certificate only against a DNS
  name, which is one more reason IP addresses are refused in the server list.
