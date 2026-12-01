# Security

## Reporting a problem

Please do not open a public issue for a security problem. Use GitHub's
"Report a vulnerability" button on this repository's Security tab (private
vulnerability reporting). Say what you found, how to reproduce it, and which
version (`ngmym version`) you used. You will get an answer there.

## What to know about how ngmym is built

ngmym writes configuration that nginx's root process loads. That shapes what
counts as a vulnerability and what is by design.

- **The `ngmym` system account is as powerful as root.** Anyone who can run
  code as that account, or write to its data directory, controls nginx.
  Protect it like an administrator account.
- **Administrators can enter raw nginx configuration and error pages.** That
  is intended, and it is why only administrators can. A way for a
  non-administrator to get text into nginx's configuration unchecked is a
  vulnerability.
- **Roles and domain scopes are enforced by the server.** A user limited to
  some domains seeing or changing anything outside them is a vulnerability.
- **A cluster's join token gives access to the whole configuration,**
  including certificate keys. It is shown to administrators only and should
  be handled like an administrator password.
- **Nodes of a cluster authenticate and encrypt what they exchange with the
  cluster's own key.** They do not rely on each other's HTTPS certificates,
  which are often self-signed.
- **Secrets at rest** (DNS credentials, ACME account keys, the cluster
  secret) are encrypted with `master.key` in the data directory. Back that
  file up with the database; without it they cannot be read.

`docs/DESIGN.md` records two security reviews of the code and what was changed
after each.
