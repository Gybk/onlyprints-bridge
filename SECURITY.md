# Security policy

Report vulnerabilities privately through this repository's GitHub Security
Advisories (Security > Report a vulnerability) or security@onlyprints.cc.
Include affected versions, impact and minimal reproduction steps. Remove
credentials, printer identifiers and private network details from reports.

Bridge uses outbound TLS 1.3 connections, RFC 9266 tls-exporter channel binding,
mutual Ed25519 authentication and pinned public roots. Its setup wizard binds
to loopback and checks browser requests. LAN destination validation constrains
printer and camera requests; local credentials remain in private local files.
The while_printing guard and fail-closed hardware action checks limit remote
effects. Release updates require offline signatures, rollback protection and
explicit local confirmation. Checksums alone do not authenticate releases.

Use the latest release. A compromised local account or printer network remains
outside the authenticated control connection's protection. Do not expose the
setup wizard or printer services to the public internet.
