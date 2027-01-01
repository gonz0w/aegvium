# Ordinary stock protocol comparison for #15

## Scope and design

PC-01 (M1-03, WAF-04/06). Extend [MR-01–04](MATCHED-RESOURCES.md)
on one signed, verified stock 7.9 disposable guest after every existing
control passes. Keep the same offline build and storage limits, no egress,
no retries and no activation. Use a fresh authorization for each attempt.
No host PF access. Roll back by removing this opt-in target, selector,
driver, sender branch and admission tests together.

PC-02. The same guest-built driver runs as nobody. Start configured Caddy
with strict SNI first. Then use stock relayd TCP passthrough on 18120,
the existing guest [socket UID policy](SENDER-CONTAINMENT.md) and the
cross-built companion with frontend TLS and validated PROXY client identity.
Only load the protected study policy. Require preflight, exact active rules,
loopback filtering, positive allow activity and no denied traffic. Do not
exercise the open or invalid policy phases. Compare the eight original PF
views after restoration. Require clean stops and independent VM teardown.

PC-03. Use fresh private test CAs and app.test in both arms. Require
certificate verification, TLS 1.2 or newer and negotiated HTTP/1.1.
The companion requires validated connection context to reach the backend.
Check normalized authority and absence of forwarded identity headers at the
backend. A shared loopback address cannot distinguish the internal inspection
address from the socket peer. Keep [prior identity evidence](CLIENT-IDENTITY.md)
separate. This comparison does not establish remote sender authenticity.

## Test design

PC-04. Exclude one readiness GET and close its idle connection. Observe an
initial GET, a second GET, fixed and unknown-length JSON POSTs, and one
finite response with a flushed prefix. Require 200, exact bytes and one
backend effect each. Require one connection acquisition per case, Caddy
reuse after the first case and companion close each time. The backend waits
up to 250 ms for the client to read the prefix before writing the suffix.
Record either observation. A missed window cannot prove universal buffering
or determine which layer delayed delivery. No indefinite streams, upgrades,
HTTP/2 or HTTP/3 qualification. Mutate receipt order, identities, outcomes,
counters, restoration and exit status in host tests. Retain partial failures.
The host Caddy rehearsal is tooling evidence only.
