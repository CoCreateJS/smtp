# Runtime integration checklist

The source integration was validated against the checked-out CoCreate TCP, Utils and Server APIs on the CoCreate Node.js 26.15 runtime. Server initializes SMTP after TCP and TLS on worker processes. SMTP registers its raw listener through `server.tcp.createServer(port, false, handler, { proxy: false })`; Cluster enumerates registered native TCP listeners and owns start, drain, restore and close. SMTP registers a shutdown hook without closing the shared listener. Set `smtp.enabled: true` to opt in; all workers must receive the same setting.

The local runtime check registered SMTP on a loopback ephemeral port using actual CoCreate TCP and Utils. SMTP's inbound policy, DB acceptance and outbound signing remain provider supplied. The checked-out DB implementation acknowledges adaptive CRUD before persistence finishes and provides no request-scoped durable confirmation; therefore the mandatory `confirmDurability` adapter is still required before claiming durable SMTP acceptance. No actual CoCreate DB write/restart recovery, KMS-authorized DKIM signing, external MX delivery, public STARTTLS certificate, or production destination restrictions were exercised.

Assume the established CoCreate primitives and required contracts exist; validate them in the actual runtime rather than duplicating them here.

- Register SMTP after TCP, TLS, DB and Utils initialization; let TCP own listen/close. Verify shutdown and abrupt STARTTLS disconnect on target Node (a prior Node 22 test crashed during abrupt teardown).
- Supply trusted recipient policy and request-specific DB durability confirmation. Verify restart recovery and ambiguous acceptance; never return 250 on memory-only success.
- Bind authorized KMS signing provider to domain/selector and organization. Publish DNS keys; supply trusted DMARC organizational domain discovery.
- Configure MX, A/AAAA, PTR, SPF, DKIM and DMARC as appropriate. Verify inbound/outbound port 25 availability and direct peer identity.
- Restrict outbound callers and destination networks; apply connection and resource limits at deployment.
- Test independent receiving MTA, live provider integration, certificate renewal and shutdown. Existing independent Python client test covers inbound only.
- Install exact CoCreate license, validate webpack build and CI, inspect npm package, then approve publication. Do not publish this checkpoint before these gates.
