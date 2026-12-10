# CoCreate SMTP

`@cocreate/smtp` is a headless, declarative email transport module for CoCreate servers. Incoming standardized messages become structured JSON; outbound messages will use the same representation in reverse. Application logic remains outside SMTP.

## Development checkpoint V2

This is an unpublished package foundation, not a functioning SMTP server. It provides preliminary message framing and preserves original bytes and repeated headers. The JSON schema is provisional. MIME decoding, full envelope validation, semantic validation, networking, authentication and persistence are not implemented.

```js
import smtp from '@cocreate/smtp';
await smtp.init(server);
const object = server.smtp.parse(Buffer.from('Subject: Example\r\n\r\nHello'));
```

`parse` is a provisional internal development interface. `send` rejects explicitly until implemented. Initialization does not listen on a port or persist messages.

## Architecture

- `src/core`: shared message parsing and future serialization.
- `src/inbound`: incoming SMTP protocol and durable acceptance (planned).
- `src/outbound`: outgoing SMTP client (planned).
- `test`: native Node tests and future dependency fixtures.

Reuse existing CoCreate TCP, TLS, KMS, DNS, DB, Utils, Config and Authorize interfaces after source inspection. Do not implement substitutes in production. Any test doubles must remain in tests. SMTP must not acknowledge successful delivery before durable acceptance. Threading headers are preserved; conversation grouping is application logic.

## Development

Run `npm test` (no dependencies needed). Run `npm install` and `npm run build` to create the Node bundle. The release workflow follows CoCreate UDP's main-branch semantic-release convention; do not publish this checkpoint.

## License

CoCreate licensing follows the existing module convention. The exact license file must be copied from the reference repository before publication: https://github.com/CoCreateJS/udp/blob/dev/LICENSE. The checkpoint contains a license notice, not the full license text.

## V2 shared message representation

`headers` is an ordered array of `{name, value}` entries, preserving duplicates and unfolded values. `body` contains canonical base64 of the undecoded body. `raw` contains the original complete message bytes, for fidelity and future signature verification. Optional `envelope: {from, to}` is independent of message headers; null `from` represents a null reverse path. Paths are structurally checked, not fully validated. Header values are byte strings, not decoded Unicode display values.

The internal `serializeMessage` reconstructs bytes from structured headers and body, ignoring stale `raw`. It is not a complete RFC message generator or SMTP wire encoder. Header folding, encoded words, address grammar, required fields, SMTPUTF8, MIME, dot stuffing and transport limits remain pending. Original bytes remain available separately. Threading headers are preserved without conversation grouping. No automatic Message-ID generation yet.

### Integration register

Reviewed CoCreate Utils dev `src/server.js` and `package.json` (3.0.0): `encodeContent`, `decodeContent`, `getContentType`, `isTextContentType` and MIME registry exports exist. Inspect implementations before MIME integration; no duplicate generic content utilities or speculative imports added. V2 base64 represents undecoded wire bytes, not MIME transfer decoding. TCP, TLS, KMS, DB, DNS, Config and Authorize interfaces remain to be verified. No production mocks.

## V3 MIME preview

`parseMime(object, { utils })` in `src/core/mime.js` projects the V2 message into an ordered MIME tree. It supports nested multipart, basic quoted parameters, transfer decoding, content IDs and text charset decoding. Supply CoCreate Utils `encodeContent` and `decodeContent`; test-only substitutes live in `test/mocks`. The original message and encoded body remain authoritative for V2 serialization. MIME tree editing/serialization, RFC 2047 encoded words, RFC 2231 extended parameters, embedded message parsing, full grammar and production integration are pending. No network listener is started. Strict malformed-input handling is provisional; inbound acceptance policy is not defined.

## V4 — inbound transport prototype

`server.smtp.createServer({ port, hostname, utils, authorizeRecipient, accept })` registers a plaintext handler using the verified TCP dev interface `server.tcp.createServer(port, false, handler, { proxy: false })`. The caller starts the returned listener. No production native TCP fallback is provided. `utils` is the actual CoCreate Utils namespace in production; tests inject a substitute. `authorizeRecipient(address, {from})` must explicitly return true for local authorized recipients. `accept(object)` must return true only after durable acceptance of all recipients; otherwise SMTP returns 451. These are provisional integration callbacks, not new CoCreate DB APIs. Do not expose this prototype publicly.

Supports basic ASCII EHLO/HELO, MAIL, RCPT, DATA, RSET, NOOP, QUIT, SIZE, dot transparency, fragmented input, MIME parsing and bounded message size. Defaults: 10 MiB, 100 recipients, 300 seconds idle. Proxy forwarding deliberately disabled pending preservation of original peer identity. Full mailbox grammar, SMTPUTF8, STARTTLS, authentication, trace headers, robust abuse/concurrency controls, operation deadlines, graceful shutdown and real DB/Utils/TCP integration remain pending. Local tests use native loopback sockets through a test TCP adapter. The acceptance callback is not itself a durability guarantee.

## V5 — DB ingestion boundary

`createServer({ hostname, utils, persistence: { storage, database, array, authorizeRecipient, confirmDurability } })` selects the DB adapter instead of custom acceptance callbacks. The adapter resolves the recipient domain using `server.db.getOrganization({host})`, requires an application recipient policy, and executes `db.object.create` with explicit organization and storage scope. A successful CRUD response alone is insufficient: the application must provide a verified durable acceptance function. No production durability mechanism has yet been established. Do not deploy with a mock confirmation. A transaction spanning organizations receives temporary 452 for the additional organization; this conservative limitation avoids partial multi-tenant commits. Unknown organization lookup failures currently receive temporary 451. Duplicate delivery after ambiguous persistence outcomes remains possible. No application mailbox schema is imposed. Actual DB runtime integration is pending.

### V6: STARTTLS checkpoint

Supply a native `SecureContext` as `secureContext` when registering the SMTP listener. The application must obtain the certificate through CoCreate TLS and manage renewal; SMTP does not issue certificates. `requireTLS: true` rejects MAIL before encryption (optional policy, not the default for public MX). STARTTLS resets greeting and transaction state. The acceptance callback receives the direct peer address and encryption state. Proxy forwarding remains disabled. Test certificates are public test fixtures only, never deploy them. SPF, DKIM, DMARC, SMTP AUTH, actual CoCreate TLS integration, certificate renewal and adversarial handshake tests remain pending.

### V6.1
- Opt-in preliminary RSA-SHA256 DKIM verification, bounded DNS lookups and structured authentication metadata. SPF and DMARC not evaluated. Native crypto and recursive DNS resolver used pending generic KMS signature API.

### V6.2 experimental authentication
Enable `authentication: { dkim: true, spf: true, dmarc: true }` on the listener. SPF supports literal IPv4/IPv6 CIDR and all only; unsupported mechanisms return not-evaluated. DMARC supports exact-domain positive alignment for simple From mailboxes and direct TXT policies only. No organizational discovery, relaxed alignment, rejection enforcement or reporting. These are incomplete protocol subsets, not production authentication. Native recursive DNS is used, not the authoritative CoCreate DNS service. Application policy must not interpret not-evaluated as pass.

### V6.3 authentication checkpoint
SPF supports literal-domain include, redirect, a, mx and exists in addition to IP mechanisms. Recursive evaluation shares a ten-term DNS mechanism/modifier budget, two-void limit, deadline and cycle detection. Macro expansion and PTR remain unsupported; unsupported syntax is not evaluated. This is not a complete RFC conformance implementation. DMARC remains exact-domain only; organizational discovery and relaxed alignment are deferred rather than approximated with unsafe suffix matching. DNS tests use injected resolvers. Independent DKIM interoperability and actual CoCreate TLS/KMS integration remain pending.

### V6.4 authentication checkpoint
SPF supports common domain macros and forward-confirmed PTR. DMARC supports strict alignment, simple display-name From syntax, and relaxed alignment and inherited subdomain policy when `authentication.organizationalDomain` is supplied as a trusted async domain resolver. No suffix guessing or automatic policy enforcement. Production organizational-domain discovery, complete RFC grammar and independent interoperability remain outstanding. DNS tests use injected resolvers. SPF explanation macros and full macro grammar are not implemented; this is not a full conformance claim.

### V6.5
Inbound STARTTLS can obtain a context from `server.tls.SNICallback(hostname, callback)` when no explicit secureContext is supplied. Lookup is bounded and failure returns 454 before TLS negotiation. The configured SMTP hostname is used, not an untrusted client greeting. TLS callback integration is tested with a substitute and a real local TLS handshake, not the live CoCreate TLS/KMS runtime. DKIM now accepts RSA PKCS#1 DNS public keys and Ed25519-SHA256 signatures (raw 32-byte DNS public key). Tests generate signatures separately from the verifier using Node crypto; external MTA interoperability remains unverified. Outbound KMS signing remains pending. An abrupt TLS test teardown triggered a native Node 22.16.0 SIGSEGV; graceful QUIT avoids it in the test, but abrupt disconnect handling needs further investigation on the target runtime.

### V7 outbound (experimental)

`await server.smtp.send({ envelope, headers, body }, { hostname: 'mail.example.org', allowPlaintext: true })` returns `{ recipients: [{recipient, host, status, code, message}] }`. Statuses are delivered (remote acceptance, not inbox delivery), failed, deferred or unknown (ambiguous DATA completion; never automatically retried). Direct MX delivery uses native recursive DNS and TCP client sockets; resolver and connect injection support tests. Null MX is rejected; no MX falls back to the domain. Only ASCII dot-atom mailboxes and pre-encoded 7-bit messages with CRLF are supported. Plaintext requires explicit opt-in; do not use for sensitive or production mail. Restrict send to trusted callers; destination network policy, TLS, signing, submission, full MIME serialization, SIZE negotiation, equal-priority MX randomization, total transaction deadlines and independent interoperability remain pending. No persistent queue. DNS deadlines do not cancel underlying resolver calls. Existing inbound TLS teardown and durability limitations remain.

### V7.1 outbound security

Outbound delivery requires authenticated STARTTLS by default. `allowPlaintext: true` permits delivery when STARTTLS is not advertised, but never retries plaintext after a failed TLS negotiation. TLS verifies the MX hostname and certificate chain; `ca` optionally supplies a trust store. This strict policy may defer delivery to legacy MTAs. It does not implement DANE or MTA-STS.

Optional `dkim: { domain, selector, algorithm, sign }` signs the serialized message using relaxed/relaxed canonicalization. The async signing provider receives `{ algorithm, data }` and returns a Buffer signature. RSA providers sign data using RSA-SHA256; Ed25519 providers sign the supplied SHA-256 digest directly. Private keys stay with the provider. The caller must authorize the signing domain and publish its DNS key. Actual CoCreate KMS integration is pending; tests use native crypto providers. Signing and verification round trips are not independent interoperability tests.

Local TLS tests cover trusted delivery and rejection of an untrusted certificate without plaintext downgrade. External delivery, overall transaction deadlines, destination network restrictions and prior inbound abrupt TLS teardown remain outstanding.

### V8 hardening checkpoint
Outbound `transactionTimeout` (default 300000 ms) bounds each MX connection attempt, independently of the per-reply timeout. It does not bound the entire multi-domain send. Inbound authentication, recipient authorization and acceptance callbacks are bounded by the session timeout. A timed-out callback is not cancelled; durable acceptance may still complete, so applications must account for ambiguous acceptance and deduplication. These tests use local TCP peers and substitutes, not independent production MTAs. Actual runtime integration and abrupt TLS teardown validation remain outstanding.

### V8.1 message identity
Parsed messages expose `messageId` (string or null), `inReplyTo` (array) and `references` (array), derived from the original ordered headers. The projection supports modern dot-atom message IDs only; comments, domain literals and obsolete syntax are not projected. Duplicate fields or malformed values are preserved in headers/raw but not projected. Multiple reply parents are supported. No internal ID is assigned by SMTP, no message is rejected based on these fields, and no deduplication or threading policy is imposed. The projection is untrusted metadata, not an authorization or uniqueness guarantee. Serialization continues to use headers, not derived fields. Live runtime integration remains pending.

### V8.2 integration boundary

Reviewed CoCreateJS/db dev `src/server/index.js`: CRUD success does not wait for the persistence queue. Keep explicit `confirmDurability` mandatory; do not substitute a successful CRUD response or global queue polling for a per-message durability guarantee. Recipient host mappings are rechecked before creation; this is not atomic with the write. Live DB integration and a request-scoped durable acknowledgment remain required. The existing DKIM signing provider remains injectable; no managed RSA/Ed25519 KMS API has been validated. No production KMS adapter is claimed.

### V8.3 integration boundary hardening

Recipient policy is rechecked at DATA acceptance for every distinct recipient, with the resolved organization and envelope sender. Policy and write are not atomic. The durability callback receives the exact create response and request; it must establish request-specific durability, not merely observe CRUD success or an empty global queue. No production durability adapter is supplied.

The DKIM signing callback now receives domain and selector alongside algorithm and data. RSA signatures shorter than 1024 bits are rejected. A production provider must independently authorize the organization, domain and key selection; this callback is not a KMS implementation. RSA data is canonicalized header bytes; Ed25519 data is the SHA-256 digest. Live KMS, DB durability, DMARC discovery and abrupt TLS teardown validation remain outstanding.

### V8.4 protocol hardening
Inbound supports 7-bit DATA only (no 8BITMIME advertisement); invalid octets cause 554 at end of DATA. Outbound accepts textless reply codes and terminates the attempt on RCPT 421. Platform contracts are assumed for isolated tests, not live integration certification.

### Independent client regression
The test suite includes a loopback delivery using Python 3 standard-library `smtplib` (test-only prerequisite). This verifies inbound interoperability with an independent SMTP client, not production MTA interoperability. Live CoCreate providers and abrupt TLS teardown remain integration validation items.
