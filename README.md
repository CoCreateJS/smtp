# CoCreate SMTP

Native, headless SMTP transport and structured email messages for CoCreate servers. Zero third-party production JavaScript dependencies.

## API

```js
import smtp from '@cocreate/smtp';
await smtp.init(server);
const message = server.smtp.parse(Buffer.from('Subject: Example\r\n\r\nHello'));
```

`init` registers `server.smtp` with `parse`, `createServer` and `send`. It does not start a listener automatically.

CoCreate Server initializes SMTP after TCP and TLS on worker processes. Configure `smtp.enabled: true` to register the inbound port before `server.init()` starts edge listeners. SMTP registers listeners exclusively through the injected `server.tcp` interface; Cluster starts, drains, restores and closes the listener through the shared TCP registry. SMTP does not create, initialize, or close a TCP implementation itself. The module depends on `@cocreate/utils`; TCP, TLS, DB, KMS, DNS and Authorize are consumed through the server object where their interfaces apply. It has no third-party production JavaScript dependencies.

### Inbound

```js
const listener = server.smtp.createServer({
    hostname: 'mail.example.org',
    port: 25,
    utils,
    authorizeRecipient,
    accept
});
```

CoCreate Utils codecs are bound internally. CoCreate TCP owns listener lifecycle. When explicit `authorizeRecipient` is omitted, SMTP resolves the address domain through `server.db.getOrganizationId()` and calls `server.authorize.request()` with `api: "smtp"`, `execute: "smtp.recipient"`, the recipient and organization scope. An explicit recipient policy can replace that behavior. Acceptance must return true only after durable storage of the entire transaction. Alternatively supply `persistence: { storage, database, array, confirmDurability }`; DB resolves organization scope and rechecks recipient authorization before create. `confirmDurability(response, request)` must confirm the specific write; CRUD success alone is insufficient. Cross-organization transactions are temporarily rejected. Authorization and creation are not atomic.

Defaults: 10 MiB message limit, 100 recipients, 300000 ms timeout. STARTTLS uses the supplied `secureContext` or CoCreate TLS `SNICallback`; `requireTLS` is optional. Proxy forwarding is disabled to preserve direct peer identity. Optional `authentication: { dkim: true, spf: true, dmarc: true, organizationalDomain }` enables authentication projections. Organizational domain discovery is supplied by a trusted provider. Authentication is not automatic policy enforcement.

### Unified email object

`server.smtp.parse(raw)` and the inbound acceptance callback expose the same editable email fields used by `server.smtp.send(email)`: `messageId`, `inReplyTo`, `references`, `from`, `sender`, `to`, `cc`, `bcc`, `replyTo`, `subject`, `date`, `text`, `html`, and `attachments`. Address fields are ordered arrays of `{name?, address}` objects; `from` is an array because RFC 5322 permits multiple author mailboxes. Groups use `{name, addresses:[{name?,address}]}`. Text/date/subject fields are strings or `null`; absent inbound fields are not invented.

Incoming objects also retain `envelope`, ordered `headers`, `raw`, base64 `body`, parsed nested `mime`, and optional `authentication`. Those are protocol metadata. The simplified fields are authoritative when composing: singleton and MIME headers are rebuilt from editable fields, extension headers remain in their original order, obsolete raw bytes and MIME projections are never retransmitted, and BCC is used only to derive the delivery envelope. Editing content regenerates MIME boundaries and transfer encodings. New messages get a Message-ID and Date; the returned `response.message` contains the actual values and serialized wire metadata, ready for storage.

### Outbound

```js
const result = await server.smtp.send({
    from: [{ name: 'Sender', address: 'sender@example.org' }],
    to: [{ name: 'Recipient', address: 'recipient@example.net' }],
    subject: 'Example', text: 'Hello'
}, {
    hostname: 'mail.example.org',
    authorization: { organizationId, host, userId }
});
```

CC and BCC use the same address format. BCC recipients are envelope-only and are never emitted in the message headers. Set `envelope: {from, to}` only for an authorized explicit SMTP override; `from: null` represents a null reverse path. HTML plus text produces `multipart/alternative`; inline attachments produce `multipart/related`; other attachments wrap the body using `multipart/mixed`. Attachment data is canonical base64 and may include `filename`, `contentType`, `contentDisposition`, and `contentId`.

To receive and store, configure inbound `persistence` as described above. Store the callback object directly. After retrieval, edit any simplified fields and pass that same object to `server.smtp.send()`; `response.message` contains the generated identity/date and wire representation. Replies set `inReplyTo` and the ordered `references` list explicitly. SMTP does not infer a thread. Original headers/raw/MIME/authentication remain inspectable, but raw retransmission is not an implicit send mode.

`server.smtp.send()` requires a trusted authorization scope and `server.authorize.request()` approval for `api: "smtp"`, `execute: "smtp.send"`, envelope identities, recipient addresses and DKIM domain, selector, key ID and algorithm. For managed signing, provision an organization-scoped key through `server.kms.create({organizationId, host, userId, identifier, algorithm: 'rsa-sha256'|'ed25519-sha256', purpose:'dkim', dkim:{domain,selector}})`, then send with `dkim: {keyId, domain, selector, algorithm}`. SMTP calls the injected `server.kms.signDkim()` after serialization; the KMS enforces key scope and its own authorization rules. Fetch the DNS TXT value with `server.kms.readDkimPublicKey({organizationId, host, userId, uuid:keyId, domain, selector})`; publish the returned `record` at `<selector>._domainkey.<domain>`. A trusted custom `dkim.sign` callback remains supported. Direct MX delivery returns `{recipients: [...]}` with per-recipient status `delivered`, `failed`, `deferred` or `unknown`. SMTP resolves MX hosts, rejects private and special-use destination addresses, and pins each connection to a checked public address. An injected connector is a trusted host/test boundary and owns its destination policy. Delivered means remote SMTP acceptance, not inbox delivery. Unknown means ambiguous completion and must not be blindly retried. Authenticated STARTTLS is required by default; explicit `allowPlaintext` permits delivery only when STARTTLS is not advertised. No downgrade after TLS failure.

## Scope and limitations

Managed RSA-SHA256 and Ed25519-SHA256 DKIM signing has been validated locally through the injected KMS API, and signatures have been verified independently against the KMS public DNS representation. SMTP receives only the signature result; it does not receive managed private key material. This does not validate protection of KMS key material at rest, which belongs to KMS and its storage boundary.

Inbound persistence requires the application-provided `confirmDurability(response, request)` callback to confirm the specific DB write before SMTP returns success. DB logical CRUD success by itself is not durability confirmation. Local integration validated DB CRUD and recovery after close/reopen, but did not establish request-scoped durable acknowledgment or recovery after an abrupt process termination.

Loopback protocol tests and an independent Python SMTP client validate selected SMTP behavior. Independent MTA-to-MTA interoperability, public email delivery, public TLS trust, reverse DNS, and port 25 reachability have not been validated. A delivered status means remote SMTP acceptance, not mailbox delivery or inbox placement.

Supports ASCII dot-atom mailbox transport, RFC 2047 encoded display names/subjects, UTF-8 text bodies, base64 MIME construction and decoding, nested inbound MIME parsing, STARTTLS and bounded transactions. SMTPUTF8 mailbox transport, outbound quoted-printable selection, arbitrary caller-specified nested MIME trees, full RFC 5322 obsolete syntax, SMTP submission/AUTH, DANE and MTA-STS remain unsupported. Incoming parsing preserves the ordered raw headers and bytes so unsupported syntax is not silently erased. Authentication grammar is a bounded implementation, not full SPF/DKIM/DMARC conformance. Timeouts do not cancel underlying callbacks; ambiguous acceptance can cause duplicate delivery. Application logic, threading, scheduling and storage policy remain outside SMTP.

## Development

- `npm test`: native Node tests; Python 3 is required for the independent client regression.
- `npm install` then `npm run build`: webpack Node ESM bundle.
- Target runtime: CoCreate Server. Local tests use substitute platform providers and real loopback TCP/TLS.

See [integration checklist](docs/integration.md) and [development history](docs/development-history.md). The latter is historical, not current API documentation.

## License

Publication is blocked until the exact CoCreate license is installed and reviewed. See LICENSE.
