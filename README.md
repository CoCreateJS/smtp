# CoCreate SMTP

Native, headless SMTP transport and structured email messages for CoCreate servers. Zero third-party production JavaScript dependencies.

## API

```js
import smtp from '@cocreate/smtp';
await smtp.init(server);
const message = server.smtp.parse(Buffer.from('Subject: Example\r\n\r\nHello'));
```

`init` registers `server.smtp` with `parse`, `createServer` and `send`. It does not start a listener automatically.

CoCreate Server initializes SMTP after TCP and TLS on worker processes. Configure `smtp.enabled: true` to register the inbound port before `server.init()` starts edge listeners. Cluster then starts, drains, restores and closes the listener through the shared TCP registry. SMTP does not close that shared listener itself. The module requires `@cocreate/tcp` and `@cocreate/utils`; it has no third-party production JavaScript dependencies.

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

CoCreate Utils codecs are bound internally. CoCreate TCP owns listener lifecycle. When explicit `authorizeRecipient` is omitted, SMTP resolves the address domain through `server.db.getOrganization()` and calls `server.authorize.request()` with `api: "smtp"`, `execute: "smtp.recipient"`, the recipient and organization scope. An explicit recipient policy can replace that behavior. Acceptance must return true only after durable storage of the entire transaction. Alternatively supply `persistence: { storage, database, array, confirmDurability }`; DB resolves organization scope and rechecks recipient authorization before create. `confirmDurability(response, request)` must confirm the specific write; CRUD success alone is insufficient. Cross-organization transactions are temporarily rejected. Authorization and creation are not atomic.

Defaults: 10 MiB message limit, 100 recipients, 300000 ms timeout. STARTTLS uses the supplied `secureContext` or CoCreate TLS `SNICallback`; `requireTLS` is optional. Proxy forwarding is disabled to preserve direct peer identity. Optional `authentication: { dkim: true, spf: true, dmarc: true, organizationalDomain }` enables authentication projections. Organizational domain discovery is supplied by a trusted provider. Authentication is not automatic policy enforcement.

### Message representation

Ordered `headers` entries contain `name` and `value`; `body` and `raw` contain base64 bytes. `envelope: {from, to}` is independent of headers; null sender is supported. Inbound acceptance includes a MIME projection. `messageId`, `inReplyTo` and `references` are conservative projections of modern message identifiers, not uniqueness or authorization guarantees. Original headers and raw bytes are preserved. Outbound serialization uses headers and body, not stale raw bytes or derived fields.

### Outbound

```js
const result = await server.smtp.send({
    envelope: { from: 'sender@example.org', to: ['recipient@example.net'] },
    headers: [{ name: 'from', value: 'sender@example.org' },
              { name: 'to', value: 'recipient@example.net' },
              { name: 'subject', value: 'Example' }],
    body: Buffer.from('Hello\r\n').toString('base64')
}, {
    hostname: 'mail.example.org',
    authorization: { organizationId, host, userId }
});
```

`server.smtp.send()` requires a trusted authorization scope and `server.authorize.request()` approval for `api: "smtp"`, `execute: "smtp.send"`, envelope identities, recipient addresses and signing domain. Direct MX delivery returns `{recipients: [...]}` with per-recipient status `delivered`, `failed`, `deferred` or `unknown`. SMTP resolves MX hosts, rejects private and special-use destination addresses, and pins each connection to a checked public address. An injected connector is a trusted host/test boundary and owns its destination policy. Delivered means remote SMTP acceptance, not inbox delivery. Unknown means ambiguous completion and must not be blindly retried. Authenticated STARTTLS is required by default; explicit `allowPlaintext` permits delivery only when STARTTLS is not advertised. No downgrade after TLS failure. Optional `dkim: {domain, selector, algorithm, sign}` delegates signing to a trusted provider. `sign({algorithm, domain, selector, data})` returns a Buffer; RSA signs canonicalized bytes with SHA-256, Ed25519 signs the supplied SHA-256 digest. CoCreate KMS does not yet expose managed RSA/Ed25519 DKIM signing; key authorization and DNS publication remain provider responsibilities.

## Scope and limitations

Supports ASCII dot-atom mailboxes, 7-bit CRLF message transport, MIME decoding, STARTTLS, bounded transactions and partial SPF/DKIM/DMARC evaluation. Encode Unicode and binary content with MIME before sending. No full MIME generator, SMTPUTF8, submission/AUTH, mailbox UI, persistent outbound queue, automatic application retries, DANE or MTA-STS. Authentication grammar is not fully conformant. Timeouts do not cancel underlying callbacks; ambiguous acceptance can cause duplicate delivery. Application logic, threading, scheduling and storage policy remain outside SMTP.

## Development

- `npm test`: native Node tests; Python 3 is required for the independent client regression.
- `npm install` then `npm run build`: webpack Node ESM bundle.
- Target runtime: CoCreate Server. Local tests use substitute platform providers and real loopback TCP/TLS.

See [integration checklist](docs/integration.md) and [development history](docs/development-history.md). The latter is historical, not current API documentation.

## License

Publication is blocked until the exact CoCreate license is installed and reviewed. See LICENSE.
