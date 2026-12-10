## [1.0.3](https://github.com/CoCreateJS/smtp/compare/v1.0.2...v1.0.3) (2026-12-10)


### Bug Fixes

* update CoCreate dependency ranges ([686c689](https://github.com/CoCreateJS/smtp/commit/686c68958d9fa84350398986c041d77ed5a5a151))

## [1.0.2](https://github.com/CoCreateJS/smtp/compare/v1.0.1...v1.0.2) (2026-12-10)


### Bug Fixes

* **release:** verify ESM release flow ([4c2df6b](https://github.com/CoCreateJS/smtp/commit/4c2df6b21fb284067ae4c4cb24c442b5bdd7651d))

## [1.0.1](https://github.com/CoCreateJS/smtp/compare/v1.0.0...v1.0.1) (2026-12-10)


### Bug Fixes

* **workflow:** ensure proper output formatting in automated workflow ([bc7645d](https://github.com/CoCreateJS/smtp/commit/bc7645dc27eee103f41de9637efc8a1ca8309aee))

# 1.0.0 (2026-12-10)


### Bug Fixes

* **smtp:** consume injected TCP capability ([9e4f930](https://github.com/CoCreateJS/smtp/commit/9e4f9305838c1032ecc052ef770b94cbc4941d15))
* **workflow:** improve automated workflow for syncing package metadata ([0fa8ae2](https://github.com/CoCreateJS/smtp/commit/0fa8ae2a42e5a818d66448adbc28cf321d8af17c))


### Features

* add src/inbound/index.js ([43d7d4c](https://github.com/CoCreateJS/smtp/commit/43d7d4cfb47d46b50585a98da055377b7073c214))
* add src/inbound/storage.js ([d17ef2b](https://github.com/CoCreateJS/smtp/commit/d17ef2b6d9e983ccf257dba041756ac9a93aec3b))
* **smtp:** expose unified email message contract ([3244224](https://github.com/CoCreateJS/smtp/commit/324422493c764cc568c132789fe8f889b2e63677))
* **smtp:** harden authorization and outbound delivery ([96bbc4b](https://github.com/CoCreateJS/smtp/commit/96bbc4b88c7d996ff46ec814fec88c10ee8f4efe))
* **smtp:** integrate managed DKIM signing and runtime authorization ([9412df0](https://github.com/CoCreateJS/smtp/commit/9412df0f637bc3218ed52314e68d07a6be6e170c))
* **smtp:** integrate native SMTP transport ([4a48ed3](https://github.com/CoCreateJS/smtp/commit/4a48ed330face93e4833303bdd4a19fda6031962))
* **smtp:** support quoted-printable attachments ([bbe5a4b](https://github.com/CoCreateJS/smtp/commit/bbe5a4bb98d353244fa444ca0a9f2ae8515e534a))

# V9 development checkpoint

- Consolidate current API documentation and runtime integration checklist.
- Restrict npm package contents to source and documentation.
- Require tests, build and complete license before automated release.
- No SMTP source changes.

# Changelog

All notable changes to this project will be documented in this file.

## Unreleased

- Integrate managed RSA-SHA256 and Ed25519-SHA256 DKIM signing through injected `server.kms`, binding key, domain, selector, and algorithm into SMTP authorization.
- Add a shared unified email object for inbound parsing, durable acceptance, editing, and outbound composition.
- Generate missing outbound Message-ID and Date; return finalized identity and wire metadata to callers.
- Build text, HTML alternative, related inline-resource, and mixed attachment MIME structures; omit BCC from serialized headers.
- Preserve protocol headers, raw bytes, envelope, MIME and authentication as metadata while making edited standard fields authoritative.
- Add regression coverage for unified projection, precedence, BCC privacy, and MIME composition.

## Unreleased — development checkpoint V1

- Establish ESM package, CoCreate-style metadata, build configuration and release workflow.
- Register SMTP on the supplied server object.
- Add preliminary message framing with repeated headers and original byte preservation.
- Reserve separate inbound and outbound entry points; outbound explicitly rejects until implemented.
- Add native Node regression tests.

## Development checkpoint V2 (unreleased)

- Preserve ordered repeated headers, original bytes and independent envelope paths.
- Add shared structured message serialization and header lookup.
- Reject header injection and noncanonical base64; support empty header sections.
- Document Utils integration and outstanding protocol limitations.

## V3 development checkpoint (unreleased)

- Add preliminary MIME tree parsing, nested multipart, transfer decoding and content metadata.
- Use explicit CoCreate Utils codec interface with test-only substitutes.
- Preserve V2 message representation and serialization; MIME construction remains pending.

## Development checkpoint V4

- Register inbound SMTP sessions through the existing CoCreate TCP handler interface.
- Implement initial command sequencing, recipient checks, DATA framing, dot transparency and message limits.
- Connect message and MIME parsing to explicit acceptance callbacks; acknowledge only on successful acceptance.
- Add five regression tests, including four real loopback TCP scenarios.

## V5 checkpoint (unreleased)

- Add organization-scoped DB ingestion adapter with explicit recipient policy and durability confirmation.
- Temporarily restrict accepted recipients to a single organization per transaction.
- Add adapter and TCP regression tests; actual DB durability remains unverified.

- V6: initial STARTTLS upgrade, optional encryption policy, fresh greeting after upgrade, direct peer metadata and local trusted TLS handshake regression.

- V6.1: preliminary inbound DKIM verification and regression tests.

- V6.2: conservative SPF and DMARC subsets, HELO capture and structured authentication metadata.

### V6.3 checkpoint
- Extended SPF literal-domain recursive mechanisms and bounded DNS evaluation.
- Added six regression cases; organizational DMARC discovery remains pending.

- V6.4: extend SPF domain macros and PTR; add strict DMARC failure and injectable organizational-domain alignment and policy discovery. Six additional regression tests.

### V6.5 checkpoint
- Consume CoCreate TLS SNICallback for STARTTLS context acquisition.
- Support RSA PKCS#1 DNS keys and Ed25519-SHA256 DKIM verification.
- Add three regression tests; 57 passing on Node 22.16.0 with graceful TLS teardown. Live CoCreate integration and independent MTA verification pending.

### V7
- Initial native direct-MX outbound client with per-recipient outcomes, dot transparency, bounded replies and explicit plaintext opt-in.
- Five local regression cases; no external delivery or live runtime validation.

## V7.1 checkpoint
- Authenticated outbound STARTTLS, fresh EHLO, no plaintext fallback after TLS failure.
- Optional RSA-SHA256 and Ed25519-SHA256 DKIM signing through a provider callback.
- Four additional local tests; actual KMS integration and independent interoperability pending.

- V8: bound outbound MX connection attempts and inbound asynchronous callbacks; add two local TCP regression tests. Independent interoperability and production integration remain pending.

### V8.1
- Project external message identity and reply references without changing raw headers or DB identity.

## V8.2 (unreleased)

- Revalidate recipient organization mappings before DB creation and reject missing or cross-organization envelopes.
- Document actual DB asynchronous persistence boundary and outstanding KMS integration.
- Add three storage regression cases; no live runtime integration claimed.

### V8.3
- Recheck recipient authorization before database creation.
- Include domain and selector in DKIM signing provider input; reject undersized RSA signatures.
- Add three regression tests for revoked authorization, durability callback identity and signing provider validation.

### V8.4
- Accept textless SMTP replies; stop recipient negotiation on 421.
- Reject NUL and unadvertised 8-bit DATA while preserving transaction framing.
- Two new local TCP regression tests; independent interoperability and abrupt TLS teardown remain pending.

### V8.5 development checkpoint
- Reject unexpected arguments on parameterless SMTP commands; bound incomplete command lines separately from DATA.
- Validate inbound delivery and dot transparency with independent Python smtplib client over loopback.
- 81 tests passed on Node 22.16.0. Live CoCreate integration, independent receiving MTA and abrupt STARTTLS teardown remain unverified.
