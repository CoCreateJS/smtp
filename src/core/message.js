// RFC 5322 framing only. Header values are unfolded byte strings (Latin-1),
// not decoded display text. MIME and SMTPUTF8 semantics are separate work.
const fieldName = /^[\x21-\x39\x3b-\x7e]+$/;
const invalidValue = /[\x00-\x08\x0a-\x1f\x7f]/;

export function parseMessage(raw, { envelope } = {}) {
    if (!Buffer.isBuffer(raw)) throw new TypeError('Message must be a Buffer.');
    const empty = raw.subarray(0, 2).equals(Buffer.from('\r\n'));
    const boundary = empty ? 0 : raw.indexOf('\r\n\r\n');
    if (boundary < 0) throw new Error('Missing header/body separator.');
    const headers = [];
    if (boundary) for (const line of raw.subarray(0, boundary).toString('latin1').split('\r\n')) {
        if (invalidValue.test(line)) throw new Error('Invalid header bytes.');
        if (/^[ \t]/.test(line)) {
            if (!headers.length) throw new Error('Unexpected header continuation.');
            headers[headers.length - 1].value += line;
            continue;
        }
        const colon = line.indexOf(':');
        const name = line.slice(0, colon);
        if (colon < 1 || !fieldName.test(name)) throw new Error('Invalid header field.');
        headers.push({ name: name.toLowerCase(), value: line.slice(colon + 1).replace(/^[ \t]+/, '') });
    }
    const object = { headers, body: { encoding: 'base64', data: raw.subarray(boundary + (empty ? 2 : 4)).toString('base64') }, raw: { encoding: 'base64', data: raw.toString('base64') } };
    Object.assign(object, messageIdentity(object));
    if (envelope !== undefined) object.envelope = normalizeEnvelope(envelope);
    return object;
}

// Envelope paths are supplied separately by the SMTP session. No mailbox
// grammar or recipient authorization is implied by this structural check.
export function normalizeEnvelope(envelope) {
    if (!envelope || typeof envelope !== 'object') throw new TypeError('Invalid envelope.');
    const { from, to } = envelope;
    const valid = value => typeof value === 'string' && !/[\x00-\x20\x7f]/.test(value);
    if (!(from === null || valid(from) && from.length) || !Array.isArray(to) || !to.length || to.some(value => !valid(value) || !value.length)) throw new TypeError('Invalid envelope paths.');
    return { from, to: [...to] };
}

export function getHeaderValues(object, name) {
    const values = [];
    for (const header of object.headers) if (header.name.toLowerCase() === name.toLowerCase()) values.push(header.value);
    return values;
}

// Conservative modern msg-id subset. Preserve original headers even when
// identity is absent, ambiguous or uses unsupported obsolete syntax.
const idAtom = "[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+";
const idDotAtom = `${idAtom}(?:\\.${idAtom})*`;
const idPattern = `<${idDotAtom}@${idDotAtom}>`;
const idList = new RegExp(`^[ \t]*${idPattern}(?:[ \t]+${idPattern})*[ \t]*$`);
function identityValues(object, name) {
    const values = getHeaderValues(object, name);
    if (values.length !== 1 || !idList.test(values[0])) return [];
    return values[0].match(new RegExp(idPattern, 'g')) ?? [];
}
export function messageIdentity(object) {
    const ids = identityValues(object, 'message-id');
    return { messageId: ids.length === 1 ? ids[0] : null,
        inReplyTo: identityValues(object, 'in-reply-to'),
        references: identityValues(object, 'references') };
}

// Serialize the structured representation, never silently prefer stale raw bytes.
// Folding, encoded words and MIME construction are not implemented yet.
export function serializeMessage({ headers, body }) {
    if (!Array.isArray(headers)) throw new TypeError('Headers must be an array.');
    const lines = [];
    for (const { name, value } of headers) {
        if (typeof name !== 'string' || !fieldName.test(name) || typeof value !== 'string' || invalidValue.test(value) || /[^\x00-\xff]/.test(value)) throw new Error('Invalid header field.');
        let line = `${name}: ${value}`;
        if (line.length > 998) throw new Error('Header line exceeds 998 bytes.');
        while (line.length > 78) {
            let split = line.lastIndexOf(' ', 78);
            if (split <= line.indexOf(':') + 1) split = line.indexOf(' ', 78);
            if (split < 0 || split > 998) break;
            lines.push(line.slice(0, split));
            line = ` ${line.slice(split + 1)}`;
        }
        lines.push(line);
    }
    if (body?.encoding !== 'base64' || typeof body.data !== 'string') throw new TypeError('Body must be base64.');
    const bytes = Buffer.from(body.data, 'base64');
    if (bytes.toString('base64') !== body.data) throw new Error('Invalid canonical base64 body.');
    return Buffer.concat([Buffer.from(lines.length ? lines.join('\r\n') + '\r\n\r\n' : '\r\n', 'latin1'), bytes]);
}
