import { parseMessage, getHeaderValues } from './message.js';

// MIME-specific grammar; generic byte/text conversion is supplied by Utils.
function parameterized(value) {
    const match = /^\s*([^;]+)([\s\S]*)$/.exec(value);
    if (!match) throw new Error('Empty MIME field');
    const parameters = [];
    let rest = match[2];
    while (rest.trim()) {
        const p = /^\s*;\s*([\w!#$%&'*+.^`|~-]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s;]+))/.exec(rest);
        if (!p) throw new Error('Invalid MIME parameter');
        parameters.push({ name: p[1].toLowerCase(), value: p[2] === undefined ? p[3] : p[2].replace(/\\(.)/g, '$1') });
        rest = rest.slice(p[0].length);
    }
    return { value: match[1].trim().toLowerCase(), parameters };
}
function single(object, name, fallback) {
    const values = getHeaderValues(object, name);
    if (values.length > 1) throw new Error(`Duplicate ${name}`);
    return values[0] ?? fallback;
}
function quotedPrintable(bytes) {
    const input = bytes.toString('latin1').replace(/[ \t]+(?=\r\n|$)/g, '').replace(/=\r\n/g, '');
    if (/=(?![\da-f]{2})/i.test(input)) throw new Error('Invalid quoted-printable escape');
    return Buffer.from(input.replace(/=([\da-f]{2})/gi, (_, hex) => String.fromCharCode(parseInt(hex, 16))), 'latin1');
}
function splitMultipart(bytes, boundary) {
    if (!/^[0-9A-Za-z'()+_,.\/:=? -]{1,70}$/.test(boundary) || boundary.endsWith(' ')) throw new Error('Invalid MIME boundary');
    const source = bytes.toString('latin1');
    const escaped = boundary.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const pattern = new RegExp(`(?:^|\\r\\n)--${escaped}(--)?[ \\t]*(?:\\r\\n|$)`, 'g');
    const parts = []; let start; let closed = false;
    for (const match of source.matchAll(pattern)) {
        if (start !== undefined) parts.push(Buffer.from(source.slice(start, match.index), 'latin1'));
        if (match[1]) { closed = true; break; }
        start = match.index + match[0].length;
    }
    if (!closed || !parts.length) throw new Error('Incomplete multipart body');
    return parts;
}

// Explicit dependency injection for isolated tests. No production codec fallback.
export function parseMime(object, { utils, maxDepth = 20, maxParts = 1000 } = {}) {
    if (typeof utils?.encodeContent !== 'function' || typeof utils?.decodeContent !== 'function') throw new TypeError('CoCreate Utils content codecs required');
    let count = 0;
    function visit(message, depth, defaultType = 'text/plain') {
        if (depth > maxDepth || ++count > maxParts) throw new Error('MIME complexity limit exceeded');
        const contentType = parameterized(single(message, 'content-type', defaultType));
        const disposition = single(message, 'content-disposition');
        const transferEncoding = single(message, 'content-transfer-encoding', '7bit').trim().toLowerCase();
        const part = { headers: message.headers, contentType, transferEncoding };
        if (disposition !== undefined) part.disposition = parameterized(disposition);
        const id = single(message, 'content-id'); if (id !== undefined) part.contentId = id;
        const bytes = Buffer.from(message.body.data, 'base64');
        const parameter = name => contentType.parameters.find(p => p.name === name)?.value;
        if (contentType.value.startsWith('multipart/')) {
            if (!['7bit','8bit','binary'].includes(transferEncoding)) throw new Error('Invalid multipart transfer encoding');
            part.parts = splitMultipart(bytes, parameter('boundary') ?? '').map(raw => visit(parseMessage(raw), depth + 1, contentType.value === 'multipart/digest' ? 'message/rfc822' : 'text/plain'));
            return part;
        }
        let decoded = bytes;
        if (transferEncoding === 'base64') {
            const value = bytes.toString('latin1').replace(/[ \t\r\n]/g, '');
            if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) throw new Error('Invalid MIME base64');
            decoded = utils.decodeContent({ value, encoding:'base64', format:'bytes', contentType:'application/octet-stream' });
        } else if (transferEncoding === 'quoted-printable') decoded = quotedPrintable(bytes);
        else if (!['7bit','8bit','binary'].includes(transferEncoding)) throw new Error('Unsupported MIME transfer encoding');
        part.content = { encoding:'base64', data:utils.encodeContent({value:decoded, format:'base64', contentType:'application/octet-stream'}) };
        if (contentType.value.startsWith('text/')) {
            try { part.text = utils.decodeContent({value:decoded, format:'text', contentType:contentType.value, charset:parameter('charset') ?? 'us-ascii', fatal:true}); }
            catch { part.textError = 'Unsupported or invalid charset'; }
        }
        return part;
    }
    return visit(object, 0);
}
