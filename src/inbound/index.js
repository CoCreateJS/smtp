import { createStorage } from './storage.js';
import { parseMessage } from '../core/message.js';

// Internal parsing entry point; not an SMTP listener or durable acceptance API.
export function parse(raw, options) {
    return parseMessage(raw, options);
}

import { session } from './session.js';

// Register with CoCreate TCP; the caller owns listener startup and shutdown.
export function createServer(server, { port = 25, hostname, authorizeRecipient, accept, persistence, utils, maxBytes = 10 * 1024 * 1024, timeout = 300000, maxRecipients = 100, secureContext, requireTLS = false, authentication } = {}) {
    if (typeof server.tcp?.createServer !== 'function') throw new TypeError('CoCreate TCP required');
    if (typeof hostname !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(hostname)) throw new TypeError('Valid SMTP hostname required');
    if (persistence !== undefined) {
        if (authorizeRecipient || accept) throw new TypeError('Choose one acceptance interface');
        ({ authorizeRecipient, accept } = createStorage(server, persistence));
    }
    if (typeof authorizeRecipient !== 'function' || typeof accept !== 'function') throw new TypeError('Recipient authorization and durable acceptance required');
    if (typeof utils?.encodeContent !== 'function' || typeof utils?.decodeContent !== 'function') throw new TypeError('CoCreate Utils required');
    for (const value of [maxBytes, timeout, maxRecipients]) if (!Number.isSafeInteger(value) || value <= 0) throw new RangeError('Invalid SMTP limit');
    const getSecureContext = !secureContext && typeof server.tls?.SNICallback === 'function'
        ? () => new Promise((resolve, reject) => server.tls.SNICallback(hostname, (error, context) => error ? reject(error) : resolve(context)))
        : undefined;
    if (requireTLS && !secureContext && !getSecureContext) throw new TypeError('TLS context required');
    return server.tcp.createServer(port, false, socket => session(socket, { hostname, authorizeRecipient, accept, utils, maxBytes, timeout, maxRecipients, secureContext, getSecureContext, requireTLS, authentication }), { proxy: false });
}
