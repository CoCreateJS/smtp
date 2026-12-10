import { createStorage } from './storage.js';
import { parseMessage } from '../core/message.js';
import { normalizeEmail } from '../core/email.js';
import { parseMime } from '../core/mime.js';

// Internal parsing entry point; not an SMTP listener or durable acceptance API.
export function parse(raw, options) {
    const parsed = parseMessage(raw, options);
    if (options?.utils) parsed.mime = parseMime(parsed, {utils: options.utils});
    return normalizeEmail(parsed, {utils: options?.utils});
}

import { session } from './session.js';

// Register with CoCreate TCP; the caller owns listener startup and shutdown.
export function createServer(server, { port = 25, hostname, authorizeRecipient, accept, persistence, utils, maxBytes = 10 * 1024 * 1024, timeout = 300000, maxRecipients = 100, secureContext, requireTLS = false, authentication } = {}) {
    if (typeof server.tcp?.createServer !== 'function') throw new TypeError('CoCreate TCP required');
    if (typeof hostname !== 'string' || !/^[A-Za-z0-9][A-Za-z0-9.-]*$/.test(hostname)) throw new TypeError('Valid SMTP hostname required');
    let serverAuthorization = false;
    const authorizeWithServer = async (address, context = {}) => {
        if (typeof server.authorize?.request !== 'function' || typeof server.db?.getOrganization !== 'function') return false;
        const host = address.slice(address.lastIndexOf('@') + 1).toLowerCase();
        const organization = await server.db.getOrganization({ host });
        if (!organization || organization.error || typeof organization.uuid !== 'string' || !organization.uuid ||
            context.organizationId && context.organizationId !== organization.uuid) return false;
        const request = { organizationId: organization.uuid, host, api: 'smtp', execute: 'smtp.recipient', recipient: address, from: context.from ?? null };
        const result = await server.authorize.request(request);
        if (result?.authorize !== true || result.organizationId !== request.organizationId || result.host !== request.host || result.recipient !== address)
            return false;
        return context.organizationId ? true : { organizationId: organization.uuid };
    };
    if (!authorizeRecipient && server.authorize?.request) {
        authorizeRecipient = authorizeWithServer;
        serverAuthorization = true;
    }
    if (persistence !== undefined) {
        if (accept) throw new TypeError('Choose one acceptance interface');
        ({ authorizeRecipient, accept } = createStorage(server, { ...persistence, authorizeRecipient: persistence.authorizeRecipient ?? authorizeRecipient }));
    } else if (serverAuthorization && typeof accept === 'function') {
        const applicationAccept = accept;
        accept = async (object, context) => {
            for (const address of new Set(object.envelope.to))
                if (await authorizeWithServer(address, { ...context, from: object.envelope.from }) !== true) return false;
            return applicationAccept(object, context);
        };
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
