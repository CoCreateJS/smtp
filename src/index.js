import { parse, createServer } from './inbound/index.js';
import { send } from './outbound/index.js';
import { emailToMessage } from './core/email.js';
import { encodeContent, decodeContent } from '@cocreate/utils';

const utils = { encodeContent, decodeContent };

async function authorize(server, request) {
    if (typeof server.authorize?.request !== 'function') throw new Error('CoCreate Authorize is required for SMTP sending.');
    if (typeof request.organizationId !== 'string' || !request.organizationId || typeof request.host !== 'string' || !request.host)
        throw new TypeError('Trusted SMTP authorization scope is required.');
    const fields = ['organizationId','host','from','recipients','signingDomain','signingSelector','signingKeyId','signingAlgorithm'];
    const trustedFields = Object.fromEntries(fields.map(key => [key, structuredClone(request[key])]));
    const authorized = await server.authorize.request(request);
    if (authorized !== true) throw Object.assign(new Error('SMTP operation is not authorized.'), { code: 'AUTHORIZATION_DENIED' });
    for (const key of fields)
        if (JSON.stringify(request[key]) !== JSON.stringify(trustedFields[key])) throw new Error(`SMTP authorization changed ${key}.`);
    return request;
}

async function init(server) {
    if (!server || typeof server !== 'object') throw new TypeError('SMTP.init requires a server instance.');
    if (server.smtp) throw new Error('SMTP is already initialized.');
    const api = {
        parse: (raw, options = {}) => parse(raw, {...options, utils}),
        async send(message, options = {}) {
            const prepared = message?.headers && message?.body ? {message, wire: null} : message && (message.from || message.to || message.subject || message.text || message.html || message.attachments) ? emailToMessage(message, {utils}) : {message, wire:null};
            const outgoing = prepared.message;
            const trusted = options.authorization;
            const recipients = outgoing?.envelope?.to ?? [];
            const request = {
                ...trusted,
                api: 'smtp', execute: 'smtp.send',
                from: outgoing?.envelope?.from ?? null,
                recipients: Array.isArray(recipients) ? [...recipients] : [],
                signingDomain: options.dkim?.domain ?? null,
                signingSelector: options.dkim?.selector ?? null,
                signingKeyId: options.dkim?.keyId ?? options.dkim?.uuid ?? null,
                signingAlgorithm: options.dkim?.algorithm ?? (options.dkim ? 'rsa-sha256' : null)
            };
            await authorize(server, request);
            const dkim = options.dkim && {...options.dkim};
            if (dkim && typeof dkim.sign !== 'function') {
                const keyId = dkim.keyId ?? dkim.uuid;
                if (!keyId || typeof server.kms?.signDkim !== 'function')
                    throw new Error('Managed DKIM signing requires server.kms.signDkim and dkim.keyId.');
                dkim.sign = ({algorithm, domain, selector, data}) => server.kms.signDkim({
                    ...trusted, uuid:keyId, algorithm, domain, selector, data
                });
            }
            const result = await send(outgoing, {...options, dkim, ...(prepared.wire ? {serialized: prepared.wire} : {})});
            if (prepared.email) result.message = {...prepared.email,
                headers:result.message.headers, body:result.message.body, raw:result.message.raw, envelope:result.message.envelope};
            return result;
        },
        createServer: options => createServer(server, options)
    };
    const config = server.config?.get?.('smtp') ?? {};
    const handlers = server.shutdownHandlers ??= new Set();
    const close = () => undefined;
    server.smtp = api;
    handlers.add(close);
    api.close = async () => {
        handlers.delete(close);
        delete api.port;
    };
    const enabled = config.enabled === true || config.enabled === 'true';
    if (enabled) {
        if (server.isWorker === false) {
            handlers.delete(close);
            delete server.smtp;
            throw new Error('SMTP listener requires a CoCreate worker process.');
        }
        let listener;
        try { listener = createServer(server, { ...config, utils }); }
        catch (error) {
            handlers.delete(close);
            delete server.smtp;
            throw error;
        }
        api.listener = listener;
        api.port = listener.port;
    }
    return api;
}

export default { init };
