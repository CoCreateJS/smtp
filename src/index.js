import { parse, createServer } from './inbound/index.js';
import { send } from './outbound/index.js';
import * as utils from '@cocreate/utils';

async function init(server) {
    if (!server || typeof server !== 'object') throw new TypeError('SMTP.init requires a server instance.');
    if (server.smtp) throw new Error('SMTP is already initialized.');
    const api = { parse, send, createServer: options => createServer(server, options) };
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
