import { parse, createServer } from './inbound/index.js';
import { send } from './outbound/index.js';

async function init(server) {
    if (!server || typeof server !== 'object') throw new TypeError('SMTP.init requires a server instance.');
    if (server.smtp) throw new Error('SMTP is already initialized.');
    const api = { parse, send, createServer: options => createServer(server, options) };
    server.smtp = api;
    return api;
}

export default { init };
