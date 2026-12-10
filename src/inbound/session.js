import { authenticate } from '../core/policy.js';
import { TLSSocket } from 'node:tls';
import { parseMessage } from '../core/message.js';
import { parseMime } from '../core/mime.js';
import { normalizeEmail } from '../core/email.js';

// Deliberately limited ASCII mailbox subset; full RFC path grammar is pending.
const mailbox = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[A-Za-z0-9](?:[A-Za-z0-9.-]*[A-Za-z0-9])?$/;
export function session(socket, { hostname, authorizeRecipient, accept, utils, maxBytes, timeout, maxRecipients, secureContext, getSecureContext, requireTLS, authentication }) {
    const remoteAddress = socket.remoteAddress;
    let encrypted = false, upgrading = false;
    let helo, greeted = false, from, to = [], data = false, chunks = [], size = 0, overflow = false, invalidData = false;
    let pending = Buffer.alloc(0), closed = false, organizationId;
    // Bound application callbacks even when the peer is paused.
    async function bounded(fn) {
        let timer;
        try { return await Promise.race([Promise.resolve().then(fn), new Promise((_, reject) => { timer = setTimeout(() => reject(Error('SMTP callback deadline exceeded')), timeout); })]); }
        finally { clearTimeout(timer); }
    }
    const reset = () => { from = undefined; organizationId = undefined; to = []; data = false; chunks = []; size = 0; overflow = false; invalidData = false; };
    const reply = line => { if (!closed && !socket.destroyed) socket.write(line + '\r\n'); };
    const end = line => { if (!closed) { closed = true; socket.end(line + '\r\n'); } };
    socket.on('error', () => socket.destroy());
    socket.on('close', () => { closed = true; });
    socket.setTimeout(timeout, () => end('421 Idle timeout'));
    async function line(bytes) {
        if (data) {
            if (bytes.equals(Buffer.from('.'))) {
                if (invalidData) { reset(); return reply('554 Unsupported message encoding'); }
                if (overflow) { reset(); return reply('552 Message exceeds limit'); }
                const raw = Buffer.concat(chunks, size), envelope = { from, to }, context = { organizationId, remoteAddress, encrypted, helo };
                reset();
                let object;
                try { object = parseMessage(raw, { envelope }); object.mime = parseMime(object, { utils }); object = normalizeEmail(object, { utils }); }
                catch { return reply('554 Invalid message format'); }
                try { if (authentication) object.authentication = await bounded(() => authenticate(raw, object, context, authentication)); if (await bounded(() => accept(object, context)) !== true) return reply('451 Message not accepted'); }
                catch { return reply('451 Message not accepted'); }
                return reply('250 Message accepted');
            }
            if (bytes[0] === 46) bytes = bytes.subarray(1);
            if (bytes.includes(0) || bytes.some(byte => byte > 127)) { invalidData = true; chunks = []; return; }
            if (bytes.length > 998 || size + bytes.length + 2 > maxBytes) { overflow = true; chunks = []; return; }
            if (!overflow && !invalidData) { chunks.push(bytes, Buffer.from('\r\n')); size += bytes.length + 2; }
            return;
        }
        if (bytes.length > 510 || bytes.some(b => b < 32 || b > 126)) return reply('500 Invalid command');
        const command = bytes.toString('ascii');
        const match = /^([A-Za-z]+)(?: +(.*))?$/.exec(command);
        if (!match) return reply('500 Invalid command');
        const verb = match[1].toUpperCase(), arg = match[2] ?? '';
        if (['QUIT', 'RSET', 'DATA', 'STARTTLS'].includes(verb) && arg) return reply('501 Unexpected argument');
        if (verb === 'QUIT' && !arg) return end('221 Closing connection');
        if (verb === 'NOOP') return reply('250 OK');
        if (verb === 'RSET' && !arg) { reset(); return reply('250 OK'); }
        if (verb === 'EHLO' || verb === 'HELO') {
            if (!arg || /\s/.test(arg)) return reply('501 Greeting requires domain');
            reset(); greeted = true; helo = arg;
            return reply(verb === 'EHLO' ? `250-${hostname}\r\n${(secureContext || getSecureContext) && !encrypted ? '250-STARTTLS\r\n' : ''}250 SIZE ${maxBytes}` : `250 ${hostname}`);
        }
        if (verb === 'STARTTLS' && !arg) {
            if ((!secureContext && !getSecureContext) || encrypted) return reply('502 STARTTLS unavailable');
            if (!greeted || from !== undefined) return reply('503 Bad sequence');
            if (pending.length) return end('554 STARTTLS must not be pipelined');
            let context = secureContext, timer;
            try {
                if (!context) context = await Promise.race([getSecureContext(), new Promise((_, reject) => { timer = setTimeout(() => reject(Error('TLS context timeout')), Math.min(timeout, 10000)); })]);
                if (!context?.context) throw Error('Invalid TLS context');
            } catch { return reply('454 TLS temporarily unavailable'); }
            finally { clearTimeout(timer); }
            if (closed || socket.destroyed) return;
            upgrading = true;
            const plain = socket;
            plain.removeListener('data', onData);
            plain.setTimeout(0);
            plain.removeAllListeners('timeout');
            await new Promise(resolve => plain.write('220 Ready to start TLS\r\n', resolve));
            if (closed || plain.destroyed) return;
            socket = new TLSSocket(plain, { isServer: true, secureContext: context });
            socket.on('error', () => socket.destroy());
            socket.on('close', () => { closed = true; });
            socket.setTimeout(timeout, () => socket.destroy());
            socket.once('secure', () => {
                encrypted = true; greeted = false; helo = undefined; reset(); upgrading = false;
                socket.on('data', onData); socket.resume();
            });
            socket.resume();
            return;
        }
        if (verb === 'MAIL') {
            if (requireTLS && !encrypted) return reply('530 STARTTLS required');
            if (!greeted || from !== undefined) return reply('503 Bad sequence');
            const path = /^FROM: *<([^<>]*)>(?: +SIZE=([0-9]+))?$/i.exec(arg);
            if (!path || (path[1] && !mailbox.test(path[1]))) return reply('501 Unsupported sender path or parameter');
            if (path[2] && Number(path[2]) > maxBytes) return reply('552 Message exceeds limit');
            from = path[1] || null; return reply('250 Sender OK');
        }
        if (verb === 'RCPT') {
            if (from === undefined) return reply('503 MAIL required');
            const path = /^TO: *<([^<>]+)>$/i.exec(arg);
            if (!path || !mailbox.test(path[1])) return reply('501 Unsupported recipient path');
            if (to.length >= maxRecipients) return reply('452 Too many recipients');
            try {
                const result = await bounded(() => authorizeRecipient(path[1], { from, organizationId }) );
                if (result !== true && !(result && typeof result.organizationId === 'string' && result.organizationId)) return reply('550 Recipient rejected');
                if (result !== true) {
                    if (organizationId && organizationId !== result.organizationId) return reply('452 Separate organization transaction required');
                    organizationId = result.organizationId;
                }
            }
            catch { return reply('451 Recipient lookup failed'); }
            to.push(path[1]); return reply('250 Recipient OK');
        }
        if (verb === 'DATA' && !arg) {
            if (from === undefined || !to.length) return reply('503 RCPT required');
            data = true; return reply('354 End data with <CRLF>.<CRLF>');
        }
        return reply('502 Command not implemented');
    }
    async function onData(chunk) {
        socket.pause();
        try {
            pending = Buffer.concat([pending, chunk]);
            let index;
            while (!closed && !upgrading && (index = pending.indexOf('\r\n')) !== -1) {
                const bytes = pending.subarray(0, index); pending = pending.subarray(index + 2);
                if (bytes.includes(10) || bytes.includes(13)) { end('500 Invalid line ending'); break; }
                await line(bytes);
            }
            if (pending.length > (data ? 1000 : 511)) end('500 Line too long');
        } catch { end('451 Session failed'); }
        finally { if (!closed && !upgrading) socket.resume(); }
    }
    socket.on('data', onData);
    reply(`220 ${hostname} ESMTP`);
    socket.resume();
}
