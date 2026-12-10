import net, { BlockList, isIP } from 'node:net';
import tls from 'node:tls';
import { signDkim } from '../core/authentication.js';
import dns from 'node:dns/promises';
import { normalizeEnvelope, parseMessage, serializeMessage } from '../core/message.js';

const domainPattern = /^(?=.{1,253}$)[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)*$/i;
const mailboxPattern = /^[a-z0-9!#$%&'*+/=?^_`{|}~-]+(?:\.[a-z0-9!#$%&'*+/=?^_`{|}~-]+)*@[^@]+$/i;
function domain(address) {
    if (!mailboxPattern.test(address) || address.length > 254 || address.indexOf('@') > 64) throw new TypeError('Unsupported SMTP mailbox');
    const host = address.split('@')[1].toLowerCase();
    if (!domainPattern.test(host) || host.split('.').some(label => label.length > 63)) throw new TypeError('Invalid mailbox domain');
    return host;
}
function bounded(promise, timeout) {
    let timer;
    return Promise.race([promise, new Promise((_, reject) => { timer = setTimeout(() => reject(new Error('SMTP deadline exceeded')), timeout); })]).finally(() => clearTimeout(timer));
}
const restricted = new BlockList();
for (const [range, prefix] of [
    ['0.0.0.0',8], ['10.0.0.0',8], ['100.64.0.0',10], ['127.0.0.0',8],
    ['169.254.0.0',16], ['172.16.0.0',12], ['192.0.0.0',24], ['192.0.2.0',24],
    ['192.88.99.0',24], ['192.168.0.0',16], ['198.18.0.0',15], ['198.51.100.0',24],
    ['203.0.113.0',24], ['224.0.0.0',4], ['240.0.0.0',4]
]) restricted.addSubnet(range,prefix,'ipv4');
for (const [range, prefix] of [['::',128],['::1',128],['fc00::',7],['fe80::',10],['ff00::',8],['2001:db8::',32]]) restricted.addSubnet(range,prefix,'ipv6');
const isPublicAddress = address => {
    const family = isIP(address);
    if (family === 4) return !restricted.check(address,'ipv4');
    if (family !== 6 || address.includes('%') || address.toLowerCase().startsWith('::ffff:')) return false;
    const global = new BlockList();
    global.addSubnet('2000::',3,'ipv6');
    return global.check(address,'ipv6') && !restricted.check(address,'ipv6');
};
async function publicAddress(host, resolver, timeout) {
    const records = await bounded(resolver.lookup(host,{all:true,verbatim:true}),timeout);
    const record = records.find(item => isPublicAddress(item.address));
    if (!record) throw Object.assign(new Error('MX destination has no public address'),{code:'EDESTINATION'});
    return record.address;
}
async function mx(host, resolver, timeout) {
    let records;
    try { records = await bounded(resolver.resolveMx(host), timeout); }
    catch (error) { if (error.code !== 'ENODATA') throw error; records = []; }
    if (!records.length) return [host];
    if (records.length === 1 && records[0].priority === 0 && ['', '.'].includes(records[0].exchange)) return [];
    if (records.some(r => !domainPattern.test(r.exchange) || !Number.isInteger(r.priority))) throw new Error('Invalid MX response');
    return records.sort((a,b) => a.priority-b.priority).map(r => r.exchange);
}
function connection(socket, timeout) {
    let buffer = '', pending, failure;
    const replies = [];
    let lines = [], code;
    function fail(error) { failure = error; if (pending) { pending.reject(error); pending = undefined; } socket.destroy(); }
    const closed = () => fail(new Error('SMTP connection closed'));
    const onData = chunk => {
        buffer += chunk.toString('latin1');
        if (buffer.length > 65536) return fail(new Error('SMTP reply too large'));
        let end;
        while ((end = buffer.indexOf('\r\n')) >= 0) {
            const line = buffer.slice(0,end); buffer = buffer.slice(end+2);
            const match = /^([2345]\d\d)(?:([ -])(.*))?$/.exec(line);
            if (!match || line.length > 510 || (code && code !== Number(match[1])) || lines.length >= 100) return fail(new Error('Malformed SMTP reply'));
            code = Number(match[1]); lines.push(match[3] ?? '');
            if (match[2] !== '-') {
                const reply = {code, message:lines.join('\n')}; lines = []; code = undefined;
                if (pending) { const p = pending; pending = undefined; p.resolve(reply); }
                else { if (replies.length >= 4) return fail(new Error('Unexpected SMTP replies')); replies.push(reply); }
            }
        }
    };
    socket.on('error', fail);
    socket.on('close', closed);
    socket.on('data', onData);
    async function read() {
        if (replies.length) return replies.shift();
        if (failure) throw failure;
        return bounded(new Promise((resolve,reject) => { pending = {resolve,reject}; }), timeout);
    }
    return {read, detach() { if (buffer || lines.length || replies.length || pending || failure) throw new Error('Unexpected buffered SMTP data'); socket.pause(); socket.off('data',onData); socket.off('error',fail); socket.off('close',closed); }, async command(value) { socket.write(value); return read(); }};
}
const status = code => code >= 500 ? 'failed' : 'deferred';
async function deliver(host, recipients, envelope, wire, options) {
    const {hostname, port, timeout, connect, allowPlaintext, ca, transactionTimeout} = options;
    const deadline = Date.now() + transactionTimeout;
    const remainingTime = () => Math.max(1, Math.min(timeout, deadline - Date.now()));
    let deadlineTimer;
    const results = new Map(); let stage = 'connect', socket;
    const record = (recipient, reply, state = status(reply.code)) => results.set(recipient, {recipient, host, status:state, ...reply});
    const requireCode = (reply, expected) => { if (!expected.includes(reply.code)) throw Object.assign(new Error(reply.message), {reply}); };
    try {
        socket = connect({host:options.address ?? host, port});
        deadlineTimer = setTimeout(() => socket?.destroy(new Error("SMTP transaction deadline exceeded")), transactionTimeout);
        let client = connection(socket, remainingTime());
        requireCode(await client.read(), [220]);
        stage = 'hello';
        let reply = await client.command(`EHLO ${hostname}\r\n`);
        if ([500,502,504].includes(reply.code)) reply = await client.command(`HELO ${hostname}\r\n`);
        requireCode(reply,[250]);
        if (reply.message.split('\n').slice(1).some(line => /^STARTTLS(?:\s|$)/i.test(line))) {
            requireCode(await client.command('STARTTLS\r\n'),[220]);
            client.detach();
            socket = tls.connect({socket, servername:host, rejectUnauthorized:true, minVersion:'TLSv1.2', ca});
            await bounded(new Promise((resolve,reject)=>{socket.once('secureConnect',resolve);socket.once('error',reject);socket.once('close',()=>reject(new Error('TLS closed')));}),remainingTime());
            client = connection(socket,remainingTime());
            requireCode(await client.command(`EHLO ${hostname}\r\n`),[250]);
        } else if (!allowPlaintext) throw new Error('STARTTLS unavailable; plaintext requires opt-in');
        stage = 'mail';
        requireCode(await client.command(`MAIL FROM:<${envelope.from ?? ''}>\r\n`),[250]);
        stage = 'recipient';
        for (const recipient of recipients) {
            reply = await client.command(`RCPT TO:<${recipient}>\r\n`);
            if (![250,251,252].includes(reply.code)) {
                record(recipient,reply);
                if (reply.code === 421) throw Object.assign(new Error(reply.message), {reply});
            }
        }
        const accepted = recipients.filter(r => !results.has(r));
        if (accepted.length) {
            stage = 'data';
            requireCode(await client.command('DATA\r\n'),[354]);
            stage = 'commit';
            reply = await client.command(wire);
            for (const recipient of accepted) record(recipient,reply,reply.code === 250 ? 'delivered' : reply.code >= 400 ? status(reply.code) : 'unknown');
        }
        try { await client.command('QUIT\r\n'); } catch {}
    } catch (error) {
        for (const recipient of recipients) if (!results.has(recipient)) {
            const reply = error.reply ?? {code:null,message:error.message};
            record(recipient,reply,stage === 'commit' ? 'unknown' : reply.code ? status(reply.code) : 'deferred');
        }
    } finally { clearTimeout(deadlineTimer); socket?.destroy(); }
    return [...results.values()];
}

// Direct MTA delivery with authenticated STARTTLS by default.
export async function send(message, {hostname, allowPlaintext = false, ca, dkim, resolver = dns, connect, port = 25, timeout = 30000, transactionTimeout = 300000, maxBytes = 10*1024*1024, serialized} = {}) {
    const envelope = normalizeEnvelope(message?.envelope);
    if (!domainPattern.test(hostname ?? '') || !Number.isSafeInteger(timeout) || timeout <= 0 || !Number.isSafeInteger(transactionTimeout) || transactionTimeout <= 0 || transactionTimeout > 2147483647 || timeout > 2147483647 || !Number.isSafeInteger(maxBytes) || maxBytes <= 0 || !Number.isInteger(port) || port < 1 || port > 65535) throw new TypeError('Invalid outbound configuration');
    if (envelope.from !== null) domain(envelope.from);
    const groups = new Map();
    for (const recipient of new Set(envelope.to)) { const host = domain(recipient); if (!groups.has(host)) groups.set(host,[]); groups.get(host).push(recipient); }
    let raw = serialized ?? serializeMessage(message);
    if (raw.length > maxBytes) throw new Error('Message exceeds size limit');
    if (dkim) raw = await bounded(signDkim(raw,dkim),timeout);
    if (raw.length > maxBytes || raw.some(byte => byte > 127 || byte === 0)) throw new Error('Only bounded 7-bit SMTP messages supported');
    let data = raw.toString('ascii');
    if (/\r(?!\n)|(?<!\r)\n/.test(data) || data.split('\r\n').some(line => line.length > 998)) throw new Error('Invalid SMTP DATA framing');
    if (!data.endsWith('\r\n')) data += '\r\n';
    const wire = data.replace(/(^|\r\n)\./g,'$1..') + '.\r\n';
    const results = [];
    for (const [host, recipients] of groups) {
        let hosts;
        try { hosts = await mx(host,resolver,timeout); }
        catch (error) { results.push(...recipients.map(recipient => ({recipient,status:error.code === 'ENOTFOUND' ? 'failed' : 'deferred',code:null,message:error.message}))); continue; }
        if (!hosts.length) { results.push(...recipients.map(recipient => ({recipient,status:'failed',code:556,message:'Domain accepts no mail'}))); continue; }
        let remaining = recipients;
        for (let i=0;i<Math.min(hosts.length,10);i++) {
            let address;
            try {
                // An injected connector is an explicit trusted test/host boundary.
                address = connect ? hosts[i] : await publicAddress(hosts[i],resolver,timeout);
            } catch (error) {
                if (['EDESTINATION','ENOTFOUND','EAI_AGAIN','ETIMEDOUT','ETIMEOUT'].includes(error.code) && i + 1 < Math.min(hosts.length,10)) continue;
                const state = error.code === 'EDESTINATION' || error.code === 'ENOTFOUND' ? 'failed' : 'deferred';
                results.push(...remaining.map(recipient=>({recipient,status:state,code:null,message:error.message})));
                remaining=[];
                break;
            }
            const attempt = await deliver(hosts[i],remaining,envelope,wire,{hostname,port,timeout,connect:connect ?? (options=>net.createConnection(options)),address,allowPlaintext,ca,transactionTimeout});
            remaining = [];
            for (const result of attempt) {
                if (result.status === 'deferred' && i+1 < Math.min(hosts.length,10)) remaining.push(result.recipient);
                else results.push(result);
            }
            if (!remaining.length) break;
        }
    }
    return {recipients:results, message:parseMessage(Buffer.from(data,'ascii'),{envelope})};
}
