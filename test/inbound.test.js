import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { once } from 'node:events';
import smtp from '../src/index.js';
import { utils } from './mocks/utils.js';
import { createServer } from '../src/inbound/index.js';
import tcpModule from '../../tcp/src/index.js';

async function fixture(t, overrides = {}) {
    const messages = [];
    const server = { tcp: { createServer(port, secure, handler, options) {
        assert.equal(port, 0); assert.equal(secure, false); assert.equal(options.proxy, false);
        return net.createServer(handler);
    } } };
    const api = await smtp.init(server);
    const listener = api.createServer({port:0, hostname:'mail.example.org', utils, authorizeRecipient: address => address === 'a@example.org', accept: object => { messages.push(object); return true; }, ...overrides});
    listener.listen(0,'127.0.0.1'); await once(listener,'listening');
    const socket = net.connect(listener.address().port,'127.0.0.1');
    t.after(() => { socket.destroy(); listener.close(); });
    let buffer = '', lines = [], wake;
    socket.on('data', chunk => { buffer += chunk.toString(); let i; while ((i=buffer.indexOf('\r\n'))>=0) { lines.push(buffer.slice(0,i)); buffer=buffer.slice(i+2); } wake?.(); });
    async function response() { while (true) { if (!lines.length) await new Promise(resolve => wake=resolve); const line=lines.shift(); if (line && /^\d{3} /.test(line)) return Number(line.slice(0,3)); } }
    async function command(value) { socket.write(value+'\r\n'); return response(); }
    assert.equal(await response(),220);
    return {messages, socket, command, response};
}
async function envelope(f) { assert.equal(await f.command('EHLO client.example.org'),250); assert.equal(await f.command('MAIL FROM:<>'),250); assert.equal(await f.command('RCPT TO:<a@example.org>'),250); assert.equal(await f.command('DATA'),354); }
test('real TCP delivery preserves dot transparency, null sender and MIME', {timeout:5000}, async t => {
    const f=await fixture(t); await envelope(f);
    f.socket.write('Subject: test\r'); f.socket.write('\n\r\n..hello\r\n.\r\n');
    assert.equal(await f.response(),250); assert.equal(f.messages[0].mime.text,'.hello\r\n'); assert.equal(f.messages[0].envelope.from,null); assert.equal(await f.command('QUIT'),221);
});
test('sequence, relay rejection and reset', {timeout:5000}, async t => {
    const f=await fixture(t); assert.equal(await f.command('DATA'),503); assert.equal(await f.command('HELO client'),250); assert.equal(await f.command('MAIL FROM:<b@example.org>'),250); assert.equal(await f.command('RCPT TO:<external@example.net>'),550); assert.equal(await f.command('DATA'),503); assert.equal(await f.command('RSET'),250); assert.equal(await f.command('RCPT TO:<a@example.org>'),503);
});
test('failed durable acceptance never returns success', {timeout:5000}, async t => {
    const f=await fixture(t,{accept:async()=>{throw Error('disk');}}); await envelope(f); assert.equal(await f.command('Subject: x\r\n\r\nhello\r\n.'),451);
});
test('oversize message rejected and session resets', {timeout:5000}, async t => {
    const f=await fixture(t,{maxBytes:20}); await envelope(f); assert.equal(await f.command('Subject: x\r\n\r\n12345678901234567890\r\n.'),552); assert.equal(f.messages.length,0); assert.equal(await f.command('MAIL FROM:<>'),250);
});
test('registration fails closed without integration dependencies', async()=>{const api=await smtp.init({}); assert.throws(()=>api.createServer({}),/TCP/);});
test('disabled SMTP does not require the injected TCP capability',async()=>{
    const api=await smtp.init({config:{get:()=>({enabled:false})}});
    assert.equal(api.listener,undefined);
});
test('enabled SMTP reports a missing injected TCP capability clearly',async()=>{
    await assert.rejects(smtp.init({config:{get:()=>({enabled:true})}}),/CoCreate TCP required/);
});
test('actual CoCreate TCP registers SMTP through its public server.tcp interface',async()=>{
    const config={get(name){return name==='tcp'?{enabled:false}:undefined;}};
    const server={config,shutdownHandlers:new Set()};
    server.tcp=await tcpModule.init(server);
    const listener=createServer(server,{port:0,hostname:'mail.example.org',utils,authorizeRecipient:()=>true,accept:()=>true});
    assert.equal(server.tcp[0],listener);
    assert.equal(server.tcp.handlers.has(0),true);
    assert.equal(typeof server.tcp.handlers.get(0).onConnection,'function');
});
test('alternative compatible TCP implementation is accepted by interface alone',()=>{
    let registration;
    const alternative={createServer(...args){registration=args;return net.createServer(args[2]);}};
    const listener=createServer({tcp:alternative},{port:0,hostname:'mail.example.org',utils,authorizeRecipient:()=>true,accept:()=>true});
    assert.equal(registration[0],0);
    assert.equal(registration[1],false);
    assert.equal(registration[3].proxy,false);
    assert.equal(listener instanceof net.Server,true);
});
test('recipient policy binds to the resolved organization through CoCreate Authorize', {timeout:5000}, async t=>{
    const requests=[];
    const server={db:{getOrganization:async({host})=>({uuid:host==='example.org'?'org-1':null})},authorize:{async request(input){requests.push(input);return {...input,authorize:input.recipient==='a@example.org'};}},tcp:{createServer(_port,_secure,handler,options){assert.equal(options.proxy,false);return net.createServer(handler);}}};
    const listener=createServer(server,{port:0,hostname:'mail.example.org',utils,accept:async()=>true});
    listener.listen(0,'127.0.0.1');await once(listener,'listening');
    const socket=net.connect(listener.address().port,'127.0.0.1');
    t.after(async()=>{socket.destroy();await new Promise(resolve=>listener.close(resolve));});
    let buffer='',lines=[],waiters=[];socket.on('data',chunk=>{buffer+=chunk.toString();let i;while((i=buffer.indexOf('\r\n'))>=0){const line=buffer.slice(0,i);buffer=buffer.slice(i+2);if(waiters.length)waiters.shift()(line);else lines.push(line);}});
    const line=()=>lines.length?Promise.resolve(lines.shift()):new Promise(resolve=>waiters.push(resolve));
    const reply=async()=>{let value;do{value=await line();}while(!/^\d{3} /.test(value));return Number(value.slice(0,3));};
    const command=async value=>{socket.write(value+'\r\n');return reply();};
    assert.equal(await reply(),220);assert.equal(await command('EHLO client.test'),250);assert.equal(await command('MAIL FROM:<>'),250);
    assert.equal(await command('RCPT TO:<a@example.org>'),250);assert.equal(await command('RCPT TO:<x@example.org>'),550);
    assert.equal(requests[0].execute,'smtp.recipient');assert.equal(requests[0].organizationId,'org-1');assert.equal(requests[0].recipient,'a@example.org');
});
test('cross organization recipient requires separate transaction', {timeout:5000}, async t=>{
    const f=await fixture(t,{authorizeRecipient:address=>({organizationId:address.split('@')[1]})});
    assert.equal(await f.command('EHLO client'),250); assert.equal(await f.command('MAIL FROM:<>'),250);
    assert.equal(await f.command('RCPT TO:<a@example.org>'),250);
    assert.equal(await f.command('RCPT TO:<b@example.net>'),452);
    assert.equal(await f.command('DATA'),354); assert.equal(await f.command('Subject: x\r\n\r\nhello\r\n.'),250);
    assert.deepEqual(f.messages[0].envelope.to,['a@example.org']);
});
test('unresolved recipient callback cannot hold session indefinitely', {timeout:3000}, async t=>{
 const f=await fixture(t,{timeout:100,authorizeRecipient:()=>new Promise(()=>{})});
 assert.equal(await f.command('EHLO client'),250);assert.equal(await f.command('MAIL FROM:<>'),250);
 const code=await f.command('RCPT TO:<a@example.org>');assert.ok([421,451].includes(code));assert.equal(f.messages.length,0);
});
test('unadvertised 8-bit and NUL DATA rejected without losing framing', {timeout:5000}, async t=>{
 const f=await fixture(t); await envelope(f);
 f.socket.write(Buffer.concat([Buffer.from('Subject: x\r\n\r\n'),Buffer.from([0,255]),Buffer.from('\r\n.\r\n')]));
 assert.equal(await f.response(),554); assert.equal(f.messages.length,0); assert.equal(await f.command('MAIL FROM:<>'),250);
});
test('commands without parameters reject arguments without changing transaction', {timeout:5000}, async t=>{
 const f=await fixture(t); assert.equal(await f.command('EHLO client'),250); assert.equal(await f.command('MAIL FROM:<>'),250);
 for(const verb of ['QUIT','RSET','DATA','STARTTLS']) assert.equal(await f.command(verb+' invalid'),501);
 assert.equal(await f.command('RCPT TO:<a@example.org>'),250); assert.equal(await f.command('DATA'),354);
 assert.equal(await f.command('Subject: x\r\n\r\nhello\r\n.'),250);
});
test('independent Python SMTP client delivers message', {timeout:5000}, async t=>{
 const {execFile}=await import('node:child_process'); const {promisify}=await import('node:util');
 const messages=[]; const {session}=await import('../src/inbound/session.js');
 const listener=net.createServer(socket=>session(socket,{hostname:'localhost',utils,authorizeRecipient:()=>true,accept:o=>{messages.push(o);return true;},maxBytes:10000,maxRecipients:10,timeout:3000}));
 listener.listen(0,'127.0.0.1'); await once(listener,'listening'); t.after(()=>listener.close());
 await promisify(execFile)('python3',['-c',`import smtplib,sys\nwith smtplib.SMTP('127.0.0.1',int(sys.argv[1]),timeout=3) as s:\n s.sendmail('b@example.org',['a@example.org'], 'Subject: independent\\r\\n\\r\\n.dot\\r\\n')`,String(listener.address().port)]);
 assert.equal(messages.length,1); assert.equal(messages[0].mime.text,'.dot\r\n');
});
