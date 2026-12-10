import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import {send} from '../src/outbound/index.js';
const message = {envelope:{from:'a@example.org',to:['b@example.net','c@example.net']},headers:[{name:'Subject',value:'Test'}],body:{encoding:'base64',data:Buffer.from('.hello\r\n').toString('base64')}};
const options = {hostname:'mail.example.org',allowPlaintext:true,timeout:1000,resolver:{resolveMx:async()=>[{priority:10,exchange:'mx.example.net'}]}};
async function fixture(fn, {drop=false}={}) {
    const commands=[];
    const server=net.createServer(socket=>{
        socket.write('220 test\r\n'); let buffer='',data=false;
        socket.on('data',chunk=>{buffer+=chunk.toString(); let i; while((i=buffer.indexOf('\r\n'))>=0){const line=buffer.slice(0,i);buffer=buffer.slice(i+2);commands.push(line);
            if(data){if(line==='.') {data=false;if(drop)socket.destroy();else socket.write('250 queued\r\n');}continue;}
            if(line.startsWith('EHLO'))socket.write('250-test\r\n250 SIZE 10000\r\n');
            else if(line.startsWith('RCPT TO:<c'))socket.write('550 denied\r\n');
            else if(line==='DATA'){data=true;socket.write('354 go\r\n');}
            else if(line==='QUIT')socket.end('221 bye\r\n');else socket.write('250 ok\r\n');
        }});
    });
    await new Promise(resolve=>server.listen(0,'127.0.0.1',resolve));
    try {await fn({...options,connect:()=>net.createConnection(server.address().port,'127.0.0.1')},commands);} finally {await new Promise(resolve=>server.close(resolve));}
}
test('outbound delivers accepted recipients and dot stuffs',()=>fixture(async(opts,commands)=>{const r=await send(message,opts);assert.equal(r.recipients.find(r=>r.recipient.startsWith('b')).status,'delivered');assert.equal(r.recipients.find(r=>r.recipient.startsWith('c')).status,'failed');assert.ok(commands.includes('..hello'));}));
test('loopback receiver preserves standard message relationship headers',()=>fixture(async(opts,commands)=>{
    const reply={...message,headers:[{name:'from',value:'a@example.org'},{name:'message-id',value:'<reply@example.org>'},{name:'in-reply-to',value:'<root@example.org>'},{name:'references',value:'<root@example.org> <prior@example.org>'}]};
    const result=await send(reply,{...opts,port:25});
    assert.equal(result.recipients.find(recipient=>recipient.recipient.startsWith('b@')).status,'delivered');
    assert.ok(commands.includes('message-id: <reply@example.org>'));
    assert.ok(commands.includes('in-reply-to: <root@example.org>'));
    assert.ok(commands.includes('references: <root@example.org> <prior@example.org>'));
}));
test('lost final reply is unknown, never retried',()=>fixture(async(opts)=>{const r=await send(message,opts);assert.equal(r.recipients.find(r=>r.recipient.startsWith('b')).status,'unknown');},{drop:true}));
test('null MX prevents connections',async()=>{const r=await send(message,{...options,resolver:{resolveMx:async()=>[{priority:0,exchange:'.'}]},connect:()=>assert.fail()});assert.ok(r.recipients.every(r=>r.status==='failed'));});
test('plaintext requires opt-in',()=>fixture(async(opts,commands)=>{const r=await send(message,{...opts,allowPlaintext:false});assert.ok(r.recipients.every(x=>x.status==='deferred'));assert.ok(!commands.some(x=>x.startsWith('MAIL FROM')));}));
test('rejects injected envelope',async()=>assert.rejects(send({...message,envelope:{...message.envelope,from:'a@example.org>\r\nDATA'}},options)));
test('rejects MX hosts resolving only to restricted addresses before connecting',async()=>{
    let lookedUp=false;
    const result=await send(message,{hostname:'mail.example.org',resolver:{resolveMx:async()=>[{priority:10,exchange:'mx.private.test'}],lookup:async()=>{lookedUp=true;return [{address:'10.0.0.8',family:4}]}}});
    assert.equal(lookedUp,true);
    assert.ok(result.recipients.every(recipient=>recipient.status==='failed'));
});

import tls from 'node:tls';
import {readFileSync} from 'node:fs';
const cert=readFileSync(new URL('./fixtures/cert.pem',import.meta.url));
const key=readFileSync(new URL('./fixtures/key.pem',import.meta.url));
async function secureFixture(trusted) {
 const commands=[];
 const server=net.createServer(socket=>{
  socket.on('error',()=>{});
  socket.write('220 test\r\n');
  let buffer='';
  const plain=chunk=>{buffer+=chunk.toString();if(!buffer.endsWith('\r\n'))return;const line=buffer.trim();buffer='';commands.push(line);
   if(line.startsWith('EHLO'))socket.write('250-test\r\n250 STARTTLS\r\n');
   else if(line==='STARTTLS'){socket.removeListener('data',plain);socket.write('220 ready\r\n',()=>{
    const secure=new tls.TLSSocket(socket,{isServer:true,secureContext:tls.createSecureContext({cert,key})});secure.on('error',()=>{});
    let b='',data=false;secure.on('data',chunk=>{b+=chunk.toString();let i;while((i=b.indexOf('\r\n'))>=0){const l=b.slice(0,i);b=b.slice(i+2);commands.push(l);if(data){if(l==='.') {data=false;secure.write('250 queued\r\n');}continue;}if(l==='DATA'){data=true;secure.write('354 go\r\n');}else if(l==='QUIT')secure.end('221 bye\r\n');else secure.write('250 ok\r\n');}});
   });}
  };socket.on('data',plain);
 });
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 try {const result=await send(message,{...options,allowPlaintext:true,ca:trusted?cert:undefined,resolver:{resolveMx:async()=>[{priority:0,exchange:'localhost'}]},connect:()=>net.createConnection(server.address().port,'127.0.0.1')});assert.ok(result.recipients.every(r=>r.status===(trusted?'delivered':'deferred')));assert.equal(commands.some(x=>x.startsWith('MAIL FROM')),trusted);if(trusted)assert.equal(commands.filter(x=>x.startsWith('EHLO')).length,2);}
 finally {await new Promise(r=>server.close(r));}
}
test('outbound trusted STARTTLS and fresh EHLO',()=>secureFixture(true));
test('outbound invalid certificate never downgrades',()=>secureFixture(false));
test('transaction deadline bounds a silent peer', {timeout:3000}, async()=>{
 const server=net.createServer(socket=>{socket.on('error',()=>{});});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 try {const start=Date.now();const r=await send(message,{...options,timeout:2000,transactionTimeout:80,connect:()=>net.createConnection(server.address().port,'127.0.0.1')});assert.ok(r.recipients.every(x=>x.status==='deferred'));assert.ok(Date.now()-start<1500);}
 finally {await new Promise(r=>server.close(r));}
});
test('bare SMTP reply codes accepted and 421 stops recipient negotiation', {timeout:5000}, async()=>{
 const commands=[]; const server=net.createServer(socket=>{socket.write('220\r\n');let buffer='';socket.on('data',chunk=>{buffer+=chunk.toString();let i;while((i=buffer.indexOf('\r\n'))>=0){const line=buffer.slice(0,i);buffer=buffer.slice(i+2);commands.push(line);socket.write(line.startsWith('RCPT')?'421\r\n':'250\r\n');}});});
 await new Promise(r=>server.listen(0,'127.0.0.1',r));
 try {const result=await send(message,{...options,connect:()=>net.createConnection(server.address().port,'127.0.0.1')});assert.ok(result.recipients.every(r=>r.status==='deferred'&&r.code===421));assert.equal(commands.filter(x=>x.startsWith('RCPT')).length,1);assert.ok(!commands.includes('DATA'));}finally{await new Promise(r=>server.close(r));}
});
