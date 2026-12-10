import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { parse } from '../src/inbound/index.js';
import { emailToMessage } from '../src/core/email.js';
import { parseMessage } from '../src/core/message.js';
import { parseMime } from '../src/core/mime.js';
import { utils } from './mocks/utils.js';

test('inbound parse returns the unified mailbox, relationship and content fields',()=>{
    const email=parse(Buffer.from('From: Frankie <frank@example.org>\r\nTo: John <john@example.net>\r\nSubject: Hello\r\nMessage-ID: <m@example.org>\r\nReferences: <root@example.org> <parent@example.org>\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nHi'),{utils,envelope:{from:'frank@example.org',to:['john@example.net']}});
    assert.deepEqual(email.from,[{name:'Frankie',address:'frank@example.org'}]);
    assert.deepEqual(email.to,[{name:'John',address:'john@example.net'}]);
    assert.deepEqual(email.references,['<root@example.org>','<parent@example.org>']);
    assert.equal(email.text,'Hi');
});

test('composition makes editable fields authoritative and keeps BCC off wire headers',()=>{
    const {message,wire}=emailToMessage({from:{address:'frank@example.org'},to:[{address:'john@example.net'}],bcc:[{address:'secret@example.net'}],subject:'Edited',text:'hello',headers:[{name:'x-trace',value:'kept'},{name:'subject',value:'stale'}],raw:{encoding:'base64',data:'c3RhbGU='}},{utils});
    const roundtrip=parseMessage(wire);
    assert.deepEqual(roundtrip.headers.filter(h=>h.name==='subject').map(h=>h.value),['Edited']);
    assert.deepEqual(roundtrip.headers.filter(h=>h.name==='x-trace').map(h=>h.value),['kept']);
    assert.equal(roundtrip.headers.some(h=>h.name==='bcc'),false);
    assert.deepEqual(message.envelope.to,['john@example.net','secret@example.net']);
    assert.equal(message.messageId.startsWith('<'),true);
});

test('composition supports HTML alternatives and attachments through MIME parser',()=>{
    const {wire}=emailToMessage({from:{address:'a@example.org'},to:[{address:'b@example.net'}],subject:'café',text:'plain',html:'<b>html</b>',attachments:[{filename:'résumé.bin',contentType:'application/octet-stream',contentDisposition:'attachment',encoding:'base64',data:Buffer.from([1,2,3]).toString('base64')}]},{utils});
    const parsed=parseMessage(wire); const mime=parseMime(parsed,{utils});
    assert.equal(mime.contentType.value,'multipart/mixed');
    assert.equal(mime.parts.length,2);
    assert.equal(mime.parts[0].contentType.value,'multipart/alternative');
    assert.equal(mime.parts[1].content.data,Buffer.from([1,2,3]).toString('base64'));
    assert.ok(parsed.headers.find(h=>h.name==='subject').value.startsWith('=?UTF-8?B?'));
});

test('independent Python email parser reads generated multipart message',()=>{
    const {wire}=emailToMessage({from:{name:'Frankie',address:'frank@example.org'},to:[{address:'john@example.net'}],subject:'café',text:'plain',html:'<b>html</b>',attachments:[{filename:'résumé.bin',contentType:'application/octet-stream',contentDisposition:'attachment',encoding:'base64',data:Buffer.from([1,2,3]).toString('base64')}]},{utils});
    const script="import sys,json,email; from email import policy; m=email.message_from_bytes(sys.stdin.buffer.read(),policy=policy.default); print(json.dumps({'subject':str(m['subject']),'types':[p.get_content_type() for p in m.walk()],'attachment':m.get_payload()[-1].get_filename()}))";
    const result=spawnSync('python3',['-c',script],{input:wire,encoding:'utf8'});
    assert.equal(result.status,0,result.stderr);
    const parsed=JSON.parse(result.stdout);
    assert.equal(parsed.subject,'café');
    assert.deepEqual(parsed.types,['multipart/mixed','multipart/alternative','text/plain','text/html','application/octet-stream']);
    assert.equal(parsed.attachment,'résumé.bin');
});

test('quoted-printable attachment bytes round trip through MIME parsing',()=>{
    const original=Buffer.from('résumé = yes');
    const {message}=emailToMessage({from:{address:'a@example.org'},to:[{address:'b@example.net'}],text:'body',attachments:[{filename:'note.txt',contentType:'text/plain',contentDisposition:'attachment',encoding:'quoted-printable',data:original.toString('base64')}]},{utils});
    const mime=parseMime(message,{utils});
    const attachment=mime.parts[0];
    assert.equal(attachment.transferEncoding,'quoted-printable');
    assert.equal(Buffer.from(attachment.content.data,'base64').toString(),original.toString());
});
