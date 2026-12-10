import test from 'node:test';
import assert from 'node:assert/strict';
import smtp from '../src/index.js';

const raw = Buffer.from('Received: first\r\nReceived: second\r\nSubject: a\r\n b\r\nMessage-ID: <a@example.org>\r\n\r\nhello\r\n');
test('initializes on server without opening network listeners', async () => {
    const server = {};
    assert.equal(await smtp.init(server), server.smtp);
    await assert.rejects(smtp.init(server));
});
test('requires server object', async () => { await assert.rejects(smtp.init(null), TypeError); });
test('registers graceful shutdown hook while leaving TCP listener lifecycle to the host', async () => {
    const handlers = new Set();
    let removed = 0;
    const tcpHandlers = new Map();
    const server = { shutdownHandlers: handlers, config: { get: () => ({}) }, tcp: { handlers: tcpHandlers } };
    const api = await smtp.init(server);
    api.port = 25;
    api.handler = () => {};
    tcpHandlers.set(25, { onConnection: api.handler });
    assert.equal(handlers.size, 1);
    await [...handlers][0]();
    assert.equal(tcpHandlers.has(25), true, 'SMTP does not alter shared TCP lifecycle');
    await api.close();
    assert.equal(handlers.size, 0);
});
test('preserves repeated headers, folding and original bytes', async () => {
    const api = await smtp.init({});
    const result = api.parse(raw);
    assert.deepEqual(result.headers.slice(0, 2), [{name:'received',value:'first'}, {name:'received',value:'second'}]);
    assert.equal(result.headers[2].value, 'a b');
    assert.deepEqual(Buffer.from(result.raw.data, 'base64'), raw);
    assert.equal(Buffer.from(result.body.data, 'base64').toString(), 'hello\r\n');
    assert.deepEqual(JSON.parse(JSON.stringify(result)), result);
});
test('rejects invalid header framing', async () => {
    const api = await smtp.init({});
    for (const input of ['bad', 'bad\r\n\r\n', ' continuation\r\n\r\n', 'bad name: x\r\n\r\n']) assert.throws(() => api.parse(Buffer.from(input)));
});
test('outbound rejects invalid input', async () => {
    const api = await smtp.init({});
    await assert.rejects(api.send({}), /Authorize/);
});
test('outbound API requires CoCreate authorization before transport', async () => {
    let checked;
    const api = await smtp.init({ authorize: { async request(request) { checked=request; return { ...request, authorize:false }; } } });
    await assert.rejects(api.send({envelope:{from:null,to:['b@example.net']}},{hostname:'mail.example.org',authorization:{organizationId:'org',host:'example.org'}}), {code:'AUTHORIZATION_DENIED'});
    assert.equal(checked.api,'smtp');
    assert.equal(checked.execute,'smtp.send');
    assert.deepEqual(checked.recipients,['b@example.net']);
});

import { parseMessage, serializeMessage, getHeaderValues } from '../src/core/message.js';
test('envelope is independent of message headers and preserves null reverse path', () => {
    const envelope = { from: null, to: ['actual@example.org'] };
    const object = parseMessage(Buffer.from('To: other@example.org\r\n\r\nbody'), { envelope });
    assert.deepEqual(object.envelope, envelope);
    envelope.to.push('another@example.org');
    assert.equal(object.envelope.to.length, 1);
    assert.throws(() => parseMessage(raw, { envelope: { from: 'a\r\nb', to: ['x'] } }));
});
test('shared serializer preserves ordered repeated headers, threading and binary body', () => {
    const source = Buffer.concat([Buffer.from('Received: one\r\nReceived: two\r\nMessage-ID: <a@example.org>\r\nIn-Reply-To: <b@example.org>\r\nReferences: <b@example.org> <c@example.org>\r\n\r\n'), Buffer.from([0,255,13,10])]);
    const object = parseMessage(source);
    const result = parseMessage(serializeMessage(object));
    assert.deepEqual(result.headers, object.headers);
    assert.deepEqual(result.body, object.body);
    assert.deepEqual(getHeaderValues(result, 'Received'), ['one','two']);
    assert.deepEqual(getHeaderValues(result, 'references'), ['<b@example.org> <c@example.org>']);
});
test('serialization uses edited headers rather than stale raw', () => {
    const object = parseMessage(raw);
    object.headers[2].value = 'edited';
    assert.deepEqual(getHeaderValues(parseMessage(serializeMessage(object)), 'subject'), ['edited']);
});
test('rejects header injection and invalid base64', () => {
    const object = parseMessage(raw);
    object.headers[0].value = 'x\r\nBcc: y';
    assert.throws(() => serializeMessage(object));
    assert.throws(() => parseMessage(Buffer.from('Subject: x\ny\r\n\r\n')));
    assert.throws(() => serializeMessage({headers: [], body: {encoding:'base64',data:'!'}}));
});
test('supports empty header section and empty body', () => {
    const object = parseMessage(Buffer.from('\r\n'));
    assert.deepEqual(object.headers, []);
    assert.equal(object.body.data, '');
    assert.deepEqual(serializeMessage(object), Buffer.from('\r\n'));
});

import { parseMime } from '../src/core/mime.js';
import { utils } from './mocks/utils.js';
const mime = (source, options = {}) => parseMime(parseMessage(Buffer.from(source)), {utils, ...options});
test('MIME requires explicit Utils codecs', () => assert.throws(() => parseMime(parseMessage(raw)), /Utils/));
test('quoted printable text and charset', () => {
    assert.equal(mime('Content-Type: text/plain; charset=utf-8\r\nContent-Transfer-Encoding: quoted-printable\r\n\r\ncaf=C3=A9=\r\n!').text, 'café!');
});
test('nested multipart, attachment and content ID', () => {
    const result = mime('Content-Type: multipart/mixed; boundary="a+b"\r\n\r\npreamble\r\n--a+b\r\nContent-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\n\r\nplain\r\n--b\r\nContent-Type: text/html\r\n\r\n<p>html</p>\r\n--b--\r\n--a+b\r\nContent-Type: image/png\r\nContent-Disposition: inline; filename="a;b.png"\r\nContent-ID: <image>\r\nContent-Transfer-Encoding: base64\r\n\r\nAP8=\r\n--a+b--\r\nepilogue');
    assert.equal(result.parts[0].parts[0].text,'plain');
    assert.equal(result.parts[0].parts[1].text,'<p>html</p>');
    assert.equal(result.parts[1].content.data,'AP8=');
    assert.equal(result.parts[1].contentId,'<image>');
    assert.equal(result.parts[1].disposition.parameters[0].value,'a;b.png');
});
test('rejects malformed MIME and limits nesting', () => {
    for (const source of ['Content-Transfer-Encoding: base64\r\n\r\n!!!','Content-Transfer-Encoding: quoted-printable\r\n\r\n=X','Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\n\r\nbody','Content-Type: text/plain\r\nContent-Type: text/html\r\n\r\nx']) assert.throws(() => mime(source));
    assert.throws(() => mime('\r\nx',{maxParts:0}), /limit/);
});
test('unsupported charset retains bytes', () => {
    const result = mime('Content-Type: text/plain; charset=unknown-charset\r\n\r\nabc');
    assert.equal(result.content.data,'YWJj'); assert.ok(result.textError);
});

test('projects external message identity without generating internal ID', () => {
    const object = parseMessage(Buffer.from('Message-ID: <Ab.C@example.org>\r\nIn-Reply-To: <a@example.org> <b@example.org>\r\nReferences: <root@example.org>\r\n <a@example.org>\r\n\r\nbody'));
    assert.equal(object.messageId, '<Ab.C@example.org>');
    assert.deepEqual(object.inReplyTo, ['<a@example.org>', '<b@example.org>']);
    assert.deepEqual(object.references, ['<root@example.org>', '<a@example.org>']);
    assert.equal(Object.hasOwn(object, '_id'), false);
});
test('missing or ambiguous message identity is not invented', () => {
    for (const header of ['', 'Message-ID: <a@example.org> <b@example.org>\r\n', 'Message-ID: <a@example.org>\r\nMessage-ID: <a@example.org>\r\n', 'Message-ID: invalid <a@example.org>\r\n']) {
        const source = Buffer.from(header + '\r\nbody');
        const object = parseMessage(source);
        assert.equal(object.messageId, null);
        assert.deepEqual(Buffer.from(object.raw.data, 'base64'), source);
    }
});
test('identity projection is derived from headers on reparse', () => {
    const object = parseMessage(raw);
    object.headers.find(h => h.name === 'message-id').value = '<new@example.org>';
    assert.equal(parseMessage(serializeMessage(object)).messageId, '<new@example.org>');
});
