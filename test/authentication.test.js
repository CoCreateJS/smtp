import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
import {verifyDkim} from '../src/core/authentication.js';
const {privateKey,publicKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const body='Hello\r\n';
const h='From: a@example.org\r\nSubject: Test\r\n';
const d='DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=test; h=from:subject; bh='+createHash('sha256').update(body).digest('base64')+'; b=';
const raw=Buffer.from(h+d+sign('RSA-SHA256',Buffer.from(h+d),privateKey).toString('base64')+'\r\n\r\n'+body);
const lookup=async()=>[['v=DKIM1; p='+publicKey.export({type:'spki',format:'der'}).toString('base64')]];
test('RSA DKIM verifies',async()=>assert.equal((await verifyDkim(raw,{lookup}))[0].status,'pass'));
test('body tampering fails',async()=>assert.equal((await verifyDkim(Buffer.from(raw.toString().replace('Hello','Other')),{lookup}))[0].status,'fail'));
test('header tampering fails',async()=>assert.equal((await verifyDkim(Buffer.from(raw.toString().replace('Subject: Test','Subject: Other')),{lookup}))[0].status,'fail'));
test('unsigned message none',async()=>assert.equal((await verifyDkim(Buffer.from(h+'\r\n'+body)))[0].status,'none'));
test('DNS failure temporary',async()=>assert.equal((await verifyDkim(raw,{lookup:async()=>{throw Error('offline')}}))[0].status,'temperror'));
test('RSA PKCS1 DNS key verifies',async()=>assert.equal((await verifyDkim(raw,{lookup:async()=>[['v=DKIM1; p='+publicKey.export({type:'pkcs1',format:'der'}).toString('base64')]]}))[0].status,'pass'));
test('Ed25519 SHA256 signature verifies and rejects tampering',async()=>{
 const pair=generateKeyPairSync('ed25519');
 const header=d.replace('rsa-sha256','ed25519-sha256');
 const signature=sign(null,createHash('sha256').update(h+header).digest(),pair.privateKey).toString('base64');
 const message=Buffer.from(h+header+signature+'\r\n\r\n'+body);
 const lookup=async()=>[['v=DKIM1; k=ed25519; p='+pair.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64')]];
 assert.equal((await verifyDkim(message,{lookup}))[0].status,'pass');
 assert.equal((await verifyDkim(Buffer.from(message.toString().replace('Subject: Test','Subject: Other')),{lookup}))[0].status,'fail');
});

test('outbound RSA signer round trips',async()=>{
 const {signDkim}=await import('../src/core/authentication.js');
 const signed=await signDkim(Buffer.from(h+'\r\n'+body),{domain:'example.org',selector:'test',sign:({data})=>sign('RSA-SHA256',data,privateKey)});
 assert.equal((await verifyDkim(signed,{lookup}))[0].status,'pass');
});
test('outbound Ed25519 signer round trips',async()=>{
 const {signDkim}=await import('../src/core/authentication.js');
 const pair=generateKeyPairSync('ed25519');
 const signed=await signDkim(Buffer.from(h+'\r\n'+body),{domain:'example.org',selector:'test',algorithm:'ed25519-sha256',sign:({data})=>sign(null,data,pair.privateKey)});
 assert.equal((await verifyDkim(signed,{lookup:async()=>[['v=DKIM1; k=ed25519; p='+pair.publicKey.export({type:'spki',format:'der'}).subarray(-32).toString('base64')]]}))[0].status,'pass');
});
test('signing provider receives domain and selector and rejects short RSA signature',async()=>{
 const {signDkim}=await import('../src/core/authentication.js');
 await assert.rejects(signDkim(Buffer.from(h+'\r\n'+body),{domain:'example.org',selector:'test',sign:({domain,selector,algorithm,data})=>{assert.equal(domain,'example.org');assert.equal(selector,'test');assert.equal(algorithm,'rsa-sha256');assert.ok(Buffer.isBuffer(data));return Buffer.alloc(64);}}),/Invalid DKIM signature/);
});
