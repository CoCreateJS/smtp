import test from 'node:test';
import assert from 'node:assert/strict';
import { createStorage } from '../src/inbound/storage.js';
const options = {storage:'production',database:'app',array:'emails',authorizeRecipient:()=>true,confirmDurability:()=>true};
function fixture(overrides={}, dbOverrides={}) {
    const requests=[];
    const db={getOrganizationId:async({host})=>host,execute:async request=>{requests.push(request);return {success:true};},...dbOverrides};
    return {requests, api:createStorage({db},{...options,...overrides})};
}
test('organization scoped create uses actual DB request shape',async()=>{
    const {api,requests}=fixture(); const scope=await api.authorizeRecipient('a@EXAMPLE.org',{});
    assert.deepEqual(scope,{host:'example.org',organizationId:'example.org'});
    const object={envelope:{from:null,to:['a@EXAMPLE.org']}};
    assert.equal(await api.accept(object,scope),true);
    assert.deepEqual(requests[0],{execute:'db.object.create',organizationId:'example.org',storage:'production',database:'app',array:'emails',object});
});
test('recipient policy denies unknown mailbox',async()=>{const {api}=fixture({authorizeRecipient:()=>false});assert.equal(await api.authorizeRecipient('a@example.org',{}),false);});
test('organization lookup error fails temporarily',async()=>{const {api}=fixture({}, {getOrganizationId:async()=>{throw new Error('unavailable');}});await assert.rejects(api.authorizeRecipient('a@example.org',{}));});
test('DB success is insufficient without durability confirmation',async()=>{const {api}=fixture({confirmDurability:()=>false});assert.equal(await api.accept({envelope:{to:['a@org']}}, {organizationId:'org'}),false);});
test('failed DB operation never invokes durability confirmation',async()=>{const {api}=fixture({confirmDurability:()=>assert.fail()}, {execute:async()=>({success:false})});assert.equal(await api.accept({envelope:{to:['a@org']}}, {organizationId:'org'}),false);});
test('missing policy or scope fails closed',()=>{assert.throws(()=>fixture({confirmDurability:undefined}));assert.throws(()=>fixture({array:undefined}));});

test('changed recipient host mapping prevents write',async()=>{
    let uuid='org'; const {api,requests}=fixture({}, {getOrganizationId:async()=>uuid});
    const scope=await api.authorizeRecipient('a@example.org',{}); uuid='other';
    assert.equal(await api.accept({envelope:{to:['a@example.org']}},scope),false);
    assert.equal(requests.length,0);
});
test('cross-organization envelope cannot reach DB',async()=>{
    const {api,requests}=fixture();
    assert.equal(await api.accept({envelope:{to:['a@org','b@other']}},{organizationId:'org'}),false);
    assert.equal(requests.length,0);
});
test('missing envelope cannot reach DB',async()=>{
    const {api,requests}=fixture(); assert.equal(await api.accept({}, {organizationId:'org'}),false); assert.equal(requests.length,0);
});
test('revoked recipient permission prevents write at DATA acceptance',async()=>{
    let allowed=true; const {api,requests}=fixture({authorizeRecipient:()=>allowed});
    const scope=await api.authorizeRecipient('a@example.org',{}); allowed=false;
    assert.equal(await api.accept({envelope:{to:['a@example.org']}},scope),false);
    assert.equal(requests.length,0);
});
test('durability confirmation receives exact create response and request',async()=>{
    const response={success:true,object:[{_id:'generated'}]}; let request;
    const {api}=fixture({confirmDurability:(result,input)=>{assert.equal(result,response);assert.equal(input,request);return true;}},{execute:async input=>{request=input;return response;}});
    assert.equal(await api.accept({envelope:{to:['a@org']}},{organizationId:'org'}),true);
});
