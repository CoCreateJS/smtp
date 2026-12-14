import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import path from 'node:path';
import DB from '../../db/src/server/index.js';
import smtp from '../src/index.js';
import { createStorage } from '../src/inbound/storage.js';

test('actual CoCreate DB stores and recovers unified email while SMTP waits for durability confirmation',{timeout:10000},async()=>{
    const basePath=await mkdtemp(path.join(tmpdir(),'cocreate-smtp-db-'));
    const scope={organizationId:'smtp-integration-org',host:'mail.integration.test'};
    const server={config:{get:()=>({enabled:false})},shutdownHandlers:new Set()};
    let db;
    try{
        db=await DB.init(server,{prompt:false,basePath});
        const getOrganizationId=db.getOrganizationId.bind(db);
        db.getOrganizationId=async({host})=>host===scope.host?scope.organizationId:getOrganizationId({host});
        server.db=db;
        const api=await smtp.init(server);
        const email=api.parse(Buffer.from('From: sender@outside.test\r\nTo: recipient@mail.integration.test\r\nMessage-ID: <db-roundtrip@outside.test>\r\nSubject: Stored\r\nContent-Type: text/plain; charset=utf-8\r\n\r\nfull object'),{envelope:{from:'sender@outside.test',to:['recipient@mail.integration.test']}});
        let createResponse,createRequest;
        const storage=createStorage(server,{
            storage:'test',database:'app',array:'emails',authorizeRecipient:()=>true,
            confirmDurability:async(response,request)=>{createResponse=response;createRequest=request;return false;}
        });
        const acceptedScope=await storage.authorizeRecipient(email.envelope.to[0],{from:email.envelope.from});
        assert.deepEqual(acceptedScope,scope);
        assert.equal(await storage.accept(email,acceptedScope),false,'logical DB success alone must not acknowledge SMTP durability');
        assert.equal(createResponse.success,true);
        assert.equal(createRequest.object.messageId,email.messageId);
        const request={organizationId:scope.organizationId,storage:'test',database:'app',array:'emails'};
        const uuid=createResponse.object[0].uuid;
        const read=await db.execute({...request,execute:'db.object.read',object:{uuid}});
        assert.equal(read.success,true,read.error?.join('; '));
        assert.equal(read.object.length,1);
        assert.equal(read.object[0].messageId,email.messageId);
        assert.deepEqual(read.object[0].to,email.to);
        assert.equal(read.object[0].text,email.text);
        assert.deepEqual(read.object[0].attachments,email.attachments);
        await db.persistence?.close(); await db.trees.close(); db=undefined;

        const recovered=await DB.init(server,{prompt:false,basePath});
        try{
            const result=await recovered.execute({...request,execute:'db.object.read',object:{uuid}});
            assert.equal(result.success,true,result.error?.join('; '));
            assert.equal(result.object.length,1);
            assert.equal(result.object[0].raw.data,email.raw.data);
            assert.deepEqual(result.object[0].references,email.references);
        }finally{await recovered.persistence?.close();await recovered.trees.close();}
    }finally{
        if(db){await db.persistence?.close();await db.trees.close();}
        await rm(basePath,{recursive:true,force:true});
        await server.smtp?.close?.();
    }
});
