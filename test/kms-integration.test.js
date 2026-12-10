import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash, createPublicKey, verify as cryptoVerify } from 'node:crypto';
import net from 'node:net';
import smtp from '../src/index.js';
import KMS from '../../kms/src/index.js';
import Authorize from '../../authorize/src/index.js';
import Evaluate from '../../evaluate/src/server.js';
import { verifyDkim } from '../src/core/authentication.js';

const scope={organizationId:'org-mail',host:'mail.example.test',userId:'smtp-user'};
const message={
    from:{address:'sender@example.test'},
    to:[{address:'to@example.net'}],
    cc:[{address:'copy@example.net'}],
    bcc:[{address:'hidden@example.net'}],
    subject:'Managed DKIM integration',text:'signed message'
};

function independentDkimVerify(raw,dnsRecord){
    const wire=raw.toString('latin1'),split=wire.indexOf('\r\n\r\n');
    assert.notEqual(split,-1);
    const physical=wire.slice(0,split).split('\r\n');
    const headers=[];
    for(const line of physical){
        if(/^[ \t]/.test(line)) headers.at(-1).raw+=' '+line.trim();
        else {const i=line.indexOf(':');headers.push({name:line.slice(0,i).toLowerCase(),raw:line});}
    }
    const signatureIndex=headers.findIndex(h=>h.name==='dkim-signature');
    assert.notEqual(signatureIndex,-1);
    const signatureValue=headers[signatureIndex].raw.slice(headers[signatureIndex].raw.indexOf(':')+1).replace(/\s+/g,' ');
    const tags=Object.fromEntries(signatureValue.split(';').map(part=>/^\s*([^=\s]+)\s*=\s*(.*?)\s*$/.exec(part)).filter(Boolean).map(match=>[match[1],match[2]]));
    const body=wire.slice(split+4).split('\r\n').map(line=>line.replace(/[\t ]+/g,' ').replace(/[\t ]+$/,'')).join('\r\n').replace(/(?:\r\n)+$/,'');
    const canonicalBody=body?`${body}\r\n`:'';
    assert.equal(createHash('sha256').update(canonicalBody,'latin1').digest('base64'),tags.bh);
    const canonicalHeader=rawHeader=>{
        const i=rawHeader.indexOf(':');
        return `${rawHeader.slice(0,i).toLowerCase()}:${rawHeader.slice(i+1).replace(/\r\n[ \t]/g,' ').replace(/[\t ]+/g,' ').trim()}`;
    };
    const used=new Set([signatureIndex]),selected=[];
    for(const name of tags.h.split(':')){
        for(let i=headers.length-1;i>=0;i--) if(headers[i].name===name&&!used.has(i)){used.add(i);selected.push(canonicalHeader(headers[i].raw));break;}
    }
    const signatureHeader=canonicalHeader(headers[signatureIndex].raw).replace(/\bb=[^;]*/,'b=');
    const signed=Buffer.from([...selected,signatureHeader].join('\r\n'),'latin1');
    const keyBytes=Buffer.from(dnsRecord.match(/\bp=([^;]+)/)[1],'base64');
    const key=tags.a==='ed25519-sha256'
        ? createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),keyBytes]),format:'der',type:'spki'})
        : createPublicKey({key:keyBytes,format:'der',type:'spki'});
    const signature=Buffer.from(tags.b.replace(/[\t ]/g,''),'base64');
    const input=tags.a==='ed25519-sha256'?createHash('sha256').update(signed).digest():signed;
    const valid=cryptoVerify(tags.a==='ed25519-sha256'?null:'RSA-SHA256',input,key,signature);
    return {valid,input};
}

function serverFixture({actualAuthorization=true}={}){
    const records=new Map(),authorization=[];
    const permission={uuid:scope.userId,type:'user',status:'active',authorize:{'$payload.authorize':true}};
    const server={
        config:{get:()=>({enabled:false})},
        shutdownHandlers:new Set(),
        db:{async execute(request){
            assert.equal(request.organizationId,scope.organizationId);
            assert.equal(request.host,scope.host);
            if(request.execute==='db.object.read'&&request.filter?.query?.$or){
                const matching=request.filter.query.$or.some(item=>item.uuid===scope.userId&&item.type==='user');
                return {object:matching?[permission]:[]};
            }
            if(request.execute==='db.object.create'){
                records.set(request.object.uuid,structuredClone(request.object));
                return {object:[structuredClone(request.object)]};
            }
            assert.equal(request.execute,'db.object.read');
            const query=request.filter?.query;
            const values=query?.$or ? [...records.values()].filter(record=>query.$or.some(item=>Object.entries(item).every(([k,v])=>record[k]===v))) :
                request.object?.uuid ? [records.get(request.object.uuid)].filter(Boolean) : [];
            return {object:structuredClone(values)};
        }}
    };
    if(actualAuthorization){
        server.evaluate=Evaluate.init(server);
        const implementation=Authorize.init(server);
        server.authorize={async request(input){authorization.push({...input});return implementation.request(input);}};
    } else server.authorize={async request(input){
        authorization.push({...input});
        input.authorize=!(input.execute==='kms.signDkim'&&server.denyKmsSign);
        return input;
    }};
    server.kms=KMS.init(server);
    return {server,authorization,records};
}

async function receiver(t){
    let received='';
    const listener=net.createServer(socket=>{
        socket.write('220 receiver.test ESMTP\r\n');
        let input='',data=false,body=[];
        socket.on('data',chunk=>{
            input+=chunk.toString('latin1'); let end;
            while((end=input.indexOf('\r\n'))>=0){
                const line=input.slice(0,end);input=input.slice(end+2);
                if(data){
                    if(line==='.') {data=false;received=body.join('\r\n')+'\r\n';socket.write('250 accepted\r\n');}
                    else body.push(line.startsWith('..')?line.slice(1):line);
                } else if(line.startsWith('EHLO')) socket.write('250 receiver.test\r\n');
                else if(line==='DATA'){data=true;body=[];socket.write('354 continue\r\n');}
                else if(line==='QUIT') socket.end('221 bye\r\n');
                else socket.write('250 ok\r\n');
            }
        });
    });
    await new Promise(resolve=>listener.listen(0,'127.0.0.1',resolve));
    t.after(()=>new Promise(resolve=>listener.close(resolve)));
    return {listener,get message(){return Buffer.from(received,'latin1');}};
}

for(const algorithm of ['rsa-sha256','ed25519-sha256']) test(`injected CoCreate KMS signs and publishes ${algorithm} DKIM`,{timeout:10000},async t=>{
    const {server,authorization}=serverFixture();
    const kmsKey=await server.kms.create({...scope,identifier:`smtp-${algorithm}`,algorithm,purpose:'dkim',dkim:{domain:'example.test',selector:'mail'}});
    assert.match(kmsKey.key.publicKey,/BEGIN PUBLIC KEY/);
    assert.doesNotMatch(kmsKey.key.publicKey,/PRIVATE KEY/);
    assert.equal(Object.hasOwn(kmsKey,'privateKey'),false);
    const publicKey=await server.kms.readDkimPublicKey({...scope,uuid:kmsKey.uuid,domain:'example.test',selector:'mail'});
    assert.ok(publicKey.record.startsWith('v=DKIM1;'));
    let kmsInput,kmsRequest;
    const signDkim=server.kms.signDkim.bind(server.kms);
    server.kms.signDkim=async input=>{kmsRequest={...input,data:undefined};kmsInput=Buffer.from(input.data);return signDkim(input);};
    server.smtp=await smtp.init(server);
    const mta=await receiver(t);
    const response=await server.smtp.send(message,{
        hostname:'mail.example.test',allowPlaintext:true,port:25,
        authorization:scope,
        dkim:{keyId:kmsKey.uuid,domain:'example.test',selector:'mail',algorithm},
        resolver:{resolveMx:async()=>[{priority:10,exchange:'mx.example.net'}]},
        connect:()=>net.createConnection(mta.listener.address().port,'127.0.0.1')
    });
    assert.ok(response.recipients.every(item=>item.status==='delivered'));
    const signature=await verifyDkim(mta.message,{lookup:async()=>[[publicKey.record]]});
    assert.equal(signature[0].status,'pass');
    const independent=independentDkimVerify(mta.message,publicKey.record);
    assert.deepEqual(kmsInput,independent.input);
    assert.equal(independent.valid,true);
    assert.equal(response.message.headers.some(header=>header.name==='dkim-signature'),true);
    assert.equal(response.message.raw.data, mta.message.toString('base64'));
    const text=mta.message.toString('latin1');
    assert.match(text,/to: to@example\.net/i);
    assert.match(text,/cc: copy@example\.net/i);
    assert.doesNotMatch(text,/hidden@example\.net/);
    assert.ok(authorization.some(item=>item.api==='smtp'&&item.execute==='smtp.send'&&item.signingKeyId===kmsKey.uuid&&item.signingSelector==='mail'));
    assert.ok(authorization.some(item=>item.api==='kms'&&item.execute==='kms.signDkim'&&item.key===kmsKey.uuid));
    assert.equal(Object.hasOwn(kmsRequest,'privateKey'),false);
    assert.equal(Object.hasOwn(kmsRequest,'key'),false);
    assert.doesNotMatch(JSON.stringify(response),/BEGIN (RSA )?PRIVATE KEY/);
    assert.equal(response.message.messageId.startsWith('<'),true);
});

test('managed DKIM requires injected KMS and fails when key signing is unauthorized',async()=>{
    const messageWire={envelope:{from:'a@example.org',to:['b@example.net']},headers:[{name:'from',value:'a@example.org'}],body:{encoding:'base64',data:''}};
    const noKms=await smtp.init({authorize:{request:async request=>({...request,authorize:true})}});
    await assert.rejects(noKms.send(messageWire,{authorization:scope,hostname:'mail.example.test',dkim:{keyId:'missing',domain:'example.test',selector:'mail'}}),/server\.kms\.signDkim/);

    const {server}=serverFixture({actualAuthorization:false});
    const key=await server.kms.create({...scope,identifier:'denied-key',algorithm:'rsa-sha256',purpose:'dkim',dkim:{domain:'example.test',selector:'mail'}});
    server.denyKmsSign=true;
    server.smtp=await smtp.init(server);
    await assert.rejects(server.smtp.send(messageWire,{authorization:scope,hostname:'mail.example.test',dkim:{keyId:key.uuid,domain:'example.test',selector:'mail',algorithm:'rsa-sha256'},connect:()=>assert.fail('must fail before transport')}),{code:'AUTHORIZATION_DENIED'});
});

test('managed DKIM rejects missing keys and mismatched domain-selector scope before transport',async()=>{
    const {server}=serverFixture();
    const key=await server.kms.create({...scope,identifier:'scope-key',algorithm:'ed25519-sha256',purpose:'dkim',dkim:{domain:'example.test',selector:'mail'}});
    server.smtp=await smtp.init(server);
    const options={authorization:scope,hostname:'mail.example.test',dkim:{keyId:key.uuid,domain:'wrong.example.test',selector:'mail',algorithm:'ed25519-sha256'},connect:()=>assert.fail('must fail before transport')};
    await assert.rejects(server.smtp.send({envelope:{from:'a@example.org',to:['b@example.net']},headers:[{name:'from',value:'a@example.org'}],body:{encoding:'base64',data:''}},options),/scope or algorithm/);
    await assert.rejects(server.smtp.send({envelope:{from:'a@example.org',to:['b@example.net']},headers:[{name:'from',value:'a@example.org'}],body:{encoding:'base64',data:''}},{...options,dkim:{...options.dkim,keyId:'missing-key',domain:'example.test'}}),/scope or algorithm/);
});
