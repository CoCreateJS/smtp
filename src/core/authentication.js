import { createHash, createPublicKey, verify } from 'node:crypto';
import { resolveTxt } from 'node:dns/promises';

function tags(value) {
    const result = Object.create(null);
    for (const item of value.split(';')) {
        if (!item.trim()) continue;
        const m = /^\s*([a-z][a-z0-9_]*)\s*=\s*([\s\S]*?)\s*$/.exec(item);
        if (!m || Object.hasOwn(result, m[1])) throw Error('Invalid DKIM tags');
        result[m[1]] = m[2];
    }
    return result;
}
const domain = s => typeof s === 'string' && s.length <= 253 && s.split('.').every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x));
const compact = s => s.replace(/[ \t\r\n]/g, '');
function base64(s) {
    s = compact(s);
    if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(s)) throw Error('Invalid base64');
    return Buffer.from(s, 'base64');
}
function relaxedHeader(h) {
    const i = h.indexOf(':');
    return h.slice(0,i).toLowerCase() + ':' + h.slice(i+1).replace(/\r\n(?=[ \t])/g,'').replace(/[ \t]+/g,' ').replace(/^ | $/g,'');
}
function bodyCanonical(body, mode) {
    if (mode === 'relaxed') body = body.split('\r\n').map(l => l.replace(/[ \t]+/g,' ').replace(/ $/,'')).join('\r\n');
    body = body.replace(/(?:\r\n)+$/,'');
    return body ? body+'\r\n' : mode === 'simple' ? '\r\n' : '';
}
// Bounded initial RSA-SHA256 DKIM verifier. Unsupported features never pass.
export async function verifyDkim(raw, { lookup = resolveTxt, maxSignatures = 5, timeout = 5000 } = {}) {
    const wire = raw.toString('latin1'), split = wire.indexOf('\r\n\r\n');
    if (split < 0) return [{status:'permerror', reason:'Invalid framing'}];
    const headers = wire.slice(0,split).split(/\r\n(?![ \t])/);
    const names = headers.map(h => h.slice(0,h.indexOf(':')).toLowerCase());
    const results = [];
    for (let i=0;i<headers.length;i++) {
        if (names[i] !== 'dkim-signature') continue;
        if (results.length >= maxSignatures) { results.push({status:'neutral',reason:'Signature limit'}); break; }
        let t, timer;
        try {
            t = tags(headers[i].slice(headers[i].indexOf(':')+1).replace(/\r\n(?=[ \t])/g,''));
            const result = {domain:t.d, selector:t.s};
            if (t.v !== '1' || !domain(t.d) || !domain(t.s) || !t.h || !t.b || !t.bh) throw Error('Missing or invalid signature tags');
            if (!['rsa-sha256','ed25519-sha256'].includes(t.a) || t.l !== undefined || t.i !== undefined || (t.q && t.q !== 'dns/txt')) { results.push({...result,status:'neutral',reason:'Unsupported signature feature'}); continue; }
            const [hc,bc='simple',extra] = (t.c || 'simple/simple').split('/');
            if (extra || !['simple','relaxed'].includes(hc) || !['simple','relaxed'].includes(bc)) throw Error('Invalid canonicalization');
            const now = Math.floor(Date.now()/1000);
            if ((t.x !== undefined && (!/^\d+$/.test(t.x) || Number(t.x)<now)) || (t.t !== undefined && !/^\d+$/.test(t.t))) throw Error('Invalid signature time');
            const signed = t.h.split(':').map(x=>x.trim().toLowerCase());
            if (!signed.includes('from') || names.filter(n=>n==='from').length !== 1) throw Error('Invalid From coverage');
            const hash = createHash('sha256').update(bodyCanonical(wire.slice(split+4),bc),'latin1').digest();
            if (!hash.equals(base64(t.bh))) { results.push({...result,status:'fail',reason:'Body hash mismatch'}); continue; }
            const used = new Set([i]), selected=[];
            for (const name of signed) { for(let j=headers.length-1;j>=0;j--) if(names[j]===name&&!used.has(j)){used.add(j);selected.push(headers[j]);break;} }
            const sigHeader = headers[i].replace(/([;:]\s*b\s*=)[^;]*/i,'$1');
            const canon = hc==='relaxed'?relaxedHeader:x=>x;
            const input = selected.map(h=>canon(h)+'\r\n').join('')+canon(sigHeader);
            let records;
            try { records = await Promise.race([lookup(`${t.s}._domainkey.${t.d}`),new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('DNS timeout')),timeout);})]); }
            catch(e) { results.push({...result,status:['ENODATA','ENOTFOUND'].includes(e.code)?'permerror':'temperror',reason:'Key lookup failed'}); continue; }
            if(records.length!==1) throw Error('Ambiguous DKIM key');
            const k=tags(records[0].join(''));
            if ((k.v && k.v!=='DKIM1') || ((k.k || 'rsa') !== (t.a==='rsa-sha256'?'rsa':'ed25519')) || !k.p || (k.h && !k.h.split(':').includes('sha256')) || (k.s && !k.s.split(':').some(x=>x==='*'||x==='email'))) throw Error('Unsupported or revoked key');
            const bytes=base64(k.p), signature=base64(t.b), inputBytes=Buffer.from(input,'latin1');
            let valid;
            if(t.a==='ed25519-sha256') {
                if(bytes.length!==32 || signature.length!==64) throw Error('Invalid Ed25519 key or signature');
                const key=createPublicKey({key:Buffer.concat([Buffer.from('302a300506032b6570032100','hex'),bytes]),format:'der',type:'spki'});
                valid=verify(null,createHash('sha256').update(inputBytes).digest(),key,signature);
            } else {
                let key;
                try { key=createPublicKey({key:bytes,format:'der',type:'spki'}); }
                catch { key=createPublicKey({key:bytes,format:'der',type:'pkcs1'}); }
                if(key.asymmetricKeyType!=='rsa'||key.asymmetricKeyDetails.modulusLength<1024||key.asymmetricKeyDetails.modulusLength>4096) throw Error('Invalid RSA key size');
                valid=verify('RSA-SHA256',inputBytes,key,signature);
            }
            results.push({...result,status:valid?'pass':'fail'});
        } catch(e) { results.push({domain:t?.d,selector:t?.s,status:'permerror',reason:e.message}); }
        finally { clearTimeout(timer); }
    }
    return results.length?results:[{status:'none'}];
}

// Signing provider owns the private key. Input is canonicalized header bytes.
export async function signDkim(raw, {domain: d, selector: s, algorithm = 'rsa-sha256', sign} = {}) {
    if (!domain(d) || !domain(s) || !['rsa-sha256','ed25519-sha256'].includes(algorithm) || typeof sign !== 'function') throw Error('Invalid DKIM signing configuration');
    const wire = raw.toString('latin1'), split = wire.indexOf('\r\n\r\n');
    if (split < 0 || /\r(?!\n)|(?<!\r)\n/.test(wire)) throw Error('Invalid DKIM message framing');
    const headers = wire.slice(0,split).split(/\r\n(?![ \t])/);
    const names = headers.map(h=>h.slice(0,h.indexOf(':')).toLowerCase());
    if (names.filter(n=>n==='from').length!==1) throw Error('DKIM requires exactly one From');
    const selected = headers.filter((h,i)=>['from','to','cc','subject','date','message-id','reply-to','mime-version','content-type','content-transfer-encoding'].includes(names[i])).reverse();
    const signed = selected.map(h=>h.slice(0,h.indexOf(':')).toLowerCase());
    // Oversign From to detect insertion of a second field.
    signed.push('from');
    const bh = createHash('sha256').update(bodyCanonical(wire.slice(split+4),'relaxed'),'latin1').digest('base64');
    const header = `DKIM-Signature: v=1; a=${algorithm}; c=relaxed/relaxed;\r\n d=${d}; s=${s};\r\n h=${signed.join(':')};\r\n bh=${bh};\r\n b=`;
    const input = Buffer.from(selected.map(h=>relaxedHeader(h)+'\r\n').join('')+relaxedHeader(header),'latin1');
    const signature = await sign({algorithm, domain:d, selector:s, data:algorithm==='ed25519-sha256'?createHash('sha256').update(input).digest():input});
    if (!Buffer.isBuffer(signature) || signature.length<128 && algorithm==='rsa-sha256' || signature.length>512 || (algorithm==='ed25519-sha256'&&signature.length!==64)) throw Error('Invalid DKIM signature from provider');
    return Buffer.concat([Buffer.from(header+signature.toString('base64').match(/.{1,64}/g).join('\r\n ')+'\r\n','ascii'),raw]);
}
