import { BlockList, isIP } from 'node:net';
import { resolveTxt, resolve4, resolve6, resolveMx, reverse } from 'node:dns/promises';
import { verifyDkim } from './authentication.js';
const validDomain = s => typeof s === 'string' && s.length <= 253 && s.split('.').every(x => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/i.test(x));
const mailboxDomain = s => typeof s === 'string' && /^[^@<>\s]+@[^@<>\s]+$/.test(s) ? s.split('@')[1].toLowerCase() : undefined;
async function txt(name, lookup, timeout) {
    let timer;
    try { return (await Promise.race([lookup(name), new Promise((_, reject) => { timer = setTimeout(() => reject(Error('DNS timeout')), timeout); })])).map(r => r.join('')); }
    catch(e) { if (['ENODATA','ENOTFOUND'].includes(e.code)) return []; throw e; }
    finally { clearTimeout(timer); }
}
// Shared lookup budget and deadline across recursive SPF evaluation.
export async function verifySpf({ from, helo, remoteAddress }, { lookup = resolveTxt, a = resolve4, aaaa = resolve6, mx = resolveMx, ptr = reverse, timeout = 5000 } = {}) {
    const domain = from === null ? helo?.toLowerCase() : mailboxDomain(from);
    const identity = from === null ? 'helo' : 'mailfrom';
    const ip = remoteAddress?.replace(/^::ffff:(?=\d+\.)/i, '');
    const family = isIP(ip), deadline = Date.now() + timeout;
    let budget = 10, voids = 0;
    const fail = status => { throw Object.assign(Error(status), { status }); };
    async function dns(fn, name) {
        let timer, records;
        try {
            records = await Promise.race([Promise.resolve().then(()=>fn(name)), new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('timeout')), Math.max(0,deadline-Date.now()));})]);
        } catch(e) { if(['ENODATA','ENOTFOUND'].includes(e.code)) records=[]; else fail('temperror'); }
        finally { clearTimeout(timer); }
        if(!records.length && ++voids>2) fail('permerror');
        return records;
    }
    const charge = () => { if(--budget<0) fail('permerror'); };
    function matches(address,bits) {
        if(isIP(address)!==family) return false;
        const block=new BlockList(), type=family===4?'ipv4':'ipv6';
        try { block.addSubnet(address,bits,type); } catch { fail('permerror'); }
        return block.check(ip,type);
    }
    async function validatedNames() {
        const names = (await dns(ptr, ip)).slice(0, 10), result = [];
        for (const name of names) {
            if (!validDomain(name)) continue;
            if ((await dns(family === 4 ? a : aaaa, name)).some(address => matches(address, family === 4 ? 32 : 128))) result.push(name.toLowerCase());
        }
        return result;
    }
    async function expand(spec, name) {
        const sender = from === null ? `postmaster@${domain}` : from;
        let result = '';
        for (let i = 0; i < spec.length; i++) {
            if (spec[i] !== '%') { result += spec[i]; continue; }
            const c = spec[++i];
            if (c === '%') { result += '%'; continue; }
            if (c === '_') { result += ' '; continue; }
            if (c === '-') { result += '%20'; continue; }
            if (c !== '{') fail('permerror');
            const end = spec.indexOf('}', i + 1);
            if (end < 0) fail('permerror');
            const m = /^([slodipvh])(\d*)(r?)([.\-+,/_=]*)$/i.exec(spec.slice(i + 1, end));
            if (!m) fail('permerror');
            const [, letter, count, rev, delimiters] = m;
            const key = letter.toLowerCase();
            let value = {s:sender,l:sender.split('@')[0],o:domain,d:name,h:helo,v:family===4?'in-addr':'ip6',i:ip}[key];
            if (key === 'i' && family === 6) {
                const halves = ip.split('::');
                const left = halves[0].split(':').filter(Boolean), right = (halves[1]??'').split(':').filter(Boolean);
                if (ip.includes('.')) fail('not-evaluated');
                value = [...left,...Array(8-left.length-right.length).fill('0'),...right].map(x=>x.padStart(4,'0')).join('').split('').join('.');
            }
            if (key === 'p') { const names = await validatedNames(); value = names.find(x=>x===name)||names.find(x=>x.endsWith('.'+name))||names[0]||'unknown'; }
            if (typeof value !== 'string' || count && Number(count)===0) fail('permerror');
            let parts = value.split(new RegExp('['+(delimiters||'.').replace(/[-/]/g,'\\$&')+']'));
            if (rev) parts.reverse();
            if (count) parts = parts.slice(-Number(count));
            value = parts.join('.');
            result += letter===key ? value : encodeURIComponent(value).replace(/[!'()*]/g,c=>'%'+c.charCodeAt(0).toString(16).toUpperCase());
            i = end;
        }
        while (result.length > 253 && result.includes('.')) result = result.slice(result.indexOf('.')+1);
        return result.toLowerCase();
    }
    async function evaluate(name, stack=[]) {
        name=name.toLowerCase();
        if(!validDomain(name)||stack.includes(name)) fail('permerror');
        const records=(await dns(lookup,name)).map(r=>r.join('')).filter(r=>/^v=spf1(?: |$)/i.test(r));
        if(!records.length) return 'none';
        if(records.length!==1) fail('permerror');
        const terms=[], modifiers=new Map();
        for(const term of records[0].trim().split(/ +/).slice(1)) {
            const mod=/^([a-z][a-z0-9_.-]*)=(.+)$/i.exec(term);
            if(mod) { const k=mod[1].toLowerCase(); if(modifiers.has(k)) fail('permerror'); modifiers.set(k,mod[2]); continue; }
            const m=/^([+?~-]?)(all|ip4|ip6|include|a|mx|exists|ptr)(?::([^/]+))?(?:\/(\d+))?(?:\/\/(\d+))?$/i.exec(term);
            if(!m) fail('permerror');
            const [,qual,k,arg,v4,v6]=m, kind=k.toLowerCase();
            if(kind==='all'&&(arg||v4||v6)||['include','exists'].includes(kind)&&(!arg||v4||v6)||kind==='ptr'&&(v4||v6)) fail('permerror');
            if(['ip4','ip6'].includes(kind)&&(isIP(arg)!==Number(kind[2])||v6!==undefined||Number(v4??0)>(kind==='ip4'?32:128))) fail('permerror');
            if(['a','mx'].includes(kind)&&(Number(v4??0)>32||Number(v6??0)>128)) fail('permerror');
            terms.push({qual,kind,arg,v4,v6});
        }
        for(const {qual,kind,arg,v4,v6} of terms) {
            let match=false;
            if(kind==='all') match=true;
            else if(kind==='ip4'||kind==='ip6') match=family===Number(kind[2])&&matches(arg,Number(v4??(family===4?32:128)));
            else {
                charge(); const target=await expand(arg??name,name);
                if(!validDomain(target)) fail('permerror');
                if(kind==='include') { const r=await evaluate(target,[...stack,name]); if(r==='none') fail('permerror'); match=r==='pass'; }
                else if(kind==='ptr') match=(await validatedNames()).some(n=>n===target||n.endsWith('.'+target));
                else if(kind==='exists') match=(await dns(a,target)).length>0;
                else {
                    const hosts=kind==='mx'?(await dns(mx,target)).map(r=>r.exchange):[target];
                    if(hosts.length>10) fail('permerror');
                    for(const host of hosts) {
                        if(host==='.'||host==='') continue;
                        if(!validDomain(host)) fail('permerror');
                        const addresses=await dns(family===4?a:aaaa,host);
                        if(addresses.some(address=>matches(address,Number(family===4?v4??32:v6??128)))) {match=true;break;}
                    }
                }
            }
            if(match) return ({'+':'pass','-':'fail','~':'softfail','?':'neutral','':'pass'})[qual];
        }
        if(modifiers.has('redirect')) { charge(); const target=await expand(modifiers.get('redirect'),name); const r=await evaluate(target,[...stack,name]); if(r==='none') fail('permerror'); return r; }
        return 'neutral';
    }
    let status;
    try { status=!validDomain(domain)||!family?'permerror':await evaluate(domain); } catch(e) { status=e.status??'temperror'; }
    return {status,domain,identity};
}
// Relaxed alignment requires a trusted organizational-domain resolver.
export async function verifyDmarc(headers, spf, dkim, { lookup = resolveTxt, timeout = 5000, organizationalDomain } = {}) {
    const from = headers.filter(h=>h.name.toLowerCase()==='from');
    const value = from.length===1 ? from[0].value.trim() : '';
    const domain = mailboxDomain(value) ?? mailboxDomain(/^[^<>]*<([^<>]+)>$/.exec(value)?.[1]);
    if (!validDomain(domain)) return {status:'not-evaluated',reason:'Unsupported From syntax'};
    let records, policyDomain=domain, org;
    try {
        if (organizationalDomain) { org=await organizationalDomain(domain); if (!validDomain(org)||!(domain===org||domain.endsWith('.'+org))) throw Error('Invalid organizational domain'); }
        records=(await txt('_dmarc.'+domain,lookup,timeout)).filter(r=>/^v=DMARC1(?:\s*;|$)/.test(r));
        if (!records.length && org && org!==domain) { policyDomain=org; records=(await txt('_dmarc.'+org,lookup,timeout)).filter(r=>/^v=DMARC1(?:\s*;|$)/.test(r)); }
    }
    catch { return {status:'temperror',domain}; }
    if (!records.length) return {status:org?'none':'not-evaluated',domain};
    if (records.length!==1) return {status:'permerror',domain};
    const tags=Object.create(null);
    for(const part of records[0].split(';')) { if(!part.trim()) continue; const m=/^\s*([a-z]+)\s*=\s*([^;]+?)\s*$/.exec(part); if(!m||Object.hasOwn(tags,m[1])) return {status:'permerror',domain}; tags[m[1]]=m[2]; }
    if(!['none','quarantine','reject'].includes(tags.p)||['aspf','adkim'].some(k=>tags[k]&&!['r','s'].includes(tags[k]))) return {status:'permerror',domain};
    if (tags.sp && !['none','quarantine','reject'].includes(tags.sp)) return {status:'permerror',domain};
    const result={domain,policyDomain,policy:policyDomain!==domain?(tags.sp??tags.p):tags.p};
    async function aligned(candidate, mode) {
        if (!validDomain(candidate)) return false;
        candidate=candidate.toLowerCase();
        if (candidate===domain) return true;
        if (mode==='s') return false;
        if (!org) return undefined;
        const other=await organizationalDomain(candidate);
        if (!validDomain(other)||!(candidate===other||candidate.endsWith('.'+other))) throw Error('Invalid organizational domain');
        return other===org;
    }
    try {
        const checks=[];
        if (spf.status==='pass') checks.push(await aligned(spf.domain,tags.aspf));
        for (const d of dkim) if(d.status==='pass') checks.push(await aligned(d.domain,tags.adkim));
        if(checks.includes(true)) return {...result,status:'pass'};
        if ([spf,...dkim].some(x=>x.status==='temperror')) return {...result,status:'temperror'};
        if(checks.includes(undefined)||[spf,...dkim].some(x=>x.status==='not-evaluated')) return {...result,status:'not-evaluated'};
        return {...result,status:'fail'};
    } catch { return {...result,status:'temperror'}; }
}
export async function authenticate(raw, object, context, options) {
    const dkim=options.dkim===true?await verifyDkim(raw):[{status:'not-evaluated'}];
    const spf=options.spf===true?await verifySpf({...context,from:object.envelope.from}):{status:'not-evaluated'};
    const dmarc=options.dmarc===true?await verifyDmarc(object.headers,spf,dkim,{organizationalDomain:options.organizationalDomain}):{status:'not-evaluated'};
    return {dkim,spf,dmarc};
}
