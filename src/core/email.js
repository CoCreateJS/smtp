import { parseMessage, getHeaderValues, serializeMessage, normalizeEnvelope } from './message.js';
import { parseMime } from './mime.js';

const singleton = new Set(['from','sender','to','cc','bcc','reply-to','subject','date','message-id','in-reply-to','references','mime-version']);
const clean = value => { value=String(value ?? ''); if(/[\r\n\0]/.test(value)) throw new TypeError('Invalid header value'); return value; };
const header = (headers, name) => headers.filter(h => h.name === name).map(h => h.value);
function decodeWords(value, utils) {
    return value.replace(/=\?([^?]+)\?([bq])\?([^?]*)\?=/gi, (whole, charset, mode, payload) => {
        try {
            const bytes = mode.toLowerCase() === 'b' ? Buffer.from(payload, 'base64') : Buffer.from(payload.replace(/_/g,' ').replace(/=([\da-f]{2})/gi,(_,x)=>String.fromCharCode(parseInt(x,16))), 'latin1');
            return utils.decodeContent({value:bytes,format:'text',charset,fatal:true});
        } catch { return whole; }
    });
}
function addresses(value, utils) {
    if (!value) return [];
    // Preserve mailbox order and display names; group syntax is represented as
    // an address-list entry with its member mailboxes, following RFC 5322.
    const out=[]; let token='', quote=false, angle=0, group=null;
    const push = () => {
        const part=token.trim(); token=''; if (!part) return;
        if (group) { if (part !== ';') group.addresses.push(...addresses(part,utils)); return; }
        const gm=/^([^:]+):$/.exec(part);
        if (gm) { group={name:decodeWords(gm[1].trim(),utils),addresses:[]}; out.push(group); return; }
        const m=/^(.*?)\s*<([^<>]+)>$/.exec(part); const address=(m?m[2]:part).trim();
        if (address) out.push({...(m&&m[1].trim()?{name:decodeWords(m[1].trim().replace(/^"|"$/g,''),utils)}:{}),address});
    };
    for (const ch of value) { if(ch==='"') quote=!quote; if(!quote&&ch==='<') angle++; if(!quote&&ch==='>') angle--;
        if(!quote&&!angle&&(ch===','||ch===';')) { if(ch===';'&&group){ if(token.trim())group.addresses.push(...addresses(token,utils)); token=''; group=null; } else push(); }
        else token+=ch;
    }
    push(); return out;
}
function decodeHeaderAddress(headers,name,utils) { return header(headers,name).flatMap(v=>addresses(decodeWords(v,utils),utils)); }
function decodedText(part) { return part?.text; }
function attachment(part) {
    const p=part.contentType.parameters;
    const disposition=part.disposition;
    const filename=disposition?.parameters.find(x=>x.name==='filename')?.value ?? part.contentType.parameters.find(x=>x.name==='name')?.value;
    return { ...(filename?{filename}:{}), contentType:part.contentType.value, contentDisposition:disposition?.value ?? 'attachment', contentId:part.contentId ?? null, encoding:'base64', data:part.content?.data ?? '', mime:part };
}
function projectMime(mime) {
    if (mime.disposition && ['attachment','inline'].includes(mime.disposition.value)) return {attachments:[attachment(mime)]};
    if (!mime.parts) return mime.contentType.value==='text/plain'?{text:decodedText(mime)}:mime.contentType.value==='text/html'?{html:decodedText(mime)}:{attachments:[attachment(mime)]};
    const result={};
    for(const part of mime.parts){
        const projection=projectMime(part);
        if(projection.text!==undefined) result.text=projection.text;
        if(projection.html!==undefined) result.html=projection.html;
        if(projection.attachments) (result.attachments??=[]).push(...projection.attachments);
    }
    return result;
}
export function normalizeEmail(message, {utils}={}) {
    const parsed = message.headers ? message : null;
    if(!parsed) throw new TypeError('Parsed message required');
    const hs=parsed.headers;
    const projected=parsed.mime ? projectMime(parsed.mime) : {};
    const ids=name=>{const vals=header(hs,name); return vals.length===1?(vals[0].match(/<[^<>\s]+>/g)??[]):[];};
    const email={
        messageId: parsed.messageId ?? null, inReplyTo: parsed.inReplyTo ?? ids('in-reply-to'), references: parsed.references ?? ids('references'),
        from: decodeHeaderAddress(hs,'from',utils), sender: decodeHeaderAddress(hs,'sender',utils),
        to: decodeHeaderAddress(hs,'to',utils), cc:decodeHeaderAddress(hs,'cc',utils), bcc:decodeHeaderAddress(hs,'bcc',utils), replyTo:decodeHeaderAddress(hs,'reply-to',utils),
        subject: header(hs,'subject').length===1?decodeWords(header(hs,'subject')[0],utils):null,
        date: header(hs,'date').length===1 && Number.isFinite(Date.parse(header(hs,'date')[0]))?new Date(header(hs,'date')[0]).toISOString():null,
        text:projected.text ?? null, html:projected.html ?? null, attachments:projected.attachments ?? [],
        headers:hs, raw:parsed.raw, body:parsed.body, mime:parsed.mime
    };
    if (parsed.envelope !== undefined) email.envelope = parsed.envelope;
    return email;
}
function formatAddress(item) {
    if(Array.isArray(item.addresses)) return `${clean(item.name)}: ${item.addresses.map(formatAddress).join(', ')};`;
    if(!item||typeof item.address!=='string'||/[\r\n<>\0]/.test(item.address)||!item.address.includes('@')) throw new TypeError('Invalid mailbox address');
    if (!item.name) return item.address;
    const display=clean(item.name);
    const phrase=/^[\x20-\x7e]+$/.test(display) ? `"${display.replace(/\\/g,'\\\\').replace(/"/g,'\\"')}"` : encodeHeader(display);
    return `${phrase} <${item.address}>`;
}
function b64(bytes) { return Buffer.from(bytes).toString('base64').replace(/.{1,76}/g,'$&\r\n').replace(/\r\n$/,''); }
function encodeHeader(value) {
    value=clean(value);
    if (/^[\x20-\x7e]*$/.test(value)) return value;
    return `=?UTF-8?B?${Buffer.from(value).toString('base64')}?=`;
}
function quotedPrintable(bytes) {
    let out='', column=0;
    for(let i=0;i<bytes.length;i++){
        const byte=bytes[i], trailing=(byte===32||byte===9)&&(i===bytes.length-1||bytes[i+1]===10||bytes[i+1]===13);
        const token=byte===13&&bytes[i+1]===10?'\r\n':(byte>=33&&byte<=60||byte>=62&&byte<=126||byte===32&&!trailing||byte===9&&!trailing)?String.fromCharCode(byte):`=${byte.toString(16).toUpperCase().padStart(2,'0')}`;
        if(token==='\r\n'){out+='\r\n';column=0;i++;continue;}
        if(column+token.length>73){out+='=\r\n';column=0;}
        out+=token;column+=token.length;
    }
    return out;
}
function transfer(bytes, encoding) {
    if(encoding==='quoted-printable') return quotedPrintable(bytes);
    if(encoding!=='base64') throw new TypeError('Attachment encoding must be base64 or quoted-printable');
    return b64(bytes);
}
function attachmentHeaders(a) {
    const type=clean(a.contentType||'application/octet-stream');
    const disposition=clean(a.contentDisposition||'attachment');
    const filename=a.filename?`; filename*=UTF-8''${encodeURIComponent(a.filename)}`:'';
    const encoding=a.encoding??'base64';
    return [`Content-Type: ${type}${a.filename?`; name*=UTF-8''${encodeURIComponent(a.filename)}`:''}`,`Content-Disposition: ${disposition}${filename}`,...(a.contentId?[`Content-ID: <${clean(a.contentId).replace(/[<>]/g,'')}>`]:[]),`Content-Transfer-Encoding: ${encoding}`];
}
function part(headers, body) { return Buffer.from(headers.join('\r\n')+'\r\n\r\n'+body,'utf8'); }
function composeBody(email) {
    const text=email.text, html=email.html, attachments=email.attachments??[];
    if(!Array.isArray(attachments)) throw new TypeError('attachments must be an array');
    const leaf=(type,value)=>part([`Content-Type: ${type}; charset=UTF-8`,'Content-Transfer-Encoding: base64'],b64(Buffer.from(value,'utf8')));
    let body;
    if(text!=null&&html!=null){const boundary=`cocreate-alt-${crypto.randomUUID()}`; body=part([`Content-Type: multipart/alternative; boundary="${boundary}"`],`--${boundary}\r\n${leaf('text/plain',text).toString()}\r\n--${boundary}\r\n${leaf('text/html',html).toString()}\r\n--${boundary}--`);}
    else if(html!=null) body=leaf('text/html',html);
    else body=leaf('text/plain',text??'');
    const inline=attachments.filter(a=>a.contentDisposition==='inline');
    const regular=attachments.filter(a=>a.contentDisposition!=='inline');
    if(inline.length){
        const boundary=`cocreate-related-${crypto.randomUUID()}`;
        const chunks=[`--${boundary}\r\n${body.toString()}`];
        for(const a of inline){ if(typeof a.data!=='string'||Buffer.from(a.data,'base64').toString('base64')!==a.data) throw new TypeError('Attachment data must be canonical base64'); chunks.push(`--${boundary}\r\n${part(attachmentHeaders(a),transfer(Buffer.from(a.data,'base64'),a.encoding??'base64')).toString()}`); }
        chunks.push(`--${boundary}--`);
        body=part([`Content-Type: multipart/related; boundary="${boundary}"`],chunks.join('\r\n'));
    }
    if(!regular.length) return body;
    const boundary=`cocreate-mixed-${crypto.randomUUID()}`;
    const chunks=[`--${boundary}\r\n${body.toString()}`];
    for(const a of regular){ if(typeof a.data!=='string'||Buffer.from(a.data,'base64').toString('base64')!==a.data) throw new TypeError('Attachment data must be canonical base64'); chunks.push(`--${boundary}\r\n${part(attachmentHeaders(a),transfer(Buffer.from(a.data,'base64'),a.encoding??'base64')).toString()}`); }
    chunks.push(`--${boundary}--`);
    return part([`Content-Type: multipart/mixed; boundary="${boundary}"`],chunks.join('\r\n'));
}
export function emailToMessage(email, {utils, now=new Date()}={}) {
    if(!email||typeof email!=='object') throw new TypeError('Email object required');
    const headers=(email.headers??[]).filter(h=>!singleton.has(String(h.name).toLowerCase()) && !['content-type','content-transfer-encoding','content-disposition','content-id','dkim-signature'].includes(String(h.name).toLowerCase())).map(h=>({name:String(h.name).toLowerCase(),value:String(h.value)}));
    const add=(name,value)=>{if(value!=null&&value!=='') headers.push({name,value:String(value)});};
    for(const field of ['from','sender','to','cc','replyTo']) { const list=field==='from'?(Array.isArray(email.from)?email.from:email.from?[email.from]:[]):email[field]??[]; if(list.length)add(field==='replyTo'?'reply-to':field,list.map(formatAddress).join(', ')); }
    add('subject',email.subject==null?null:encodeHeader(email.subject));
    const date=email.date==null?now:new Date(email.date);
    if(!Number.isFinite(date.getTime())) throw new TypeError('Invalid email date');
    add('date',date.toUTCString());
    const messageId=email.messageId??`<${crypto.randomUUID()}@cocreate>`; add('message-id',messageId);
    if(email.inReplyTo?.length)add('in-reply-to',email.inReplyTo.join(' ')); if(email.references?.length)add('references',email.references.join(' '));
    add('mime-version','1.0');
    const body=composeBody(email);
    const parsed=parseMessage(body);
    const top=parsed.headers;
    const all=[...headers,...top];
    // Keep protocol body bytes in the established serializer primitive.
    const wire=serializeMessage({headers:all,body:parsed.body});
    const recipients=[...(email.to??[]),...(email.cc??[]),...(email.bcc??[])].flatMap(a=>Array.isArray(a.addresses)?a.addresses.map(x=>x.address):[a.address]);
    const from=(Array.isArray(email.from)?email.from[0]:email.from)?.address ?? null;
    const fromList=Array.isArray(email.from)?email.from:email.from?[email.from]:[];
    const senderList=Array.isArray(email.sender)?email.sender:email.sender?[email.sender]:[];
    const authorCount=fromList.reduce((n,a)=>n+(Array.isArray(a.addresses)?a.addresses.length:1),0);
    if(authorCount>1 && senderList.length!==1) throw new TypeError('A single Sender is required when From contains multiple mailboxes');
    const envelope=normalizeEnvelope(email.envelope??{from,to:recipients});
    const result=parseMessage(wire,{envelope});
    result.messageId=messageId;
    const publicEmail={...email,messageId,date:date.toISOString(),envelope,headers:result.headers,body:result.body,raw:result.raw};
    return {message:result, email:publicEmail, wire};
}
