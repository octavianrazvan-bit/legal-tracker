const encoder = new TextEncoder();
const COOKIE = 'lt_session';
const json = (data, status=200) => new Response(JSON.stringify(data), {status, headers:{'content-type':'application/json; charset=utf-8','cache-control':'no-store'}});
const b64 = (bytes) => btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function sign(value, secret) {
  const key = await crypto.subtle.importKey('raw', encoder.encode(secret), {name:'HMAC',hash:'SHA-256'}, false, ['sign']);
  return b64(await crypto.subtle.sign('HMAC', key, encoder.encode(value)));
}
async function validSession(request, env) {
  const raw = (request.headers.get('Cookie')||'').split(';').map(x=>x.trim()).find(x=>x.startsWith(COOKIE+'='))?.slice(COOKIE.length+1);
  if (!raw) return false;
  const [expires, sig] = raw.split('.');
  if (!expires || !sig || Number(expires) < Date.now()) return false;
  return (await sign(expires, env.AUTH_SECRET)) === sig;
}
async function requireAuth(request, env) { return await validSession(request, env); }

async function nationalSearch(params) {
 const name=(params.get('numeParte')||'').trim(), number=(params.get('numarDosar')||'').trim();
 if(!name&&!number) throw new Error('Introdu numele unei părți sau numărul dosarului.');
 const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
 // Ordinea elementelor și valorile nil urmează schema WSDL oficială.
 const soap='<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soap:Body><CautareDosare xmlns="portalquery.just.ro"><numarDosar>'+esc(number)+'</numarDosar><obiectDosar></obiectDosar><numeParte>'+esc(name)+'</numeParte><institutie xsi:nil="true"/><dataStart xsi:nil="true"/><dataStop xsi:nil="true"/></CautareDosare></soap:Body></soap:Envelope>';
 const r=await fetch('http://portalquery.just.ro/query.asmx',{method:'POST',headers:{'content-type':'text/xml; charset=utf-8','SOAPAction':'"portalquery.just.ro/CautareDosare"','user-agent':'LegalTracker/1.0'},body:soap});
 const xml=await r.text();
 if(!r.ok) throw new Error('Serviciul portal.just.ro a răspuns cu HTTP '+r.status+'.');
 const faultStart=xml.indexOf('<faultstring>');
 if(faultStart>=0){const faultEnd=xml.indexOf('</faultstring>',faultStart);throw new Error(xml.slice(faultStart+13,faultEnd>faultStart?faultEnd:undefined));}
 const dec=s=>(s||'').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&apos;/g,"'").replace(/<[^>]*>/g,' ').replace(/\s+/g,' ').trim();
 const blocks=[...xml.matchAll(new RegExp('<Dosar(?:\\\\s[^>]*)?>([\\\\s\\\\S]*?)</Dosar>','gi'))].map(x=>x[1]);
 const get=(s,n)=>{const m=s.match(new RegExp('<'+n+'(?:\\\\s[^>]*)?>([\\\\s\\\\S]*?)</'+n+'>','i'));return dec(m?.[1]||'')};
 const results=blocks.map(x=>({number:get(x,'numar'),oldNumber:get(x,'numarVechi'),date:get(x,'data'),court:get(x,'institutie'),department:get(x,'departament'),category:get(x,'categorieCazNume')||get(x,'categorieCaz'),stage:get(x,'stadiuProcesualNume')||get(x,'stadiuProcesual'),subject:get(x,'obiect'),details:dec(x).slice(0,1800)})).filter(x=>x.number||x.details);
 return {results,count:results.length,limit:1000,source:'portal.just.ro'};
}

const fields = ['case_number','court','client','opposing_party','subject','status','next_term','next_action','portal_url','notes'];
function clean(body) {
  const out={}; for (const f of fields) out[f]=String(body?.[f]??'').trim();
  if (!out.case_number || !out.court) throw new Error('Numărul dosarului și instanța sunt obligatorii.');
  if (!['Activ','Suspendat','Finalizat','Arhivat'].includes(out.status)) out.status='Activ';
  if (out.portal_url && !/^https:\/\//i.test(out.portal_url)) throw new Error('Linkul portalului trebuie să înceapă cu https://');
  return out;
}
export default {
 async fetch(request, env) {
  const url=new URL(request.url), path=url.pathname;
  if (path==='/api/login' && request.method==='POST') {
    const body=await request.json().catch(()=>({}));
    if (!env.ADMIN_PASSWORD || !env.AUTH_SECRET) return json({error:'Lipsesc secretele aplicației din Cloudflare.'},503);
    if (typeof body.password!=='string' || body.password!==env.ADMIN_PASSWORD) return json({error:'Parolă incorectă.'},401);
    const exp=String(Date.now()+8*60*60*1000), sig=await sign(exp,env.AUTH_SECRET);
    return new Response(JSON.stringify({ok:true}),{headers:{'content-type':'application/json','set-cookie':`${COOKIE}=${exp}.${sig}; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=28800`,'cache-control':'no-store'}});
  }
  if (path==='/api/logout' && request.method==='POST') return new Response(null,{status:204,headers:{'set-cookie':`${COOKIE}=; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=0`}});
  if (path.startsWith('/api/')) {
    if (!(await requireAuth(request,env))) return json({error:'Sesiune expirată. Autentifică-te din nou.'},401);
    try {
      if (path==='/api/search-national' && request.method==='GET') { return json(await nationalSearch(url.searchParams)); }
      if (path==='/api/cases' && request.method==='GET') {
        const q=(url.searchParams.get('q')||'').trim();
        const rows=q ? await env.DB.prepare(`SELECT * FROM cases WHERE case_number LIKE ? OR court LIKE ? OR client LIKE ? OR opposing_party LIKE ? OR subject LIKE ? ORDER BY CASE WHEN next_term='' THEN 1 ELSE 0 END,next_term`).bind(...Array(5).fill(`%${q}%`)).all() : await env.DB.prepare(`SELECT * FROM cases ORDER BY CASE WHEN next_term='' THEN 1 ELSE 0 END,next_term`).all();
        return json(rows.results||[]);
      }
      if (path==='/api/cases' && request.method==='POST') {
        const data=clean(await request.json()), id=crypto.randomUUID(), now=new Date().toISOString();
        await env.DB.prepare(`INSERT INTO cases (${['id',...fields,'created_at','updated_at'].join(',')}) VALUES (${Array(fields.length+3).fill('?').join(',')})`).bind(id,...fields.map(f=>data[f]),now,now).run();
        await env.DB.prepare('INSERT INTO events VALUES (?,?,?,?,?)').bind(crypto.randomUUID(),id,'Creat',data.case_number,now).run();
        return json({id,...data,created_at:now,updated_at:now},201);
      }
      const match=path.match(/^\/api\/cases\/([\w-]+)$/);
      if (match && request.method==='PUT') {
        const data=clean(await request.json()), now=new Date().toISOString(), id=match[1];
        const exists=await env.DB.prepare('SELECT id FROM cases WHERE id=?').bind(id).first(); if(!exists) return json({error:'Dosarul nu a fost găsit.'},404);
        await env.DB.prepare(`UPDATE cases SET ${fields.map(f=>`${f}=?`).join(',')},updated_at=? WHERE id=?`).bind(...fields.map(f=>data[f]),now,id).run();
        await env.DB.prepare('INSERT INTO events VALUES (?,?,?,?,?)').bind(crypto.randomUUID(),id,'Actualizat',data.case_number,now).run();
        return json({id,...data,updated_at:now});
      }
      if (match && request.method==='DELETE') {
        const id=match[1]; await env.DB.prepare('DELETE FROM events WHERE case_id=?').bind(id).run(); await env.DB.prepare('DELETE FROM cases WHERE id=?').bind(id).run(); return json({ok:true});
      }
      if (match && request.method==='GET') {
        const rows=await env.DB.prepare('SELECT * FROM events WHERE case_id=? ORDER BY created_at DESC').bind(match[1]).all(); return json(rows.results||[]);
      }
      return json({error:'Rută inexistentă.'},404);
    } catch(e) { return json({error:e.message||'Eroare internă.'},400); }
  }
  return env.ASSETS.fetch(request);
 }
};
