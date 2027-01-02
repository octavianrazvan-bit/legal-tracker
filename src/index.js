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

function xmlText(value) {
 return (value||'').replace(/&amp;/g,'&').replace(/&lt;/g,'<').replace(/&gt;/g,'>').replace(/&quot;/g,'"').replace(/&apos;/g,"'").replace(/&#(\d+);/g,(_,n)=>String.fromCodePoint(Number(n))).replace(/&#x([\da-f]+);/gi,(_,n)=>String.fromCodePoint(parseInt(n,16))).trim();
}
function tagValue(xml,name) {
 const re=new RegExp('<(?:[\\w.-]+:)?'+name+'(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[\\w.-]+:)?'+name+'\\s*>','i');
 const m=xml.match(re); return m?xmlText(m[1].replace(/<[^>]*>/g,' ')).replace(/\s+/g,' ').trim():'';
}
function tagBlocks(xml,name) {
 const re=new RegExp('<(?:[\\w.-]+:)?'+name+'(?:\\s[^>]*)?>([\\s\\S]*?)</(?:[\\w.-]+:)?'+name+'\\s*>','gi');
 return [...xml.matchAll(re)].map(m=>m[1]);
}
function normalizeCaseNumber(value) {
 let s=String(value||'').trim().replace(/[\s.]+/g,'');
 s=s.replace(/[pP]/g,'/');
 s=s.replace(/-+/g,'/');
 return s;
}
const INSTITUTIONS = ["CurteadeApelBUCURESTI","TribunalulBUCURESTI","JudecatoriaSECTORUL4BUCURESTI","TribunalulTIMIS","CurteadeApelBACAU","CurteadeApelCLUJ","CurteadeApelORADEA","CurteadeApelCONSTANTA","CurteadeApelSUCEAVA","TribunalulBOTOSANI","CurteadeApelPLOIESTI","CurteadeApelTARGUMURES","CurteadeApelGALATI","CurteadeApelIASI","CurteadeApelPITESTI","CurteadeApelCRAIOVA","JudecatoriaARAD","CurteadeApelALBAIULIA","CurteadeApelTIMISOARA","TribunalulBRASOV","TribunalulDOLJ","CurteadeApelBRASOV","CurteaMilitaradeApelBUCURESTI","TribunalulSATUMARE","TribunalulSALAJ","TribunalulSIBIU","TribunalulSUCEAVA","TribunalulTELEORMAN","TribunalulTULCEA","TribunalulVASLUI","TribunalulVALCEA","TribunalulVRANCEA","TribunalulMilitarBUCURESTI","TribunalulILFOV","JudecatoriaBUFTEA","TribunalulGORJ","TribunalulHARGHITA","TribunalulHUNEDOARA","TribunalulIALOMITA","TribunalulIASI","TribunalulMARAMURES","TribunalulMEHEDINTI","TribunalulMURES","TribunalulNEAMT","TribunalulOLT","TribunalulPRAHOVA","TribunalulALBA","TribunalulARAD","TribunalulARGES","TribunalulBACAU","TribunalulBIHOR","TribunalulBISTRITANASAUD","TribunalulBRAILA","TribunalulBUZAU","TribunalulCARASSEVERIN","TribunalulCALARASI","TribunalulCLUJ","TribunalulCONSTANTA","TribunalulCOVASNA","TribunalulDAMBOVITA","TribunalulGALATI","TribunalulGIURGIU","JudecatoriaADJUD","JudecatoriaAGNITA","JudecatoriaAIUD","JudecatoriaALBAIULIA","JudecatoriaALESD","JudecatoriaBABADAG","JudecatoriaBACAU","JudecatoriaBAIADEARAMA","JudecatoriaBAIAMARE","JudecatoriaBAILESTI","JudecatoriaBALS","JudecatoriaBALCESTI","JudecatoriaBECLEAN","JudecatoriaBEIUS","JudecatoriaBICAZ","JudecatoriaBARLAD","JudecatoriaBISTRITA","JudecatoriaBLAJ","JudecatoriaBOLINTINVALE","JudecatoriaBOTOSANI","JudecatoriaBOZOVICI","JudecatoriaBRAD","JudecatoriaBRAILA","JudecatoriaBRASOV","JudecatoriaBREZOI","JudecatoriaBUHUSI","JudecatoriaBUZAU","JudecatoriaCALAFAT","JudecatoriaCALARASI","JudecatoriaCAMPENI","JudecatoriaCAMPINA","JudecatoriaCAMPULUNG","JudecatoriaCAMPULUNGMOLDOVENESC","JudecatoriaCARACAL","JudecatoriaCARANSEBES","JudecatoriaCHISINEUCRIS","JudecatoriaCLUJNAPOCA","JudecatoriaCONSTANTA","JudecatoriaCORABIA","JudecatoriaCOSTESTI","JudecatoriaCRAIOVA","JudecatoriaCURTEADEARGES","JudecatoriaDarabani","JudecatoriaCAREI","JudecatoriaDEJ","JudecatoriaDETA","JudecatoriaDEVA","JudecatoriaDOROHOI","JudecatoriaDRAGASANI","JudecatoriaDRAGOMIRESTI","JudecatoriaDROBETATURNUSEVERIN","JudecatoriaFAGARAS","JudecatoriaFALTICENI","JudecatoriaFAUREI","JudecatoriaFETESTI","JudecatoriaFILIASI","JudecatoriaFOCSANI","JudecatoriaGAESTI","JudecatoriaGALATI","JudecatoriaGHEORGHENI","JudecatoriaGHERLA","JudecatoriaGIURGIU","JudecatoriaGURAHUMORULUI","JudecatoriaGURAHONT","JudecatoriaHARLAU","JudecatoriaHATEG","JudecatoriaHOREZU","JudecatoriaHUEDIN","JudecatoriaHUNEDOARA","JudecatoriaHUSI","JudecatoriaIASI","JudecatoriaINEU","JudecatoriaINSURATEI","JudecatoriaINTORSURABUZAULUI","JudecatoriaLEHLIUGARA","JudecatoriaLIPOVA","JudecatoriaLUDUS","JudecatoriaLUGOJ","JudecatoriaMACIN","JudecatoriaMANGALIA","JudecatoriaMARGHITA","JudecatoriaMEDGIDIA","JudecatoriaMEDIAS","JudecatoriaMIERCUREACIUC","JudecatoriaMIZIL","JudecatoriaMOINESTI","JudecatoriaMOLDOVANOUA","JudecatoriaMORENI","JudecatoriaMOTRU","JudecatoriaMURGENI","JudecatoriaNASAUD","JudecatoriaNEGRESTIOAS","JudecatoriaNOVACI","JudecatoriaODORHEIULSECUIESC","JudecatoriaOLTENITA","JudecatoriaONESTI","JudecatoriaORADEA","JudecatoriaORASTIE","JudecatoriaORAVITA","JudecatoriaORSOVA","JudecatoriaPANCIU","JudecatoriaPATARLAGELE","JudecatoriaPETROSANI","JudecatoriaPIATRANEAMT","JudecatoriaPITESTI","JudecatoriaPLOIESTI","JudecatoriaPOGOANELE","JudecatoriaPUCIOASA","JudecatoriaRACARI","JudecatoriaRADAUTI","JudecatoriaRADUCANENI","JudecatoriaRAMNICUSARAT","JudecatoriaRAMNICUVALCEA","JudecatoriaREGHIN","JudecatoriaRESITA","JudecatoriaROMAN","JudecatoriaROSIORIDEVEDE","JudecatoriaRUPEA","JudecatoriaSALISTE","JudecatoriaSANNICOLAULMARE","JudecatoriaSATUMARE","JudecatoriaSAVENI","JudecatoriaSEBES","JudecatoriaSECTORUL1BUCURESTI","JudecatoriaSECTORUL2BUCURESTI","JudecatoriaSECTORUL3BUCURESTI","JudecatoriaSECTORUL5BUCURESTI","JudecatoriaSECTORUL6BUCURESTI","JudecatoriaSEGARCEA","JudecatoriaSFANTUGHEORGHE","JudecatoriaSIBIU","JudecatoriaSIGHETUMARMATIEI","JudecatoriaSIGHISOARA","JudecatoriaSIMLEULSILVANIEI","JudecatoriaSINAIA","JudecatoriaSLATINA","JudecatoriaSLOBOZIA","JudecatoriaSTREHAIA","JudecatoriaSUCEAVA","JudecatoriaTARGOVISTE","JudecatoriaTARGUBUJOR","JudecatoriaTARGUCARBUNESTI","JudecatoriaTARGUJIU","JudecatoriaTARGULAPUS","JudecatoriaTARGUMURES","JudecatoriaTARGUNEAMT","JudecatoriaTARGUSECUIESC","JudecatoriaTARNAVENI","JudecatoriaTECUCI","JudecatoriaTIMISOARA","JudecatoriaTOPLITA","JudecatoriaTULCEA","JudecatoriaTURDA","JudecatoriaTURNUMAGURELE","JudecatoriaURZICENI","JudecatoriaVALENIIDEMUNTE","JudecatoriaVANJUMARE","JudecatoriaVASLUI","JudecatoriaVATRADORNEI","JudecatoriaVIDELE","JudecatoriaVISEUDESUS","JudecatoriaZALAU","JudecatoriaZARNESTI","JudecatoriaZIMNICEA","TribunalulMilitarIASI","JudecatoriaALEXANDRIA","TribunalulMilitarTIMISOARA","TribunalulMilitarCLUJNAPOCA","TribunalulMilitarTeritorialBUCURESTI","JudecatoriaAVRIG","JudecatoriaTOPOLOVENI","JudecatoriaPODUTURCULUI","JudecatoriaFAGET","JudecatoriaSALONTA","JudecatoriaLIESTI","JudecatoriaHARSOVA","JudecatoriaSOMCUTAMARE","JudecatoriaPASCANI","TribunalulComercialARGES","TribunalulComercialCLUJ","TribunalulComercialMURES","TribunalulpentruminoriSifamilieBRASOV","JudecatoriaCORNETU","JudecatoriaJIBOU"];
function normalizeInstitutionName(value) {
 return String(value||'').normalize('NFD').replace(/[\\u0300-\\u036f]/g,'').toLowerCase().replace(/[^a-z0-9]/g,'');
}
function institutionLabel(value) {
 const prefixes=[['CurteadeApel','Curtea de Apel '],['CurteaMilitaradeApel','Curtea Militară de Apel '],['TribunalulpentruminoriSifamilie','Tribunalul pentru minori și familie '],['TribunalulComercial','Tribunalul Comercial '],['TribunalulMilitarTeritorial','Tribunalul Militar Teritorial '],['TribunalulMilitar','Tribunalul Militar '],['Tribunalul','Tribunalul '],['Judecatoria','Judecătoria ']];
 for(const [prefix,label] of prefixes) if(value.startsWith(prefix)) { const rest=value.slice(prefix.length).replace(/([a-z])([A-Z])/g,'$1 $2').replace(/BUCURESTI/g,'București').replace(/TARGUMURES/g,'Târgu Mureș').replace(/([A-Z]+)/g, s=>s.toLowerCase().replace(/^./,c=>c.toUpperCase())); return label+rest; }
 return value;
}
async function nationalSearch(params) {
 const name=(params.get('numeParte')||'').trim(), rawNumber=(params.get('numarDosar')||'').trim();
 const number=normalizeCaseNumber(rawNumber);
 const court=(params.get('institutie')||'').trim();
 if(court && !INSTITUTIONS.includes(court)) throw new Error('Instanța selectată nu este disponibilă în nomenclatorul serviciului portal.just.ro.');
 if(!name&&!number) throw new Error('Introdu numele unei părți sau numărul dosarului.');
 const esc=s=>s.replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;');
 const soap='<?xml version="1.0" encoding="utf-8"?><soap:Envelope xmlns:soap="http://schemas.xmlsoap.org/soap/envelope/" xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"><soap:Body><CautareDosare2 xmlns="portalquery.just.ro"><numarDosar>'+esc(number)+'</numarDosar><obiectDosar></obiectDosar><numeParte>'+esc(name)+'</numeParte><institutie'+(court?'>'+court+'</institutie>':' xsi:nil="true"/')+'<dataStart xsi:nil="true"/><dataStop xsi:nil="true"/></CautareDosare2></soap:Body></soap:Envelope>';
 const controller=new AbortController(), timer=setTimeout(()=>controller.abort(),20000);
 let r,xml;
 try {
  r=await fetch('http://portalquery.just.ro/query.asmx',{method:'POST',headers:{'content-type':'text/xml; charset=utf-8','SOAPAction':'"portalquery.just.ro/CautareDosare2"','accept':'text/xml','user-agent':'portjust'},body:soap,signal:controller.signal});
  xml=await r.text();
 } catch(e) { throw new Error(e.name==='AbortError'?'Portalul instanțelor nu a răspuns în 20 de secunde. Încearcă din nou.':'Nu s-a putut conecta la serviciul portal.just.ro: '+e.message); }
 finally { clearTimeout(timer); }
 if(!r.ok) { const detail=xmlText(xml.replace(/<[^>]*>/g,' ').replace(/\s+/g,' ')).slice(0,350); throw new Error('Serviciul portal.just.ro a răspuns cu HTTP '+r.status+(detail?' – '+detail:'')+'.'); }
 const fault=tagValue(xml,'faultstring')||tagValue(xml,'Reason');
 if(fault) throw new Error('Portal.just.ro: '+fault);
 const blocks=tagBlocks(xml,'Dosar');
 const results=blocks.map(x=>{
  const parties=tagBlocks(x,'DosarParte').map(p=>({name:tagValue(p,'nume'),role:tagValue(p,'calitateParte')})).filter(p=>p.name||p.role);
  const hearings=tagBlocks(x,'DosarSedinta').map(h=>({date:tagValue(h,'data'),time:tagValue(h,'ora'),panel:tagValue(h,'complet'),solution:tagValue(h,'solutieSumar')||tagValue(h,'solutie'),document:tagValue(h,'documentSedinta')})).filter(h=>h.date||h.solution);
  const appeals=tagBlocks(x,'DosarCaleAtac').map(a=>({date:tagValue(a,'dataDeclarare'),type:tagValue(a,'tipCaleAtac'),party:tagValue(a,'parteDeclaratoare'),solution:tagValue(a,'solutie')})).filter(a=>Object.values(a).some(Boolean));
  return {number:tagValue(x,'numar'),oldNumber:tagValue(x,'numarVechi'),date:tagValue(x,'data'),court:tagValue(x,'institutie'),department:tagValue(x,'departament'),category:tagValue(x,'categorieCazNume')||tagValue(x,'categorieCaz'),stage:tagValue(x,'stadiuProcesualNume')||tagValue(x,'stadiuProcesual'),subject:tagValue(x,'obiect'),modified:tagValue(x,'dataModificare'),parties,hearings,appeals};
 }).filter(x=>x.number||x.court);
 // Enforce the selected institution locally as a second safeguard, even if the upstream SOAP service ignores its institution parameter.
 const filteredResults=court ? results.filter(x=>normalizeInstitutionName(x.court)===normalizeInstitutionName(institutionLabel(court))) : results;
 return {results:filteredResults,count:filteredResults.length,limit:1000,source:'portal.just.ro',searchedNumber:number||null,searchedName:name||null,searchedCourt:court||null,normalizedNumber:!!rawNumber&&rawNumber!==number};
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
      if (path==='/api/courts' && request.method==='GET') { return json(INSTITUTIONS.map(value=>({value,label:institutionLabel(value)}))); }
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
