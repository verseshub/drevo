// «Древо» 0.9. Модуль Cloudflare Workers, привязка базы D1 под именем DB.
// В скрипте только открытые параметры проверки подписей. Токен GitHub храните в секрете GH_TOKEN.
const SPKI='MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE4/0KoHrhfeXkm1LrJYpD9++/F+VUSR4rrNOyOOrRnRfm8AUzUFfzdc7LfU4Fu3pe8i7Wha1c56K4OekyGOyoMw==', FAMILY='GiLQFStIKuuG8bx8x4VuLQ==';
const MB=1024*1024, CHUNK=480*1024, WINDOW=300000;
const encoder=new TextEncoder(), decoder=new TextDecoder('utf-8',{fatal:true});
const admin=new Set(['/connect','/list','/get','/dismiss','/part','/publish']);
const ready=new WeakSet();
const schema=[
 'CREATE TABLE IF NOT EXISTS dv_state (k TEXT PRIMARY KEY, v TEXT NOT NULL)',
 'CREATE TABLE IF NOT EXISTS dv_nonces (n TEXT PRIMARY KEY, expires INTEGER NOT NULL)',
 'CREATE INDEX IF NOT EXISTS dv_nonce_time ON dv_nonces(expires)',
 'CREATE TABLE IF NOT EXISTS dv_lock (id INTEGER PRIMARY KEY, owner TEXT NOT NULL, expires INTEGER NOT NULL)',
 'CREATE TABLE IF NOT EXISTS dv_inbox (id TEXT PRIMARY KEY, time INTEGER NOT NULL, size INTEGER NOT NULL, hash TEXT NOT NULL, iv TEXT NOT NULL, closed INTEGER NOT NULL DEFAULT 0)',
 'CREATE INDEX IF NOT EXISTS dv_open ON dv_inbox(closed,time)',
 'CREATE INDEX IF NOT EXISTS dv_created ON dv_inbox(time)',
 'CREATE TABLE IF NOT EXISTS dv_chunks (id TEXT NOT NULL, n INTEGER NOT NULL, part TEXT NOT NULL, PRIMARY KEY(id,n))',
 'CREATE TABLE IF NOT EXISTS dv_blobs (repo TEXT NOT NULL, hash TEXT NOT NULL, sha TEXT NOT NULL, PRIMARY KEY (repo,hash))'
];
class Fault extends Error{
 constructor(status,message){super(message);this.status=status}
}
function need(value,status=400,message='Проверьте формат запроса.'){
 if(!value)throw new Fault(status,message);
}
const authError='Нет доступа. Проверьте подключение и время на устройстве.';
const stale='Данные на GitHub изменились. Дождитесь обновления сайта и заново проверьте изменения.';
const setupError='Проверьте настройки Worker, привязку базы D1 и секрет GitHub.';
const badFile='Не удалось подтвердить выпуск. Проверьте семейный архив и папку сайта на GitHub.';
const busy='Другая операция ещё выполняется. Повторите попытку через несколько минут.';
const isId=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{20}$/.test(s);
const isHash=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const isSha=s=>typeof s==='string'&&/^[a-f0-9]{40}$/.test(s);
const isToken=s=>typeof s==='string'&&/^[A-Za-z0-9_-]{32}$/.test(s);
const exact=(o,keys)=>o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k));
const hex=b=>[...new Uint8Array(b)].map(v=>v.toString(16).padStart(2,'0')).join('');
const hash=async b=>hex(await crypto.subtle.digest('SHA-256',b));
const tokenHash=s=>hash(encoder.encode(s));
function base64(s,max){
 if(typeof s!=='string'||!s.length||s.length>max||s.length%4)return false;
 const body=s.endsWith('==')?s.slice(0,-2):s.endsWith('=')?s.slice(0,-1):s;
 return !/[^A-Za-z0-9+/]/.test(body);
}
function decode(s){
 if(Uint8Array.fromBase64)return Uint8Array.fromBase64(s);
 const raw=atob(s),out=new Uint8Array(raw.length);
 for(let i=0;i<raw.length;i++)out[i]=raw.charCodeAt(i);
 return out;
}
function envelope(v,max){
 return exact(v,['format','salt','iv','body'])&&v.format==='drevo2'&&v.salt===FAMILY&&base64(v.iv,16)&&decode(v.iv).byteLength===12&&base64(v.body,max)&&v.body.length>=24;
}
let cachedKey;
async function verified(message,signature){
 if(!base64(signature,88)||signature.length!==88)return false;
 try{
  cachedKey=cachedKey||await crypto.subtle.importKey('spki',decode(SPKI),{name:'ECDSA',namedCurve:'P-256'},false,['verify']);
  return await crypto.subtle.verify({name:'ECDSA',hash:'SHA-256'},cachedKey,decode(signature),encoder.encode(JSON.stringify(message)));
 }catch{return false}
}
async function checkHeader(m){
 need(exact(m,['format','family','revision','iv','parts','signature'])&&m.format==='drevo-4'&&m.family===FAMILY&&
  Number.isSafeInteger(m.revision)&&m.revision>0&&base64(m.iv,16)&&decode(m.iv).length===12&&Array.isArray(m.parts)&&
  m.parts.length>=1&&m.parts.length<=256&&m.parts.every(isHash)&&
  await verified([m.format,m.family,m.revision,m.iv,m.parts],m.signature),409,badFile);
}
function cfg(env){
 let url;
 try{url=new URL(env.SITE_URL||'https://verseshub.github.io/drevo/')}catch{}
 need(env.DB&&env.GH_TOKEN&&url?.protocol==='https:'&&!url.search&&!url.hash&&!url.username&&!url.password,503,setupError);
 if(!url.pathname.endsWith('/'))url.pathname+='/';
 const repo=(env.GH_REPO||'verseshub/drevo').trim(),branch=(env.GH_BRANCH||'main').trim(),dir=(env.GH_DIR||'').trim().replace(/^\/+|\/+$/g,'');
 const safe=s=>s.split('/').every(segment=>/^[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/.test(segment)&&!segment.includes('..'));
 need(repo.split('/').length===2&&safe(repo)&&safe(branch)&&(!dir||safe(dir)),503,setupError);
 return {site:url.href,origin:url.origin,repo,branch,prefix:dir?dir+'/':'',pat:env.GH_TOKEN};
}
const stmt=(db,sql,...args)=>args.length?db.prepare(sql).bind(...args):db.prepare(sql);
async function ensure(db){
 if(ready.has(db))return;
 await db.batch(schema.map(sql=>stmt(db,sql)));
 ready.add(db);
}
async function storedToken(db){
 return (await stmt(db,"SELECT v FROM dv_state WHERE k='token'").first())?.v;
}
async function checkBearer(db,req){
 const a=req.headers.get('Authorization')||'',token=a.startsWith('Bearer ')?a.slice(7):'';
 need(isToken(token)&&await tokenHash(token)===await storedToken(db),403,authError);
}
async function checkAdmin(db,req,path,digest){
 const t=req.headers.get('X-Time'),nonce=req.headers.get('X-Nonce'),sig=req.headers.get('X-Sig'),now=Date.now();
 need(isId(nonce)&&/^[0-9]{13}$/.test(t)&&Math.abs(now-Number(t))<=WINDOW&&
  await verified(['drevo-sync-v1',path,t,nonce,digest],sig),403,authError);
 const result=await db.batch([
  stmt(db,'DELETE FROM dv_nonces WHERE expires<?',now),
  stmt(db,'INSERT OR IGNORE INTO dv_nonces(n,expires) VALUES(?,?)',nonce,Number(t)+WINDOW+1000)
 ]);
 need(result[1].meta.changes===1,409,'Запрос уже выполнен. Обновите список.');
}
async function exclusive(db,fn){
 const owner=crypto.randomUUID(),now=Date.now();
 const lock=await stmt(db,'INSERT INTO dv_lock(id,owner,expires) VALUES(1,?,?) ON CONFLICT(id) DO UPDATE SET owner=excluded.owner, expires=excluded.expires WHERE dv_lock.expires<?',owner,now+180000,now).run();
 need(lock.meta.changes===1,409,busy);
 try{return await fn()}
 finally{try{await stmt(db,'DELETE FROM dv_lock WHERE owner=?',owner).run()}catch{/* Срок блокировки истечёт автоматически. */}}
}
function ids(input,empty=false){
 need(Array.isArray(input)&&input.length<=500&&(empty||input.length)&&input.every(isId)&&new Set(input).size===input.length);
 return input;
}
function groups(list,limit=80){
 const out=[];
 for(let i=0;i<list.length;i+=limit)out.push(list.slice(i,i+limit));
 return out;
}
const marks=xs=>xs.map(()=>'?').join(',');
async function submit(db,data,digest,size){
 const {id,box}=data;
 need(exact(data,['id','box'])&&isId(id)&&envelope(box,12*MB));
 const now=Date.now();
 // Every statement belongs to one D1 transaction. Losing a race never mixes ciphertext.
 const ops=[stmt(db,"INSERT OR IGNORE INTO dv_inbox(id,time,size,hash,iv) SELECT ?,?,?,?,? WHERE (SELECT COUNT(*) FROM dv_inbox WHERE closed=0)<500 AND (SELECT COALESCE(SUM(size),0) FROM dv_inbox WHERE closed=0)+?<=? AND (SELECT COUNT(*) FROM dv_inbox WHERE time>?)<80",id,now,size,digest,box.iv,size,192*MB,now-60000)];
 for(let i=0,n=0;i<box.body.length;i+=CHUNK,n++)
  ops.push(stmt(db,'INSERT OR IGNORE INTO dv_chunks(id,n,part) SELECT ?,?,? WHERE EXISTS (SELECT 1 FROM dv_inbox WHERE id=? AND hash=? AND closed=0)',id,n,box.body.slice(i,i+CHUNK),id,digest));
 ops.push(stmt(db,'SELECT hash FROM dv_inbox WHERE id=?',id));
 const result=await db.batch(ops),row=result[result.length-1].results[0];
 need(row,429,'Очередь заполнена. Повторите попытку позже.');
 need(row.hash===digest,409,'Такая заявка уже существует с другими данными.');
 return {ok:true,id};
}
async function item(db,id){
 need(isId(id));
 const {results}=await stmt(db,'SELECT i.iv,c.part FROM dv_inbox i INNER JOIN dv_chunks c ON c.id=i.id WHERE i.id=? AND i.closed=0 ORDER BY c.n',id).all();
 need(results.length,404,'Правка уже рассмотрена или не найдена.');
 return {id,box:{format:'drevo2',salt:FAMILY,iv:results[0].iv,body:results.map(r=>r.part).join('')}};
}
async function assertOpen(db,list){
 for(const g of groups(list)){
  const r=await stmt(db,'SELECT COUNT(*) AS n FROM dv_inbox WHERE closed=0 AND id IN ('+marks(g)+')',...g).first();
  need(r.n===g.length,409,'Некоторые правки уже рассмотрены. Обновите список.');
 }
}
async function closeItems(db,list){
 if(!list.length)return;
 const changes=[];
 for(const g of groups(list)){
  changes.push(stmt(db,'DELETE FROM dv_chunks WHERE id IN ('+marks(g)+')',...g));
  // Retain just the ID and payload fingerprint for safe delivery retries.
  changes.push(stmt(db,"UPDATE dv_inbox SET closed=?,iv='',size=0 WHERE closed=0 AND id IN ("+marks(g)+')',Date.now(),...g));
 }
 await db.batch(changes);
}


async function github(c,path,method='GET',body){
 const h={'User-Agent':'Drevo-Publisher-0.9','Accept':'application/vnd.github+json',
  'X-GitHub-Api-Version':'2026-03-10','Authorization':'Bearer '+c.pat};
 if(body!==undefined)h['Content-Type']='application/json';
 let r;
 const ctl=new AbortController(),timer=setTimeout(()=>ctl.abort(),16000);
 try{
  r=await fetch('https://api.github.com/repos/'+c.repo+path,{method,headers:h,redirect:'error',signal:ctl.signal,
   body:typeof body==='string'?body:body===undefined?undefined:JSON.stringify(body),cache:'no-store'});
  if(!r.ok){
   await r.body?.cancel().catch(()=>{});
   need(![401,403].includes(r.status),502,'GitHub отклонил запрос. Проверьте срок токена, права Contents, ограничения ветки и лимиты.');
   need(r.status!==404,502,'На GitHub не найдены репозиторий, ветка или family.json. Проверьте настройки Worker и права токена.');
   need(![409,422].includes(r.status),409,'Изменение ветки отклонено. Обновите данные и проверьте правила ветки GitHub.');
   throw new Fault(502,'GitHub временно недоступен. Проверьте историю коммитов перед повтором.');
  }
  return await r.json();
 }catch(e){
  if(e instanceof Fault)throw e;
  throw new Fault(502,'Нет подтверждения от GitHub. Проверьте историю коммитов и обновите список.');
 }finally{clearTimeout(timer)}
}
function sha(s){
 need(isSha(s),502,'Некорректный ответ GitHub.');
 return s;
}
async function current(c){
 const ref=await github(c,'/git/ref/heads/'+c.branch);
 need(ref.ref==='refs/heads/'+c.branch&&ref.object?.type==='commit',409,'Проверьте имя ветки GitHub.');
 const head=sha(ref.object.sha);
 const entry=await github(c,'/contents/'+c.prefix+'family.json?ref='+head);
 need(entry.type==='file'&&entry.encoding==='base64'&&typeof entry.content==='string'&&entry.content.length<100000,409,badFile);
 let header;
 try{header=JSON.parse(decoder.decode(decode(entry.content.replace(/\s/g,''))))}catch{throw new Fault(409,badFile)}
 await checkHeader(header);
 return {head,header};
}
async function commit(c,head,files,message){
 const base=await github(c,'/git/commits/'+head);
 const tree=files.map(({file,...other})=>({path:c.prefix+file,mode:'100644',type:'blob',...other}));
 const updated=await github(c,'/git/trees','POST',{base_tree:sha(base.tree?.sha),tree});
 if(updated.sha===base.tree.sha)return head;
 const created=await github(c,'/git/commits','POST',{message,tree:sha(updated.sha),parents:[head]});
 const result=await github(c,'/git/refs/heads/'+c.branch,'PATCH',{sha:sha(created.sha),force:false});
 need(result.ref==='refs/heads/'+c.branch&&result.object?.sha===created.sha,502,'Не подтверждена запись в ветку GitHub. Проверьте историю коммитов.');
 return created.sha;
}
async function connect(db,c,origin,data){
 const {config,token}=data;
 need(exact(data,['token','config'])&&isToken(token)&&exact(config,['v','url','box','signature'])&&config.v===1&&config.url===origin&&
  envelope(config.box,8192)&&await verified(['drevo-config-v1',config.url,config.box],config.signature),400,'Проверьте адрес службы и подпись настроек.');
 const {head}=await current(c);
 const saved=await commit(c,head,[{file:'drevo-sync.json',content:JSON.stringify(config)+'\n'}],'Древо · Настройка приёма правок');
 await stmt(db,"INSERT OR REPLACE INTO dv_state(k,v) VALUES('token',?)",await tokenHash(token)).run();
 return {ok:true,commit:saved};
}
async function upload(db,c,data){
 const payload=data.data;
 need(exact(data,['hash','data'])&&isHash(data.hash)&&base64(payload,4*Math.ceil(8*MB/3)));
 const bytes=decode(payload);
 need(bytes.length>0&&bytes.length<=8*MB&&await hash(bytes)===data.hash,400,'Часть выпуска повреждена. Повторите публикацию.');
 const result=await github(c,'/git/blobs','POST','{"content":"'+payload+'","encoding":"base64"}');
 const oid=sha(result.sha);
 await stmt(db,'INSERT OR REPLACE INTO dv_blobs(repo,hash,sha) VALUES (?,?,?)',c.repo,data.hash,oid).run();
 return {sha:oid};
}
async function publish(db,c,data){
 const {previous,header,blobs}=data,list=ids(data.ids,true);
 await checkHeader(header);
 need(Number.isSafeInteger(previous)&&previous>=0&&previous<header.revision&&Array.isArray(blobs)&&blobs.length===header.parts.length&&blobs.every(isSha));
 const {head,header:live}=await current(c);
 // A dropped response after PATCH may leave the queue untouched. Retry only the exact same signed release.
 if(live.revision===header.revision&&live.signature===header.signature){
  await closeItems(db,list);
  return {ok:true,commit:head,revision:live.revision};
 }
 need(live.revision===previous,409,stale);
 await assertOpen(db,list);
 const staged=new Map();
 for(const g of groups(header.parts)){
  const rows=await stmt(db,'SELECT hash,sha FROM dv_blobs WHERE repo=? AND hash IN ('+marks(g)+')',c.repo,...g).all();
  for(const row of rows.results)staged.set(row.hash,row.sha);
 }
 const files=[],used=new Set();
 for(const [i,h] of header.parts.entries()){
  need(staged.get(h)===blobs[i],409,'Не все части выпуска загружены. Повторите публикацию.');
  if(!used.has(h))files.push({file:'drevo-'+h+'.bin',sha:blobs[i]});
  used.add(h);
 }
 files.push({file:'family.json',content:JSON.stringify(header)+'\n'});
 const saved=await commit(c,head,files,'Древо · Обновление семейной базы');
 try{await closeItems(db,list)}
 catch{throw new Fault(503,'GitHub принял выпуск, но очередь не обновилась. Проверьте сайт и снимите уже принятые правки с рассмотрения.')}
 return {ok:true,commit:saved,revision:header.revision};
}
async function readBody(req,limit){
 const large='Слишком большой запрос. Добавляйте снимки меньшими группами.';
 const length=req.headers.get('content-length');
 if(length!==null){
  need(Number.isSafeInteger(+length)&&+length>0&&+length<=limit,413,large);
  const data=await req.arrayBuffer();
  need(data.byteLength===+length&&data.byteLength<=limit,413,large);
  return data;
 }
 need(req.body);
 const reader=req.body.getReader(),pieces=[];
 let size=0;
 while(true){
  const {done,value}=await reader.read();
  if(done)break;
  size+=value.byteLength;
  if(size>limit){await reader.cancel();throw new Fault(413,large)}
  pieces.push(value);
 }
 if(pieces.length===1)return pieces[0];
 const result=new Uint8Array(size);let pos=0;
 for(const v of pieces){result.set(v,pos);pos+=v.byteLength}
 return result;
}
async function route(req,url,db,c){
 const path=url.pathname;
 if(req.method==='GET'&&path==='/health'){
  await ensure(db);
  return {ok:true,site:c.site,connected:!!await storedToken(db)};
 }
 need(req.method==='POST'&&(admin.has(path)||path==='/submit'),404,'Неизвестный адрес.');
 need(req.headers.get('content-type')?.split(';')[0].trim().toLowerCase()==='application/json',415,'Требуется формат JSON.');
 await ensure(db);
 if(path==='/submit')await checkBearer(db,req);
 else need(req.headers.has('X-Sig')&&req.headers.has('X-Time')&&req.headers.has('X-Nonce'),403,authError);
 const bytes=await readBody(req,path==='/submit'||path==='/part'?12*MB:128*1024);
 const digest=await hash(bytes);
 if(path!=='/submit')await checkAdmin(db,req,path,digest);
 let data;
 try{data=JSON.parse(decoder.decode(bytes))}
 catch{throw new Fault(400,'Неверный формат JSON.')}
 need(data&&typeof data==='object'&&!Array.isArray(data));
 switch(path){
  case '/submit':return submit(db,data,digest,bytes.byteLength);
  case '/list':return {items:(await stmt(db,'SELECT id,time,size FROM dv_inbox WHERE closed=0 ORDER BY time,id').all()).results};
  case '/get':return item(db,data.id);
  case '/dismiss':return exclusive(db,async()=>{await closeItems(db,ids(data.ids));return {ok:true}});
  case '/connect':return exclusive(db,()=>connect(db,c,url.origin,data));
  case '/part':return upload(db,c,data);
  case '/publish':return exclusive(db,()=>publish(db,c,data));
 }
}
export default {
 async fetch(req,env){
  const headers={'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','Vary':'Origin','X-Content-Type-Options':'nosniff'};
  const answer=(obj,status=200)=>new Response(JSON.stringify(obj),{status,headers});
  try{
   const c=cfg(env),url=new URL(req.url),origin=req.headers.get('Origin');
   need(url.protocol==='https:'&&!url.search,400,'Нужен адрес HTTPS без параметров.');
   need(origin===c.origin||(!origin&&req.method==='GET'&&url.pathname==='/health'),403,'Этот сайт не подключён к службе.');
   headers['Access-Control-Allow-Origin']=c.origin;
   if(req.method==='OPTIONS')return new Response(null,{status:204,headers:{...headers,
    'Access-Control-Allow-Methods':'GET, POST, OPTIONS',
    'Access-Control-Allow-Headers':'Authorization, Content-Type, X-Time, X-Nonce, X-Sig',
    'Access-Control-Max-Age':'600'}});
   return answer(await route(req,url,env.DB,c));
  }catch(e){
   const status=e instanceof Fault?e.status:503;
   if(status===429)headers['Retry-After']='60';
   return answer({error:e instanceof Fault?e.message:'Служба временно недоступна. Проверьте привязку базы D1 и лимиты Worker.'},status);
  }
 }
};

