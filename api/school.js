const http=require('node:http'),fs=require('node:fs'),crypto=require('node:crypto'),path=require('node:path'),{DatabaseSync}=require('node:sqlite'),{pipeline}=require('node:stream/promises'),{Transform}=require('node:stream')
const blob=require('@vercel/blob'),{generateClientTokenFromReadWriteToken}=require('@vercel/blob/client')
const attempts=new Map()
module.exports=async function(req,response){
const url=new URL(req.url,'https://localhost'),p='/'+url.searchParams.get('op'),post=req.method==='POST'
response.setHeader('Cache-Control','private,no-store')
response.setHeader('X-Content-Type-Options','nosniff')
if(!['GET','POST'].includes(req.method)||post&&(req.headers.origin!=='https://'+req.headers.host||req.headers['x-dangha']!=='1'))return response.status(403).json({error:'Yêu cầu không hợp lệ'})
const dir=fs.mkdtempSync('/tmp/dh-'),key='data/dangha-v1.sqlite',file=path.join(dir,'school.db')
let conn,removed,source
try{
for(let round=0;round<5;round++){
const before=await blob.head(key).catch(e=>{if(e.constructor.name==='BlobNotFoundError')return null;throw e})
source=await blob.get(key,{access:'private',useCache:false})
if(!!source!==!!before)continue
if(source)fs.writeFileSync(file,Buffer.from(await new Response(source.stream).arrayBuffer()))
else fs.rmSync(file,{force:true})
let dirty=false,payload,headers={},cookie
const res={setHeader(k,v){headers[k]=v},end(v){payload=v},statusCode:200}
const route=async()=>{
const db=conn=new DatabaseSync(path.join(dir,'school.db'))
db.exec(`PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT,login TEXT UNIQUE,role TEXT,salt TEXT,hash TEXT);
CREATE TABLE IF NOT EXISTS notes(uid INTEGER,lesson INTEGER,body TEXT,PRIMARY KEY(uid,lesson));
CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY, uid INTEGER,expires INTEGER);
CREATE TABLE IF NOT EXISTS rooms(id INTEGER PRIMARY KEY,title TEXT,owner INTEGER,code TEXT UNIQUE);
CREATE TABLE IF NOT EXISTS members(room INTEGER,uid INTEGER,PRIMARY KEY(room,uid));
CREATE TABLE IF NOT EXISTS lessons(id INTEGER PRIMARY KEY,room INTEGER,title TEXT,body TEXT,src TEXT,mime TEXT,published INTEGER);
CREATE TABLE IF NOT EXISTS done(uid INTEGER,lesson INTEGER,PRIMARY KEY(uid,lesson));`)
const one=(s,...a)=>db.prepare(s).get(...a),all=(s,...a)=>db.prepare(s).all(...a),run=(s,...a)=>{dirty=true;return db.prepare(s).run(...a)},rand=(n=24)=>crypto.randomBytes(n).toString('hex'),code=()=>rand(5).toUpperCase()
function check(x,m='Không có quyền thực hiện thao tác này.',status=403){if(!x)throw Object.assign(new Error(m),{status})}
function field(v,n=100){check(typeof v==='string'&&v.trim()&&v.length<=n,'Vui lòng kiểm tra thông tin đã nhập.',400);return v.trim()}
const derive=(v,s)=>new Promise((resolve,reject)=>crypto.scrypt(v,s,64,{N:32768,maxmem:67108864},(e,h)=>e?reject(e):resolve(h)))
res.setHeader('Content-Type','application/json; charset=utf-8')
const json=x=>{res.setHeader('Content-Type','application/json');res.end(JSON.stringify(x))}
let b=post?(typeof req.body==='string'?JSON.parse(req.body):req.body||{}):{}
check(JSON.stringify(b).length<24000,'Nội dung quá dài.',413)
const token=(req.headers.cookie||'').match(/(?:^|; )dh=([a-f0-9]+)/)?.[1]||''
const u=one('SELECT id,name,login,role FROM users JOIN sessions ON uid=id WHERE token=? AND expires>?',token,Date.now())
const first=!one('SELECT id FROM users LIMIT 1')
if(p==='/state'&&!u)return json({first})
const digest=v=>crypto.createHash('sha256').update(v).digest('hex')
if(post&&['/register','/recover','/issue'].includes(p))db.exec('CREATE TABLE IF NOT EXISTS recovery(uid INTEGER PRIMARY KEY, hash TEXT NOT NULL)')
function issue(uid){
const value=rand(16)
run('INSERT OR REPLACE INTO recovery VALUES(?,?)',uid,digest(value))
return value
}
if(post&&p==='/issue'){
check(u)
const user=one('SELECT * FROM users WHERE id=?',u.id)
check(typeof b.pass==='string'&&b.pass.length<=128&&crypto.timingSafeEqual(await derive(b.pass,user.salt),Buffer.from(user.hash,'hex')),'Mật khẩu hiện tại chưa đúng.')
return json({recovery:issue(u.id)})
}
if(post&&['/register','/login','/recover'].includes(p)){
const login=field(b.login,60).toLowerCase(),pass=b.pass
check(typeof pass==='string'&&pass.length>=8&&pass.length<=128,'Mật khẩu cần 8–128 ký tự.',400)
let user=one('SELECT * FROM users WHERE login=?',login)
if(p!=='/login')check(/\p{L}/u.test(pass)&&/[0-9]/.test(pass),'Mật khẩu cần có chữ và số.',400)
if(p==='/recover'){
const record=user&&one('SELECT hash FROM recovery WHERE uid=?',user.id)
check(record&&record.hash===digest(String(b.code||'').trim().toLowerCase()),'Tài khoản hoặc mã khôi phục không đúng.',400)
const salt=rand()
run('UPDATE users SET salt=?,hash=? WHERE id=?',salt,(await derive(pass,salt)).toString('hex'),user.id)
run('DELETE FROM sessions WHERE uid=?',user.id)
return json({recovery:issue(user.id)})
}
if(p==='/register'){
check(login.includes('@')?/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(login):/^[a-z0-9_.-]{3,60}$/.test(login),'Email hoặc tên đăng nhập chưa hợp lệ.',400)
check(!user,'Tên đăng nhập đã tồn tại.',409)
if(first)check(crypto.createHash('sha256').update(String(b.setup||'').trim()).digest('hex')===process.env.DH_SETUP_HASH,'Mã kích hoạt giáo viên chưa đúng.')
let name=field(b.name,60),salt=rand(),hash=(await derive(pass,salt)).toString('hex')
let role=first?'teacher':'student'
run('INSERT INTO users(name,login,role,salt,hash) VALUES(?,?,?,?,?)',name,login,role,salt,hash);user=one('SELECT id FROM users WHERE login=?',login)
}else{
const recent=(attempts.get(login)||[]).filter(x=>Date.now()-x<60000);check(recent.length<8,'Thử lại sau một phút.',429);attempts.set(login,[...recent,Date.now()])
const h=await derive(pass,user?.salt||rand());check(user&&crypto.timingSafeEqual(h,Buffer.from(user.hash,'hex')),'Tên đăng nhập hoặc mật khẩu không đúng.',401);attempts.delete(login)
}
const t=rand();run('DELETE FROM sessions WHERE token=? OR expires<?',token,Date.now());run('INSERT INTO sessions VALUES(?,?,?)',t,user.id,Date.now()+43200000)
res.setHeader('Set-Cookie','dh='+t+'; HttpOnly; Secure; SameSite=Strict; Path=/; Max-Age=43200');return json(p==='/register'?{recovery:issue(user.id)}:true)
}
check(u,'Vui lòng đăng nhập lại.',401)
const teacher=u.role==='teacher',id=u.id
if(p==='/library'){
db.exec('CREATE TABLE IF NOT EXISTS library(uid INTEGER PRIMARY KEY, data TEXT)')
if(!post)return json(one('SELECT data FROM library WHERE uid=?',u.id)?.data||null)
check(typeof b.data==='string'&&b.data.length<=18000,'Ghi chú quá dài.',400)
let model=JSON.parse(b.data)
check(typeof model.name==='string'&&Array.isArray(model.done)&&Array.isArray(model.fav)&&[...model.done,...model.fav,model.last].every(k=>Number.isInteger(k)&&k>=0&&k<9)&&model.notes&&Object.entries(model.notes).every(([k,v])=>/^[0-8]$/.test(k)&&typeof v==='string'))
run('INSERT OR REPLACE INTO library VALUES(?,?)',u.id,b.data);return json(true)
}
if(post&&p==='/logout'){run('DELETE FROM sessions WHERE token=?',token);return json(true)}
if(p==='/state'){
let rooms=all(teacher?'SELECT * FROM rooms WHERE owner=? ORDER BY id DESC':'SELECT r.id,r.title,u.name teacher FROM rooms r JOIN members m ON r.id=m.room JOIN users u ON u.id=r.owner WHERE m.uid=? ORDER BY r.id DESC',id)
for(let r of rooms){
r.lessons=all('SELECT l.id,title,body,mime,CASE WHEN mime=? THEN src END video, published,EXISTS(SELECT 1 FROM done WHERE lesson=l.id AND uid=?) finished FROM lessons l WHERE room=? ORDER BY id DESC','youtube',id,r.id)
if(teacher)r.students=all('SELECT u.id,u.name,u.login,(SELECT count(*) FROM done d JOIN lessons l ON l.id=d.lesson WHERE d.uid=u.id AND l.room=m.room) total FROM users u JOIN members m ON m.uid=u.id WHERE m.room=? ORDER BY u.name',r.id)
}const videoNotes=Object.fromEntries(all('SELECT lesson,body FROM notes WHERE uid=?',id).map(n=>[n.lesson,n.body]))
return json({u,rooms,videoNotes})
}
if(p==='/create'&&post){check(teacher);run('INSERT INTO rooms(title,owner,code) VALUES(?,?,?)',field(b.title),id,code());return json(true)}
if(p==='/join'&&post){check(!teacher);let r=one('SELECT id FROM rooms WHERE code=?',field(b.code).toUpperCase());check(r,'Mã lớp không đúng.',404);run('INSERT OR IGNORE INTO members VALUES(?,?)',r.id,id);return json({id:r.id})}
let room=Number(url.searchParams.get('room')||b.room),lesson=Number(url.searchParams.get('id')||b.lesson)
let l=one('SELECT * FROM lessons WHERE id=?',lesson||0)
if(p==='/memo'||p==='/media'||p==='/finish'||p==='/delete'){check(l,'Không tìm thấy bài.',404);room=l.room}
let r=one('SELECT * FROM rooms WHERE id=?',room||0)
check(r&&(r.owner===id||one('SELECT uid FROM members WHERE room=? AND uid=?',room,id)))
if(p==='/media'&&l.mime!=='youtube'&&!post){
const h=await blob.head(l.src)
const upstream=await fetch(h.url,{headers:{Authorization:'Bearer '+process.env.BLOB_READ_WRITE_TOKEN,...(req.headers.range?{Range:req.headers.range}:{})},redirect:'error'})
check(upstream.ok,'Video chưa sẵn sàng.',404)
response.statusCode=upstream.status
for(let k of ['content-range','content-length','accept-ranges'])if(upstream.headers.has(k))response.setHeader(k,upstream.headers.get(k))
response.setHeader('Content-Type',l.mime)
return pipeline(require('node:stream').Readable.fromWeb(upstream.body),response)
}
check(post)
if(p==='/memo'){check(typeof b.body==='string'&&b.body.length<=1200,'Ghi chú dài tối đa 1200 ký tự.',400);run('INSERT OR REPLACE INTO notes(uid,lesson,body) VALUES(?,?,?)',id,lesson,b.body);return json(true)}
if(p==='/finish'){check(!teacher);run('INSERT OR IGNORE INTO done VALUES(?,?)',id,lesson);return json(true)}
check(teacher&&r.owner===id)
if(p==='/rename')run('UPDATE rooms SET title=? WHERE id=?',field(b.title),room)
else if(p==='/rotate')run('UPDATE rooms SET code=? WHERE id=?',code(),room)
else if(p==='/remove'){run('DELETE FROM members WHERE room=? AND uid=?',room,Number(b.uid));run('UPDATE rooms SET code=? WHERE id=?',code(),room)}
else if(p==='/delete'){run('DELETE FROM notes WHERE lesson=?',lesson);run('DELETE FROM done WHERE lesson=?',lesson);run('DELETE FROM lessons WHERE id=?',lesson);if(l.mime!=='youtube')removed=l.src}
else if(p==='/token'){
const pathname='videos/'+room+'/'+rand()+ (b.mime==='video/webm'?'.webm':'.mp4')
const token=await generateClientTokenFromReadWriteToken({pathname,allowedContentTypes:['video/mp4','video/webm'],maximumSizeInBytes:524288000,validUntil:Date.now()+3600000,addRandomSuffix:false,allowOverwrite:false})
return json({pathname,token})
}
else if(p==='/upload'||p==='/link'){
let title=field(b.title),body=String(b.body||'').slice(0,1200),mime='youtube',src
if(p==='/upload'){
src=field(b.path)
check(src.startsWith('videos/'+room+'/')&&/^videos\/\d+\/[0-9a-f]{48}\.(mp4|webm)$/.test(src))
let h=await blob.head(src);mime=h.contentType
check(['video/mp4','video/webm'].includes(mime)&&!one('SELECT id FROM lessons WHERE src=?',src))

}else{let m=field(b.url,1000).match(/^https:\/\/(?:(?:www\.|m\.)?youtube\.com\/(?:watch\?v=|shorts\/|embed\/)|youtu\.be\/)([\w-]{11})(?:[?&#]|$)/);check(m,'Cần đường dẫn YouTube hợp lệ.',400);src=m[1]}
run('INSERT INTO lessons(room,title,body,src,mime,published) VALUES(?,?,?,?,?,?)',room,title,body,src,mime,Date.now())
}else check(false,'Không tìm thấy',404)
json(true)

}
removed=null
await route()
conn.close();conn=null
if(response.headersSent)return
if(dirty){
try{await blob.put(key,fs.readFileSync(file),{access:'private',addRandomSuffix:false,allowOverwrite:!!source,...(source?{ifMatch:before.etag}:{}),contentType:'application/octet-stream'})}
catch(e){if(round<4&&/precondition|already exists|etag/i.test(e.name+e.message))continue;throw e}
}
if(removed)await blob.del(removed).catch(()=>{})
for(let [k,v] of Object.entries(headers))response.setHeader(k,v)
return response.end(payload)
}
throw Error('Concurrent write')
}catch(e){console.error(e.constructor.name,e.code||e.status||'internal');if(!response.headersSent)response.status(e.status||500).json({error:e.status?e.message:'Không thể kết nối kho dữ liệu. Vui lòng thử lại.'})}
finally{if(conn)conn.close();fs.rmSync(dir,{recursive:true,force:true})}
}