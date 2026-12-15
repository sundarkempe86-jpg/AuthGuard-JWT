const http=require('node:http'), crypto=require('node:crypto'), {DatabaseSync}=require('node:sqlite');
const db=new DatabaseSync(process.env.DB||'app.db'); db.exec('PRAGMA foreign_keys=ON');
const secret=process.env.JWT_SECRET;if(!secret||secret.length<32)throw Error('Set JWT_SECRET to at least 32 characters');
const b64=x=>Buffer.from(JSON.stringify(x)).toString('base64url');
const sign=x=>crypto.createHmac('sha256',secret).update(x).digest('base64url');
function token(u){let s=b64({alg:'HS256',typ:'JWT'})+'.'+b64({sub:u.id,exp:Math.floor(Date.now()/1000)+900});return s+'.'+sign(s)}
function auth(req){try{
const authorization=req.headers.authorization;
if(typeof authorization!=='string')throw 0;
const match=/^Bearer ([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)$/i.exec(authorization);
if(!match)throw 0;
const [a,b,c]=match[1].split('.');
if(!equal(c,sign(a+'.'+b)))throw 0;
const header=JSON.parse(Buffer.from(a,'base64url').toString('utf8'));
const v=JSON.parse(Buffer.from(b,'base64url').toString('utf8'));
if(header.alg!=='HS256'||header.typ!=='JWT')throw 0;
if(!Number.isInteger(v.sub)||v.sub<1||!Number.isInteger(v.exp)||v.exp<=Math.floor(Date.now()/1000))throw 0;
const u=db.prepare('SELECT id,email,role FROM users WHERE id=?').get(v.sub);
if(!u)throw 0;
return u;
}catch{fail(401,'Unauthorized')}}
function equal(a,b){let x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&crypto.timingSafeEqual(x,y)}
function hash(p,s){return crypto.scryptSync(p,s,64).toString('hex')}
function fail(status,message){throw Object.assign(Error(message),{status})}
function validEmail(e){return typeof e==='string'&&e.length<=254&&/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(e)}
db.exec('CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN (\'ADMIN\',\'USER\')))');
db.exec('CREATE TABLE IF NOT EXISTS tasks(id INTEGER PRIMARY KEY,owner_id INTEGER NOT NULL,title TEXT NOT NULL,description TEXT NOT NULL,priority TEXT NOT NULL CHECK(priority IN (\'LOW\',\'MEDIUM\',\'HIGH\',\'URGENT\')),due TEXT NOT NULL,status TEXT NOT NULL DEFAULT \'TODO\' CHECK(status IN (\'TODO\',\'IN_PROGRESS\',\'DONE\')),FOREIGN KEY(owner_id) REFERENCES users(id))');
function add(email,password,role='USER'){if(!validEmail(email)||typeof password!=='string'||password.length<12||password.length>128)fail(400,'Valid email and password of 12–128 characters required');email=email.toLowerCase();if(db.prepare('SELECT id FROM users WHERE email=?').get(email))fail(409,'Email already registered');let salt=crypto.randomBytes(16).toString('hex');db.prepare('INSERT INTO users(email,salt,password,role) VALUES(?,?,?,?)').run(email,salt,hash(password,salt),role)}
if(process.env.ADMIN_EMAIL&&process.env.ADMIN_PASSWORD&&!db.prepare('SELECT id FROM users WHERE email=?').get(process.env.ADMIN_EMAIL.toLowerCase()))add(process.env.ADMIN_EMAIL,process.env.ADMIN_PASSWORD,'ADMIN');
async function body(req){let s='';for await(let c of req){s+=c;if(s.length>16384)fail(413,'Body too large')}try{let v=JSON.parse(s||'{}');if(!v||Array.isArray(v)||typeof v!=='object')throw 0;return v}catch{fail(400,'Invalid JSON')}}
const attempts=new Map();
function login(req,b){
let key=req.socket.remoteAddress||'unknown',now=Date.now(),a=attempts.get(key)||{n:0,until:now+60000};
if(a.until<=now)a={n:0,until:now+60000};
if(a.n>=15)fail(429,'Try again later');
a.n++;
attempts.set(key,a);
let u=typeof b.email==='string'&&db.prepare('SELECT * FROM users WHERE email=?').get(b.email.toLowerCase());
if(!u)hash(typeof b.password==='string'?b.password:'', '00000000000000000000000000000000');
if(!u||typeof b.password!=='string'||b.password.length>128||!equal(hash(b.password,u.salt),u.password))fail(401,'Invalid credentials');
attempts.delete(key);
return {token:token(u),role:u.role};
}
function send(res,status,data){res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(data))}
const fs=require('node:fs');
const index=fs.existsSync('index.html')?fs.readFileSync('index.html'):null;
const server=http.createServer(async(req,res)=>{try{let path=new URL(req.url,'http://localhost').pathname,m=req.method;if(path==='/health')return send(res,200,{status:'ok'});if(path==='/'&&m==='GET'){if(!index)return send(res,404,{error:'Not found'});res.writeHead(200,{'Content-Type':'text/html; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff','Content-Security-Policy':"default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline';"});return res.end(index)}if(m==='POST'&&path==='/register'){let b=await body(req);add(b.email,b.password);return send(res,201,{message:'Registered'})}if(m==='POST'&&path==='/login')return send(res,200,login(req,await body(req)));if(path!=='/me'&&path!=='/admin/users'&&!/^\/tasks(?:\/\d+)?$/.test(path))return send(res,404,{error:'Not found'});let u=auth(req);if(path==='/me'&&m==='GET')return send(res,200,u);if(path==='/admin/users'&&m==='GET'){if(u.role!=='ADMIN')fail(403,'Admin only');return send(res,200,db.prepare('SELECT id,email,role FROM users').all())}if(/^\/tasks(?:\/\d+)?$/.test(path))return await extra(req,res,path,m,u);fail(404,'Not found')}catch(e){send(res,e.status||500,{error:e.status?e.message:'Internal error'})}});server.listen(Number(process.env.PORT||8080),'127.0.0.1');
function validTask(b){
if(typeof b.title!=='string'||!b.title.trim()||b.title.length>200||typeof b.description!=='string'||b.description.length>2000||!['LOW','MEDIUM','HIGH','URGENT'].includes(b.priority)||typeof b.due!=='string')return false;
const parts=b.due.split('-');
if(parts.length!==3||parts[0].length!==4||parts[1].length!==2||parts[2].length!==2||parts.some(p=>!/^[0-9]+$/.test(p)))return false;
return !Number.isNaN(Date.parse(b.due+'T00:00:00Z'));
}
async function extra(req,res,path,m,u){
const match=path.match(/^\/tasks(?:\/(\d+))?$/);
if(!match)fail(404,'Not found');
const id=match[1]?Number(match[1]):null;
if(m==='GET'&&!id){
const rows=u.role==='ADMIN'
?db.prepare('SELECT id,owner_id,title,description,priority,due,status FROM tasks').all()
:db.prepare('SELECT id,owner_id,title,description,priority,due,status FROM tasks WHERE owner_id=?').all(u.id);
return send(res,200,rows);
}
if(m==='POST'&&!id){
const b=await body(req);
if(!validTask(b))fail(400,'Invalid task');
const result=db.prepare('INSERT INTO tasks(owner_id,title,description,priority,due,status) VALUES(?,?,?,?,?,?)').run(u.id,b.title.trim(),b.description,b.priority,b.due,'TODO');
return send(res,201,{id:Number(result.lastInsertRowid),title:b.title.trim(),description:b.description,priority:b.priority,due:b.due,status:'TODO'});
}
if(!id)fail(404,'Not found');
const task=db.prepare('SELECT * FROM tasks WHERE id=?').get(id);
if(!task)fail(404,'Task not found');
if(u.role!=='ADMIN'&&task.owner_id!==u.id)fail(403,'Forbidden');
if(m==='PATCH'){
const b=await body(req);
if(!['TODO','IN_PROGRESS','DONE'].includes(b.status))fail(400,'Invalid status');
db.prepare('UPDATE tasks SET status=? WHERE id=?').run(b.status,id);
return send(res,200,db.prepare('SELECT id,owner_id,title,description,priority,due,status FROM tasks WHERE id=?').get(id));
}
if(m==='PUT'){
const b=await body(req);
if(!validTask(b))fail(400,'Invalid task');
db.prepare('UPDATE tasks SET title=?,description=?,priority=?,due=? WHERE id=?').run(b.title.trim(),b.description,b.priority,b.due,id);
return send(res,200,db.prepare('SELECT id,owner_id,title,description,priority,due,status FROM tasks WHERE id=?').get(id));
}
if(m==='DELETE'){
db.prepare('DELETE FROM tasks WHERE id=?').run(id);
return send(res,200,{message:'Deleted'});
}
fail(404,'Not found');
}
