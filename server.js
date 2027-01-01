const express = require('express');
const http = require('http');
const path = require('path');
const fs = require('fs');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');
const { Server } = require('socket.io');

const app = express();
const server = http.createServer(app);
const io = new Server(server);
const PORT = process.env.PORT || 3000;
const SECRET = process.env.JWT_SECRET || 'development-only-change-me';
const dbPath = process.env.DATABASE_PATH || './data/yappigram.sqlite';
fs.mkdirSync(path.dirname(dbPath), { recursive: true });
const db = new Database(dbPath);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT UNIQUE COLLATE NOCASE NOT NULL, password TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS conversations(id INTEGER PRIMARY KEY AUTOINCREMENT, title TEXT, is_group INTEGER DEFAULT 0, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS members(conversation_id INTEGER NOT NULL, user_id INTEGER NOT NULL, PRIMARY KEY(conversation_id,user_id));
CREATE TABLE IF NOT EXISTS messages(id INTEGER PRIMARY KEY AUTOINCREMENT, conversation_id INTEGER NOT NULL, sender_id INTEGER NOT NULL, body TEXT NOT NULL, created_at TEXT DEFAULT CURRENT_TIMESTAMP);
`);
app.use(express.json({ limit: '2mb' }));
app.use(express.static(path.join(__dirname, 'public')));
const sign = u => jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: '30d' });
function auth(req,res,next) {
  const token = (req.headers.authorization || '').replace(/^Bearer\s+/i,'');
  try { req.user = jwt.verify(token, SECRET); next(); }
  catch { res.status(401).json({error:'Войдите в аккаунт'}); }
}
app.get('/api/health', (req,res) => res.json({ok:true, app:'YappiGram'}));
app.post('/api/register', (req,res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return res.status(400).json({error:'Логин: 3–20 символов, латиница, цифры и _'});
  if (password.length < 8 || password.length > 72) return res.status(400).json({error:'Пароль должен содержать от 8 до 72 символов'});
  try {
    const info = db.prepare('INSERT INTO users(username,password) VALUES(?,?)').run(username,bcrypt.hashSync(password,12));
    const user = {id:Number(info.lastInsertRowid),username};
    res.json({token:sign(user),user});
  } catch { res.status(409).json({error:'Такой логин уже занят'}); }
});
app.post('/api/login', (req,res) => {
  const username = String(req.body.username || '').trim();
  const row = db.prepare('SELECT * FROM users WHERE username=?').get(username);
  if (!row || !bcrypt.compareSync(String(req.body.password || ''),row.password)) return res.status(401).json({error:'Неверный логин или пароль'});
  const user = {id:row.id,username:row.username};
  res.json({token:sign(user),user});
});
app.get('/api/me',auth,(req,res)=>res.json({user:req.user}));
app.get('/api/users',auth,(req,res)=>{
  const q = String(req.query.q || '').trim().slice(0,30);
  if(q.length<2) return res.json({users:[]});
  const users=db.prepare('SELECT id,username FROM users WHERE username LIKE ? AND id<>? LIMIT 20').all('%'+q+'%',req.user.id);
  res.json({users});
});
app.get('/api/chats',auth,(req,res)=>{
  const rows=db.prepare(`
    SELECT c.id,c.title,c.is_group,
      (SELECT u.username FROM members m2 JOIN users u ON u.id=m2.user_id WHERE m2.conversation_id=c.id AND m2.user_id<>? LIMIT 1) other_user,
      (SELECT body FROM messages WHERE conversation_id=c.id ORDER BY id DESC LIMIT 1) last_message,
      (SELECT created_at FROM messages WHERE conversation_id=c.id ORDER BY id DESC LIMIT 1) last_time
    FROM conversations c JOIN members m ON m.conversation_id=c.id
    WHERE m.user_id=? ORDER BY COALESCE(last_time,c.created_at) DESC
  `).all(req.user.id,req.user.id);
  res.json({chats:rows});
});
app.post('/api/chats/direct',auth,(req,res)=>{
  const other=db.prepare('SELECT id FROM users WHERE username=?').get(String(req.body.username||'').trim());
  if(!other || other.id===req.user.id) return res.status(404).json({error:'Пользователь не найден'});
  let chat=db.prepare(`SELECT c.id FROM conversations c JOIN members a ON a.conversation_id=c.id AND a.user_id=? JOIN members b ON b.conversation_id=c.id AND b.user_id=? WHERE c.is_group=0 LIMIT 1`).get(req.user.id,other.id);
  if(!chat){
    const create=db.transaction(()=>{
      const r=db.prepare('INSERT INTO conversations(is_group) VALUES(0)').run();
      const id=Number(r.lastInsertRowid);
      const add=db.prepare('INSERT INTO members(conversation_id,user_id) VALUES(?,?)');
      add.run(id,req.user.id); add.run(id,other.id); return id;
    });
    chat={id:create()};
  }
  res.json({id:chat.id});
});
app.post('/api/chats/group',auth,(req,res)=>{
  const title=String(req.body.title||'').trim().slice(0,50);
  const names=Array.isArray(req.body.usernames)?req.body.usernames.slice(0,30):[];
  if(title.length<2) return res.status(400).json({error:'Укажите название группы'});
  const ids=[req.user.id,...db.prepare('SELECT id FROM users WHERE username IN ('+names.map(()=>'?').join(',')+')').all(...names).map(x=>x.id)];
  const create=db.transaction(()=>{
    const r=db.prepare('INSERT INTO conversations(title,is_group) VALUES(?,1)').run(title);
    const add=db.prepare('INSERT INTO members(conversation_id,user_id) VALUES(?,?)');
    for(const id of new Set(ids)) add.run(Number(r.lastInsertRowid),id);
    return Number(r.lastInsertRowid);
  });
  res.json({id:create()});
});
app.get('/api/chats/:id/messages',auth,(req,res)=>{
  const id=Number(req.params.id);
  if(!db.prepare('SELECT 1 FROM members WHERE conversation_id=? AND user_id=?').get(id,req.user.id)) return res.status(404).json({error:'Чат не найден'});
  const messages=db.prepare('SELECT m.id,m.body,m.created_at,u.username,m.sender_id FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.conversation_id=? ORDER BY m.id DESC LIMIT 100').all(id,req.user.id).reverse();
  res.json({messages});
});
io.use((socket,next)=>{
  try { socket.user=jwt.verify(socket.handshake.auth.token,SECRET); next(); }
  catch { next(new Error('Unauthorized')); }
});
io.on('connection',socket=>{
  socket.on('join',id=>{
    id=Number(id);
    if(db.prepare('SELECT 1 FROM members WHERE conversation_id=? AND user_id=?').get(id,socket.user.id)) socket.join('chat:'+id);
  });
  socket.on('message',data=>{
    const id=Number(data && data.chatId), body=String(data && data.body || '').trim();
    if(!body || body.length>1500000 || !db.prepare('SELECT 1 FROM members WHERE conversation_id=? AND user_id=?').get(id,socket.user.id)) return;
    const r=db.prepare('INSERT INTO messages(conversation_id,sender_id,body) VALUES(?,?,?)').run(id,socket.user.id,body);
    const msg=db.prepare('SELECT m.id,m.body,m.created_at,u.username,m.sender_id FROM messages m JOIN users u ON u.id=m.sender_id WHERE m.id=?').get(r.lastInsertRowid);
    io.to('chat:'+id).emit('message', {chatId:id,message:msg});
  });
});
app.get('*',(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
server.listen(PORT,'0.0.0.0',()=>console.log('YappiGram listening on '+PORT));
