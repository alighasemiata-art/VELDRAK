#!/usr/bin/env python3
"""VELDRAK ONLINE server. Python 3.10+, standard library only."""
import os, json, sqlite3, secrets, hashlib, hmac, time, re, mimetypes, threading
from http.server import ThreadingHTTPServer, SimpleHTTPRequestHandler
from urllib.parse import urlparse
from http.cookies import SimpleCookie
from pathlib import Path
BASE=Path(__file__).resolve().parent
DB_PATH=Path(os.environ.get('VELDRAK_DB', BASE/'data'/'veld.db'))
DB_PATH.parent.mkdir(parents=True,exist_ok=True)
HOST=os.environ.get('HOST','127.0.0.1'); PORT=int(os.environ.get('PORT','8080'))
COOKIE='veld_session'; ITER=220000; SECURE_COOKIE=os.environ.get('VELDRAK_SECURE_COOKIE','0')=='1'
_RATE={}; _RATE_LOCK=threading.Lock()

def connect():
 c=sqlite3.connect(DB_PATH,timeout=20); c.row_factory=sqlite3.Row; return c

def init():
 with connect() as c:
  c.execute('CREATE TABLE IF NOT EXISTS world (id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL, updated REAL NOT NULL)')
  c.execute('CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, username TEXT UNIQUE NOT NULL, display TEXT NOT NULL, salt BLOB NOT NULL, pw BLOB NOT NULL, role TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created REAL NOT NULL)')
  c.execute('CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id TEXT NOT NULL, expires REAL NOT NULL)')
  c.execute('CREATE TABLE IF NOT EXISTS presence (user_id TEXT PRIMARY KEY, seen REAL NOT NULL)')
  c.execute('PRAGMA journal_mode=WAL')
  if not c.execute('SELECT 1 FROM world WHERE id=1').fetchone():
   d={'version':1,'owner':None,'users':[],'messages':[],'companies':[],'groups':[],'audit':[],'settings':{'announcement':'به VELDRAK خوش آمدید!','tax':5},'events':[{'id':'founding','name':'جشن بنیان‌گذاری پنج شهر','desc':'رویداد افتتاحیه جهان.','reward':250,'active':True}],'families':['House Veyron','House Dravorn','House Kael','House Nex','House Eldor']}
   c.execute('INSERT INTO world VALUES(1,?,?)',(json.dumps(d,ensure_ascii=False),time.time()))

def password_hash(password,salt): return hashlib.pbkdf2_hmac('sha256',password.encode(),salt,180000)
def clean_user(u): return {k:v for k,v in u.items() if k!='pass'}
def get_world(c): return json.loads(c.execute('SELECT data FROM world WHERE id=1').fetchone()['data'])
def put_world(c,d): c.execute('UPDATE world SET data=?,updated=? WHERE id=1',(json.dumps(d,ensure_ascii=False),time.time()))
def make_user(row):
 return {'id':row['id'],'username':row['username'],'display':row['display'],'role':row['role'],'active':bool(row['active']),'joined':int(row['created']*1000)}
class Handler(SimpleHTTPRequestHandler):
 def __init__(self,*a,**kw): super().__init__(*a,directory=str(BASE),**kw)
 def end_headers(self):
  self.send_header('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'")
  self.send_header('Permissions-Policy','camera=(), microphone=(), geolocation=()')
  super().end_headers()
 def log_message(self,fmt,*args): print('[VELDRAK]',fmt%args)
 def send_json(self,obj,status=200):
  b=json.dumps(obj,ensure_ascii=False).encode(); self.send_response(status); self.send_header('Content-Type','application/json; charset=utf-8'); self.send_header('Content-Length',str(len(b))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Referrer-Policy','same-origin'); self.send_header('X-Frame-Options','DENY'); self.end_headers(); self.wfile.write(b)
 def rate_ok(self, bucket, limit=12, window=60):
  now=time.time(); ip=self.client_address[0]
  with _RATE_LOCK:
   hits=[t for t in _RATE.get((ip,bucket),[]) if now-t<window]
   if len(hits)>=limit: _RATE[(ip,bucket)]=hits; return False
   hits.append(now); _RATE[(ip,bucket)]=hits; return True
 def origin_ok(self):
  origin=self.headers.get('Origin')
  return not origin or origin.rstrip('/') == ('https://' if SECURE_COOKIE else 'http://') + self.headers.get('Host','')
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  if n>2_000_000: raise ValueError('payload too large')
  return json.loads(self.rfile.read(n) or b'{}')
 def session(self,c):
  ck=SimpleCookie(self.headers.get('Cookie','')); token=ck[COOKIE].value if COOKIE in ck else ''
  if not token:return None
  row=c.execute('SELECT a.* FROM sessions s JOIN accounts a ON a.id=s.user_id WHERE s.token_hash=? AND s.expires>?',(hashlib.sha256(token.encode()).hexdigest(),time.time())).fetchone()
  return row if row and row['active'] else None
 def cookie(self,token): self.send_header('Set-Cookie',f'{COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/; Max-Age=604800'+('; Secure' if SECURE_COOKIE else ''))
 def do_GET(self):
  p=urlparse(self.path).path
  blocked=('/data','/server.py','/deploy','/scripts','/.env','/Dockerfile','/compose.yaml')
  if any(p==x or p.startswith(x+'/') for x in blocked): self.send_json({'error':'not found'},404); return
  if p.startswith('/api/'):
   with connect() as c:
    if p=='/api/status':
     d=get_world(c); self.send_json({'ok':True,'initialized':bool(d.get('owner')),'players':len(d['users']),'serverTime':int(time.time())}); return
    if p=='/api/health':
     self.send_json({'ok':True,'service':'VELDRAK','database':DB_PATH.exists()}); return
    if p=='/api/online':
     u=self.session(c)
     if not u:self.send_json({'error':'ابتدا وارد حساب شو.'},401);return
     rows=c.execute('SELECT a.id,a.username,a.display,p.seen FROM presence p JOIN accounts a ON a.id=p.user_id WHERE a.active=1 AND p.seen>? ORDER BY p.seen DESC',(time.time()-90,)).fetchall()
     self.send_json({'ok':True,'online':[{'id':r['id'],'username':r['username'],'display':r['display'],'seen':int(r['seen'])} for r in rows]});return
    if p=='/api/state':
     u=self.session(c)
     if not u:self.send_json({'error':'ابتدا وارد حساب شو.'},401);return
     d=get_world(c); d['users']=[clean_user(x) for x in d['users']]
     if u['role']!='owner':
      private=('wallet','bank','credit','xp','inventory','properties','missions','travel')
      for person in d['users']:
       if person.get('id')!=u['id']:
        for field in private: person.pop(field,None)
     self.send_json({'ok':True,'db':d,'me':make_user(u)});return
    if p=='/api/me':
     u=self.session(c)
     if not u:self.send_json({'error':'unauthorized'},401);return
     self.send_json({'ok':True,'me':make_user(u)});return
   self.send_json({'error':'not found'},404);return
  if p=='/': self.path='/index.html'
  return super().do_GET()
 def do_POST(self):
  p=urlparse(self.path).path
  if not self.origin_ok(): self.send_json({'error':'درخواست بین‌دامنه‌ای رد شد.'},403); return
  if p in ('/api/login','/api/register','/api/setup') and not self.rate_ok(p,8 if p!='/api/login' else 8,60): self.send_json({'error':'تعداد تلاش‌ها زیاد است؛ کمی بعد دوباره امتحان کن.'},429); return
  try: data=self.body()
  except Exception as e:self.send_json({'error':str(e)},400);return
  with connect() as c:
   if p=='/api/setup':
    d=get_world(c)
    name=str(data.get('display','')).strip(); username=str(data.get('username','')).strip().lower(); pw=str(data.get('password',''))
    if d.get('owner') or c.execute('SELECT 1 FROM accounts LIMIT 1').fetchone(): self.send_json({'error':'جهان قبلاً ساخته شده است.'},409);return
    if not name or not re.fullmatch(r'[a-z0-9_]{3,18}',username) or len(pw)<10:self.send_json({'error':'اطلاعات نامعتبر است؛ رمز حداقل ۱۰ نویسه باشد.'},400);return
    uid=secrets.token_hex(16); salt=secrets.token_bytes(16); ph=password_hash(pw,salt); now=time.time()
    u={'id':uid,'username':username,'display':name,'pass':{'salt':salt.hex(),'hash':hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,180000).hex()},'role':'owner','city':'Veyron','wallet':1000,'bank':0,'level':1,'credit':0,'xp':0,'specialty':'بدون تخصص','companion':'بدون همراه','family':None,'inventory':[],'properties':[],'missions':[],'travel':[],'joined':int(now*1000),'active':True}
    c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,1,?)',(uid,username,name,salt,ph,'owner',now)); d['owner']=uid;d['users']=[u];d['audit']=[{'by':username,'action':'ایجاد جهان و حساب مالک','time':time.strftime('%Y-%m-%d %H:%M:%S')}];put_world(c,d)
    self.login_response(c,uid);return
   if p=='/api/register':
    name=str(data.get('display','')).strip(); username=str(data.get('username','')).strip().lower();pw=str(data.get('password',''))
    if not name or not re.fullmatch(r'[a-z0-9_]{3,18}',username) or len(pw)<10:self.send_json({'error':'نام کاربری یا رمز نامعتبر است.'},400);return
    if c.execute('SELECT 1 FROM accounts WHERE username=?',(username,)).fetchone():self.send_json({'error':'این نام کاربری قبلاً گرفته شده است.'},409);return
    d=get_world(c)
    if not d.get('owner'):self.send_json({'error':'ابتدا مالک باید جهان را بسازد.'},403);return
    uid=secrets.token_hex(16);salt=secrets.token_bytes(16);ph=password_hash(pw,salt);now=time.time()
    u={'id':uid,'username':username,'display':name,'pass':{'salt':salt.hex(),'hash':hashlib.pbkdf2_hmac('sha256',pw.encode(),salt,180000).hex()},'role':'player','city':'Veyron','wallet':1000,'bank':0,'level':1,'credit':0,'xp':0,'specialty':'بدون تخصص','companion':'بدون همراه','family':None,'inventory':[],'properties':[],'missions':[],'travel':[],'joined':int(now*1000),'active':True}
    c.execute('INSERT INTO accounts VALUES(?,?,?,?,?,?,1,?)',(uid,username,name,salt,ph,'player',now));d['users'].append(u);put_world(c,d);self.login_response(c,uid);return
   if p=='/api/login':
    username=str(data.get('username','')).strip().lower();pw=str(data.get('password',''))
    row=c.execute('SELECT * FROM accounts WHERE username=?',(username,)).fetchone()
    if not row or not row['active'] or not hmac.compare_digest(password_hash(pw,row['salt']),row['pw']):self.send_json({'error':'نام کاربری یا رمز اشتباه است.'},401);return
    self.login_response(c,row['id']);return
   if p=='/api/heartbeat':
    u=self.session(c)
    if not u:self.send_json({'error':'ابتدا وارد حساب شو.'},401);return
    c.execute('INSERT INTO presence(user_id,seen) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET seen=excluded.seen',(u['id'],time.time()))
    c.execute('DELETE FROM presence WHERE seen<?',(time.time()-300,)); self.send_json({'ok':True,'serverTime':int(time.time())});return
   if p=='/api/logout':
    u=self.session(c)
    if u:c.execute('DELETE FROM presence WHERE user_id=?',(u['id'],))
    ck=SimpleCookie(self.headers.get('Cookie','')); token=ck[COOKIE].value if COOKIE in ck else ''
    if token:c.execute('DELETE FROM sessions WHERE token_hash=?',(hashlib.sha256(token.encode()).hexdigest(),))
    self.send_response(200);self.send_header('Set-Cookie',f'{COOKIE}=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0');self.send_header('Content-Type','application/json');self.end_headers();self.wfile.write(b'{"ok":true}');return
   if p=='/api/sync':
    u=self.session(c)
    if not u:self.send_json({'error':'نشست ورود منقضی شده است.'},401);return
    d=get_world(c); incoming=data.get('db')
    if not isinstance(incoming,dict) or incoming.get('version')!=1:self.send_json({'error':'invalid state'},400);return
    if u['role']=='owner':
     # Ownership and account credentials are anchored to server-side account records.
     if incoming.get('owner')!=u['id']:self.send_json({'error':'مالکیت نامعتبر است.'},403);return
     rows=c.execute('SELECT * FROM accounts').fetchall(); canonical={r['id']:r for r in rows}
     safe=[]
     for item in incoming.get('users',[]):
      r=canonical.get(item.get('id'))
      if not r: continue
      item=dict(item); item['username']=r['username'];item['display']=r['display'];item['role']=r['role'];item['active']=bool(r['active'])
      # server credentials are never overwritten by browser payload
      if 'pass' in item: item['pass']={'salt':r['salt'].hex(),'hash':hashlib.pbkdf2_hmac('sha256',str(data.get('_password','')).encode(),r['salt'],180000).hex()} if False else item.get('pass')
      # Account role/activation is synchronized to the protected account table.
      role=item.get('role',r['role']); active=1 if item.get('active',bool(r['active'])) else 0
      if r['id']==u['id']: role='owner'; active=1
      if role not in ('owner','manager','player'): role='player'
      c.execute('UPDATE accounts SET role=?,active=? WHERE id=?',(role,active,r['id']))
      item['role']=role; item['active']=bool(active)
      safe.append(item)
     incoming['users']=safe; incoming['owner']=u['id']; put_world(c,incoming)
    else:
     # Players may update only their own game profile and append messages as themselves.
     current=next((x for x in d['users'] if x.get('id')==u['id']),None)
     candidate=next((x for x in incoming.get('users',[]) if x.get('id')==u['id']),None)
     if current and candidate:
      # Never accept client-authored balances, XP, level, or credit.
      # Those values require server-side transaction endpoints before they can be safely mutated.
      allowed=['display','city','specialty','companion','family','inventory','properties','missions','travel']
      # Basic type/size bounds. Economy mutations are still game logic, not a financial service.
      for k in allowed:
       if k in candidate:
        value=candidate[k]
        if k=='display':
         if not isinstance(value,str) or not value.strip() or len(value.strip())>24: continue
         value=value.strip(); c.execute('UPDATE accounts SET display=? WHERE id=?',(value,u['id']))
        if k=='city' and value not in ('Veyron','Dravorn','Kaelport','Nexaris','Eldoria'): continue
        if k in ('specialty','companion','family') and (not isinstance(value,(str,type(None))) or len(str(value))>80): continue
        if k in ('inventory','properties','missions','travel') and (not isinstance(value,list) or len(value)>200): continue
        current[k]=value
     oldids={m.get('id') for m in d.get('messages',[])}
     for m in incoming.get('messages',[]):
      if m.get('id') not in oldids and m.get('userId')==u['id']:
       m=dict(m);m['display']=u['display'];d['messages'].append(m)
     d['messages']=d['messages'][-500:];put_world(c,d)
    self.send_json({'ok':True,'updated':int(time.time())});return
  self.send_json({'error':'not found'},404)
 def login_response(self,c,uid):
  token=secrets.token_urlsafe(32);c.execute('INSERT INTO sessions VALUES(?,?,?)',(hashlib.sha256(token.encode()).hexdigest(),uid,time.time()+604800))
  c.execute('INSERT INTO presence(user_id,seen) VALUES(?,?) ON CONFLICT(user_id) DO UPDATE SET seen=excluded.seen',(uid,time.time()))
  self.send_response(200);self.cookie(token);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(json.dumps({'ok':True,'me':make_user(c.execute('SELECT * FROM accounts WHERE id=?',(uid,)).fetchone())},ensure_ascii=False).encode())

def main():
 init(); server=ThreadingHTTPServer((HOST,PORT),Handler); server.daemon_threads=True
 print(f'VELDRAK ONLINE listening on http://{HOST}:{PORT}'); server.serve_forever()
if __name__=='__main__':main()
