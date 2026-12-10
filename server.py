"""Render demonstration only. No real operational data. Python 3.10+."""
import os, json, sqlite3, secrets, hashlib, hmac, time, threading, re, datetime, sys
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
ROOT=Path(__file__).resolve().parent
DB=Path(os.environ.get('RUTIERA_DB',str(ROOT/'schedule.sqlite3')))
USERS=Path(os.environ.get('RUTIERA_USERS',str(ROOT/'users.json')))
LOCK=threading.Lock(); SESSIONS={}; ATTEMPTS=[]; MAX_BODY=2_000_000

def pwd(password,salt): return hashlib.pbkdf2_hmac('sha256',password.encode(),bytes.fromhex(salt),600000).hex()
def add_user(name,role):
 import getpass
 if role not in ('view','edit') or not re.fullmatch(r'[A-Za-z0-9_.-]{1,60}',name): raise ValueError('Utilizator sau rol invalid')
 password=getpass.getpass('Parola (minim 12 caractere): ')
 if len(password)<12 or password!=getpass.getpass('Repetă parola: '): raise ValueError('Parolă invalidă')
 users=json.loads(USERS.read_text()) if USERS.exists() else {};salt=secrets.token_hex(16)
 users[name]={'role':role,'salt':salt,'hash':pwd(password,salt)}
 tmp=USERS.with_suffix('.tmp');fd=os.open(tmp,os.O_WRONLY|os.O_CREAT|os.O_TRUNC,0o600)
 with os.fdopen(fd,'w') as f:json.dump(users,f)
 os.replace(tmp,USERS);print('Cont salvat. Reporniți serverul pentru revocarea sesiunilor existente.')
def db():
 c=sqlite3.connect(DB,timeout=10);c.execute('CREATE TABLE IF NOT EXISTS schedule (id INTEGER PRIMARY KEY CHECK(id=1), revision INTEGER NOT NULL, entries TEXT NOT NULL)');c.execute("INSERT OR IGNORE INTO schedule VALUES (1,0,'[]')");c.commit();return c

def clean(entries):
 if not isinstance(entries,list) or len(entries)>5000: raise ValueError('Program invalid sau prea mare')
 seen=set(); result=[]
 for e in entries:
  if not isinstance(e,dict):raise ValueError('Acțiune invalidă')
  id=e['id']; date=e['date']; shift=e['shift']; start=e['start']; end=e['end']; line=e['line']; notes=e.get('notes',''); place=e.get('place','')
  if not all(isinstance(x,str) for x in (id,date,start,end,line,notes,place)) or type(shift) is not int or shift not in (1,2,3) or not re.fullmatch(r'[A-Za-z0-9_-]{1,100}',id) or id in seen or not line.strip() or len(line)>120 or len(notes)>500 or len(place)>200:raise ValueError('Datele acțiunii sunt invalide')
  if not re.fullmatch(r'\d{4}-\d{2}-\d{2}',date):raise ValueError('Dată invalidă')
  datetime.date.fromisoformat(date)
  def mins(s):
   if not re.fullmatch(r'(?:[01]\d|2[0-3]):[0-5]\d',s):raise ValueError('Oră invalidă')
   h,m=map(int,s.split(':'));return h*60+m
  a,b=mins(start),mins(end);lo,hi={1:(360,840),2:(840,1320),3:(1320,1800)}[shift]
  if shift==3:
   if a<360:a+=1440
   if b<=360:b+=1440
  if not lo<=a<b<=hi:raise ValueError('Interval în afara schimbului')
  seen.add(id);result.append(dict(id=id,date=date,shift=shift,start=start,end=end,line=line.strip(),place=place.strip(),notes=notes.strip()))
 return result
class Handler(BaseHTTPRequestHandler):
 def log_message(self,format,*args):pass # no credentials or operational content in logs
 def reply(self,status,data,typ='application/json; charset=utf-8'):
  b=json.dumps(data,ensure_ascii=False).encode() if typ.startswith('application/json') else data
  self.send_response(status);self.send_header('Content-Type',typ);self.send_header('Content-Length',str(len(b)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.send_header('X-Frame-Options','DENY');self.send_header('Content-Security-Policy',"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");self.end_headers();self.wfile.write(b)
 def err(self,status,msg):self.reply(status,{'error':msg})
 def body(self):
  n=int(self.headers.get('Content-Length','0'))
  if not 0<n<=MAX_BODY:raise ValueError('Dimensiune invalidă')
  return json.loads(self.rfile.read(n))
 def session(self):
  t=self.headers.get('Authorization','');t=t[7:] if t.startswith('Bearer ') else ''
  with LOCK:
   s=SESSIONS.get(t)
   if s and s[1]>time.time():return t,s[0]
   SESSIONS.pop(t,None)
  return None,None
 def do_GET(self):
  if self.path=='/':return self.reply(200,(ROOT/'index.html').read_bytes(),'text/html; charset=utf-8')
  if self.path!='/api/schedule':return self.err(404,'Resursă inexistentă')
  if not self.session()[0]:return self.err(401,'Autentificare necesară')
  c=db()
  try:r,e=c.execute('SELECT revision,entries FROM schedule WHERE id=1').fetchone();self.reply(200,{'revision':r,'entries':json.loads(e)})
  finally:c.close()
 def do_POST(self):
  if self.path=='/api/logout':
   t,_=self.session()
   with LOCK:SESSIONS.pop(t,None)
   return self.reply(200,{'ok':True})
  if self.path!='/api/login':return self.err(404,'Resursă inexistentă')
  try:
   d=self.body();name=d['username'];password=d['password'];mode=d['mode']
   if not isinstance(name,str) or not isinstance(password,str) or len(name)>60 or len(password)>512 or mode not in ('view','edit'):raise ValueError()
  except (ValueError,TypeError,KeyError):return self.err(400,'Date de autentificare invalide')
  now=time.time()
  with LOCK:
   ATTEMPTS[:]=[t for t in ATTEMPTS if t>now-60]
   if len(ATTEMPTS)>=30:return self.err(429,'Prea multe încercări. Reîncercați peste un minut.')
   ATTEMPTS.append(now)
  users=json.loads(USERS.read_text());u=users.get(name);salt=u['salt'] if u else '0'*32;calculated=pwd(password,salt)
  if not u or not hmac.compare_digest(calculated,u['hash']) or (mode=='edit' and u['role']!='edit'):return self.err(403,'Date incorecte sau acces nepermis pentru acest mod')
  t=secrets.token_urlsafe(32)
  with LOCK:
   for k,v in list(SESSIONS.items()):
    if v[1]<=now:SESSIONS.pop(k,None)
   SESSIONS[t]=(mode,now+8*3600)
  self.reply(200,{'token':t,'mode':mode})
 def do_PUT(self):
  if self.path!='/api/schedule':return self.err(404,'Resursă inexistentă')
  t,role=self.session()
  if not t:return self.err(401,'Autentificare necesară')
  if role!='edit':return self.err(403,'Contul de vizualizare nu poate modifica programul')
  try:
   d=self.body();r=d['revision'];e=clean(d['entries']);assert type(r) is int and r>=0
  except (ValueError,TypeError,KeyError,AssertionError):return self.err(400,'Program sau interval invalid')
  c=db()
  try:
   cur=c.execute('UPDATE schedule SET revision=revision+1,entries=? WHERE id=1 AND revision=?',(json.dumps(e,ensure_ascii=False),r));c.commit()
   if cur.rowcount!=1:return self.err(409,'Programul s-a schimbat pe alt dispozitiv')
   self.reply(200,{'revision':r+1,'entries':e})
  finally:c.close()
if __name__=='__main__':
 os.umask(0o077)
 if len(sys.argv)==4 and sys.argv[1]=='add-user':add_user(sys.argv[2],sys.argv[3]);sys.exit(0)
 users={}
 for name,role,var in [('administrator','edit','DEMO_ADMIN_PASSWORD'),('coleg','view','DEMO_VIEW_PASSWORD')]:
  password=os.environ.get(var,'')
  if len(password)<16:sys.exit(f'Setați {var} (minimum 16 caractere).')
  salt=secrets.token_hex(16);users[name]={'role':role,'salt':salt,'hash':pwd(password,salt)}
 if os.environ['DEMO_ADMIN_PASSWORD']==os.environ['DEMO_VIEW_PASSWORD']:sys.exit('Alegeți parole diferite.')
 USERS.write_text(json.dumps(users),encoding='utf-8')
 db().close();port=int(os.environ.get('PORT','10000'));print(f'Demo ascultă pe portul {port}',flush=True);ThreadingHTTPServer(('0.0.0.0',port),Handler).serve_forever()
