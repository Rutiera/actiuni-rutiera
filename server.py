import os, json, hmac, threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from base64 import b64decode

ADMIN=os.environ.get('DEMO_ADMIN_PASSWORD','')
VIEW=os.environ.get('DEMO_VIEW_PASSWORD','')
if len(ADMIN)<16 or len(VIEW)<16 or ADMIN==VIEW:
    raise SystemExit('Set distinct DEMO_ADMIN_PASSWORD and DEMO_VIEW_PASSWORD, each at least 16 characters.')
LOCK=threading.Lock()
# Deliberately restricted synthetic scenario: no free text, actual dates or locations.
STATE={'version':0,'choices':[0]*9}
PAGE='''<!doctype html><html lang="ro"><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>Acțiuni rutieră – DEMO</title><style>
*{box-sizing:border-box}body{margin:0;background:#eef2f7;font:16px system-ui;color:#172c44}header{background:#173b60;color:white;padding:22px}main{max-width:640px;margin:auto;padding:16px}h1{font-size:23px;margin:0}small{display:block;margin-top:8px}article{background:white;border-radius:12px;padding:15px;margin:12px 0;border-left:5px solid #245b96}article:nth-child(3n){border-color:#a66b12}article:nth-child(4n){border-color:#7254a4}select,button{padding:10px;font:inherit;border:1px solid #cbd5e1;border-radius:8px;background:white}button{background:#245b96;color:white}label{display:block;margin:10px 0 4px}.line{color:#176b4a;font-weight:700}#status{font-size:14px;color:#42566e}p{margin:8px 0}</style>
<header><h1>Acțiuni rutieră – DEMO</h1><small>Exclusiv scenarii sintetice · calendar de test</small></header><main><p id="status">Se conectează…</p><label>Zi demonstrativă</label><select id="day"><option value="0">Ziua fictivă A</option><option value="1">Ziua fictivă B</option><option value="2">Ziua fictivă C</option></select><div id="content"></div></main><script>
const day=document.getElementById('day'), content=document.getElementById('content'), status=document.getElementById('status');let data=null;
const shifts=['06:00 – 14:00','14:00 – 22:00','22:00 – 06:00'];const tasks=['Nicio activitate de test','Exercițiu A · Zonă imaginară A','Exercițiu B · Zonă imaginară B','Exercițiu C · Zonă imaginară C'];
function draw(){if(!data)return;const d=Number(day.value);content.replaceChildren();for(let i=0;i<3;i++){const ix=d*3+i;const a=document.createElement('article');const h=document.createElement('strong');h.textContent='SCHIMBUL '+(i+1);a.append(h);const p=document.createElement('p');p.textContent=shifts[i];a.append(p);const t=document.createElement('p');t.className='line';t.textContent=tasks[data.choices[ix]];a.append(t);if(data.role==='admin'){const s=document.createElement('select');tasks.forEach((v,j)=>{const o=document.createElement('option');o.value=j;o.textContent=v;s.append(o)});s.value=data.choices[ix];s.onchange=async()=>{try{const r=await fetch('/api/state',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({slot:ix,choice:Number(s.value),version:data.version})});if(!r.ok){status.textContent='Modificarea nu a fost salvată. Se reîncarcă.'}await refresh()}catch(e){status.textContent='Conexiune întreruptă.'}};a.append(s)}content.append(a)}}
async function refresh(){try{const r=await fetch('/api/state',{cache:'no-store'});if(!r.ok)throw Error();const n=await r.json();if(!data||data.version!==n.version||data.role!==n.role){data=n;draw()}status.textContent=(n.role==='admin'?'Mod modificare':'Mod vizualizare')+' · Sincronizat · '+new Date().toLocaleTimeString('ro-RO')}catch(e){status.textContent='Fără conexiune – datele pot fi neactualizate.'}}
day.onchange=draw;refresh();setInterval(refresh,5000);</script></html>'''
class Handler(BaseHTTPRequestHandler):
    def role(self):
        try:
            scheme, token=self.headers.get('Authorization','').split(' ',1)
            if scheme.lower()!='basic':return None
            user,pwd=b64decode(token,validate=True).decode().split(':',1)
            if user=='administrator' and hmac.compare_digest(pwd.encode(),ADMIN.encode()):return 'admin'
            if user=='coleg' and hmac.compare_digest(pwd.encode(),VIEW.encode()):return 'view'
        except Exception:pass
    def reply(self,code,body,kind='application/json',auth=False):
        if isinstance(body,str):body=body.encode()
        self.send_response(code)
        if auth:self.send_header('WWW-Authenticate','Basic realm="Demo calendar", charset="UTF-8"')
        self.send_header('Content-Type',kind+'; charset=utf-8');self.send_header('Content-Length',str(len(body)));self.send_header('Cache-Control','no-store');self.send_header('X-Content-Type-Options','nosniff');self.send_header('Referrer-Policy','no-referrer');self.end_headers();self.wfile.write(body)
    def do_GET(self):
        path=urlsplit(self.path).path
        if path=='/health':return self.reply(200,'{"ok":true}')
        role=self.role()
        if not role:return self.reply(401,'Autentificare necesara','text/plain',True)
        if path=='/':return self.reply(200,PAGE,'text/html')
        if path=='/api/state':
            with LOCK: payload=json.dumps(dict(STATE,role=role))
            return self.reply(200,payload)
        return self.reply(404,'{}')
    def do_POST(self):
        if urlsplit(self.path).path!='/api/state':return self.reply(404,'{}')
        if self.role()!='admin':return self.reply(403,'{}')
        if self.headers.get('Content-Type','').split(';')[0]!='application/json':return self.reply(415,'{}')
        try:
            length=int(self.headers.get('Content-Length','0'))
            if not 0<length<=512:raise ValueError()
            obj=json.loads(self.rfile.read(length))
            if set(obj)!={'slot','choice','version'} or any(type(obj[k]) is not int for k in obj):raise ValueError()
            if not 0<=obj['slot']<9 or not 0<=obj['choice']<4:raise ValueError()
        except Exception:return self.reply(400,'{}')
        with LOCK:
            if obj['version']!=STATE['version']:return self.reply(409,'{}')
            STATE['choices'][obj['slot']]=obj['choice'];STATE['version']+=1
        return self.reply(200,'{"ok":true}')
if __name__=='__main__':ThreadingHTTPServer(('0.0.0.0',int(os.environ.get('PORT','10000'))),Handler).serve_forever()
