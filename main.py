import base64, io, zipfile, xml.etree.ElementTree as ET
import logging
from logging.handlers import RotatingFileHandler
import traceback
import urllib.error
import math, os, secrets, hashlib, hmac, json, re, html, urllib.request
from datetime import datetime, timedelta, timezone
from fastapi import FastAPI, HTTPException, Header
from fastapi.responses import HTMLResponse, FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from sqlalchemy import create_engine, text
from pathlib import Path
ROOT=Path(__file__).resolve().parent
log=logging.getLogger('portpixel')
if not log.handlers:
 log.setLevel(logging.INFO)
 _fmt=logging.Formatter('%(asctime)s %(levelname)s %(message)s')
 _sh=logging.StreamHandler()
 _sh.setFormatter(_fmt)
 log.addHandler(_sh)
 try:
  _fh=RotatingFileHandler(ROOT/'portpixel.log',maxBytes=1024*1024,backupCount=2,encoding='utf-8')
  _fh.setFormatter(_fmt)
  log.addHandler(_fh)
 except Exception:
  pass
def _strip_quotes(v):
 s=v.strip()
 return s[1:-1].strip() if len(s)>=2 and s[0]==s[-1] and s[0] in ('"',"'") else s
_PROCESS_ENV=frozenset(os.environ.keys())
def _load_dotenv():
 for p in (ROOT/'.env', ROOT.parent/'.env'):
  if not p.is_file():continue
  for raw in p.read_text(encoding='utf-8').splitlines():
   line=raw.strip()
   if not line or line.startswith('#'):continue
   if line.startswith('export '):line=line[7:].strip()
   if '=' not in line:continue
   k,v=line.split('=',1)
   k=k.strip()
   if k and k not in _PROCESS_ENV:os.environ[k]=_strip_quotes(v)
_load_dotenv()
def _env(name,default=''):
 _load_dotenv()
 v=os.getenv(name)
 return _strip_quotes(v) if v is not None else default
_default_db = Path(os.getenv('DATABASE_PATH') or ('/tmp/portpixel.db' if os.getenv('VERCEL') else str(ROOT / 'portpixel.db')))
if not os.getenv('DATABASE_URL'):
    try:
        _default_db.parent.mkdir(parents=True, exist_ok=True)
    except Exception:
        _default_db = Path('/tmp/portpixel.db')
engine=create_engine(_env('DATABASE_URL','sqlite:///'+str(_default_db)))
app=FastAPI(title='PortPixel')
with engine.begin() as c:
 for sql in ['CREATE TABLE IF NOT EXISTS users (email VARCHAR(255) PRIMARY KEY, password TEXT NOT NULL)', 'CREATE TABLE IF NOT EXISTS sessions (token VARCHAR(128) PRIMARY KEY, email VARCHAR(255), expires VARCHAR(64))','CREATE TABLE IF NOT EXISTS sites (id VARCHAR(64) PRIMARY KEY, owner VARCHAR(255), slug VARCHAR(128) UNIQUE, data TEXT, published TEXT, views INTEGER DEFAULT 0)','CREATE TABLE IF NOT EXISTS revisions (id VARCHAR(64) PRIMARY KEY, site VARCHAR(64), data TEXT, created VARCHAR(64))','CREATE TABLE IF NOT EXISTS email_checks (email VARCHAR(255) PRIMARY KEY, digest TEXT, expires VARCHAR(64), sent VARCHAR(64), verified INTEGER DEFAULT 0)','CREATE TABLE IF NOT EXISTS pending_registrations (email VARCHAR(255) PRIMARY KEY, password TEXT NOT NULL, digest TEXT, expires VARCHAR(64), sent VARCHAR(64))']:
  c.execute(text(sql))
 # Move any legacy unverified accounts (without sites) to pending_registrations so users only contains verified accounts.
 legacy_unverified=c.execute(text('SELECT u.email,u.password,e.digest,e.expires,e.sent FROM users u LEFT JOIN email_checks e ON u.email=e.email WHERE COALESCE(e.verified,0)=0 AND NOT EXISTS (SELECT 1 FROM sites s WHERE s.owner=u.email)')).mappings().all()
 for row in legacy_unverified:
  c.execute(text('INSERT INTO pending_registrations (email,password,digest,expires,sent) VALUES (:e,:p,:d,:x,:s) ON CONFLICT (email) DO NOTHING'),{'e':row['email'],'p':row['password'],'d':row['digest'],'x':row['expires'],'s':row['sent']})
  c.execute(text('DELETE FROM sessions WHERE email=:e'),{'e':row['email']})
  c.execute(text('DELETE FROM email_checks WHERE email=:e AND verified=0'),{'e':row['email']})
  c.execute(text('DELETE FROM users WHERE email=:e'),{'e':row['email']})
def run(sql, **kw):
 with engine.begin() as c:
  r=c.execute(text(sql),kw)
  return [dict(x) for x in r.mappings()] if r.returns_rows else []
def password(p,s): return hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),600000).hex()
def _bearer(auth):
 s=(auth or '').strip()
 return s[7:].strip() if s[:7].lower()=='bearer ' else s
class Credentials(BaseModel):
 email:str
 password:str=Field(min_length=8,max_length=200)
def owner(auth):
 token=_bearer(auth)
 if not token: raise HTTPException(401,'Please sign in')
 rows=run('SELECT sessions.email,sessions.expires FROM sessions JOIN email_checks ON sessions.email=email_checks.email WHERE token=:t AND verified=1',t=hashlib.sha256(token.encode()).hexdigest())
 if not rows or rows[0]['expires']<datetime.now(timezone.utc).isoformat(timespec='microseconds'): raise HTTPException(401,'Please sign in')
 return rows[0]['email']
def valid_email(e):
 return len(e)<=254 and bool(re.fullmatch(r"[A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?)+",e)) and '..' not in e and not e.split('@')[0].startswith('.') and not e.split('@')[0].endswith('.') and len(e.split('@')[0])<=64

def strong(p):
 return len(p)>=12 and all(re.search(r,p) for r in [r'[A-Z]',r'[a-z]',r'[0-9]',r'[^A-Za-z0-9\s]'])
def email_config():
 key = _env('BREVO_API_KEY')
 sender = _env('BREVO_SENDER_EMAIL')
 base = (_env('PUBLIC_BASE_URL') or 'http://localhost:8000').rstrip('/')
 if not key or not sender:
  log.warning('email_config missing credentials: key_set=%s sender_set=%s', bool(key), bool(sender))
  raise HTTPException(503, 'Email verification is not configured. Set BREVO_API_KEY and BREVO_SENDER_EMAIL.')
 if key.startswith('xsmtpsib-'):
  log.warning('email_config invalid key type: SMTP key supplied instead of REST API key')
  raise HTTPException(503, 'BREVO_API_KEY appears to be an SMTP key (xsmtpsib-...). Set a Brevo v3 REST API key (xkeysib-...).')
 if not valid_email(sender):
  log.warning('email_config invalid sender email')
  raise HTTPException(503, 'BREVO_SENDER_EMAIL is not a valid email address.')
 if sender.lower()=='your-verified-sender@gmail.com':
  log.warning('email_config placeholder sender email still set')
  raise HTTPException(503, 'BREVO_SENDER_EMAIL is still set to the example placeholder (your-verified-sender@gmail.com). Set it to your real verified Brevo sender.')
 if not re.match(r'^https?://[^\s]+$', base, re.I):
  log.warning('email_config invalid PUBLIC_BASE_URL')
  raise HTTPException(503, 'PUBLIC_BASE_URL must be a valid http:// or https:// URL.')
 return key, sender, base
def send_verification(e, pending_password=None, pending=False):
    """Send a single-use verification link through Brevo.

    Only successful deliveries start the 60-second resend cooldown. Provider
    response details are written to the server console/log, never exposed to users.
    """
    key, sender, base = email_config()
    use_pending = pending or pending_password is not None
    table = 'pending_registrations' if use_pending else 'email_checks'

    now = datetime.now(timezone.utc)
    old = run(f'SELECT sent FROM {table} WHERE email=:e', e=e)
    if old and old[0]['sent']:
        try:
            last_sent = datetime.fromisoformat(old[0]['sent'])
            if last_sent.tzinfo is None:
                last_sent = last_sent.replace(tzinfo=timezone.utc)
            remaining = 60 - (now - last_sent).total_seconds()
            if remaining > 0:
                log.info('verification cooldown active for %s (%ss remaining)', e, math.ceil(remaining))
                raise HTTPException(429, f'Please wait {math.ceil(remaining)} seconds before requesting another verification email.')
        except ValueError:
            # Ignore an invalid legacy timestamp and allow a fresh attempt.
            pass

    raw = secrets.token_urlsafe(32)
    digest = hashlib.sha256(raw.encode('utf-8')).hexdigest()
    expires = (now + timedelta(minutes=30)).isoformat(timespec='microseconds')
    verify_url = base + '/verify-email?token=' + raw

    payload = {
        'sender': {'name': 'PortPixel', 'email': sender},
        'to': [{'email': e}],
        'subject': 'Verify your PortPixel email',
        'textContent': (
            'Welcome to PortPixel.\n\n'
            'Verify your email address within 30 minutes to activate your account:\n'
            f'{verify_url}\n\n'
            'If you did not create this account, you can ignore this message.'
        ),
        'htmlContent': (
            '<p>Welcome to PortPixel.</p>'
            '<p>Verify your email address within 30 minutes to activate your account:</p>'
            '<p><a href="' + html.escape(verify_url, quote=True) + '">Verify email</a></p>'
            '<p>If you did not create this account, you can ignore this message.</p>'
        )
    }

    # Save the new token before delivery, but do not start the resend cooldown
    # until Brevo confirms acceptance of the message.
    if use_pending:
        if pending_password is not None:
            run(
                'INSERT INTO pending_registrations (email,password,digest,expires,sent) '
                'VALUES (:e,:p,:d,:x,NULL) '
                'ON CONFLICT (email) DO UPDATE SET password=:p,digest=:d,expires=:x,sent=NULL',
                e=e, p=pending_password, d=digest, x=expires
            )
        else:
            run(
                'UPDATE pending_registrations SET digest=:d,expires=:x,sent=NULL WHERE email=:e',
                e=e, d=digest, x=expires
            )
    else:
        run(
            'INSERT INTO email_checks (email,digest,expires,sent,verified) '
            'VALUES (:e,:d,:x,NULL,0) '
            'ON CONFLICT (email) DO UPDATE SET digest=:d,expires=:x,sent=NULL',
            e=e, d=digest, x=expires
        )

    request = urllib.request.Request(
        'https://api.brevo.com/v3/smtp/email',
        data=json.dumps(payload).encode('utf-8'),
        headers={
            'api-key': key,
            'Content-Type': 'application/json',
            'Accept': 'application/json',
            'User-Agent': 'PortPixel/1.0'
        },
        method='POST'
    )

    try:
        with urllib.request.urlopen(request, timeout=20) as response:
            response_body = response.read().decode('utf-8', errors='replace')
            if response.status not in (200, 201, 202):
                print('BREVO UNEXPECTED STATUS:', response.status, response_body[:2000], flush=True)
                log.error('BREVO UNEXPECTED STATUS %s for %s: %s', response.status, e, response_body[:1000])
                raise HTTPException(502, 'Brevo did not accept the verification email. Check the server terminal.')
        run(f'UPDATE {table} SET sent=:s WHERE email=:e AND digest=:d',
            s=datetime.now(timezone.utc).isoformat(timespec='microseconds'), e=e, d=digest)
        print('BREVO EMAIL ACCEPTED for:', e, response_body[:500], flush=True)
        log.info('BREVO EMAIL ACCEPTED for %s: %s', e, response_body[:500])

    except urllib.error.HTTPError as exc:
        details = exc.read().decode('utf-8', errors='replace')
        print('BREVO HTTP ERROR:', exc.code, flush=True)
        print('BREVO RESPONSE:', details[:3000], flush=True)
        log.error('BREVO HTTP ERROR %s for %s: %s', exc.code, e, details[:1000])
        run(f'UPDATE {table} SET sent=NULL WHERE email=:e AND digest=:d', e=e, d=digest)
        if exc.code in (401, 403):
            if 'unrecognised ip' in details.lower() or 'authorised_ips' in details.lower():
                raise HTTPException(502, 'Brevo blocked your current IP address. Authorize it in Brevo Security (Authorised IPs) and try again.') from exc
            raise HTTPException(502, 'Brevo rejected the request (API credentials, sender, or IP authorization). Check BREVO_API_KEY and the server terminal.') from exc
        if exc.code == 400:
            raise HTTPException(502, 'Brevo rejected the sender or email payload. Check the BREVO response in the server terminal.') from exc
        raise HTTPException(502, f'Brevo email delivery failed (HTTP {exc.code}). Check the server terminal.') from exc

    except urllib.error.URLError as exc:
        print('BREVO CONNECTION ERROR:', repr(exc.reason), flush=True)
        log.error('BREVO CONNECTION ERROR for %s: %r', e, exc.reason)
        run(f'UPDATE {table} SET sent=NULL WHERE email=:e AND digest=:d', e=e, d=digest)
        raise HTTPException(502, 'Could not connect to Brevo. Check your internet connection and try again.') from exc

    except HTTPException:
        raise
    except Exception as exc:
        traceback.print_exc()
        log.exception('BREVO UNEXPECTED ERROR for %s', e)
        run(f'UPDATE {table} SET sent=NULL WHERE email=:e AND digest=:d', e=e, d=digest)
        raise HTTPException(502, 'Unexpected email delivery error. Check the server terminal.') from exc

@app.get('/verify-email',response_class=HTMLResponse)
def verify_email(token:str=''):
 t=token.strip()
 if not t:
  log.warning('verify_email missing token')
  return HTMLResponse('<h1>Invalid or expired verification link.</h1><a href="https://portpixel-static.vercel.app/">Return to PortPixel</a>',status_code=400)
 d=hashlib.sha256(t.encode()).hexdigest();now=datetime.now(timezone.utc).isoformat(timespec='microseconds')
 with engine.begin() as c:
  pending_row=c.execute(text('SELECT email,password,expires,sent FROM pending_registrations WHERE digest=:d AND expires>:n'),{'d':d,'n':now}).mappings().first()
  if pending_row:
   c.execute(text('INSERT INTO users (email,password) VALUES (:e,:p) ON CONFLICT (email) DO UPDATE SET password=:p'),{'e':pending_row['email'],'p':pending_row['password']})
   c.execute(text('INSERT INTO email_checks (email,digest,expires,sent,verified) VALUES (:e,:d,:x,:s,1) ON CONFLICT (email) DO UPDATE SET digest=:d,expires=:x,sent=:s,verified=1'),{'e':pending_row['email'],'d':d,'x':pending_row['expires'],'s':pending_row['sent']})
   c.execute(text('DELETE FROM pending_registrations WHERE email=:e'),{'e':pending_row['email']})
   log.info('verify_email created and verified account for %s', pending_row['email'])
   return HTMLResponse('<h1>Email verified. Your account is now created and you can sign in.</h1><a href="https://portpixel-static.vercel.app/?verified=1">Return to PortPixel</a>',status_code=200)
  r=c.execute(text('UPDATE email_checks SET verified=1 WHERE digest=:d AND expires>:n AND verified=0'),{'d':d,'n':now})
  ok=r.rowcount==1
  already=False
  if not ok:
   existing=c.execute(text('SELECT verified,email FROM email_checks WHERE digest=:d'),{'d':d}).mappings().first()
   already=bool(existing and existing['verified'])
 if ok:
  log.info('verify_email verified legacy account')
  msg='Email verified. You can now sign in.'
 elif already:
  log.info('verify_email link clicked again for already-verified account')
  msg='Email already verified. You can now sign in.'
 else:
  log.warning('verify_email invalid or expired token')
  msg='Invalid or expired verification link.'
 return HTMLResponse('<h1>'+msg+'</h1><a href="https://portpixel-static.vercel.app/?verified=1">Return to PortPixel</a>' if (ok or already) else '<h1>'+msg+'</h1><a href="https://portpixel-static.vercel.app/">Return to PortPixel</a>',status_code=200 if (ok or already) else 400)
@app.post('/api/auth/{mode}')
def auth(mode:str,b:Credentials):
 e=b.email.strip().lower()
 if not valid_email(e):
  log.warning('auth %s invalid email format', mode)
  raise HTTPException(400,'Invalid email address')
 rows=run('SELECT * FROM users WHERE email=:e',e=e)
 if mode=='register':
  if rows:
   checks=run('SELECT verified FROM email_checks WHERE email=:e',e=e)
   if checks and checks[0]['verified']:
    log.info('register rejected for existing verified account %s', e)
    raise HTTPException(409,'An account with this email already exists. Sign in instead.')
   log.info('register blocked by unverified legacy user row %s', e)
   raise HTTPException(409,'An account with this email already exists. Sign in to receive or resend verification.')
  if not strong(b.password):
   log.info('register rejected weak password for %s', e)
   raise HTTPException(400,'Use 12+ characters with uppercase, lowercase, number and symbol')
  email_config()
  salt = secrets.token_hex(16)
  encoded_password = salt + ':' + password(b.password, salt)
  send_verification(e, pending_password=encoded_password)
  log.info('register queued pending verification for %s', e)
  return {'verification_required': True, 'message': 'Verification link sent. Check your email and verify it to create your account.'}
 elif mode=='login':
  if rows:
   try:
    salt, stored_hash = rows[0]['password'].split(':', 1)
    computed_hash = password(b.password, salt)
   except (ValueError, AttributeError):
    print('Stored password format is invalid for account:', e, flush=True)
    log.error('login invalid password record for %s', e)
    raise HTTPException(500, 'This account has an invalid password record. Contact support.')
   if not hmac.compare_digest(stored_hash, computed_hash):
    log.info('login invalid password for %s', e)
    raise HTTPException(401,'Invalid credentials')
   checks=run('SELECT verified FROM email_checks WHERE email=:e',e=e)
   if not checks or not checks[0]['verified']:
    send_verification(e)
    log.info('login resent verification for unverified user %s', e)
    return {'verification_required':True, 'message': 'Verification email sent. Check your inbox for the verification link, then sign in.'}
  else:
   pending_rows=run('SELECT * FROM pending_registrations WHERE email=:e',e=e)
   if not pending_rows:
    log.info('login unknown email %s', e)
    raise HTTPException(401,'Invalid credentials')
   try:
    salt, stored_hash = pending_rows[0]['password'].split(':', 1)
    computed_hash = password(b.password, salt)
   except (ValueError, AttributeError):
    log.error('login invalid pending password record for %s', e)
    raise HTTPException(500, 'This account has an invalid password record. Contact support.')
   if not hmac.compare_digest(stored_hash, computed_hash):
    log.info('login invalid password for pending %s', e)
    raise HTTPException(401,'Invalid credentials')
   send_verification(e, pending=True)
   log.info('login resent verification for pending registration %s', e)
   return {'verification_required':True, 'message': 'Your account is pending email verification. Check your inbox for the verification link to create your account, then sign in.'}
 else:raise HTTPException(404)
 t=secrets.token_urlsafe(32);run('INSERT INTO sessions (token,email,expires) VALUES (:t,:e,:x)',t=hashlib.sha256(t.encode()).hexdigest(),e=e,x=(datetime.now(timezone.utc)+timedelta(days=7)).isoformat(timespec='microseconds'));log.info('login succeeded for %s', e);return {'token':t}
@app.post('/api/logout')
def logout(authorization:str=Header('')):
 token=_bearer(authorization)
 if token:run('DELETE FROM sessions WHERE token=:t',t=hashlib.sha256(token.encode()).hexdigest())
 return {'ok':True}
PALETTES=[('Ink','#101827','#f5f5f5','#8bafff'),('Ivory','#f8f2e7','#30271e','#a85b35'),('Mint','#e5f5ed','#143b32','#087e68'),('Rose','#fce8ee','#492238','#b33d70'),('Midnight','#17132b','#f5edff','#b19aff'),('Ocean','#102c40','#e6f8ff','#52d5e8'),('Sand','#f3e4cb','#423321','#a45c22'),('Mono','#ffffff','#151515','#555555'),('Lime','#20251b','#f4ffe4','#c5ed65'),('Sky','#e8f0ff','#23375d','#345bc4')]
LAYOUTS=['Editorial','Bento','Minimal','Sidebar','Bold','Timeline']
TEMPLATES=[dict(id=i*10+j,name=f'{l} {p[0]}',layout=l,bg=p[1],fg=p[2],accent=p[3]) for i,l in enumerate(LAYOUTS) for j,p in enumerate(PALETTES)]
@app.get('/api/templates')
def templates():return TEMPLATES
class ProfileLink(BaseModel):
 label:str='Link'
 url:str=''
class ProfileEntry(BaseModel):
 title:str=''
 fields:dict[str,str]=Field(default_factory=dict)
 links:list[ProfileLink]=Field(default_factory=list)
 hidden:bool=False
class ProfileSection(BaseModel):
 title:str='Section'
 entries:list[ProfileEntry]=Field(default_factory=list)
 hidden:bool=False
class SocialLink(BaseModel):
 platform:str="Custom"
 label:str=""
 url:str=""
 hidden:bool=False
class Site(BaseModel):
 personal:dict[str,str]=Field(default_factory=dict)
 personal_hidden:list[str]=Field(default_factory=list)
 social_links:list[SocialLink]=Field(default_factory=list)
 blocks:list[ProfileSection]=Field(default_factory=list)
 title:str=Field(default='Untitled portfolio',max_length=150)
 name:str=Field(default='Your name',max_length=150)
 role:str='Your profession'
 about:str='Tell the world about yourself.'
 skills:str=''
 projects:str=''
 experience:str=''
 education:str=''
 contact:str=''
 template:int=Field(default=0,ge=0,lt=60)
 accent:str=''
 sections:list[str]=Field(default_factory=lambda:['about','skills','projects','experience','education','contact'])
 def clean(self):return self.model_dump()
def getsite(i,e):
 r=run('SELECT * FROM sites WHERE id=:i AND owner=:e',i=i,e=e)
 if not r:raise HTTPException(404,'Portfolio not found')
 return r[0]
def result(r):return dict(id=r['id'],slug=r['slug'],url='/p/'+r['slug'],data=json.loads(r['data']),published=bool(r['published']),views=r['views'])
@app.get('/api/sites')
def sites(authorization:str=Header('')):return [result(r) for r in run('SELECT * FROM sites WHERE owner=:e',e=owner(authorization))]
@app.post('/api/sites')
def create(b:Site,authorization:str=Header('')):
 e=owner(authorization);i=secrets.token_hex(8);slug=(re.sub('[^a-z0-9]+','-',b.title.lower()).strip('-')[:60] or 'portfolio')+'-'+i[:8];payload_json=b.model_dump_json();run('INSERT INTO sites (id,owner,slug,data,published) VALUES (:i,:e,:s,:d,:p)',i=i,e=e,s=slug,d=payload_json,p=payload_json);return result(getsite(i,e))
@app.put('/api/sites/{i}')
def save(i:str,b:Site,authorization:str=Header('')):
 e=owner(authorization);r=getsite(i,e);payload_json=b.model_dump_json();run('INSERT INTO revisions VALUES (:r,:i,:d,:c)',r=secrets.token_hex(12),i=i,d=r['data'],c=datetime.now(timezone.utc).isoformat());run('UPDATE sites SET data=:d,published=CASE WHEN published IS NOT NULL THEN :d ELSE NULL END WHERE id=:i AND owner=:e',d=payload_json,i=i,e=e);return result(getsite(i,e))
@app.delete('/api/sites/{i}')
def delete(i:str,authorization:str=Header('')):
 e=owner(authorization);getsite(i,e);run('DELETE FROM revisions WHERE site=:i',i=i);run('DELETE FROM sites WHERE id=:i AND owner=:e',i=i,e=e);return {'ok':True}
@app.post('/api/sites/{i}/publish/{state}')
def publish(i:str,state:bool,authorization:str=Header('')):
 e=owner(authorization);r=getsite(i,e);run('UPDATE sites SET published=:p WHERE id=:i AND owner=:e',p=r['data'] if state else None,i=i,e=e);return result(getsite(i,e))
@app.get('/api/sites/{i}/history')
def history(i:str,authorization:str=Header('')):
 getsite(i,owner(authorization));return [dict(id=r['id'],created=r['created'],data=json.loads(r['data'])) for r in run('SELECT * FROM revisions WHERE site=:i ORDER BY created DESC',i=i)]
def render(b:Site):
 t=TEMPLATES[b.template];esc=lambda x:html.escape(str(x));accent=b.accent if re.fullmatch(r'#[0-9a-fA-F]{6}',b.accent) else t['accent']
 personal={k:v for k,v in b.personal.items() if k not in b.personal_hidden and v.strip()}
 def safe_url(v):return bool(re.fullmatch(r'https?://[^\s]+',v,re.I))
 def media(v,kind):return bool(re.fullmatch(r'data:'+kind+r';base64,[A-Za-z0-9+/=]+',v))
 def slug_id(label,used):
  base=re.sub(r'[^a-z0-9]+','-',label.lower()).strip('-') or 'section'
  cand=f'sec-{base}';n=2
  while cand in used:cand=f'sec-{base}-{n}';n+=1
  used.add(cand);return cand
 def chips_from_text(val):
  parts_list=[x.strip() for x in re.split(r'[,·|\n]+',val) if x.strip()]
  if len(parts_list)>=2 and all(len(x)<=42 for x in parts_list):
   return '<div class="chips">'+''.join(f'<span class="chip">{esc(x)}</span>' for x in parts_list)+'</div>'
  return ''
 photo=personal.pop('photo','');resume=personal.pop('resume','');website=personal.pop('website','')
 badges=''.join(f'<span class="meta-pill">{esc(personal.pop(k))}</span>' for k in ['availability','location'] if k in personal)
 lead=''.join(f'<p class="hero-lead">{esc(personal.pop(k))}</p>' for k in ['headline','tagline','specialization'] if k in personal)
 actions=''
 if safe_url(resume) or media(resume,'application/pdf'):actions+=f'<a class="btn-primary" href="{esc(resume)}" download="resume.pdf" target="_blank" rel="noopener noreferrer">Download resume</a>'
 if safe_url(website):actions+=f'<a class="btn-outline" href="{esc(website)}" target="_blank" rel="noopener noreferrer">Personal website</a>'
 portrait=(f'<div class="portrait-wrap"><img class="portrait" alt="Profile photograph" src="{esc(photo)}"></div>' if safe_url(photo) or media(photo,r'image/(?:png|jpeg|webp)') else '')
 social=''.join(f'<a href="{esc(l.url)}" target="_blank" rel="noopener noreferrer"><span aria-hidden="true">{esc({"GitHub":"GH","LinkedIn":"in","LeetCode":"LC","CodeChef":"CC","HackerRank":"HR"}.get(l.platform,"↗"))}</span>{esc(l.label or l.platform)}</a>' for l in b.social_links if not l.hidden and re.match(r'^https?://[^\s]+$',l.url,re.I))
 social=f'<div class="social" aria-label="Professional profiles">{social}</div>' if social else ''
 sections=[];used_ids=set()
 def add_section(title,body_html,wide=False):
  sid=slug_id(title,used_ids)
  sections.append((sid,title,f'<section id="{sid}" class="site-section{" wide" if wide else ""}"><div class="sec-head"><h2>{esc(title)}</h2></div>{body_html}</section>'))
 candidates={}
 if personal:
  info_cards=''.join(f'<div class="info-item"><span class="info-label">{esc(k.replace("_"," ").title())}</span><span class="info-val">{esc(v)}</span></div>' for k,v in personal.items())
  candidates['details']=('Details',f'<div class="info-grid">{info_cards}</div>',False)
 for k in ('about','skills','projects','experience','education','contact'):
  v=getattr(b,k).strip()
  if not v:continue
  if k=='skills' and chips_from_text(v):
   candidates[k]=('Skills',chips_from_text(v),False)
  elif k in ('projects','experience','education') and len(v.splitlines())>=2:
   cards=''.join(f'<div class="card"><p class="card-line">{esc(line)}</p></div>' for line in v.splitlines() if line.strip())
   candidates[k]=(k.title(),f'<div class="cards">{cards}</div>',True)
  else:
   candidates[k]=(k.title(),'<div class="prose">'+''.join(f'<p>{esc(line)}</p>' for line in v.splitlines() if line.strip())+'</div>',False)
 block_keys=[]
 for idx,block in enumerate(b.blocks):
  if block.hidden:continue
  entries=[]
  for entry in block.entries:
   if entry.hidden:continue
   field_html=''
   for fk,fv in entry.fields.items():
    if not fv.strip():continue
    if fk.lower() in ('skills','technologies','tech stack','tools') and chips_from_text(fv):
     field_html+=f'<div class="field-group"><span class="field-label">{esc(fk)}</span>{chips_from_text(fv)}</div>'
    else:
     field_html+=f'<p class="field-row"><strong>{esc(fk)}:</strong> <span>{esc(fv)}</span></p>'
   links=' '.join(f'<a class="entry-link" href="{esc(l.url)}" rel="noopener noreferrer" target="_blank">{esc(l.label.strip() or l.url)}</a>' for l in entry.links if re.match(r'^https?://[^\s]+$',l.url,re.I))
   links_wrap=f'<div class="entry-links">{links}</div>' if links else ''
   entries.append('<article class="card entry"><h3>'+esc(entry.title)+'</h3>'+field_html+links_wrap+'</article>')
  if entries:
   is_single_col=block.title.lower() in ('experience','education','research','volunteering')
   bk=f'block:{idx}'
   block_keys.append(bk)
   candidates[bk]=(block.title,f'<div class="cards{" stack" if is_single_col else ""}">{"".join(entries)}</div>',True)
 has_explicit_order=any(s=='details' or s.startswith('block:') for s in b.sections)
 emitted=set()
 def emit(tok):
  if tok in candidates and tok not in emitted:
   add_section(*candidates[tok]);emitted.add(tok)
 if has_explicit_order:
  for tok in b.sections:emit(tok)
 else:
  emit('details')
  if not block_keys:
   for tok in b.sections:emit(tok)
  else:
   for tok in b.sections:
    if tok!='contact':emit(tok)
   for bk in block_keys:emit(bk)
   if 'contact' in b.sections:emit('contact')
 contact_sid=next((sid for sid,title,_ in sections if sid=='sec-contact' or title.strip().lower()=='contact'),None)
 nav_links=''.join(f'<a href="#{sid}">{esc(title)}</a>' for sid,title,_ in sections if sid!=contact_sid and not (contact_sid and title.strip().lower()=='contact'))
 body_sections=''.join(sec_html for _,_,sec_html in sections)
 brand_name=esc(b.name.strip() or b.title.strip() or 'Portfolio')
 cta_nav=(f'<a class="nav-cta" href="#{contact_sid}">Contact</a>' if contact_sid else (f'<a class="nav-cta" href="{esc(resume)}" download="resume.pdf" target="_blank" rel="noopener noreferrer">Resume</a>' if (safe_url(resume) or media(resume,'application/pdf')) else ''))
 top_nav=f'<nav class="site-nav" aria-label="Section navigation"><div class="nav-inner"><a class="nav-brand" href="#top">{brand_name}</a><div class="nav-links">{nav_links}{cta_nav}</div></div></nav>'
 explore_btn=f'<a class="btn-ghost" href="#{sections[0][0]}">Explore work ↓</a>' if sections else ''
 hero_actions=f'<div class="hero-actions">{actions}{explore_btn}</div>' if (actions or explore_btn) else ''
 hero_content=f'<div class="hero-grid"><div class="hero-main">{f"<div class=\"meta-row\">{badges}</div>" if badges else ""}<h1>{esc(b.name or b.title)}</h1>{f"<p class=\"role\">{esc(b.role)}</p>" if b.role.strip() else ""}{lead}{hero_actions}{social}</div>{portrait}</div>'
 return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>{esc(b.title)}</title><meta name="description" content="{esc(b.about[:160])}"><style>
*{{box-sizing:border-box}}
html{{scroll-behavior:smooth;width:100%;min-height:100%}}
body{{margin:0;width:100%;min-height:100vh;display:flex;flex-direction:column;background:{t['bg']};color:{t['fg']};font:16px/1.68 system-ui,-apple-system,Segoe UI,Roboto,sans-serif;-webkit-font-smoothing:antialiased;overflow-x:hidden}}
a{{color:{accent};text-decoration-thickness:1.5px;text-underline-offset:3px}}
.site-nav{{position:sticky;top:0;z-index:30;width:100%;background:color-mix(in srgb,{t['bg']} 88%,transparent);backdrop-filter:blur(12px);border-bottom:1px solid color-mix(in srgb,{t['fg']} 14%,transparent)}}
.nav-inner{{width:100%;max-width:none;margin:0;padding:12px clamp(20px,4vw,56px);display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}}
.nav-brand{{font-weight:800;font-size:17px;letter-spacing:-.02em;color:{t['fg']};text-decoration:none;white-space:nowrap}}
.nav-links{{display:flex;align-items:center;gap:6px;flex-wrap:wrap}}
.nav-links a{{color:{t['fg']};opacity:.82;text-decoration:none;font-size:14px;font-weight:600;padding:6px 11px;border-radius:8px;transition:opacity .15s,background .15s}}
.nav-links a:hover{{opacity:1;background:color-mix(in srgb,{accent} 16%,transparent);color:{accent}}}
.nav-links a.nav-cta{{opacity:1;background:{accent};color:{t['bg']};padding:7px 14px}}
.nav-links a.nav-cta:hover{{filter:brightness(1.1);background:{accent};color:{t['bg']}}}
main{{width:100%;max-width:none;flex:1;display:flex;flex-direction:column;margin:0;padding:0 clamp(20px,4vw,56px) 36px}}
.site-shell{{width:100%;flex:1}}
.site-hero{{padding:clamp(44px,7vw,92px) 0 clamp(36px,5vw,64px);border-bottom:1px solid color-mix(in srgb,{t['fg']} 14%,transparent);position:relative}}
.hero-grid{{display:flex;align-items:center;justify-content:space-between;gap:36px;flex-wrap:wrap-reverse}}
.hero-main{{flex:1;min-width:260px}}
.meta-row{{display:flex;flex-wrap:wrap;gap:8px;margin-bottom:16px}}
.meta-pill{{display:inline-flex;align-items:center;padding:5px 12px;border-radius:999px;font-size:13px;font-weight:600;background:color-mix(in srgb,{accent} 16%,transparent);border:1px solid color-mix(in srgb,{accent} 38%,transparent);color:{t['fg']}}}
h1{{font-size:clamp(38px,6.8vw,82px);line-height:1.02;margin:0;letter-spacing:-.045em}}
.role{{color:{accent};font-size:clamp(19px,2.4vw,26px);font-weight:700;margin:12px 0 8px;letter-spacing:-.02em}}
.hero-lead{{font-size:18px;opacity:.88;max-width:62ch;margin:10px 0}}
.hero-actions{{display:flex;flex-wrap:wrap;gap:12px;margin:24px 0 8px}}
.btn-primary,.btn-outline,.btn-ghost{{display:inline-flex;align-items:center;gap:7px;padding:10px 18px;border-radius:9px;font-weight:700;font-size:14px;text-decoration:none;transition:transform .15s,filter .15s}}
.btn-primary{{background:{accent};color:{t['bg']}}}
.btn-outline{{border:1px solid {accent};color:{accent}}}
.btn-ghost{{border:1px solid color-mix(in srgb,{t['fg']} 22%,transparent);color:{t['fg']}}}
.btn-primary:hover,.btn-outline:hover,.btn-ghost:hover{{transform:translateY(-1px);filter:brightness(1.08)}}
.portrait-wrap{{flex:0 0 auto}}
.portrait{{width:clamp(120px,16vw,176px);height:clamp(120px,16vw,176px);object-fit:cover;border-radius:24px;border:3px solid {accent};box-shadow:0 18px 40px -16px color-mix(in srgb,{accent} 45%,transparent)}}
.social{{display:flex;flex-wrap:wrap;gap:9px;margin:20px 0 0}}
.social a{{display:inline-flex;align-items:center;gap:7px;border:1px solid color-mix(in srgb,{t['fg']} 22%,transparent);background:color-mix(in srgb,{t['fg']} 5%,transparent);color:{t['fg']};border-radius:8px;padding:6px 12px;text-decoration:none;font-size:13.5px;font-weight:600;transition:border-color .15s,transform .15s}}
.social a:hover{{border-color:{accent};color:{accent};transform:translateY(-1px)}}
.social span{{font-weight:800;color:{accent}}}
.site-section{{padding:42px 0;border-bottom:1px solid color-mix(in srgb,{t['fg']} 10%,transparent);scroll-margin-top:76px;overflow-wrap:anywhere}}
.site-section:last-of-type{{border-bottom:0}}
.sec-head h2{{color:{accent};font-size:24px;letter-spacing:-.025em;margin:0 0 18px}}
.prose p{{max-width:72ch;margin:0 0 12px;opacity:.92}}
.cards{{display:grid;grid-template-columns:repeat(auto-fit,minmax(270px,1fr));gap:16px}}
.cards.stack{{grid-template-columns:1fr}}
.card{{background:color-mix(in srgb,{t['fg']} 4%,{t['bg']});border:1px solid color-mix(in srgb,{t['fg']} 13%,transparent);border-radius:14px;padding:20px;transition:border-color .15s,transform .15s}}
.card:hover{{border-color:color-mix(in srgb,{accent} 55%,transparent);transform:translateY(-2px)}}
.card h3{{margin:0 0 10px;font-size:19px;letter-spacing:-.02em}}
.card-line{{margin:0;white-space:pre-wrap}}
.field-row{{margin:7px 0;white-space:pre-wrap}}
.field-group{{margin:10px 0 4px}}
.field-label{{display:block;font-size:12px;font-weight:700;text-transform:uppercase;letter-spacing:.06em;opacity:.72;margin-bottom:6px}}
.chips{{display:flex;flex-wrap:wrap;gap:8px}}
.chip{{display:inline-block;padding:5px 12px;border-radius:999px;font-size:13px;font-weight:600;background:color-mix(in srgb,{accent} 14%,transparent);border:1px solid color-mix(in srgb,{accent} 34%,transparent);color:{t['fg']}}}
.entry-links{{display:flex;flex-wrap:wrap;gap:10px;margin-top:14px}}
.entry-link{{display:inline-flex;align-items:center;padding:6px 12px;border-radius:8px;border:1px solid color-mix(in srgb,{accent} 45%,transparent);background:color-mix(in srgb,{accent} 10%,transparent);font-size:13.5px;font-weight:600;text-decoration:none}}
.entry-link::after{{content:' ↗'}}
.entry-link:hover{{background:{accent};color:{t['bg']}}}
.info-grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(210px,1fr));gap:12px}}
.info-item{{padding:14px 16px;border-radius:12px;background:color-mix(in srgb,{t['fg']} 4%,{t['bg']});border:1px solid color-mix(in srgb,{t['fg']} 12%,transparent)}}
.info-label{{display:block;font-size:11.5px;font-weight:700;text-transform:uppercase;letter-spacing:.07em;color:{accent};margin-bottom:4px}}
.info-val{{font-weight:600}}
footer{{width:100%;margin-top:auto;padding:28px 0 12px;border-top:1px solid color-mix(in srgb,{t['fg']} 14%,transparent);display:flex;justify-content:space-between;flex-wrap:wrap;gap:12px;font-size:14px;opacity:.78}}
.Bento article.site-article{{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px;padding-top:28px}}
.Bento .site-section{{border:1px solid color-mix(in srgb,{accent} 35%,transparent);border-radius:20px;padding:24px;background:color-mix(in srgb,{t['fg']} 3%,{t['bg']})}}
.Bento .site-section.wide{{grid-column:1/-1}}
.Minimal main{{max-width:none;padding-inline:clamp(24px,6vw,96px)}}
.Minimal .nav-inner{{padding-inline:clamp(24px,6vw,96px)}}
.Minimal h1{{font-size:clamp(34px,5vw,56px)}}
.Sidebar .site-shell{{display:grid;grid-template-columns:minmax(250px,310px) minmax(0,1fr);gap:44px;align-items:start;padding-top:32px}}
.Sidebar .site-hero{{position:sticky;top:86px;padding:24px;border:1px solid color-mix(in srgb,{t['fg']} 13%,transparent);border-radius:18px;background:color-mix(in srgb,{t['fg']} 3%,{t['bg']})}}
.Sidebar .hero-grid{{display:block}}
.Sidebar .portrait-wrap{{margin-top:18px}}
.Sidebar h1{{font-size:clamp(30px,3.6vw,44px)}}
.Sidebar .site-section:first-child{{padding-top:8px}}
.Bold .site-hero{{background:{accent};color:{t['bg']};padding:clamp(42px,6vw,76px) clamp(24px,4vw,52px);border-radius:22px;margin-top:28px;border:0}}
.Bold .site-hero .role,.Bold .site-hero a,.Bold .site-hero .social span{{color:inherit}}
.Bold .site-hero .btn-primary{{background:{t['bg']};color:{t['fg']}}}
.Bold .site-hero .btn-outline,.Bold .site-hero .btn-ghost,.Bold .site-hero .social a,.Bold .site-hero .meta-pill{{border-color:color-mix(in srgb,{t['bg']} 40%,transparent);color:{t['bg']};background:color-mix(in srgb,{t['bg']} 12%,transparent)}}
.Timeline .site-article{{border-left:2px solid color-mix(in srgb,{accent} 55%,transparent);padding-left:28px;margin-top:24px}}
.Timeline .site-section{{position:relative}}
.Timeline .site-section::before{{content:'';position:absolute;left:-35px;top:48px;width:12px;height:12px;border-radius:50%;background:{accent};box-shadow:0 0 0 4px color-mix(in srgb,{accent} 22%,transparent)}}
.Editorial h1,.Editorial h2,.Editorial .nav-brand{{font-family:Georgia,'Times New Roman',serif}}
@media(max-width:820px){{.Sidebar .site-shell{{display:block}}.Sidebar .site-hero{{position:static;margin-bottom:24px}}.Bento article.site-article{{display:block}}.Bento .site-section{{margin-bottom:16px}}}}
</style></head><body id="top" class="{t['layout']}">{top_nav}<main><div class="site-shell"><header class="site-hero">{hero_content}</header><article class="site-article">{body_sections}</article></div><footer><span>© {esc(b.name or b.title)}</span><span><a href="#top">Back to top ↑</a></span></footer></main></body></html>'''
@app.post('/api/preview',response_class=HTMLResponse)
def preview(b:Site,authorization:str=Header('')):owner(authorization);return render(b)
@app.get('/api/sites/{i}/preview',response_class=HTMLResponse)
def site_preview(i:str,authorization:str=Header('')):
 r=getsite(i,owner(authorization));return render(Site.model_validate_json(r['data']))
@app.get('/p/{slug}',response_class=HTMLResponse)
def public(slug:str):
 r=run('SELECT * FROM sites WHERE slug=:s AND published IS NOT NULL',s=slug)
 if not r:raise HTTPException(404,'Not published')
 run('UPDATE sites SET views=views+1 WHERE slug=:s',s=slug);return render(Site.model_validate_json(r[0]['published']))
class Prompt(BaseModel):
 prompt:str=Field(default='',max_length=20000)
 filename:str=Field(default='',max_length=200)
 file_data:str=Field(default='',max_length=10000000)
def _extract_resume_parts(filename='',file_data=''):
 if not file_data:return []
 raw_b64=file_data.split(',',1)[1] if ',' in file_data and file_data.startswith('data:') else file_data
 mime=''
 if file_data.startswith('data:') and ';base64,' in file_data:
  mime=file_data[5:file_data.index(';base64,')].lower()
 try:
  raw_bytes=base64.b64decode(raw_b64,validate=True)
 except Exception as exc:
  raise HTTPException(400,'Invalid uploaded file encoding.') from exc
 if len(raw_bytes)>6*1024*1024:
  raise HTTPException(400,'Resume file must be 6 MB or smaller.')
 fname=(filename or '').lower()
 if mime=='application/pdf' or fname.endswith('.pdf'):
  return [{'inlineData':{'mimeType':'application/pdf','data':base64.b64encode(raw_bytes).decode('ascii')}}]
 if 'wordprocessingml' in mime or fname.endswith('.docx'):
  try:
   with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
    xml_bytes=zf.read('word/document.xml')
   root_xml=ET.fromstring(xml_bytes)
   paras=[]
   for p in root_xml.iter():
    if p.tag.endswith('}p'):
     txt=''.join(t.text for t in p.iter() if t.tag.endswith('}t') and t.text)
     if txt.strip():paras.append(txt.strip())
   doc_text='\n'.join(paras)
  except Exception as exc:
   raise HTTPException(400,'Could not read DOCX file. Try PDF or TXT.') from exc
  if not doc_text.strip():raise HTTPException(400,'The uploaded DOCX file appears empty.')
  return [{'text':'Resume file content:\n'+doc_text[:25000]}]
 if mime.startswith('text/') or fname.endswith(('.txt','.md','.csv')):
  return [{'text':'Resume file content:\n'+raw_bytes.decode('utf-8',errors='replace')[:25000]}]
 raise HTTPException(400,'Unsupported file format. Upload a PDF, DOCX, or TXT resume.')
def _map_ai_blocks(raw_blocks):
 blocks=[]
 for blk in raw_blocks or []:
  if not isinstance(blk,dict):continue
  btitle=str(blk.get('title') or '').strip()
  if not btitle:continue
  low=btitle.lower()
  entries=[]
  for ent in blk.get('entries') or []:
   if not isinstance(ent,dict):continue
   etitle=str(ent.get('title') or '').strip()
   fields={}
   sub=str(ent.get('subtitle') or '').strip()
   dates=str(ent.get('dates') or '').strip()
   details=str(ent.get('details') or '').strip()
   tech=str(ent.get('technologies') or '').strip()
   if sub:
    if 'education' in low:key='Degree'
    elif 'experience' in low or 'internship' in low or 'work' in low:key='Company'
    elif 'certif' in low:key='Issuer'
    else:key='Role / Summary'
    fields[key]=sub
   if dates:fields['Dates']=dates
   if details:
    if 'skill' in low:dkey='Skills'
    elif 'experience' in low or 'work' in low:dkey='Responsibilities'
    else:dkey='Description'
    fields[dkey]=details
   if tech:fields['Technologies']=tech
   links=[]
   u=str(ent.get('url') or '').strip()
   if re.match(r'^https?://[^\s]+$',u,re.I):links.append({'label':'Link','url':u})
   if etitle or fields:
    entries.append({'title':etitle or sub or 'Item','fields':fields,'links':links,'hidden':False})
  if entries:
   blocks.append({'title':btitle,'entries':entries,'hidden':False})
 return blocks
def _looks_clean(val,max_len=240):
 if not val or len(val)>max_len:return False
 low=val.lower()
 return not any(bad in low for bad in ('placeholder','i will ','wait,','omitted','as listed in'))
def _parse_ai_site(raw_text,structured=False):
 txt=(raw_text or '').strip()
 if txt.startswith('```'):
  txt=re.sub(r'^```(?:json)?\s*|\s*```$','',txt,flags=re.I|re.S).strip()
 obj=json.loads(txt)
 if not isinstance(obj,dict):raise ValueError('AI response is not a JSON object')
 clean={}
 for k in ('title','name','role','about','skills','projects','experience','education','contact'):
  v=obj.get(k,'')
  if isinstance(v,list):
   sep=', ' if k=='skills' else '\n'
   v=sep.join(str(x).strip() for x in v if str(x).strip())
  elif isinstance(v,dict):
   v='\n'.join(f'{dk}: {dv}' for dk,dv in v.items() if str(dv).strip())
  elif v is None:
   v=''
  else:
   v=str(v)
  clean[k]=v.strip()
 clean['title']=(clean['title'] or clean['name'] or 'My portfolio')[:150]
 clean['name']=(clean['name'] or 'Your name')[:150]
 personal={}
 for pk in ('headline','phone','location'):
  pv=str(obj.get(pk,'') or '').strip()
  if _looks_clean(pv,200):personal[pk]=pv
 email_v=str(obj.get('email','') or '').strip()
 if email_v and valid_email(email_v):personal['email']=email_v
 web_v=str(obj.get('website','') or '').strip()
 if re.fullmatch(r'https?://[^\s]+',web_v,re.I) and _looks_clean(web_v,250):
  personal['website']=web_v
 edu_sum=str(obj.get('education_summary','') or '').strip()
 if _looks_clean(edu_sum,240):personal['education']=edu_sum
 social=[]
 for sl in obj.get('social_links') or []:
  if isinstance(sl,dict):
   u=str(sl.get('url') or '').strip()
   m=re.fullmatch(r'https?://([^/\s]+)(/.*)?',u,re.I)
   if m and _looks_clean(u,250) and (m.group(2) or '').strip('/'):
    social.append({'platform':str(sl.get('platform') or 'Custom').strip() or 'Custom','label':'','url':u,'hidden':False})
 blocks=_map_ai_blocks(obj.get('blocks')) if structured or obj.get('blocks') else []
 block_titles={b['title'].lower() for b in blocks}
 if blocks:
  for flat_k,title in (('skills','Skills'),('projects','Projects'),('experience','Experience'),('education','Education')):
   if clean[flat_k] and title.lower() not in block_titles:
    entries=[{'title':line,'fields':{},'links':[],'hidden':False} for line in clean[flat_k].splitlines() if line.strip()]
    if flat_k=='skills':
     entries=[{'title':'Core skills','fields':{'Skills':clean[flat_k]},'links':[],'hidden':False}]
    if entries:
     blocks.append({'title':title,'entries':entries,'hidden':False})
   clean[flat_k]=''
 return Site(**clean,personal=personal,personal_hidden=[],social_links=social,blocks=blocks)
_AI_SYSTEM=(
 'You build crisp, accurate personal portfolio website content. '
 'Return a single JSON object with string fields: title, name, role, about, skills, projects, experience, education, contact. '
 'Use ONLY facts supplied by the user; never invent employers, degrees, metrics, or links. '
 'Format skills as comma-separated items (e.g. "Python, FastAPI, SQL") and format projects, experience, and education with one concise entry per line.'
)
_RESUME_SYSTEM=(
 'Extract and organize EVERY detail from the provided resume and profile into complete, rich portfolio JSON. '
 'Use ONLY facts explicitly present in the input; never invent employers, dates, metrics, or URLs. '
 'Never write reasoning or notes inside field values—use "" for any missing field. '
 'ORDERING RULE: Keep blocks in the EXACT top-to-bottom section order as they appear in the resume/input. Do NOT reorder sections into a fixed template order. '
 'CRITICAL: Do NOT omit descriptions or bullet points! '
 'For Experience entries: put job title/role in title, company name in subtitle, duration in dates, and ALL bullet points/responsibilities in details. '
 'For Project entries: put project name in title, dates in dates, ALL bullet points/features/impact in details, comma-separated tech stack in technologies, and any project URL in url. '
 'For Education entries: put institution name in title, degree/CGPA in subtitle, duration in dates, and coursework/honors in details. '
 'For Skills: split into clean category entries (title=category name like "Programming" or "Backend", details=comma-separated skills). '
 'Include Certifications, Achievements, and social_links (ONLY full profile URLs with username/path present in the input, never bare domain homepages).'
)
_SITE_SCHEMA={
 'type':'OBJECT',
 'properties':{k:{'type':'STRING'} for k in ('title','name','role','about','skills','projects','experience','education','contact')},
 'required':['title','name','role','about','skills','projects','experience','education','contact']
}
_RESUME_SCHEMA={
 'type':'OBJECT',
 'properties':{
  **{k:{'type':'STRING'} for k in ('title','name','role','about','skills','projects','experience','education','contact','email','phone','location','headline')},
  'website':{'type':'STRING','description':'Exact https:// personal website URL if present, otherwise empty string.'},
  'education_summary':{'type':'STRING','description':'Concise degree and institution summary, or empty string.'},
  'social_links':{
   'type':'ARRAY',
   'items':{'type':'OBJECT','properties':{'platform':{'type':'STRING'},'url':{'type':'STRING'}},'required':['platform','url']}
  },
  'blocks':{
   'type':'ARRAY',
   'description':'All resume/profile sections in the EXACT top-to-bottom order they appear in the source document.',
   'items':{
    'type':'OBJECT',
    'properties':{
     'title':{'type':'STRING'},
     'entries':{
      'type':'ARRAY',
      'items':{
       'type':'OBJECT',
       'properties':{
        'title':{'type':'STRING','description':'Entry heading: Role for Experience, Project name for Projects, Institution for Education, Category for Skills.'},
        'subtitle':{'type':'STRING','description':'Company for Experience, Degree/CGPA for Education, Issuer for Certifications, or empty string.'},
        'dates':{'type':'STRING','description':'Date range or year if present, otherwise empty string.'},
        'details':{'type':'STRING','description':'Full description, bullet points, responsibilities, or comma-separated skills for this entry.'},
        'technologies':{'type':'STRING','description':'Comma-separated technologies/tools used (especially for Projects/Experience), or empty string.'},
        'url':{'type':'STRING','description':'Exact https:// URL for this entry if present, otherwise empty string.'}
       },
       'required':['title','subtitle','dates','details','technologies','url']
      }
     }
    },
    'required':['title','entries']
   }
  }
 },
 'required':['title','name','role','about','skills','projects','experience','education','social_links','blocks']
}
def _is_gemini_key(k):
 return bool(k) and k.startswith(('AIza','AQ.'))
def _gemini_post(url,payload,key):
 req=urllib.request.Request(url,data=json.dumps(payload).encode('utf-8'),headers={'x-goog-api-key':key,'Content-Type':'application/json','User-Agent':'PortPixel/1.0'},method='POST')
 with urllib.request.urlopen(req,timeout=60) as r:
  return json.load(r)
_AI_QUOTA_MSG="Today's AI API key usage limit is completed. You can continue using PortPixel without AI via Create Portfolio (Master Profile), Templates (no AI), or manual editing."
def _is_quota_err(code,details=''):
 d=(details or '').lower()
 return code==429 or any(k in d for k in ('resource_exhausted','insufficient_quota','quota','rate limit','rate_limit','daily limit','exceeded your current quota'))
def _call_gemini(parts_list,key,structured=False):
 configured=_env('GEMINI_MODEL') or _env('AI_MODEL')
 if configured and configured.startswith('gpt-'):configured=''
 models=[configured] if configured else ['gemini-3.5-flash-lite','gemini-2.5-flash-lite','gemini-2.5-flash']
 payload={
  'systemInstruction':{'parts':[{'text':_RESUME_SYSTEM if structured else _AI_SYSTEM}]},
  'contents':[{'role':'user','parts':parts_list}],
  'generationConfig':{
   'temperature':0.2,
   'maxOutputTokens':8192,
   'responseMimeType':'application/json',
   'responseSchema':_RESUME_SCHEMA if structured else _SITE_SCHEMA
  }
 }
 urls=[]
 for m in models:
  urls.append(f'https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent')
 if key.startswith('AQ.'):
  for m in models:
   urls.append(f'https://aiplatform.googleapis.com/v1/publishers/google/models/{m}:generateContent')
 res=None
 last_err=None
 for idx,url in enumerate(urls):
  try:
   res=_gemini_post(url,payload,key)
   break
  except urllib.error.HTTPError as exc:
   details=exc.read().decode('utf-8',errors='replace')
   log.error('GEMINI HTTP ERROR %s (%s): %s',exc.code,url,details[:1000])
   last_err=(exc.code,details)
   if idx+1<len(urls) and exc.code in (400,401,403,404):
    continue
   break
  except urllib.error.URLError as exc:
   log.error('GEMINI CONNECTION ERROR: %r',exc.reason)
   raise HTTPException(502,'Could not connect to Gemini API. Check internet connection.') from exc
 if res is None:
  code,details=last_err
  if 'SERVICE_DISABLED' in details or 'has not been used in project' in details:
   raise HTTPException(502,'The Google Cloud API for this GEMINI_API_KEY is disabled (see portpixel.log for the activation link), or use a Google AI Studio key (AIza...) in .env.')
  if 'BILLING_DISABLED' in details:
   raise HTTPException(502,'This Gemini key requires billing enabled on its Google Cloud project, or use a free Google AI Studio key in .env.')
  if _is_quota_err(code,details):
   raise HTTPException(429,_AI_QUOTA_MSG)
  if code in (400,401,403):
   raise HTTPException(502,'Gemini rejected GEMINI_API_KEY. Use a valid Google AI Studio key (AIza...) or an enabled Vertex AI Express key in .env.')
  raise HTTPException(502,f'Gemini request failed (HTTP {code}).')
 try:
  parts=res['candidates'][0]['content']['parts']
  text_out=''.join(p.get('text','') for p in parts)
  return _parse_ai_site(text_out,structured=structured)
 except Exception as exc:
  log.error('GEMINI PARSE ERROR: %r',exc)
  raise HTTPException(502,'Gemini returned an unexpected response format.') from exc
def _run_ai(b:Prompt,structured=False):
 if not (b.prompt.strip() or b.file_data.strip()):
  raise HTTPException(400,'Upload a resume file or enter prompt text.')
 parts=_extract_resume_parts(b.filename,b.file_data)
 if b.prompt.strip():
  parts.append({'text':b.prompt.strip()})
 elif parts:
  parts.append({'text':'Extract and structure this resume into complete portfolio data.'})
 gemini_key=_env('GEMINI_API_KEY') or _env('GOOGLE_API_KEY')
 openai_key=_env('OPENAI_API_KEY')
 if gemini_key:
  return _call_gemini(parts,gemini_key,structured=structured)
 if _is_gemini_key(openai_key):
  return _call_gemini(parts,openai_key,structured=structured)
 if not openai_key:
  raise HTTPException(503,'AI is not configured on the server. Set GEMINI_API_KEY in .env.')
 text_only='\n\n'.join(p['text'] for p in parts if 'text' in p)
 if not text_only:
  raise HTTPException(400,'OpenAI fallback supports text/DOCX input. Set GEMINI_API_KEY for PDF resume analysis.')
 payload={'model':_env('AI_MODEL','gpt-4o-mini') or 'gpt-4o-mini','messages':[{'role':'system','content':_AI_SYSTEM},{'role':'user','content':text_only}],'response_format':{'type':'json_object'}}
 try:
  req=urllib.request.Request('https://api.openai.com/v1/chat/completions',data=json.dumps(payload).encode(),headers={'Authorization':'Bearer '+openai_key,'Content-Type':'application/json','User-Agent':'PortPixel/1.0'});res=json.load(urllib.request.urlopen(req,timeout=60));return _parse_ai_site(res['choices'][0]['message']['content'],structured=structured)
 except urllib.error.HTTPError as exc:
  details=exc.read().decode('utf-8',errors='replace')
  log.error('OPENAI HTTP ERROR %s: %s',exc.code,details[:1000])
  if _is_quota_err(exc.code,details):
   raise HTTPException(429,_AI_QUOTA_MSG) from exc
  raise HTTPException(502,'AI provider request failed') from exc
 except Exception as exc:
  print('AI PROVIDER ERROR:', repr(exc), flush=True)
  log.error('OPENAI ERROR: %r',exc)
  raise HTTPException(502,'AI provider request failed')
def _profile_summary_for_ai(d):
 return {
  'name':d.get('name',''),
  'role':d.get('role',''),
  'about':d.get('about',''),
  'contact':d.get('contact',''),
  'skills':d.get('skills',''),
  'projects':d.get('projects',''),
  'experience':d.get('experience',''),
  'education':d.get('education',''),
  'personal':{k:v for k,v in d.get('personal',{}).items() if k not in ('photo','resume') and v},
  'social_links':[x for x in d.get('social_links',[]) if not x.get('hidden')],
  'blocks':[{**x,'entries':[y for y in x.get('entries',[]) if not y.get('hidden')]} for x in d.get('blocks',[]) if not x.get('hidden')]
 }
@app.post('/api/generate')
def generate(b:Prompt,authorization:str=Header('')):
 e=owner(authorization)
 prof_row=run('SELECT data FROM profiles WHERE email=:e',e=e)
 prof=Site.model_validate_json(prof_row[0]['data']).clean() if prof_row else None
 attached_pdf=''
 if not b.file_data.strip() and prof:
  cand=prof.get('personal',{}).get('resume','')
  if isinstance(cand,str) and cand.startswith('data:application/pdf;base64,'):
   attached_pdf=cand
 eff_file=b.file_data if b.file_data.strip() else attached_pdf
 eff_name=b.filename if b.file_data.strip() else ('resume.pdf' if attached_pdf else '')
 use_structured=bool(eff_file.strip()) or bool(prof and (prof.get('blocks') or prof.get('experience') or prof.get('projects') or prof.get('skills')))
 prompt_for_ai=b
 if prof and (prof.get('name','').strip() or prof.get('blocks') or prof.get('experience','').strip() or prof.get('projects','').strip() or prof.get('skills','').strip() or attached_pdf):
  prof_ctx=json.dumps(_profile_summary_for_ai(prof))
  combined=(b.prompt.strip()+'\n\n' if b.prompt.strip() else '')+'Saved Master Profile facts (include ALL projects, experience, education, skills, certifications, and links):\n'+prof_ctx
  prompt_for_ai=Prompt(prompt=combined[:20000],filename=eff_name,file_data=eff_file)
 site=_run_ai(prompt_for_ai,structured=use_structured)
 if prof:
  sd=site.clean()
  for k,v in prof.get('personal',{}).items():
   if k not in prof.get('personal_hidden',[]) and v and k not in sd['personal']:
    sd['personal'][k]=v
  if not sd['social_links'] and prof.get('social_links'):
   sd['social_links']=[x for x in prof['social_links'] if not x.get('hidden')]
  if not b.file_data.strip() and prof.get('blocks'):
   existing_titles={x['title'].strip().lower() for x in sd['blocks']}
   for blk in prof['blocks']:
    if blk.get('hidden'):continue
    vis=[y for y in blk.get('entries',[]) if not y.get('hidden')]
    if not vis:continue
    if blk['title'].strip().lower() not in existing_titles:
     sd['blocks'].append({**blk,'entries':vis})
   if sd['blocks']:
    for flat_k in ('skills','projects','experience','education'):
     sd[flat_k]=''
  return Site(**sd)
 return site
# V2 profile and deployment records
with engine.begin() as c:
 for sql in ['CREATE TABLE IF NOT EXISTS profiles (email VARCHAR(255) PRIMARY KEY, data TEXT NOT NULL)', 'CREATE TABLE IF NOT EXISTS deployments (site VARCHAR(64) PRIMARY KEY, project VARCHAR(128), url TEXT, deployment VARCHAR(128))']:
  c.execute(text(sql))
@app.get('/api/profile')
def profile(authorization:str=Header('')):
 e=owner(authorization); r=run('SELECT data FROM profiles WHERE email=:e',e=e)
 return Site.model_validate_json(r[0]['data']).clean() if r else Site(name='',role='',about='').clean()
@app.put('/api/profile')
def profile_save(b:Site,authorization:str=Header('')):
 e=owner(authorization);run('INSERT INTO profiles (email,data) VALUES (:e,:d) ON CONFLICT (email) DO UPDATE SET data=:d',e=e,d=b.model_dump_json());return b
@app.post('/api/profile/import-resume')
def profile_import_resume(b:Prompt,authorization:str=Header('')):
 e=owner(authorization)
 parsed=_run_ai(b,structured=True).clean()
 existing=profile(authorization)
 for keep in ('photo','resume'):
  if existing.get('personal',{}).get(keep) and not parsed.get('personal',{}).get(keep):
   parsed['personal'][keep]=existing['personal'][keep]
 merged=Site(**parsed)
 run('INSERT INTO profiles (email,data) VALUES (:e,:d) ON CONFLICT (email) DO UPDATE SET data=:d',e=e,d=merged.model_dump_json())
 log.info('profile_import_resume succeeded for %s', e)
 return merged.clean()
class Role(BaseModel):
 role:str=Field(default='',max_length=150)
 ai:bool=True
@app.post('/api/personalize')
def personalize(b:Role,authorization:str=Header('')):
 d=profile(authorization);d['blocks']=[{**x,'entries':[y for y in x['entries'] if not y.get('hidden')]} for x in d.get('blocks',[]) if not x.get('hidden')];d['personal']={k:v for k,v in d.get('personal',{}).items() if k not in d.get('personal_hidden',[])};d['social_links']=[x for x in d.get('social_links',[]) if not x.get('hidden')];target_role=b.role.strip() or d.get('role','').strip();d['role']=target_role;name=d.get('name','').strip();base_title=(name+' | '+target_role) if (name and target_role) else (name or target_role or 'My portfolio');d['title']=base_title[:150]
 if b.ai:
  prompt_role=target_role or 'Software / Creative Professional'
  g=_run_ai(Prompt(prompt='Target role: '+prompt_role+'\nUse only these profile facts; prioritize relevant skills and projects: '+json.dumps({k:v for k,v in d.items() if k!='personal'} | {'personal':{k:v for k,v in d.get('personal',{}).items() if k not in ['photo','resume','email','phone']}})),structured=False)
  d.update({k:getattr(g,k) for k in (['about'] if d.get('blocks') else ['about','skills','projects','experience','education'])});d['role']=target_role or g.role
 return Site(**d)
@app.get('/api/deployments/{i}')
def deployment(i:str,authorization:str=Header('')):
 getsite(i,owner(authorization));r=run('SELECT * FROM deployments WHERE site=:i',i=i);return r[0] if r else {}
class Deploy(BaseModel):
 project:str=Field(pattern=r'^[a-z0-9][a-z0-9-]{1,58}[a-z0-9]$')
 token:str=Field(min_length=1,max_length=500)
def vercel(path,token,payload=None,method='GET'):
 req=urllib.request.Request('https://api.vercel.com'+path,data=json.dumps(payload).encode() if payload is not None else None,headers={'Authorization':'Bearer '+token,'Content-Type':'application/json','User-Agent':'PortPixel/1.0'},method=method)
 try:
  with urllib.request.urlopen(req,timeout=60) as r:return json.load(r)
 except urllib.error.HTTPError as ex:
  raise HTTPException(502,'Vercel rejected the request ('+str(ex.code)+'). Check token, project name and hosting permissions.')
 except Exception:raise HTTPException(502,'Could not contact Vercel')
@app.post('/api/deployments/{i}')
def deploy(i:str,b:Deploy,authorization:str=Header('')):
 r=getsite(i,owner(authorization));old=deployment(i,authorization)
 if old and old['project']!=b.project:raise HTTPException(409,'Use the existing project name to preserve your URL')
 if not old:
  project=vercel('/v10/projects',b.token,{'name':b.project,'framework':None},'POST')
  run('INSERT INTO deployments VALUES (:i,:p,:u,:d)',i=i,p=b.project,u='',d='')
 res=vercel('/v13/deployments',b.token,{'name':b.project,'project':b.project,'target':'production','files':[{'file':'index.html','data':render(Site.model_validate_json(r['data']))}],'projectSettings':{'framework':None}},'POST')
 deploy_url='https://'+res['url'].removeprefix('https://').removeprefix('http://')
 run('UPDATE deployments SET deployment=:d,url=:u WHERE site=:i',d=res['id'],u=deploy_url,i=i)
 return {'url':deploy_url,'state':res.get('readyState','QUEUED'),'project':b.project}
@app.post('/api/deployments/{i}/status')
def deploy_status(i:str,b:Deploy,authorization:str=Header('')):
 r=deployment(i,authorization)
 if not r or not r['deployment']:raise HTTPException(404,'No deployment yet')
 res=vercel('/v13/deployments/'+r['deployment'],b.token)
 aliases=res.get('alias') or [];url=('https://'+aliases[0].removeprefix('https://').removeprefix('http://')) if aliases and res.get('readyState')=='READY' else r['url']
 run('UPDATE deployments SET url=:u WHERE site=:i',u=url,i=i)
 return {'url':url,'state':res.get('readyState'),'project':r['project']}
@app.get('/demo/{template}',response_class=HTMLResponse)
def demo(template:int):
 if not 0<=template<len(TEMPLATES):raise HTTPException(404)
 return render(Site(template=template,title='Alex Morgan — Sample portfolio',name='Alex Morgan',role='Creative developer',about='I build thoughtful digital experiences that connect people and technology.',skills='Design systems · Python · Web development',projects='Atlas — Digital experiences\nOrbit — Creative engineering',experience='Independent developer',education='Computer science'))
app.mount('/static' ,StaticFiles(directory=ROOT/'static'),name='static')
@app.get('/')
def home():return FileResponse(ROOT/'static/index.html')
