import os,secrets
from functools import wraps
from flask import Flask,request,session,redirect,render_template_string,abort
from werkzeug.security import generate_password_hash,check_password_hash
from supabase import create_client
app=Flask(__name__)
app.secret_key=os.environ['SECRET_KEY']
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax')
db=create_client(os.environ['SUPABASE_URL'],os.environ['SUPABASE_SERVICE_ROLE_KEY'])
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
limiter=Limiter(get_remote_address,app=app,default_limits=["120 per minute"],storage_uri="memory://")
HTML='''<!doctype html><html><meta name="viewport" content="width=device-width,initial-scale=1"><title>VIXEN</title><style>*{box-sizing:border-box}body{background:#10070b;color:#fff;font:16px Arial;margin:auto;max-width:620px;padding:24px}h1{color:#ff3158;letter-spacing:9px;font-size:42px}h2{color:#ffb0bf}section{background:#211018;border:1px solid #652035;border-radius:18px;padding:20px;margin:16px 0}input,textarea,select,button{width:100%;padding:14px;margin:7px 0;border-radius:9px;border:1px solid #652035;background:#10070b;color:white;font:inherit}button{background:#a80030;font-weight:bold}a{color:#ff6482}small{color:#d4a5af}p{overflow-wrap:anywhere}nav{display:flex;gap:16px;flex-wrap:wrap}</style><h1>VIXEN</h1><small>MAKE YOUR PRESENCE KNOWN.</small>{% if session.get('uid') %}<nav><a href="/">Dashboard</a><a href="/ads">Advertisements</a><a href="/groups">Groups</a></nav>{% endif %}{% if error %}<p>{{error}}</p>{% endif %}{% if page in ['login','register'] %}<section><h2>{{page|title}}</h2><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input name="username" placeholder="Username" required maxlength="50"><input name="password" type="password" placeholder="Password" required maxlength="128"><button>{{page|upper}}</button></form><a href="{{'/register' if page=='login' else '/login'}}">{{'Create account' if page=='login' else 'Sign in'}}</a></section>{% elif page=='home' %}<section><h2>Welcome, {{session.username}}</h2><p>Manage your promotional content.</p><a href="/ads">Manage advertisements</a><p><a href="/groups">Manage group chats</a></p><small>Telegram sending is not enabled.</small></section><form method="post" action="/logout"><input type="hidden" name="csrf" value="{{csrf}}"><button>LOG OUT</button></form>{% else %}<section><h2>{{'New advertisement' if page=='ads' else 'Register group'}}</h2><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input name="name" placeholder="{{'Title' if page=='ads' else 'Group name'}}" required maxlength="100">{% if page=='ads' %}<textarea name="content" placeholder="Message" required maxlength="4096"></textarea><select name="interval">{% for n in [60,180,360,720,1440] %}<option value="{{n}}">Every {{n}} minutes</option>{% endfor %}</select>{% else %}<input name="content" placeholder="Group username or ID" required maxlength="200"><small>Only register groups allowing automated promotions. Permission is not verified.</small>{% endif %}<button>SAVE</button></form></section>{% for item in items %}<section><h2>{{item.title if page=='ads' else item.group_name}}</h2><p>{{item.message if page=='ads' else item.group_reference}}</p><small>{{('Interval: '~item.interval_minutes~' minutes (inactive)') if page=='ads' else 'Pending permission verification'}}</small><form method="post"><input type="hidden" name="csrf" value="{{csrf}}"><input type="hidden" name="delete" value="{{item.id}}"><button>REMOVE</button></form></section>{% endfor %}{% endif %}</html>'''
def show(page,error='',items=()):
 return render_template_string(HTML,page=page,error=error,items=items,csrf=session.setdefault('csrf',secrets.token_hex(32)))
@app.before_request
def guard():
 if request.method=='POST' and (not session.get('csrf') or not secrets.compare_digest(session['csrf'],request.form.get('csrf',''))): abort(403)
def login_required(fn):
 @wraps(fn)
 def wrapped(*a,**k):
  if not session.get('uid'): return redirect('/login')
  return fn(*a,**k)
 return wrapped
@app.route('/login',methods=['GET','POST'])
@app.route('/register',methods=['GET','POST'])
@limiter.limit("10 per minute")
def auth():
 page=request.path[1:]
 if request.method=='POST':
  u=request.form.get('username','').strip().lower(); p=request.form.get('password','')
  if not u or len(u)>50 or len(p)>128 or not p: return show(page,'Invalid credentials.')
  if page=='register':
   if len(p)<12:return show(page,'Use at least 12 characters.')
   try: db.table('users').insert({'username':u,'password':generate_password_hash(p)}).execute()
   except Exception:return show(page,'Unable to register. Username may already exist.')
   return redirect('/login')
  rows=db.table('users').select('id,username,password').eq('username',u).limit(1).execute().data
  if rows and check_password_hash(rows[0]['password'],p):
   session.clear();session.update(uid=rows[0]['id'],username=u);return redirect('/')
  return show(page,'Invalid credentials.')
 return show(page)
@app.get('/')
@login_required
def home():return show('home')
@app.post('/logout')
def logout():session.clear();return redirect('/login')
@app.route('/ads',methods=['GET','POST'])
@app.route('/groups',methods=['GET','POST'])
@login_required
def manage():
 page=request.path[1:]; ads=page=='ads'; table='advertisements' if ads else 'promotion_groups'; uid=session['uid']
 if request.method=='POST':
  if request.form.get('delete'):
   if not request.form['delete'].isdigit():abort(400)
   db.table(table).delete().eq('id',int(request.form['delete'])).eq('user_id',uid).execute()
  else:
   n=request.form.get('name','').strip(); c=request.form.get('content','').strip(); interval=request.form.get('interval','60')
   if not n or len(n)>100 or not c or len(c)>(4096 if ads else 200) or (ads and interval not in ['60','180','360','720','1440']):abort(400)
   data={'user_id':uid,**({'title':n,'message':c,'interval_minutes':int(interval)} if ads else {'group_name':n,'group_reference':c,'approved':0})}
   try:db.table(table).insert(data).execute()
   except Exception:return show(page,'Unable to save. Check for duplicates.',db.table(table).select('*').eq('user_id',uid).execute().data)
  return redirect(request.path)
 return show(page,items=db.table(table).select('*').eq('user_id',uid).execute().data)
@app.get('/telegram')
@login_required
def telegram_settings():
    accounts = db.table('telegram_accounts').select(
        'telegram_username,connected'
    ).eq('user_id',session['uid']).limit(1).execute().data

    account = accounts[0] if accounts else {}

    return render_template_string("""
    <!DOCTYPE html>
    <html>
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <title>VIXEN | Telegram</title>
    <style>
    body {
        background:#10070b;
        color:white;
        font:16px Arial;
        max-width:620px;
        margin:auto;
        padding:24px;
    }
    h1 {color:#ff3158;letter-spacing:9px}
    section {
        background:#211018;
        border:1px solid #652035;
        border-radius:18px;
        padding:20px;
    }
    a {color:#ff6482}
    button {
        width:100%;
        padding:15px;
        background:#a80030;
        color:white;
        border:0;
        border-radius:10px;
    }
    </style>
    <h1>VIXEN</h1>
    <p><a href="/">Back to Dashboard</a></p>
    <section>
        <h2>Telegram Account</h2>
        <p>Status: {{status}}</p>
        <p>{{username}}</p>
        <button disabled>CONNECT TELEGRAM</button>
        <p>Secure authorization pending.</p>
    </section>
    </html>
    """,
    status="Connected" if account.get("connected") else "Disconnected",
    username=account.get("telegram_username") or "")
from urllib.parse import urlencode

@app.get('/share-ad/<int:ad_id>')
@login_required
def share_ad(ad_id):
    rows = db.table('advertisements').select(
        'message'
    ).eq('id', ad_id).eq(
        'user_id', session['uid']
    ).limit(1).execute().data

    if not rows:
        abort(404)

    link = 'https://t.me/share/url?' + urlencode({
        'url': '',
        'text': rows[0]['message']
    })

    return redirect(link)
HTML = HTML.replace(
    "<p>{{item.message if page=='ads' else item.group_reference}}</p>",
    """
    <p>{{item.message if page=='ads' else item.group_reference}}</p>
    {% if page=='ads' %}
    <a href="/share-ad/{{item.id}}">
        <button type="button">OPEN IN TELEGRAM</button>
    </a>
    {% endif %}
    """
)
HTML = HTML.replace(
    '/share-ad/',
    '/open-telegram/'
).replace(
    '/telegram-app/',
    '/open-telegram/'
)

@app.get('/open-telegram/<int:ad_id>')
@login_required
def open_telegram(ad_id):
    from urllib.parse import urlencode

    rows = db.table('advertisements').select(
        'message'
    ).eq('id', ad_id).eq(
        'user_id', session['uid']
    ).limit(1).execute().data

    if not rows:
        abort(404)

    query = urlencode({
        'url': '',
        'text': rows[0]['message']
    })

    link = (
        'intent://msg_url?' + query +
        '#Intent;scheme=tg;'
        'package=org.telegram.messenger;end'
    )

    return render_template_string("""
    <body style="background:#10070b;color:white;
    font-family:Arial;padding:25px">
    <h1 style="color:#ff3158">VIXEN</h1>
    <a href="{{link}}" style="display:block;
    background:#a80030;color:white;padding:18px;
    border-radius:12px;text-align:center">
    LAUNCH TELEGRAM APP
    </a>
    <p><a href="/ads" style="color:pink">
    Go back</a></p>
    </body>
    """, link=link)
