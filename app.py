import os
import secrets
from functools import wraps
from datetime import datetime, timezone, timedelta
from urllib.parse import urlencode
from flask import Flask, request, session, redirect, render_template_string, abort
from werkzeug.security import generate_password_hash, check_password_hash
from supabase import create_client
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.environ['SECRET_KEY']
app.config.update(
    SESSION_COOKIE_SECURE=True,
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE='Lax'
)

db = create_client(
    os.environ['SUPABASE_URL'],
    os.environ['SUPABASE_SERVICE_ROLE_KEY']
)

limiter = Limiter(
    get_remote_address,
    app=app,
    default_limits=["120 per minute"],
    storage_uri="memory://"
)

HTML = '''
<!doctype html>
<html>
<head>
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>VIXEN 2.0</title>
<style>
*{box-sizing:border-box}
body{
background:#10070b;
color:white;
font:15px Arial,sans-serif;
max-width:650px;
margin:auto;
padding:22px;
}
h1{
color:#ff3158;
font-size:46px;
letter-spacing:9px;
margin-bottom:5px;
}
h2{color:#ffb0bf}
small{color:#d4a5af}
section{
background:linear-gradient(145deg,#291019,#190b11);
border:1px solid #652035;
border-radius:18px;
padding:20px;
margin:16px 0;
}
input,textarea,select,button{
width:100%;
padding:14px;
margin:7px 0;
border-radius:10px;
border:1px solid #652035;
background:#10070b;
color:white;
font:inherit;
}
textarea{min-height:120px}
button{
background:linear-gradient(120deg,#a80030,#e52350);
font-weight:bold;
cursor:pointer;
}
button:disabled{opacity:.4}
a{color:#ff6482}
nav{
display:flex;
gap:12px;
flex-wrap:wrap;
padding:20px 0;
}
nav a{
background:#291019;
padding:10px;
border-radius:8px;
text-decoration:none;
}
p{overflow-wrap:anywhere;white-space:pre-wrap}
.tiles{
display:grid;
grid-template-columns:1fr 1fr;
gap:12px;
}
.tile{
background:#291019;
border:1px solid #652035;
border-radius:14px;
padding:20px 12px;
text-decoration:none;
text-align:center;
}
#countdown{
font-size:28px;
color:#ff3158;
font-weight:bold;
}
</style>
</head>
<body>

<h1>VIXEN</h1>
<small>2.0 — BE SEEN. BE REMEMBERED.</small>

{% if session.get('uid') %}
<nav>
<a href="/">Home</a>
<a href="/ads">Ads</a>
<a href="/groups">Groups</a>
<a href="/schedule">Scheduler</a>
<a href="/activity">Activity</a>
<a href="/telegram">Telegram</a>
<a href="/settings">Settings</a>
</nav>
{% endif %}

{% if error %}
<section>{{error}}</section>
{% endif %}

{% if page in ['login','register'] %}
<section>
<h2>{{page|title}}</h2>
<form method="post">
<input type="hidden" name="csrf" value="{{csrf}}">
<input name="username" placeholder="Username" maxlength="50" required>
<input name="password" type="password" placeholder="Password" maxlength="128" required>
<button>{{page|upper}}</button>
</form>
<a href="{{'/register' if page=='login' else '/login'}}">
{{'Create account' if page=='login' else 'Sign in'}}
</a>
</section>

{% elif page=='home' %}
<section>
<h2>Welcome, {{session.username}}</h2>
<p>Your promotion management dashboard.</p>
<small>Manual promotion mode</small>
</section>
<div class="tiles">
<a class="tile" href="/ads">ADVERTISEMENTS</a>
<a class="tile" href="/groups">GROUP CHATS</a>
<a class="tile" href="/schedule">SCHEDULER</a>
<a class="tile" href="/activity">ACTIVITY LOGS</a>
<a class="tile" href="/telegram">TELEGRAM</a>
<a class="tile" href="/settings">MY ACCOUNT</a>
</div>

{% elif page in ['schedule','activity','telegram','settings','launch','edit'] %}
{{extra|safe}}

{% else %}
<section>
<h2>{{'New advertisement' if page=='ads' else 'Register group'}}</h2>
<form method="post">
<input type="hidden" name="csrf" value="{{csrf}}">
<input name="name" placeholder="{{'Title' if page=='ads' else 'Group name'}}" maxlength="100" required>

{% if page=='ads' %}
<textarea name="content" placeholder="Advertisement message" maxlength="4096" required></textarea>
<select name="interval">
{% for n in [60,180,360,720,1440] %}
<option value="{{n}}">Every {{n}} minutes</option>
{% endfor %}
</select>
{% else %}
<input name="content" placeholder="Group username or ID" maxlength="200" required>
<small>Only register groups that permit promotions.</small>
{% endif %}

<button>SAVE</button>
</form>
</section>

{% for item in items %}
<section>
<h2>{{item.title if page=='ads' else item.group_name}}</h2>
<p>{{item.message if page=='ads' else item.group_reference}}</p>

{% if page=='ads' %}
<a href="/open-telegram/{{item.id}}">OPEN IN TELEGRAM</a>
<p><a href="/edit-ad/{{item.id}}">EDIT ADVERTISEMENT</a></p>
{% endif %}

<form method="post">
<input type="hidden" name="csrf" value="{{csrf}}">
<input type="hidden" name="delete" value="{{item.id}}">
<button>REMOVE</button>
</form>
</section>
{% endfor %}
{% endif %}

</body>
</html>
'''

def show(page, error='', items=(), extra=''):
    return render_template_string(
        HTML,
        page=page,
        error=error,
        items=items,
        extra=extra,
        csrf=session.setdefault('csrf', secrets.token_hex(32))
    )

@app.before_request
def guard():
    if request.method == 'POST':
        token = session.get('csrf')
        if not token or not secrets.compare_digest(
            token, request.form.get('csrf', '')
        ):
            abort(403)

def login_required(fn):
    @wraps(fn)
    def wrapped(*a, **k):
        if not session.get('uid'):
            return redirect('/login')
        return fn(*a, **k)
    return wrapped

@app.route('/login', methods=['GET','POST'])
@app.route('/register', methods=['GET','POST'])
@limiter.limit("10 per minute")
def auth():
    page = request.path[1:]

    if request.method == 'POST':
        u = request.form.get('username','').strip().lower()
        p = request.form.get('password','')

        if not u or len(u)>50 or not p or len(p)>128:
            return show(page,'Invalid credentials.')

        if page == 'register':
            if len(p)<12:
                return show(page,'Use at least 12 characters.')

            try:
                db.table('users').insert({
                    'username':u,
                    'password':generate_password_hash(p)
                }).execute()
            except Exception:
                return show(page,'Unable to register.')

            return redirect('/login')

        rows = db.table('users').select(
            'id,username,password'
        ).eq('username',u).limit(1).execute().data

        if rows and check_password_hash(rows[0]['password'],p):
            session.clear()
            session.update(uid=rows[0]['id'],username=u)
            return redirect('/')

        return show(page,'Invalid credentials.')

    return show(page)

@app.get('/')
@login_required
def home():
    return show('home')

@app.post('/logout')
def logout():
    session.clear()
    return redirect('/login')

def records(table):
    return db.table(table).select('*').eq(
        'user_id',session['uid']
    ).execute().data

def owned(table, ident):
    if ident is None:
        abort(400)

    rows = db.table(table).select('*').eq(
        'id',ident
    ).eq(
        'user_id',session['uid']
    ).limit(1).execute().data

    if not rows:
        abort(404)

    return rows[0]

def panel(page, template, **values):
    return show(
        page,
        extra=render_template_string(
            template,
            csrf=session.setdefault('csrf',secrets.token_hex(32)),
            **values
        )
    )

@app.route('/ads',methods=['GET','POST'])
@app.route('/groups',methods=['GET','POST'])
@login_required
def manage():
    page = request.path[1:]
    ads = page == 'ads'
    table = 'advertisements' if ads else 'promotion_groups'
    uid = session['uid']

    if request.method == 'POST':
        if request.form.get('delete'):
            ident = request.form.get('delete',type=int)
            owned(table,ident)
            db.table(table).delete().eq(
                'id',ident
            ).eq('user_id',uid).execute()

        else:
            n = request.form.get('name','').strip()
            c = request.form.get('content','').strip()
            interval = request.form.get('interval','60')

            if not n or len(n)>100 or not c:
                abort(400)

            if len(c)>(4096 if ads else 200):
                abort(400)

            if ads:
                if interval not in ['60','180','360','720','1440']:
                    abort(400)

                data = {
                    'user_id':uid,
                    'title':n,
                    'message':c,
                    'interval_minutes':int(interval)
                }
            else:
                data = {
                    'user_id':uid,
                    'group_name':n,
                    'group_reference':c,
                    'approved':0
                }

            try:
                db.table(table).insert(data).execute()
            except Exception:
                return show(page,'Unable to save.',records(table))

        return redirect(request.path)

    return show(page,items=records(table))

@app.get('/telegram')
@login_required
def telegram_settings():
    return panel('telegram','''
    <section>
    <h2>Telegram</h2>
    <p>Share advertisements through your installed Telegram app.</p>
    <p>No Telegram account session is stored.</p>
    <a href="/ads">CHOOSE ADVERTISEMENT</a>
    </section>
    ''')

@app.get('/open-telegram/<int:ad_id>')
@app.get('/share-ad/<int:ad_id>')
@app.get('/telegram-app/<int:ad_id>')
@login_required
def launch(ad_id):
    ad = owned('advertisements',ad_id)

    link = (
        'intent://msg_url?' +
        urlencode({'url':'','text':ad['message']}) +
        '#Intent;scheme=tg;package=org.telegram.messenger;end'
    )

    return panel('launch','''
    <section>
    <h2>{{ad.title}}</h2>
    <p>{{ad.message}}</p>
    <a href="{{link}}" style="display:block;background:#a80030;color:white;padding:18px;border-radius:12px;text-align:center">
    LAUNCH TELEGRAM APP
    </a>
    <p>Choose your permitted group and confirm sending.</p>
    </section>
    ''',ad=ad,link=link)

@app.route('/edit-ad/<int:ad_id>',methods=['GET','POST'])
@login_required
def edit_ad(ad_id):
    ad = owned('advertisements',ad_id)

    if request.method == 'POST':
        title = request.form.get('title','').strip()
        message = request.form.get('message','').strip()

        if not 1<=len(title)<=100 or not 1<=len(message)<=4096:
            abort(400)

        db.table('advertisements').update({
            'title':title,
            'message':message
        }).eq('id',ad_id).eq(
            'user_id',session['uid']
        ).execute()

        return redirect('/ads')

    return panel('edit','''
    <section>
    <h2>Edit advertisement</h2>
    <form method="post">
    <input type="hidden" name="csrf" value="{{csrf}}">
    <input name="title" value="{{ad.title}}" maxlength="100" required>
    <textarea name="message" maxlength="4096" required>{{ad.message}}</textarea>
    <button>SAVE CHANGES</button>
    </form>
    </section>
    ''',ad=ad)

@app.route('/schedule',methods=['GET','POST'])
@login_required
def schedule():
    uid = session['uid']
    table = db.table('promotion_schedules')

    if request.method == 'POST':
        action = request.form.get('action')

        if action == 'start':
            ad = owned(
                'advertisements',
                request.form.get('ad',type=int)
            )
            group = owned(
                'promotion_groups',
                request.form.get('group',type=int)
            )
            minutes = request.form.get('minutes',type=int)

            if not minutes or not 60<=minutes<=10080:
                abort(400)

            if request.form.get('permission')!='yes':
                abort(400)

            table.upsert({
                'user_id':uid,
                'ad_id':ad['id'],
                'group_id':group['id'],
                'minutes':minutes,
                'active':True,
                'due_at':datetime.now(timezone.utc).isoformat()
            },on_conflict='user_id').execute()

        elif action == 'stop':
            table.update({
                'active':False
            }).eq('user_id',uid).execute()

        elif action == 'done':
            rows = records('promotion_schedules')

            if not rows or not rows[0]['active']:
                abort(400)

            r = rows[0]
            ad = owned('advertisements',r['ad_id'])
            group = owned('promotion_groups',r['group_id'])
            due = datetime.fromisoformat(
                r['due_at'].replace('Z','+00:00')
            )

            if due > datetime.now(timezone.utc):
                abort(400)

            next_due = datetime.now(timezone.utc)+timedelta(
                minutes=r['minutes']
            )

            updated = table.update({
                'due_at':next_due.isoformat()
            }).eq('user_id',uid).eq(
                'due_at',r['due_at']
            ).eq('active',True).execute()

            if updated.data:
                db.table('promotion_activity').insert({
                    'user_id':uid,
                    'description':'Manually marked sent: '+ad['title']+' / '+group['group_name']
                }).execute()

        else:
            abort(400)

        return redirect('/schedule')

    rows = records('promotion_schedules')
    r = rows[0] if rows else None

    return panel('schedule','''
    <section>
    <h2>Promotion scheduler</h2>
    <small>Manual reminders only</small>
    <form method="post">
    <input type="hidden" name="csrf" value="{{csrf}}">
    <input type="hidden" name="action" value="start">

    <p>Select advertisement</p>
    <select name="ad" required>
    {% for a in ads %}
    <option value="{{a.id}}">{{a.title}}</option>
    {% endfor %}
    </select>

    <p>Select group</p>
    <select name="group" required>
    {% for g in groups %}
    <option value="{{g.id}}">{{g.group_name}}</option>
    {% endfor %}
    </select>

    <p>Interval in minutes</p>
    <input name="minutes" type="number" min="60" max="10080" value="60" required>

    <label>
    <input style="width:auto" type="checkbox" name="permission" value="yes" required>
    Group permits these promotions
    </label>

    <button>START SCHEDULE</button>
    </form>
    </section>

    {% if r and r.active %}
    <section>
    <h2>ACTIVE SCHEDULE</h2>
    <p id="countdown" data-due="{{r.due_at}}"></p>

    <p>Selected group:
    {% for g in groups if g.id==r.group_id %}
    {{g.group_name}}
    {% endfor %}
    </p>

    <a href="/open-telegram/{{r.ad_id}}">
    OPEN ADVERTISEMENT IN TELEGRAM
    </a>

    <form method="post">
    <input type="hidden" name="csrf" value="{{csrf}}">
    <button name="action" value="done" id="done" disabled>
    MARK MANUALLY SENT
    </button>
    <button name="action" value="stop">
    STOP SCHEDULE
    </button>
    </form>
    </section>

    <script>
    const c=document.getElementById('countdown');
    function tick(){
        let n=Math.max(0,Math.ceil(
            (Date.parse(c.dataset.due)-Date.now())/1000
        ));
        c.textContent=n?
            Math.floor(n/3600)+'h '+
            Math.floor(n%3600/60)+'m '+
            n%60+'s':
            'READY FOR PROMOTION';
        document.getElementById('done').disabled=n>0;
    }
    tick();
    setInterval(tick,1000);
    </script>
    {% else %}
    <section>
    <h2>INACTIVE</h2>
    <p>No active promotion schedule.</p>
    </section>
    {% endif %}
    ''',
    ads=records('advertisements'),
    groups=records('promotion_groups'),
    r=r)

@app.get('/activity')
@login_required
def activity():
    rows = db.table('promotion_activity').select('*').eq(
        'user_id',session['uid']
    ).order(
        'created_at',desc=True
    ).limit(100).execute().data

    return panel('activity','''
    <section>
    <h2>Activity history</h2>
    <small>Manually recorded promotions</small>
    {% for row in rows %}
    <p>{{row.description}}</p>
    <small>{{row.created_at}}</small>
    <hr>
    {% else %}
    <p>No activity yet.</p>
    {% endfor %}
    </section>
    ''',rows=rows)

@app.get('/settings')
@login_required
def settings():
    return panel('settings','''
    <section>
    <h2>My account</h2>
    <p>Username: {{session.username}}</p>
    <p>Version: VIXEN 2.0</p>
    <p>Mode: Manual promotion</p>
    <form method="post" action="/logout">
    <input type="hidden" name="csrf" value="{{csrf}}">
    <button>LOG OUT</button>
    </form>
    </section>
    ''')
@app.get('/telegram-check')
@login_required
def telegram_check():
    api_id = os.environ.get('TELEGRAM_API_ID', '')
    api_hash = os.environ.get('TELEGRAM_API_HASH', '')

    if not api_id.isdigit():
        return "Telegram API ID missing or invalid."

    if len(api_hash) != 32:
        return "Telegram API hash missing or invalid."

    return "Telegram API configuration ready."
HTML = HTML.replace(
    '<a href="/activity">Activity</a>',
    '<a href="/activity">Activity</a>'
    '<a href="/queue">Live Queue</a>'
)

@app.get('/queue')
@login_required
def live_queue():
    rows = db.table('vixen_queue').select(
        '*'
    ).eq(
        'user_id', session['uid']
    ).order(
        'scheduled_at'
    ).limit(100).execute().data

    return panel('activity', '''
    <meta http-equiv="refresh" content="15">

    <section>
    <h2>LIVE QUEUE</h2>
    <small>Refreshes every 15 seconds</small>
    <p>Pending: {{pending}}</p>
    <p>Scheduled: {{scheduled}}</p>
    <p>Sent: {{sent}}</p>
    <p>Failed: {{failed}}</p>
    <p>Cancelled: {{cancelled}}</p>
    </section>

    {% for row in rows %}
    <section>
    <h2>Queue #{{row.id}}</h2>
    <p>Status: {{row.status|upper}}</p>
    <p>Delivery: {{row.scheduled_at}}</p>
    {% if row.error_message %}
    <p>{{row.error_message}}</p>
    {% endif %}
    </section>
    {% else %}
    <section>
    <p>No queued promotions yet.</p>
    </section>
    {% endfor %}
    ''',
    rows=rows,
    pending=sum(r['status']=='pending' for r in rows),
    scheduled=sum(r['status']=='scheduled' for r in rows),
    sent=sum(r['status']=='sent' for r in rows),
    failed=sum(r['status']=='failed' for r in rows),
    cancelled=sum(r['status']=='cancelled' for r in rows))
HTML = HTML.replace(
    '<a href="/schedule">Scheduler</a>',
    '<a href="/multi-schedule">Scheduler</a>'
)

@app.route('/multi-schedule', methods=['GET','POST'])
@login_required
def multi_schedule():
    uid = session['uid']

    if request.method == 'POST':
        ad = owned(
            'advertisements',
            request.form.get('ad', type=int)
        )

        minutes = request.form.get('minutes', type=int)
        selected = request.form.getlist('groups')

        if not minutes or not 30 <= minutes <= 10080:
            abort(400)

        if not selected or request.form.get('permission') != 'yes':
            abort(400)

        groups = [
            owned('promotion_groups', int(g))
            for g in selected
        ]

        for group in groups:
            db.table('vixen_group_schedules').upsert({
                'user_id': uid,
                'ad_id': ad['id'],
                'group_id': group['id'],
                'interval_minutes': minutes,
                'active': False,
                'next_run': None
            }, on_conflict='user_id,ad_id,group_id').execute()

        return redirect('/multi-schedule')

    return panel('schedule', '''
    <section>
    <h2>PROMOTION SETTINGS</h2>

    <form method="post">
    <input type="hidden" name="csrf" value="{{csrf}}">

    <p>Select advertisement</p>
    <select name="ad" required>
    {% for a in ads %}
    <option value="{{a.id}}">{{a.title}}</option>
    {% endfor %}
    </select>

    <h2>Select groups</h2>
    {% for g in groups %}
    <label style="display:block;padding:10px">
    <input type="checkbox" name="groups"
    value="{{g.id}}" style="width:auto">
    {{g.group_name}}
    </label>
    {% endfor %}

    <p>Interval in minutes</p>
    <input type="number" name="minutes"
    min="30" max="10080" value="30" required>

    <label>
    <input type="checkbox" name="permission"
    value="yes" style="width:auto" required>
    These groups permit automated promotions.
    </label>

    <button>SAVE CONFIGURATION</button>
    </form>
    </section>

    <section>
    <h2>SAVED SCHEDULES</h2>
    {% for s in schedules %}
    {% for g in groups if g.id == s.group_id %}
    <p>{{g.group_name}}</p>
    {% endfor %}
    <small>Every {{s.interval_minutes}} minutes</small>
    <p>Inactive - sending not connected</p>
    <hr>
    {% else %}
    <p>No saved schedules.</p>
    {% endfor %}
    <a href="/queue">VIEW LIVE QUEUE</a>
    </section>
    ''',
    ads=records('advertisements'),
    groups=records('promotion_groups'),
    schedules=records('vixen_group_schedules'))
