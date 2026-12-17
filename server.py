import os, hmac, hashlib, secrets, time, base64
from flask import Flask, request, redirect, session, send_from_directory, render_template_string
app=Flask(__name__)
password=os.environ['LS_PASSWORD']
username=os.environ['LS_USER']
app.secret_key=hashlib.sha256(('ls-food-session:'+password).encode()).digest()
app.config.update(SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',MAX_CONTENT_LENGTH=8192,PERMANENT_SESSION_LIFETIME=86400*7)
attempts={}
LOGIN="""<!doctype html><html lang="ru"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>LS Food · Вход</title><style>*{box-sizing:border-box}body{margin:0;background:#f7f3ea;color:#193b29;font:16px system-ui;min-height:100svh;display:grid;place-items:center;padding:24px}.card{width:100%;max-width:420px;background:#fffefa;border:1px solid #e2dac8;border-radius:24px;overflow:hidden;box-shadow:0 16px 50px #193b2912}.brand{background:#193b29;color:#f7f3ea;text-align:center;padding:38px 20px 26px;border-bottom:3px solid #b99a59}.logo{font:italic 53px Georgia}.by{font:italic 13px Georgia;color:#e3d5b3;margin-top:8px}.inside{padding:28px}h1{font:28px Georgia;margin:0 0 8px}p{color:#647268;font-size:14px;line-height:1.5}label{display:block;font-size:13px;margin:18px 0 6px}input,button{width:100%;font:inherit;border-radius:10px;min-height:50px;padding:13px;border:1px solid #d8d5ca}input{background:#fff}button{background:#193b29;color:#fff;border:0;margin-top:24px;font-weight:600}.error{color:#a13e30}footer{text-align:center;color:#69756b;font-size:12px;margin-top:20px}</style><div class="card"><div class="brand"><div class="logo">LS Food</div><div class="by">By Lee Svetlana</div></div><div class="inside"><h1>Добро пожаловать</h1><p>Личный кабинет семейного производства</p>{% if error %}<p class="error">{{error}}</p>{% endif %}<form method="post" action="/login"><input type="hidden" name="csrf" value="{{csrf}}"><label for="user">Логин</label><input id="user" name="user" autocomplete="username" autocapitalize="none" required><label for="password">Пароль</label><input id="password" name="password" type="password" autocomplete="current-password" required><button>Войти в кабинет</button></form><footer>Себестоимость · Продажи · Расходы</footer></div></div></html>"""
@app.after_request
def headers(response):
 response.headers['Cache-Control']='no-store'
 response.headers['X-Content-Type-Options']='nosniff'
 response.headers['X-Frame-Options']='DENY'
 response.headers['Referrer-Policy']='same-origin'
 return response
@app.route('/login',methods=['GET','POST'])
def login():
 if session.get('ok'): return redirect('/')
 error=None
 if request.method=='POST':
  token=session.get('csrf','')
  if not token or not hmac.compare_digest(token,request.form.get('csrf','')): return 'Invalid request',400
  now=time.monotonic()
  key=request.remote_addr or 'unknown'
  for k,v in list(attempts.items()):
   if now-v[0]>300: attempts.pop(k,None)
  start,count=attempts.get(key,(now,0))
  if count>=10: error='Слишком много попыток. Повторите через 5 минут.'
  elif hmac.compare_digest(request.form.get('user','').encode(),username.encode()) and hmac.compare_digest(request.form.get('password','').encode(),password.encode()):
   attempts.pop(key,None)
   session.clear();session['ok']=True;session.permanent=True
   return redirect('/')
  else:
   attempts[key]=(start,count+1);error='Неверный логин или пароль'
 session['csrf']=secrets.token_urlsafe(32)
 return render_template_string(LOGIN,error=error,csrf=session['csrf'])
@app.get('/')
@app.get('/index.html')
def index():
 if not session.get('ok'): return redirect('/login')
 return send_from_directory('/app','index.html')
@app.post('/logout')
def logout():
 session.clear()
 return redirect('/login')
