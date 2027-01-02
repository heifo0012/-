#!/usr/bin/env node
'use strict'

const http = require('node:http')
const fs = require('node:fs')
const path = require('node:path')
const crypto = require('node:crypto')

const DAY = 24 * 60 * 60 * 1000
const cfg = {
  host: process.env.HOST || '127.0.0.1',
  port: Number(process.env.PORT || 18766),
  dataDir: path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data')),
  adminToken: process.env.ADMIN_TOKEN || '',
  trialDays: Number(process.env.TRIAL_DAYS || 3),
  licenseDays: Number(process.env.LICENSE_DAYS || 365),
  graceMs: Number(process.env.GRACE_MS || 7 * DAY),
  allowedAppCerts: (process.env.ALLOWED_APP_CERTS || '')
    .split(',')
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean),
  maxTrialsPerIpPerDay: Number(process.env.MAX_TRIALS_PER_IP_PER_DAY || 20),
  maxBodyBytes: 16 * 1024,
  adminUser: process.env.ADMIN_USER || 'admin',
  adminPass: process.env.ADMIN_PASS || (
    process.env.ADMIN_TOKEN
      ? crypto.createHash('sha256').update(`${process.env.ADMIN_TOKEN}:passport-nfc-admin-login`).digest('hex').slice(0, 16)
      : ''
  ),
  sessionTtlMs: 7 * DAY,
}

const sessions = new Map()
function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false
  const ba = Buffer.from(a, 'utf8')
  const bb = Buffer.from(b, 'utf8')
  if (ba.length !== bb.length) return false
  return crypto.timingSafeEqual(ba, bb)
}
function createSession() {
  const token = crypto.randomBytes(24).toString('hex')
  sessions.set(token, Date.now() + cfg.sessionTtlMs)
  if (sessions.size > 500) {
    const now = Date.now()
    for (const [k, v] of sessions) if (v <= now) sessions.delete(k)
  }
  return token
}
function validSession(token) {
  const exp = sessions.get(token)
  if (!exp) return false
  if (exp <= Date.now()) { sessions.delete(token); return false }
  return true
}

const keysFile = path.join(cfg.dataDir, 'keys.json')
const stateFile = path.join(cfg.dataDir, 'state.json')

fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 })

const adminFile = path.join(cfg.dataDir, 'admin.json')
let adminCred = loadJson(adminFile, null)
function hashPass(pass, salt) {
  return crypto.scryptSync(pass, salt, 32).toString('hex')
}
function verifyLogin(user, pass) {
  if (typeof user !== 'string' || typeof pass !== 'string' || !cfg.adminToken) return false
  if (!safeEqual(user, cfg.adminUser)) return false
  if (adminCred && adminCred.hash && adminCred.salt) {
    return safeEqual(hashPass(pass, adminCred.salt), adminCred.hash)
  }
  return safeEqual(pass, cfg.adminPass)
}
function setAdminPassword(newPass) {
  const salt = crypto.randomBytes(16).toString('hex')
  adminCred = { username: cfg.adminUser, salt, hash: hashPass(newPass, salt), updatedAt: Date.now() }
  atomicWrite(adminFile, adminCred)
}

function atomicWrite(file, obj) {
  const tmp = `${file}.${process.pid}.${crypto.randomBytes(4).toString('hex')}.tmp`
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), { mode: 0o600 })
  fs.renameSync(tmp, file)
}

function loadJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, 'utf8'))
  } catch (e) {
    if (e.code === 'ENOENT') return fallback
    throw e
  }
}

let keys = loadJson(keysFile, null)
if (!keys || !keys.privateKeyPem || !keys.publicKeyPem) {
  const { publicKey, privateKey } = crypto.generateKeyPairSync('ed25519')
  keys = {
    algorithm: 'Ed25519',
    createdAt: Date.now(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }),
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }),
  }
  atomicWrite(keysFile, keys)
  console.log('[license] generated new Ed25519 keypair in', keysFile)
}

let state = loadJson(stateFile, { licenses: {}, devices: {}, trialIpLog: {} })
if (!state.licenses) state.licenses = {}
if (!state.devices) state.devices = {}
if (!state.trialIpLog) state.trialIpLog = {}

let writeQueue = Promise.resolve()
function persist() {
  writeQueue = writeQueue.then(() => {
    atomicWrite(stateFile, state)
  })
  return writeQueue
}

function signTicket(payload) {
  const data = Buffer.from(JSON.stringify(payload), 'utf8')
  const sig = crypto.sign(null, data, crypto.createPrivateKey(keys.privateKeyPem))
  return `${data.toString('base64url')}.${sig.toString('base64url')}`
}

function verifyTicket(token) {
  if (typeof token !== 'string') return null
  const parts = token.split('.')
  if (parts.length !== 2) return null
  const data = Buffer.from(parts[0], 'base64url')
  const sig = Buffer.from(parts[1], 'base64url')
  let ok = false
  try {
    ok = crypto.verify(null, data, crypto.createPublicKey(keys.publicKeyPem), sig)
  } catch (_) {
    return null
  }
  if (!ok) return null
  try {
    return JSON.parse(data.toString('utf8'))
  } catch (_) {
    return null
  }
}

function issueTicket(deviceId, kind, expiresAt, now) {
  const graceUntil = Math.min(now + cfg.graceMs, expiresAt)
  return {
    token: signTicket({
      v: 1,
      did: deviceId,
      kind,
      exp: expiresAt,
      grace: graceUntil,
      iat: now,
      nonce: crypto.randomBytes(12).toString('hex'),
    }),
    serverNow: now,
    graceUntil,
  }
}

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789'
function randomCode() {
  const groups = []
  for (let g = 0; g < 4; g++) {
    let s = ''
    for (let i = 0; i < 4; i++) {
      s += CODE_ALPHABET[crypto.randomInt(CODE_ALPHABET.length)]
    }
    groups.push(s)
  }
  return `PNL-${groups.join('-')}`
}

function createLicense({ durationDays = cfg.licenseDays, maxDevices = 1, note = '' } = {}) {
  const now = Date.now()
  let id = randomCode()
  while (state.licenses[id]) id = randomCode()
  const lic = {
    id,
    createdAt: now,
    activatedAt: 0,
    expiresAt: 0,
    durationDays,
    maxDevices,
    revoked: false,
    note,
    devices: [],
  }
  state.licenses[id] = lic
  return lic
}

function send(res, status, obj) {
  const body = Buffer.from(JSON.stringify(obj), 'utf8')
  res.writeHead(status, {
    'Content-Type': 'application/json; charset=utf-8',
    'Content-Length': body.length,
    'Cache-Control': 'no-store',
    'X-Content-Type-Options': 'nosniff',
  })
  res.end(body)
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let size = 0
    const chunks = []
    req.on('data', (chunk) => {
      size += chunk.length
      if (size > cfg.maxBodyBytes) {
        reject(new Error('BODY_TOO_LARGE'))
        req.destroy()
        return
      }
      chunks.push(chunk)
    })
    req.on('end', () => {
      try {
        resolve(chunks.length ? JSON.parse(Buffer.concat(chunks).toString('utf8')) : {})
      } catch (_) {
        reject(new Error('BAD_JSON'))
      }
    })
    req.on('error', reject)
  })
}

function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for']
  if (typeof fwd === 'string' && fwd.length) return fwd.split(',')[0].trim()
  return req.socket.remoteAddress || 'unknown'
}

const buckets = new Map()
function rateLimited(ip, limit, windowMs) {
  const now = Date.now()
  const rec = buckets.get(ip) || { start: now, count: 0 }
  if (now - rec.start > windowMs) {
    rec.start = now
    rec.count = 0
  }
  rec.count++
  buckets.set(ip, rec)
  if (buckets.size > 5000) {
    for (const [k, v] of buckets) if (now - v.start > windowMs) buckets.delete(k)
  }
  return rec.count > limit
}

function validDeviceId(d) {
  return typeof d === 'string' && /^[a-f0-9]{32,64}$/.test(d)
}
function validCert(c) {
  return typeof c === 'string' && /^[a-f0-9]{64}$/.test(c)
}

function checkCert(cert) {
  if (!cfg.allowedAppCerts.length) return true
  return cfg.allowedAppCerts.includes(String(cert || '').toLowerCase())
}

function deviceStatus(deviceId, now) {
  const dev = state.devices[deviceId]
  if (!dev) return { status: 'unknown', serverNow: now }
  if (dev.blocked) return { status: 'expired', serverNow: now }
  if (dev.licenseId) {
    const lic = state.licenses[dev.licenseId]
    if (lic && !lic.revoked && lic.expiresAt > now) {
      return {
        status: 'active',
        serverNow: now,
        expiresAt: lic.expiresAt,
        licenseId: lic.id,
        kind: 'license',
      }
    }
    return { status: 'expired', serverNow: now }
  }
  if (dev.trialEndsAt > now) {
    return {
      status: 'trial',
      serverNow: now,
      expiresAt: dev.trialEndsAt,
      kind: 'trial',
    }
  }
  return { status: 'expired', serverNow: now }
}

function ticketForStatus(st, deviceId) {
  if (st.status === 'active' || st.status === 'trial') {
    return issueTicket(deviceId, st.kind, st.expiresAt, st.serverNow)
  }
  return null
}

function requireAdmin(req) {
  if (!cfg.adminToken || !cfg.adminPass) return false
  const auth = req.headers.authorization || ''
  if (!auth.startsWith('Bearer ')) return false
  const bearer = auth.slice(7)
  return safeEqual(bearer, cfg.adminToken) || validSession(bearer)
}

const ADMIN_HTML = `<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>授权管理后台</title>
<style>
:root{--bg:#f5f6f8;--card:#fff;--line:#e5e7eb;--text:#111827;--muted:#6b7280;--brand:#2563eb;--ok:#059669;--warn:#d97706;--bad:#dc2626}
*{box-sizing:border-box}
body{margin:0;font:14px/1.6 -apple-system,BlinkMacSystemFont,"Segoe UI","PingFang SC","Microsoft YaHei",sans-serif;background:var(--bg);color:var(--text)}
header{background:#111827;color:#fff;padding:14px 24px;display:flex;flex-wrap:wrap;gap:12px;align-items:center;justify-content:space-between}
h1{font-size:17px;margin:0;font-weight:600}
.tokenbar{display:flex;gap:8px;align-items:center;flex-wrap:wrap}
input,button{font:inherit}
input{padding:6px 10px;border:1px solid var(--line);border-radius:6px;background:#fff;color:var(--text)}
header input{background:#1f2937;border-color:#374151;color:#fff;min-width:240px}
button{padding:6px 12px;border-radius:6px;border:1px solid var(--line);background:#fff;cursor:pointer;color:var(--text)}
button.primary{background:var(--brand);border-color:var(--brand);color:#fff}
button.danger{color:var(--bad);border-color:#fecaca}
button:hover{filter:brightness(.97)}
main{max-width:1100px;margin:20px auto;padding:0 16px}
.stats{display:grid;grid-template-columns:repeat(auto-fit,minmax(140px,1fr));gap:12px;margin-bottom:16px}
.stat{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:12px 14px}
.stat b{display:block;font-size:22px;line-height:1.3}
.stat span{color:var(--muted);font-size:12px}
.panel{background:var(--card);border:1px solid var(--line);border-radius:10px;padding:16px;margin-bottom:16px}
h2{font-size:15px;margin:0 0 10px}
.form{display:flex;flex-wrap:wrap;gap:10px;align-items:flex-end}
.form label{display:flex;flex-direction:column;font-size:12px;color:var(--muted);gap:4px}
.form label.grow{flex:1;min-width:180px}
.tabs{display:flex;gap:8px;margin-bottom:12px;align-items:center}
.tabs button.active{background:#111827;color:#fff;border-color:#111827}
table{width:100%;border-collapse:collapse;font-size:13px}
th,td{padding:8px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:middle}
th{color:var(--muted);font-weight:500;font-size:12px;white-space:nowrap}
code{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:13px}
.badge{display:inline-block;padding:1px 8px;border-radius:999px;font-size:12px;border:1px solid transparent;white-space:nowrap}
.b-ok{background:#ecfdf5;color:var(--ok);border-color:#a7f3d0}
.b-warn{background:#fffbeb;color:var(--warn);border-color:#fde68a}
.b-bad{background:#fef2f2;color:var(--bad);border-color:#fecaca}
.b-mut{background:#f3f4f6;color:var(--muted);border-color:#e5e7eb}
.muted{color:var(--muted);font-size:12px}
.row-actions{display:flex;gap:6px;flex-wrap:wrap}
.row-actions button{padding:2px 8px;font-size:12px}
.empty{color:var(--muted);padding:20px;text-align:center}
#genOut{margin-top:12px}
.gen-item{display:flex;gap:8px;align-items:center;padding:6px 10px;border:1px dashed #bfdbfe;background:#eff6ff;border-radius:8px;margin-bottom:6px}
#toast{position:fixed;left:50%;bottom:24px;transform:translateX(-50%);background:#111827;color:#fff;padding:8px 16px;border-radius:8px;opacity:0;transition:opacity .2s;pointer-events:none;font-size:13px}
#toast.show{opacity:.95}
[hidden]{display:none!important}
.login-wrap{min-height:100vh;display:flex;align-items:center;justify-content:center;padding:20px}
.login-card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:28px;width:100%;max-width:360px;box-shadow:0 8px 30px rgba(17,24,39,.06)}
.login-card h1{font-size:19px;color:var(--text);margin:0 0 4px}
.login-card p{margin:0 0 18px;color:var(--muted);font-size:13px}
.login-card label{display:block;font-size:12px;color:var(--muted);margin:0 0 4px}
.login-card input{width:100%;margin-bottom:14px;padding:9px 11px}
.login-card button{width:100%;padding:9px}
#loginErr{color:var(--bad);font-size:13px;min-height:20px;margin-top:8px}
#app{display:none}
#app.show{display:block}
header .muted{color:#9ca3af}
.modal-mask{position:fixed;inset:0;background:rgba(17,24,39,.45);display:none;align-items:center;justify-content:center;padding:16px}
.modal-mask.show{display:flex}
.modal{background:var(--card);border-radius:12px;padding:22px;width:100%;max-width:340px;box-shadow:0 12px 40px rgba(0,0,0,.2)}
.modal label{display:block;font-size:12px;color:var(--muted);margin:0 0 4px}
.modal input{width:100%;margin-bottom:12px;padding:8px 10px}
.modal .btns{display:flex;gap:8px;justify-content:flex-end}
#pwdErr{color:var(--bad);font-size:12px;min-height:18px;margin-bottom:6px}
@media (max-width:640px){header input{min-width:150px}th,td{padding:6px}}
</style>
</head>
<body>
<div id="loginView" class="login-wrap">
  <form id="loginForm" class="login-card">
    <h1>护照 NFC · 授权管理</h1>
    <p>请输入管理员账号和密码登录</p>
    <label for="u">用户名</label>
    <input id="u" type="text" autocomplete="username" required>
    <label for="p">密码</label>
    <input id="p" type="password" autocomplete="current-password" required>
    <button id="loginBtn" class="primary" type="submit">登录</button>
    <div id="loginErr"></div>
  </form>
</div>
<div id="app">
<header>
  <h1>护照 NFC · 授权管理</h1>
  <div class="tokenbar">
    <span id="conn" class="muted"></span>
    <button id="changePwd">修改密码</button>
    <button id="logout">退出登录</button>
  </div>
</header>
<main>
  <section class="stats" id="stats"></section>
  <section class="panel">
    <h2>生成授权码</h2>
    <div class="form">
      <label>数量<input id="gCount" type="number" min="1" max="100" value="1" style="width:80px"></label>
      <label>有效天数<input id="gDays" type="number" min="1" value="365" style="width:100px"></label>
      <label>绑定设备数<input id="gDev" type="number" min="1" value="1" style="width:100px"></label>
      <label class="grow">备注<input id="gNote" type="text" placeholder="例如：张三 / 订单号"></label>
      <button id="gen" class="primary">生成</button>
    </div>
    <div id="genOut"></div>
  </section>
  <section class="panel">
    <div class="tabs">
      <button data-tab="lic" class="active">授权码</button>
      <button data-tab="dev">设备</button>
      <button id="reload" style="margin-left:auto">刷新</button>
    </div>
    <div id="licPane"></div>
    <div id="devPane" hidden></div>
  </section>
</main>
</div>
<div id="pwdModal" class="modal-mask">
  <form id="pwdForm" class="modal">
    <h2>修改管理员密码</h2>
    <label for="oldPwd">当前密码</label>
    <input id="oldPwd" type="password" autocomplete="current-password" required>
    <label for="newPwd">新密码（至少 6 位）</label>
    <input id="newPwd" type="password" autocomplete="new-password" required minlength="6">
    <label for="newPwd2">确认新密码</label>
    <input id="newPwd2" type="password" autocomplete="new-password" required minlength="6">
    <div id="pwdErr"></div>
    <div class="btns">
      <button type="button" id="pwdCancel">取消</button>
      <button type="submit" class="primary">保存</button>
    </div>
  </form>
</div>
<div id="toast"></div>
<script>
(function(){
  'use strict';
  var SESSION_KEY = 'pnl_admin_session';
  var token = '';
  try { token = sessionStorage.getItem(SESSION_KEY) || localStorage.getItem(SESSION_KEY) || ''; } catch (e) {}
  var LIC = [];
  var DEV = {};
  var DAY = 86400000;

  function $(id){ return document.getElementById(id); }
  function el(tag, cls, text){ var e = document.createElement(tag); if (cls) e.className = cls; if (text !== undefined && text !== null) e.textContent = text; return e; }
  function toast(msg){ var t = $('toast'); t.textContent = msg; t.classList.add('show'); clearTimeout(t._h); t._h = setTimeout(function(){ t.classList.remove('show'); }, 1800); }
  function pad(n){ return n < 10 ? '0' + n : '' + n; }
  function fmt(ms){ if (!ms) return '—'; var d = new Date(ms); return d.getFullYear() + '-' + pad(d.getMonth()+1) + '-' + pad(d.getDate()) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes()); }
  function licById(id){ for (var i = 0; i < LIC.length; i++) if (LIC[i].id === id) return LIC[i]; return null; }

  function api(path, opts){
    opts = opts || {};
    var headers = { 'Authorization': 'Bearer ' + token };
    if (opts.body) headers['Content-Type'] = 'application/json';
    opts.headers = headers;
    return fetch(path, opts).then(function(r){
      return r.json().then(function(j){
        if (!r.ok) { var e = new Error((j && j.error) || ('HTTP ' + r.status)); e.code = j && j.error; throw e; }
        return j;
      });
    });
  }

  function copyText(text){
    function fallback(){
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      try { document.execCommand('copy'); } catch (e) {}
      document.body.removeChild(ta);
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function(){ toast('已复制 ' + text); }, function(){ fallback(); toast('已复制 ' + text); });
    } else { fallback(); toast('已复制 ' + text); }
  }

  function licStatus(l){
    var now = Date.now();
    if (l.revoked) return { label: '已吊销', cls: 'b-bad' };
    if (!l.expiresAt) return { label: '未激活', cls: 'b-mut' };
    if (l.expiresAt <= now) return { label: '已过期', cls: 'b-bad' };
    return { label: '已激活 · 剩 ' + Math.ceil((l.expiresAt - now) / DAY) + ' 天', cls: 'b-ok' };
  }

  function devStatus(d){
    var now = Date.now();
    if (d.blocked) return { label: '已封禁', cls: 'b-bad' };
    if (d.licenseId) {
      var l = licById(d.licenseId);
      if (l && !l.revoked && l.expiresAt > now) return { label: '已激活', cls: 'b-ok' };
      return { label: '已过期', cls: 'b-bad' };
    }
    if (d.trialEndsAt > now) return { label: '试用中 · 剩 ' + Math.ceil((d.trialEndsAt - now) / DAY) + ' 天', cls: 'b-warn' };
    return { label: '已过期', cls: 'b-mut' };
  }

  function renderStats(){
    var box = $('stats'); box.textContent = '';
    var now = Date.now();
    var active = 0, unused = 0, revoked = 0, expired = 0;
    LIC.forEach(function(l){
      if (l.revoked) revoked++;
      else if (!l.expiresAt) unused++;
      else if (l.expiresAt > now) active++;
      else expired++;
    });
    var devs = Object.keys(DEV);
    var trial = 0, dactive = 0;
    devs.forEach(function(k){
      var d = DEV[k];
      if (d.blocked) return;
      if (d.licenseId) { var l = licById(d.licenseId); if (l && !l.revoked && l.expiresAt > now) dactive++; }
      else if (d.trialEndsAt > now) trial++;
    });
    var items = [
      ['授权码总数', LIC.length],
      ['已激活', active],
      ['未激活', unused],
      ['已吊销 / 过期', revoked + expired],
      ['设备总数', devs.length],
      ['试用中设备', trial],
      ['授权设备', dactive]
    ];
    items.forEach(function(it){
      var c = el('div', 'stat');
      c.appendChild(el('b', '', String(it[1])));
      c.appendChild(el('span', '', it[0]));
      box.appendChild(c);
    });
  }

  function renderLicenses(){
    var pane = $('licPane'); pane.textContent = '';
    if (!LIC.length) { pane.appendChild(el('div', 'empty', '还没有授权码，在上面生成一个。')); return; }
    var sorted = LIC.slice().sort(function(a, b){ return b.createdAt - a.createdAt; });
    var table = el('table');
    var thead = el('thead'); var tr = el('tr');
    ['授权码', '状态', '备注', '绑定设备', '创建时间', '到期时间', '操作'].forEach(function(h){ tr.appendChild(el('th', '', h)); });
    thead.appendChild(tr); table.appendChild(thead);
    var tbody = el('tbody');
    sorted.forEach(function(l){
      var row = el('tr');
      var st = licStatus(l);
      var cCode = el('td'); cCode.appendChild(el('code', '', l.id)); row.appendChild(cCode);
      var cSt = el('td'); cSt.appendChild(el('span', 'badge ' + st.cls, st.label)); row.appendChild(cSt);
      row.appendChild(el('td', 'muted', l.note || '—'));
      row.appendChild(el('td', '', l.devices.length + ' / ' + l.maxDevices));
      row.appendChild(el('td', 'muted', fmt(l.createdAt)));
      row.appendChild(el('td', 'muted', l.expiresAt ? fmt(l.expiresAt) : '激活后 ' + l.durationDays + ' 天'));
      var cAct = el('td'); var wrap = el('div', 'row-actions');
      var bCopy = el('button', '', '复制'); bCopy.onclick = function(){ copyText(l.id); };
      wrap.appendChild(bCopy);
      if (l.devices.length) {
        var bUnbind = el('button', '', '解绑设备');
        bUnbind.onclick = function(){
          if (!confirm('解绑 ' + l.id + ' 的所有设备？解绑后该码可绑定到新设备，已激活的到期时间不变。')) return;
          api('/admin/unbind', { method: 'POST', body: JSON.stringify({ code: l.id }) }).then(function(){ toast('已解绑'); load(); }, function(e){ toast('失败：' + e.message); });
        };
        wrap.appendChild(bUnbind);
      }
      if (!l.revoked) {
        var bRevoke = el('button', 'danger', '吊销');
        bRevoke.onclick = function(){
          if (!confirm('吊销 ' + l.id + '？吊销后该码立即失效，且绑定设备会被封禁。')) return;
          api('/admin/revoke', { method: 'POST', body: JSON.stringify({ code: l.id }) }).then(function(){ toast('已吊销'); load(); }, function(e){ toast('失败：' + e.message); });
        };
        wrap.appendChild(bRevoke);
      }
      cAct.appendChild(wrap); row.appendChild(cAct);
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    pane.appendChild(table);
  }

  function renderDevices(){
    var pane = $('devPane'); pane.textContent = '';
    var keys = Object.keys(DEV).sort(function(a, b){ return (DEV[b].lastCheckAt || 0) - (DEV[a].lastCheckAt || 0); });
    if (!keys.length) { pane.appendChild(el('div', 'empty', '还没有设备上报。')); return; }
    pane.appendChild(el('div', 'muted', '说明：试用中设备尚未绑定授权码；在手机 App 输入授权码激活后，会显示为「已激活」并计入「授权设备」。'));
    var table = el('table');
    var thead = el('thead'); var tr = el('tr');
    ['设备 ID', '状态', '绑定授权码', '试用到期', '最后校验', '操作'].forEach(function(h){ tr.appendChild(el('th', '', h)); });
    thead.appendChild(tr); table.appendChild(thead);
    var tbody = el('tbody');
    keys.forEach(function(k){
      var d = DEV[k]; var row = el('tr'); var st = devStatus(d);
      var cId = el('td'); var codeEl = el('code', '', k.slice(0, 8) + '…'); codeEl.title = k; cId.appendChild(codeEl); row.appendChild(cId);
      var cSt = el('td'); cSt.appendChild(el('span', 'badge ' + st.cls, st.label)); row.appendChild(cSt);
      var cLic = el('td'); if (d.licenseId) cLic.appendChild(el('code', '', d.licenseId)); else cLic.appendChild(el('span', 'muted', '—')); row.appendChild(cLic);
      row.appendChild(el('td', 'muted', d.trialEndsAt ? fmt(d.trialEndsAt) : '—'));
      row.appendChild(el('td', 'muted', d.lastCheckAt ? fmt(d.lastCheckAt) : '—'));
      var cAct = el('td'); var wrap = el('div', 'row-actions');
      var bCopy = el('button', '', '复制 ID'); bCopy.onclick = function(){ copyText(k); };
      wrap.appendChild(bCopy); cAct.appendChild(wrap); row.appendChild(cAct);
      tbody.appendChild(row);
    });
    table.appendChild(tbody);
    pane.appendChild(table);
  }

  function render(){ renderStats(); renderLicenses(); renderDevices(); }

  function setConn(text, bad){ var c = $('conn'); c.textContent = text; c.style.color = bad ? '#fca5a5' : '#86efac'; }
  function showApp(ok){ $('loginView').hidden = !!ok; $('app').classList.toggle('show', !!ok); }
  function saveSession(t){
    token = t;
    try { localStorage.setItem(SESSION_KEY, t); } catch (e) {}
    try { sessionStorage.setItem(SESSION_KEY, t); } catch (e) {}
  }
  function clearSession(){
    token = '';
    try { localStorage.removeItem(SESSION_KEY); } catch (e) {}
    try { sessionStorage.removeItem(SESSION_KEY); } catch (e) {}
  }

  function load(){
    if (!token) { showApp(false); return; }
    setConn('加载中…', false);
    Promise.all([api('/admin/licenses'), api('/admin/devices')]).then(function(res){
      LIC = res[0].licenses || [];
      DEV = res[1].devices || {};
      setConn('已连接 · 数据已更新', false);
      render();
      showApp(true);
    }, function(e){
      if (e.code === 'UNAUTHORIZED') {
        clearSession(); showApp(false);
        $('loginErr').textContent = '登录已过期，请重新登录';
      } else setConn('连接失败：' + e.message, true);
    });
  }

  $('loginForm').addEventListener('submit', function(ev){
    ev.preventDefault();
    $('loginErr').textContent = '';
    var u = $('u').value.trim(), p = $('p').value;
    $('loginBtn').disabled = true;
    fetch('/admin/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username: u, password: p })
    }).then(function(r){
      return r.json().then(function(j){ return { ok: r.ok, j: j }; });
    }).then(function(x){
      $('loginBtn').disabled = false;
      if (!x.ok) {
        $('loginErr').textContent = (x.j && x.j.error === 'INVALID_CREDENTIALS') ? '用户名或密码错误' : ((x.j && x.j.error) || '登录失败');
        return;
      }
      saveSession(x.j.sessionToken);
      $('p').value = '';
      load();
    }, function(e){
      $('loginBtn').disabled = false;
      $('loginErr').textContent = '网络错误：' + e.message;
    });
  });

  $('logout').onclick = function(){
    api('/admin/logout', { method: 'POST' }).catch(function(){});
    clearSession(); LIC = []; DEV = {}; render();
    showApp(false); $('loginErr').textContent = ''; $('p').value = '';
  };

  $('changePwd').onclick = function(){
    $('pwdErr').textContent = ''; $('oldPwd').value = ''; $('newPwd').value = ''; $('newPwd2').value = '';
    $('pwdModal').classList.add('show');
  };
  $('pwdCancel').onclick = function(){ $('pwdModal').classList.remove('show'); };
  $('pwdForm').addEventListener('submit', function(ev){
    ev.preventDefault();
    $('pwdErr').textContent = '';
    var op = $('oldPwd').value, np = $('newPwd').value, np2 = $('newPwd2').value;
    if (np.length < 6) { $('pwdErr').textContent = '新密码至少 6 位'; return; }
    if (np !== np2) { $('pwdErr').textContent = '两次输入的新密码不一致'; return; }
    fetch('/admin/change-password', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'Authorization': 'Bearer ' + token },
      body: JSON.stringify({ currentPassword: op, newPassword: np })
    }).then(function(r){
      return r.json().then(function(j){ return { ok: r.ok, j: j }; });
    }).then(function(x){
      if (!x.ok) {
        $('pwdErr').textContent = (x.j && x.j.error === 'INVALID_CREDENTIALS') ? '当前密码不正确' : ((x.j && x.j.error) || '修改失败');
        return;
      }
      $('pwdModal').classList.remove('show');
      clearSession(); showApp(false);
      $('loginErr').textContent = '密码已修改，请用新密码登录';
      toast('密码已修改');
    }, function(e){ $('pwdErr').textContent = '网络错误：' + e.message; });
  });

  $('reload').onclick = load;

  $('gen').onclick = function(){
    var count = Math.max(1, Math.min(100, Number($('gCount').value) || 1));
    var days = Math.max(1, Number($('gDays').value) || 365);
    var devs = Math.max(1, Number($('gDev').value) || 1);
    var note = $('gNote').value.trim();
    api('/admin/licenses', { method: 'POST', body: JSON.stringify({ count: count, durationDays: days, maxDevices: devs, note: note }) }).then(function(res){
      var out = $('genOut'); out.textContent = '';
      (res.licenses || []).forEach(function(l){
        var item = el('div', 'gen-item');
        item.appendChild(el('code', '', l.id));
        item.appendChild(el('span', 'muted', l.durationDays + ' 天 · ' + l.maxDevices + ' 台设备' + (l.note ? ' · ' + l.note : '')));
        var b = el('button', 'primary', '复制'); b.onclick = function(){ copyText(l.id); };
        item.appendChild(b);
        out.appendChild(item);
      });
      toast('已生成 ' + (res.licenses || []).length + ' 个授权码');
      load();
    }, function(e){ toast('生成失败：' + e.message); });
  };

  Array.prototype.forEach.call(document.querySelectorAll('.tabs button[data-tab]'), function(btn){
    btn.onclick = function(){
      var tab = btn.getAttribute('data-tab');
      Array.prototype.forEach.call(document.querySelectorAll('.tabs button[data-tab]'), function(b){ b.classList.toggle('active', b === btn); });
      $('licPane').hidden = tab !== 'lic';
      $('devPane').hidden = tab !== 'dev';
    };
  });

  load();
})();
</script>
</body>
</html>
`

async function handle(req, res) {
  state = loadJson(stateFile, state)
  const url = new URL(req.url, `http://${req.headers.host || 'localhost'}`)
  const route = url.pathname
  const ip = getClientIp(req)

  if (req.method === 'GET' && route === '/api/public-key') {
    return send(res, 200, {
      algorithm: 'Ed25519',
      publicKeyPem: keys.publicKeyPem,
      trialDays: cfg.trialDays,
      licenseDays: cfg.licenseDays,
      graceHours: Math.round(cfg.graceMs / (60 * 60 * 1000)),
      serverNow: Date.now(),
    })
  }

  if (req.method === 'POST' && route === '/api/trial/start') {
    if (rateLimited(ip, 120, 60 * 1000)) return send(res, 429, { error: 'RATE_LIMIT' })
    const body = await readBody(req)
    if (!validDeviceId(body.deviceId) || !validCert(body.appCert)) {
      return send(res, 400, { error: 'INVALID_DEVICE' })
    }
    if (!checkCert(body.appCert)) return send(res, 403, { error: 'APP_NOT_TRUSTED' })
    const now = Date.now()
    const dev = state.devices[body.deviceId] || {
      firstSeenAt: now,
      trialStartedAt: now,
      trialEndsAt: now + cfg.trialDays * DAY,
      appCert: body.appCert.toLowerCase(),
      lastCheckAt: now,
    }
    if (!dev.trialStartedAt) {
      const dayKey = new Date(now).toISOString().slice(0, 10)
      const log = state.trialIpLog[dayKey] || {}
      if ((log[ip] || 0) >= cfg.maxTrialsPerIpPerDay) {
        return send(res, 429, { error: 'TRIAL_QUOTA_EXCEEDED' })
      }
      dev.trialStartedAt = now
      dev.trialEndsAt = now + cfg.trialDays * DAY
      log[ip] = (log[ip] || 0) + 1
      state.trialIpLog[dayKey] = log
      for (const k of Object.keys(state.trialIpLog)) {
        if (k < new Date(now - 2 * DAY).toISOString().slice(0, 10)) delete state.trialIpLog[k]
      }
    }
    dev.lastCheckAt = now
    dev.appCert = body.appCert.toLowerCase()
    state.devices[body.deviceId] = dev
    await persist()
    const st = deviceStatus(body.deviceId, now)
    return send(res, 200, {
      ...st,
      trialStartedAt: dev.trialStartedAt,
      trialEndsAt: dev.trialEndsAt,
      ticket: ticketForStatus(st, body.deviceId),
    })
  }

  if (req.method === 'POST' && route === '/api/activate') {
    if (rateLimited(ip, 30, 60 * 1000)) return send(res, 429, { error: 'RATE_LIMIT' })
    const body = await readBody(req)
    if (!validDeviceId(body.deviceId) || !validCert(body.appCert)) {
      return send(res, 400, { error: 'INVALID_DEVICE' })
    }
    if (!checkCert(body.appCert)) return send(res, 403, { error: 'APP_NOT_TRUSTED' })
    const code = String(body.code || '').trim().toUpperCase()
    const lic = state.licenses[code]
    if (!lic || lic.revoked) return send(res, 404, { error: 'INVALID_CODE' })
    const now = Date.now()
    if (lic.expiresAt && lic.expiresAt <= now) {
      return send(res, 410, { error: 'CODE_EXPIRED' })
    }
    if (!lic.expiresAt) {
      lic.activatedAt = now
      lic.expiresAt = now + lic.durationDays * DAY
    }
    if (lic.expiresAt <= now) return send(res, 410, { error: 'CODE_EXPIRED' })
    if (!lic.devices.includes(body.deviceId)) {
      if (lic.devices.length >= lic.maxDevices) {
        return send(res, 409, { error: 'DEVICE_LIMIT_REACHED' })
      }
      lic.devices.push(body.deviceId)
    }
    const dev = state.devices[body.deviceId] || {
      firstSeenAt: now,
      trialStartedAt: now,
      trialEndsAt: now,
      appCert: body.appCert.toLowerCase(),
      lastCheckAt: now,
    }
    dev.licenseId = lic.id
    dev.activatedAt = now
    dev.lastCheckAt = now
    dev.appCert = body.appCert.toLowerCase()
    state.devices[body.deviceId] = dev
    await persist()
    const st = deviceStatus(body.deviceId, now)
    return send(res, 200, {
      ...st,
      ticket: ticketForStatus(st, body.deviceId),
    })
  }

  if (req.method === 'POST' && route === '/api/check') {
    if (rateLimited(ip, 180, 60 * 1000)) return send(res, 429, { error: 'RATE_LIMIT' })
    const body = await readBody(req)
    if (!validDeviceId(body.deviceId) || !validCert(body.appCert)) {
      return send(res, 400, { error: 'INVALID_DEVICE' })
    }
    if (!checkCert(body.appCert)) return send(res, 403, { error: 'APP_NOT_TRUSTED' })
    const now = Date.now()
    const dev = state.devices[body.deviceId]
    if (dev) {
      dev.lastCheckAt = now
      dev.appCert = body.appCert.toLowerCase()
      await persist()
    }
    const st = deviceStatus(body.deviceId, now)
    return send(res, 200, {
      ...st,
      ticket: ticketForStatus(st, body.deviceId),
    })
  }

  if (req.method === 'POST' && route === '/api/deactivate') {
    const body = await readBody(req)
    if (!validDeviceId(body.deviceId) || !validCert(body.appCert)) {
      return send(res, 400, { error: 'INVALID_DEVICE' })
    }
    if (!checkCert(body.appCert)) return send(res, 403, { error: 'APP_NOT_TRUSTED' })
    const dev = state.devices[body.deviceId]
    if (dev && dev.licenseId) {
      const lic = state.licenses[dev.licenseId]
      if (lic) lic.devices = lic.devices.filter((d) => d !== body.deviceId)
      delete dev.licenseId
      delete dev.activatedAt
      await persist()
    }
    return send(res, 200, { status: 'deactivated', serverNow: Date.now() })
  }

  if (req.method === 'GET' && (route === '/admin' || route === '/admin/')) {
    const html = Buffer.from(ADMIN_HTML, 'utf8')
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': html.length,
      'Cache-Control': 'no-store',
      'X-Content-Type-Options': 'nosniff',
      'X-Frame-Options': 'DENY',
      'Referrer-Policy': 'no-referrer',
      'Content-Security-Policy': "default-src 'self'; img-src 'self' data:; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'",
    })
    return res.end(html)
  }

  if (req.method === 'POST' && route === '/admin/login') {
    if (rateLimited(ip, 10, 60 * 1000)) return send(res, 429, { error: 'RATE_LIMIT' })
    const body = await readBody(req)
    if (!verifyLogin(String(body.username || ''), String(body.password || ''))) {
      return send(res, 401, { error: 'INVALID_CREDENTIALS' })
    }
    const sessionToken = createSession()
    return send(res, 200, { sessionToken, expiresAt: Date.now() + cfg.sessionTtlMs, username: cfg.adminUser })
  }

  if (route.startsWith('/admin/')) {
    if (!requireAdmin(req)) return send(res, 401, { error: 'UNAUTHORIZED' })

    if (req.method === 'POST' && route === '/admin/logout') {
      const auth = req.headers.authorization || ''
      if (auth.startsWith('Bearer ')) sessions.delete(auth.slice(7))
      return send(res, 200, { ok: true })
    }

    if (req.method === 'POST' && route === '/admin/change-password') {
      const body = await readBody(req)
      const oldPass = String(body.currentPassword || '')
      const newPass = String(body.newPassword || '')
      if (!verifyLogin(cfg.adminUser, oldPass)) return send(res, 401, { error: 'INVALID_CREDENTIALS' })
      if (newPass.length < 6 || newPass.length > 128) return send(res, 400, { error: 'WEAK_PASSWORD' })
      setAdminPassword(newPass)
      sessions.clear()
      return send(res, 200, { ok: true, message: '密码已修改，请重新登录' })
    }

    if (req.method === 'POST' && route === '/admin/licenses') {
      const body = await readBody(req)
      const count = Math.min(Math.max(Number(body.count || 1), 1), 100)
      const created = []
      for (let i = 0; i < count; i++) {
        created.push(
          createLicense({
            durationDays: Number(body.durationDays || cfg.licenseDays),
            maxDevices: Number(body.maxDevices || 1),
            note: String(body.note || ''),
          }),
        )
      }
      await persist()
      return send(res, 200, { licenses: created })
    }

    if (req.method === 'GET' && route === '/admin/licenses') {
      return send(res, 200, { licenses: Object.values(state.licenses) })
    }

    if (req.method === 'POST' && route === '/admin/revoke') {
      const body = await readBody(req)
      const lic = state.licenses[String(body.code || '').trim().toUpperCase()]
      if (!lic) return send(res, 404, { error: 'NOT_FOUND' })
      lic.revoked = true
      for (const did of lic.devices) {
        const dev = state.devices[did]
        if (dev && dev.licenseId === lic.id) {
          delete dev.licenseId
          delete dev.activatedAt
          dev.blocked = true
          dev.trialEndsAt = 0
        }
      }
      await persist()
      return send(res, 200, { revoked: lic.id })
    }

    if (req.method === 'POST' && route === '/admin/unbind') {
      const body = await readBody(req)
      const lic = state.licenses[String(body.code || '').trim().toUpperCase()]
      if (!lic) return send(res, 404, { error: 'NOT_FOUND' })
      lic.devices = []
      await persist()
      return send(res, 200, { unbound: lic.id })
    }

    if (req.method === 'GET' && route === '/admin/devices') {
      return send(res, 200, { devices: state.devices })
    }
  }

  return send(res, 404, { error: 'NOT_FOUND' })
}

const server = http.createServer((req, res) => {
  handle(req, res).catch((err) => {
    if (err.message === 'BODY_TOO_LARGE') return send(res, 413, { error: 'BODY_TOO_LARGE' })
    if (err.message === 'BAD_JSON') return send(res, 400, { error: 'BAD_JSON' })
    console.error('[license] error', err)
    return send(res, 500, { error: 'INTERNAL_ERROR' })
  })
})

server.listen(cfg.port, cfg.host, () => {
  console.log(`[license] listening on http://${cfg.host}:${cfg.port}`)
  console.log(`[license] dataDir=${cfg.dataDir}`)
  console.log(`[license] trialDays=${cfg.trialDays} licenseDays=${cfg.licenseDays} graceHours=${Math.round(cfg.graceMs / 3600000)}`)
  console.log(`[license] publicKeyPem:\n${keys.publicKeyPem.trim()}`)
  if (!cfg.allowedAppCerts.length) {
    console.warn('[license] WARNING: ALLOWED_APP_CERTS is empty; set it in production to block repackaged APKs')
  }
  if (!cfg.adminToken) {
    console.warn('[license] WARNING: ADMIN_TOKEN is empty; admin API is disabled')
  }
})

process.on('SIGINT', () => server.close(() => process.exit(0)))
process.on('SIGTERM', () => server.close(() => process.exit(0)))
