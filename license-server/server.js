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
}

const keysFile = path.join(cfg.dataDir, 'keys.json')
const stateFile = path.join(cfg.dataDir, 'state.json')

fs.mkdirSync(cfg.dataDir, { recursive: true, mode: 0o700 })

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
}function send(res, status, obj) {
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
  if (!cfg.adminToken) return false
  const auth = req.headers.authorization || ''
  return auth === `Bearer ${cfg.adminToken}`
}async function handle(req, res) {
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
  }if (req.method === 'POST' && route === '/api/check') {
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

  if (route.startsWith('/admin/')) {
    if (!requireAdmin(req)) return send(res, 401, { error: 'UNAUTHORIZED' })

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
