import express, { type Request, type Response } from 'express'
import { createHash, createPublicKey, randomBytes, scryptSync, timingSafeEqual, verify } from 'node:crypto'
import { DatabaseSync } from 'node:sqlite'
import { defaults, match, normalize } from '../shared/fingerprint.js'

const random = () => randomBytes(32).toString('base64url')
const hash = (value: string) => createHash('sha256').update(value).digest('hex')
const SESSION = 'wdb_session'
const DEVICE = 'wdb_device'
const sessionLifetime = 8 * 60 * 60 * 1000
const getCookie = (req: Request, name: string) =>
  (req.headers.cookie ?? '').split(';').map(value => value.trim()).find(value => value.startsWith(name + '='))?.slice(name.length + 1) ?? ''

type Session = { id: string; username: string; role: string; device: string | null; result: string | null }
type Device = { id: string; username: string; public_key: string; credential: string; baseline: string; status: string; created: number }
type Challenge = { id: string; sid: string; username: string; device: string; purpose: string; fingerprint: string; payload: string; public_key: string; expires: number }
class HttpError extends Error {
  constructor(readonly status: number, message: string) { super(message) }
}
function fail(status: number, message: string): never { throw new HttpError(status, message) }
function parseKey(value: unknown) {
  if (typeof value !== 'string' || !/^[\w-]{100,200}$/.test(value)) fail(400, '公钥格式无效')
  try {
    const key = createPublicKey({ key: Buffer.from(value, 'base64url'), format: 'der', type: 'spki' })
    if (key.asymmetricKeyType === 'ec' && key.asymmetricKeyDetails?.namedCurve === 'prime256v1') return key
  } catch { /* invalid DER */ }
  fail(400, '需要 ECDSA P-256 公钥')
}

export function createApp(options: { dbPath?: string; origin: string; secure?: boolean; policy?: typeof defaults }) {
  const origin = new URL(options.origin).origin
  if (options.secure && !origin.startsWith('https://')) throw new Error('生产环境 APP_ORIGIN 必须使用 HTTPS')
  const db = new DatabaseSync(options.dbPath ?? ':memory:')
  db.exec(`
    PRAGMA journal_mode = WAL;
    CREATE TABLE IF NOT EXISTS users (username TEXT PRIMARY KEY, password TEXT NOT NULL, role TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS devices (
      id TEXT PRIMARY KEY, username TEXT NOT NULL, public_key TEXT NOT NULL, credential TEXT NOT NULL,
      baseline TEXT NOT NULL, status TEXT NOT NULL, created INTEGER NOT NULL
    );
    CREATE UNIQUE INDEX IF NOT EXISTS active_device ON devices(username) WHERE status IN ('pending','approved','frozen');
    CREATE TABLE IF NOT EXISTS sessions (
      id TEXT PRIMARY KEY, username TEXT NOT NULL, device TEXT, result TEXT, expires INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS challenges (
      id TEXT PRIMARY KEY, sid TEXT NOT NULL, username TEXT NOT NULL, device TEXT NOT NULL, purpose TEXT NOT NULL,
      fingerprint TEXT NOT NULL, payload TEXT NOT NULL, public_key TEXT NOT NULL, expires INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS challenge_expiry ON challenges(expires);
    CREATE INDEX IF NOT EXISTS session_expiry ON sessions(expires);
  `)
  for (const [username, password, role] of [['demo', 'DemoPass123!', 'user'], ['admin', 'AdminPass123!', 'admin']]) {
    if (db.prepare('SELECT 1 FROM users WHERE username = ?').get(username)) continue
    const salt = random()
    db.prepare('INSERT INTO users VALUES (?, ?, ?)').run(username, salt + ':' + scryptSync(password, salt, 64).toString('hex'), role)
  }

  const policy = options.policy ?? defaults
  if (Object.values(policy).some(value => !Number.isFinite(value) || value < 0 || value > 100) || policy.deny > policy.allow) {
    throw new Error('指纹阈值配置不合法')
  }
  const app = express()
  app.disable('x-powered-by')
  app.use('/api', (req, res, next) => {
    res.set('Cache-Control', 'no-store')
    if (req.method !== 'GET' && req.get('origin') !== origin) return next(new HttpError(403, '请求来源无效'))
    next()
  }, express.json({ limit: '16kb' }))

  const cookie = { httpOnly: true, secure: options.secure ?? false, sameSite: 'strict' as const, path: '/' }
  const getSession = (req: Request) => db.prepare(`
    SELECT s.id, s.username, s.device, s.result, u.role FROM sessions s JOIN users u ON s.username = u.username
    WHERE s.id = ? AND s.expires > ?
  `).get(hash(getCookie(req, SESSION)), Date.now()) as Session | undefined
  const requireSession = (req: Request) => getSession(req) ?? fail(401, '请先登录')
  const requireUser = (req: Request) => {
    const session = requireSession(req)
    if (session.role !== 'user') fail(403, '此操作仅供普通用户使用')
    return session
  }
  const requireAdmin = (req: Request) => {
    if (requireSession(req).role !== 'admin') fail(403, '需要管理员权限')
  }
  const getDevice = (username: string) => db.prepare("SELECT * FROM devices WHERE username = ? AND status != 'revoked'").get(username) as Device | undefined
  const hasCredential = (req: Request, device: Device) => {
    const value = getCookie(req, DEVICE)
    return Boolean(value && timingSafeEqual(Buffer.from(hash(value)), Buffer.from(device.credential)))
  }
  const authorized = (req: Request, session: Session) => {
    const device = getDevice(session.username)
    return device?.status === 'approved' && device.id === session.device && hasCredential(req, device)
  }
  const publicDevice = (device?: Device) => device && ({
    id: device.id, username: device.username, status: device.status, created: device.created,
  })
  const rotate = (res: Response, username: string, old?: string, device: string | null = null, result: string | null = null) => {
    const token = random()
    db.exec('BEGIN IMMEDIATE')
    try {
      if (old) db.prepare('DELETE FROM sessions WHERE id = ?').run(old)
      db.prepare('DELETE FROM sessions WHERE expires <= ?').run(Date.now())
      db.prepare('INSERT INTO sessions VALUES (?, ?, ?, ?, ?)').run(hash(token), username, device, result, Date.now() + sessionLifetime)
      db.exec('COMMIT')
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
    res.cookie(SESSION, token, { ...cookie, maxAge: sessionLifetime })
  }

  app.get('/api/health', (_req, res) => { res.json({ ok: db.prepare('SELECT 1').get() !== undefined }) })
  app.post('/api/login', (req, res) => {
    const { username, password } = req.body ?? {}
    if (typeof username !== 'string' || typeof password !== 'string' || password.length > 256) fail(400, '登录参数无效')
    const user = db.prepare('SELECT * FROM users WHERE username = ?').get(username)
    const [salt, digest] = typeof user?.password === 'string' ? user.password.split(':') : ['invalid', '0'.repeat(128)]
    const valid = timingSafeEqual(scryptSync(password, salt, 64), Buffer.from(digest, 'hex'))
    if (!user || !valid) fail(401, '账号或密码错误')
    rotate(res, username, getSession(req)?.id)
    res.json({ username, role: user.role })
  })
  app.post('/api/logout', (req, res) => {
    const session = getSession(req)
    if (session) db.prepare('DELETE FROM sessions WHERE id = ?').run(session.id)
    res.clearCookie(SESSION, cookie).json({ ok: true })
  })
  app.get('/api/state', (req, res) => {
    const session = requireSession(req)
    const device = getDevice(session.username)
    res.json({
      username: session.username, role: session.role, device: publicDevice(device),
      authorized: authorized(req, session), hasDeviceCookie: Boolean(device && hasCredential(req, device)),
      lastMatch: session.result ? JSON.parse(session.result) : null,
    })
  })

  app.post('/api/challenges', (req, res) => {
    const session = requireUser(req)
    const { purpose, publicKey } = req.body ?? {}
    let fingerprint: string
    try { fingerprint = JSON.stringify(normalize(req.body?.fingerprint)) }
    catch { return fail(400, '无效指纹') }
    const existing = getDevice(session.username)
    let id: string
    let key: string
    if (purpose === 'register') {
      if (existing) fail(409, '账号已有设备申请或绑定')
      parseKey(publicKey)
      id = random()
      key = publicKey
    } else if (purpose === 'verify') {
      if (!existing || existing.status !== 'approved' || !hasCredential(req, existing)) fail(403, '设备未获批准或缺少设备 Cookie')
      id = existing.id
      key = existing.public_key
    } else {
      fail(400, '无效验证用途')
    }
    const challengeId = random()
    const expires = Date.now() + 60_000
    const payload = JSON.stringify({
      version: 1, nonce: challengeId, account: session.username, device: id,
      session: session.id, purpose, fingerprint: hash(fingerprint), expires,
    })
    db.prepare('DELETE FROM challenges WHERE expires <= ? OR (sid = ? AND purpose = ?)').run(Date.now(), session.id, purpose)
    db.prepare('INSERT INTO challenges VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)').run(
      challengeId, session.id, session.username, id, purpose, fingerprint, payload, key, expires,
    )
    if (purpose === 'verify') db.prepare('UPDATE sessions SET device = NULL, result = NULL WHERE id = ?').run(session.id)
    res.json({ id: challengeId, payload, deviceId: id })
  })

  app.post('/api/challenges/complete', (req, res) => {
    const session = requireUser(req)
    const { id, signature } = req.body ?? {}
    if (typeof id !== 'string') fail(400, '无效 Challenge')
    // The single DELETE statement atomically consumes only this session's challenge.
    const challenge = db.prepare('DELETE FROM challenges WHERE id = ? AND sid = ? AND username = ? RETURNING *')
      .get(id, session.id, session.username) as Challenge | undefined
    if (!challenge || challenge.expires <= Date.now()) fail(409, 'Challenge 已使用、过期或不属于当前会话')
    if (typeof signature !== 'string' || !/^[\w-]{86}$/.test(signature) ||
        !verify('sha256', Buffer.from(challenge.payload), {
          key: parseKey(challenge.public_key), dsaEncoding: 'ieee-p1363',
        }, Buffer.from(signature, 'base64url'))) {
      fail(403, '设备私钥签名验证失败')
    }

    const device = getDevice(session.username)
    if (challenge.purpose === 'register') {
      if (device) fail(409, '账号已有设备申请或绑定')
      const token = random()
      db.prepare("INSERT INTO devices VALUES (?, ?, ?, ?, ?, 'pending', ?)").run(
        challenge.device, session.username, challenge.public_key, hash(token), challenge.fingerprint, Date.now(),
      )
      res.cookie(DEVICE, token, { ...cookie, maxAge: 365 * 24 * 60 * 60 * 1000 })
      res.status(201).json({ deviceId: challenge.device })
      return
    }

    if (!device || device.id !== challenge.device || device.status !== 'approved' || !hasCredential(req, device)) {
      fail(403, '设备未获批准或缺少设备 Cookie')
    }
    const result = match(JSON.parse(device.baseline), JSON.parse(challenge.fingerprint), policy)
    if (result.decision !== 'allow') {
      db.prepare('UPDATE sessions SET device = NULL, result = ? WHERE id = ?').run(JSON.stringify(result), session.id)
      res.status(403).json({ error: result.decision === 'step_up' ? '需要额外验证，请联系管理员' : '指纹匹配率过低', result })
      return
    }
    rotate(res, session.username, session.id, device.id, JSON.stringify(result))
    res.json({ result })
  })

  app.get('/api/protected', (req, res) => {
    const session = requireUser(req)
    if (!authorized(req, session)) fail(403, '需要已验证的设备')
    res.json({ message: `设备验证通过，欢迎 ${session.username}` })
  })
  app.post('/api/device/clear-cookie', (req, res) => {
    const session = requireUser(req)
    db.prepare('UPDATE sessions SET device = NULL WHERE id = ?').run(session.id)
    res.clearCookie(DEVICE, cookie).json({ ok: true })
  })
  app.get('/api/admin/devices', (req, res) => {
    requireAdmin(req)
    res.json(db.prepare('SELECT * FROM devices ORDER BY created DESC').all().map(row => publicDevice(row as Device)))
  })
  app.post('/api/admin/devices/:id/:action', (req, res) => {
    requireAdmin(req)
    const device = db.prepare('SELECT * FROM devices WHERE id = ?').get(req.params.id) as Device | undefined
    if (!device || device.status === 'revoked') fail(404, '未找到设备')
    const action = req.params.action
    const status = action === 'revoke' ? 'revoked' :
      action === 'approve' && ['pending', 'frozen'].includes(device.status) ? 'approved' :
      action === 'freeze' && device.status === 'approved' ? 'frozen' : null
    if (!status) fail(409, '当前设备状态不支持此操作')
    db.exec('BEGIN IMMEDIATE')
    try {
      db.prepare('UPDATE devices SET status = ? WHERE id = ?').run(status, device.id)
      if (status === 'revoked' || status === 'frozen') {
        db.prepare('DELETE FROM sessions WHERE device = ?').run(device.id)
        db.prepare('DELETE FROM challenges WHERE device = ?').run(device.id)
      }
      db.exec('COMMIT')
    } catch (error) {
      db.exec('ROLLBACK')
      throw error
    }
    res.json({ status })
  })
  app.use('/api', (_req, res) => { res.status(404).json({ error: '接口不存在' }) })
  app.use((error: unknown, _req: Request, res: Response, _next: express.NextFunction) => {
    if (error instanceof HttpError) res.status(error.status).json({ error: error.message })
    else if (error instanceof SyntaxError || error instanceof Error && 'status' in error && error.status === 413) {
      res.status(400).json({ error: '请求内容无效或过大' })
    } else {
      console.error(error)
      res.status(500).json({ error: '服务器错误' })
    }
  })
  return { app, db }
}
