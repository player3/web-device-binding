import test from 'node:test'
import assert from 'node:assert/strict'
import { generateKeyPairSync, sign } from 'node:crypto'
import { once } from 'node:events'
import { createApp } from '../server/app.js'
import { features } from '../shared/fingerprint.js'

const origin = 'http://localhost:5173'
const fingerprint = Object.fromEntries(features.map(key => [key, 'baseline']))
const pair = generateKeyPairSync('ec', { namedCurve: 'prime256v1' })
const publicKey = pair.publicKey.export({ type: 'spki', format: 'der' }).toString('base64url')
const proof = (challenge: { id: string; payload: string }) => ({
  id: challenge.id,
  signature: sign('sha256', Buffer.from(challenge.payload), { key: pair.privateKey, dsaEncoding: 'ieee-p1363' }).toString('base64url'),
})

test('API enrollment, session boundaries, challenge lifecycle, policy and revocation', async t => {
  const { app, db } = createApp({ origin })
  const server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
    db.close()
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Missing test address')
  const port = address.port
  function client() {
    const jar = new Map<string, string>()
    async function call(path: string, status: number, body?: object, requestOrigin = origin) {
      const res = await fetch(`http://127.0.0.1:${port}/api${path}`, {
        method: body ? 'POST' : 'GET',
        headers: {
          origin: requestOrigin, 'content-type': 'application/json',
          cookie: [...jar.entries()].map(([key, value]) => key + '=' + value).join('; '),
        },
        body: body ? JSON.stringify(body) : undefined,
      })
      for (const cookie of res.headers.getSetCookie()) {
        assert.match(cookie, /HttpOnly/i)
        assert.match(cookie, /SameSite=Strict/i)
        const [name, value] = cookie.split(';')[0].split('=')
        if (value) jar.set(name, value)
        else jar.delete(name)
      }
      const data = await res.json()
      assert.equal(res.status, status, JSON.stringify(data))
      return data
    }
    return { jar, call }
  }

  const a = client()
  const b = client()
  const admin = client()
  const userLogin = { username: 'demo', password: 'DemoPass123!' }
  await a.call('/protected', 401)
  await a.call('/login', 403, userLogin, 'https://other.example')
  await a.call('/login', 401, { ...userLogin, password: 'wrong' })
  await a.call('/login', 200, userLogin)
  await b.call('/login', 200, userLogin)
  await admin.call('/login', 200, { username: 'admin', password: 'AdminPass123!' })
  await a.call('/admin/devices', 403)
  await admin.call('/protected', 403)
  await a.call('/protected', 403)
  await a.call('/challenges', 400, { purpose: 'register', fingerprint: [], publicKey })
  await a.call('/challenges', 400, { purpose: 'register', fingerprint, publicKey: 'bad' })
  const enroll = () => a.call('/challenges', 200, { purpose: 'register', publicKey, fingerprint })
  const challenge = await enroll()
  const payload = JSON.parse(challenge.payload)
  assert.equal(payload.account, 'demo')
  assert.equal(payload.device, challenge.deviceId)
  assert.equal(payload.purpose, 'register')
  assert.match(payload.fingerprint, /^[a-f0-9]{64}$/)
  assert.match(payload.session, /^[a-f0-9]{64}$/)
  assert.ok(payload.expires > Date.now() && payload.expires <= Date.now() + 60_000)
  await b.call('/challenges/complete', 409, proof(challenge))
  await a.call('/challenges/complete', 201, proof(challenge))
  await a.call('/challenges/complete', 409, proof(challenge))
  await b.call('/challenges', 409, { purpose: 'register', publicKey, fingerprint })
  await a.call('/challenges', 403, { purpose: 'verify', fingerprint })
  await admin.call('/admin/devices/' + challenge.deviceId + '/approve', 200, {})
  await b.call('/challenges', 403, { purpose: 'verify', fingerprint })
  await b.call('/protected', 403)

  const verify = (current = fingerprint) => a.call('/challenges', 200, { purpose: 'verify', fingerprint: current })
  const expired = await verify()
  db.prepare('UPDATE challenges SET expires = ? WHERE id = ?').run(Date.now() - 1, expired.id)
  await a.call('/challenges/complete', 409, proof(expired))
  const wrong = await verify()
  await a.call('/challenges/complete', 403, { ...proof(wrong), signature: Buffer.alloc(64).toString('base64url') })
  await a.call('/challenges/complete', 409, proof(wrong))

  const drift = await verify({ ...fingerprint, visitorId: 'x', browser: 'x' })
  const mismatch = await a.call('/challenges/complete', 403, proof(drift))
  assert.equal(mismatch.result.decision, 'step_up')
  const sparse = await verify({ visitorId: 'baseline' })
  assert.equal((await a.call('/challenges/complete', 403, proof(sparse))).result.coverage, 15)
  const different = await verify(Object.fromEntries(features.map(key => [key, 'different'])))
  assert.equal((await a.call('/challenges/complete', 403, proof(different))).result.decision, 'deny')
  await a.call('/protected', 403)
  const verifyAndAllow = async () => {
    const valid = await verify()
    const oldSession = a.jar.get('wdb_session')
    const result = await a.call('/challenges/complete', 200, proof(valid))
    assert.equal(result.result.rate, 100)
    assert.notEqual(a.jar.get('wdb_session'), oldSession)
    await a.call('/protected', 200)
    await a.call('/challenges/complete', 409, proof(valid))
  }
  await verifyAndAllow()
  const credential = a.jar.get('wdb_device')!
  a.jar.delete('wdb_device')
  await a.call('/protected', 403)
  a.jar.set('wdb_device', credential)
  await a.call('/device/clear-cookie', 200, {})
  await a.call('/protected', 403)
  a.jar.set('wdb_device', credential)
  await a.call('/protected', 403)
  await verifyAndAllow()
  await admin.call('/admin/devices/' + challenge.deviceId + '/freeze', 200, {})
  await a.call('/protected', 401)
  await admin.call('/admin/devices/' + challenge.deviceId + '/approve', 200, {})
  await a.call('/protected', 401)
  await a.call('/login', 200, userLogin)
  await verifyAndAllow()
  await admin.call('/admin/devices/' + challenge.deviceId + '/revoke', 200, {})
  await a.call('/protected', 401)
  await b.call('/protected', 403)
  const replacement = await b.call('/challenges', 200, { purpose: 'register', fingerprint, publicKey })
  await b.call('/challenges/complete', 201, proof(replacement))
  assert.notEqual(replacement.deviceId, challenge.deviceId)
})

test('production rejects an insecure origin and issues Secure cookies', async t => {
  assert.throws(() => createApp({ origin, secure: true }), /HTTPS/)
  const httpsOrigin = 'https://demo.example'
  const { app, db } = createApp({ origin: httpsOrigin, secure: true })
  const server = app.listen(0, '127.0.0.1')
  await once(server, 'listening')
  t.after(async () => {
    await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()))
    db.close()
  })
  const address = server.address()
  if (!address || typeof address === 'string') throw new Error('Missing test address')
  const response = await fetch(`http://127.0.0.1:${address.port}/api/login`, {
    method: 'POST',
    headers: { origin: httpsOrigin, 'content-type': 'application/json' },
    body: JSON.stringify({ username: 'demo', password: 'DemoPass123!' }),
  })
  assert.equal(response.status, 200)
  assert.match(response.headers.getSetCookie()[0], /; Secure/i)
})
