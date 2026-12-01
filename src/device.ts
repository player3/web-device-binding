import FingerprintJS from '@fingerprintjs/fingerprintjs'
import { openDB, type DBSchema } from 'idb'
import type { Fingerprint } from '../shared/fingerprint.js'

type LocalDevice = { privateKey: CryptoKey; publicKey: string; deviceId?: string }
interface DeviceStore extends DBSchema {
  keys: { key: string; value: LocalDevice }
}
const database = () => openDB<DeviceStore>('web-device-binding', 1, {
  upgrade(db) { db.createObjectStore('keys') },
})

export async function readDevice(username: string) {
  const db = await database()
  try { return await db.get('keys', username) } finally { db.close() }
}
export async function setDevice(username: string, device: LocalDevice) {
  const db = await database()
  try { await db.put('keys', device, username) } finally { db.close() }
}
export async function deleteDevice(username: string) {
  const db = await database()
  try { await db.delete('keys', username) } finally { db.close() }
}
function base64url(bytes: ArrayBuffer) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes))).replaceAll('+', '-').replaceAll('/', '_').replace(/=+$/, '')
}
export async function ensureDevice(username: string) {
  const existing = await readDevice(username)
  if (existing && !existing.deviceId) return existing
  const pair = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify'])
  const publicKey = base64url(await crypto.subtle.exportKey('spki', pair.publicKey))
  const candidate = { privateKey: pair.privateKey, publicKey }
  const db = await database()
  try {
    const transaction = db.transaction('keys', 'readwrite')
    const stored = await transaction.store.get(username)
    const local = stored && !stored.deviceId ? stored : candidate
    if (local === candidate) await transaction.store.put(candidate, username)
    await transaction.done
    return local
  } finally { db.close() }
}
export async function signPayload(privateKey: CryptoKey, payload: string) {
  return base64url(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, privateKey, new TextEncoder().encode(payload)))
}
let agent: ReturnType<typeof FingerprintJS.load> | undefined
export async function collect(): Promise<Fingerprint> {
  agent ??= FingerprintJS.load({ monitoring: false })
  const { visitorId } = await (await agent).get()
  return {
    visitorId, browser: navigator.userAgent, platform: navigator.platform, language: navigator.language,
    timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, screen: [screen.width, screen.height].sort((a, b) => a - b).join(' × '),
    colorDepth: String(screen.colorDepth), cores: String(navigator.hardwareConcurrency), touch: String(navigator.maxTouchPoints),
  }
}
