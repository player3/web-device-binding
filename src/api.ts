import type { match } from '../shared/fingerprint.js'
export type Match = ReturnType<typeof match>
export type Device = { id: string; username: string; status: 'pending' | 'approved' | 'frozen' | 'revoked'; created: number }
export type State = {
  username: string; role: 'user' | 'admin'; device?: Device; authorized: boolean;
  hasDeviceCookie: boolean; lastMatch: Match | null
}
export class ApiError extends Error {
  constructor(readonly status: number, message: string, readonly result?: Match) { super(message) }
}
export async function api<T>(path: string, body?: object): Promise<T> {
  const response = await fetch('/api' + path, body === undefined ? undefined : {
    method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body),
  })
  const data = await response.json()
  if (!response.ok) throw new ApiError(response.status, data.error, data.result)
  return data
}
