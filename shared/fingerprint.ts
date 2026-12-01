export const weights = {
  visitorId: 15, browser: 15, platform: 15, language: 10,
  timezone: 10, screen: 10, colorDepth: 5, cores: 10, touch: 10,
} as const
export type Feature = keyof typeof weights
export type Fingerprint = Partial<Record<Feature, string>>
export const features = Object.keys(weights) as Feature[]
export const defaults = { allow: 85, deny: 65, coverage: 70 }

export function normalize(input: unknown): Fingerprint {
  if (typeof input !== 'object' || input === null || Array.isArray(input)) throw new Error('无效指纹')
  const source = input as Record<string, unknown>
  const result: Fingerprint = {}
  for (const key of features) {
    const value = source[key]
    if (typeof value === 'string' && value.trim() && value.length <= 512) result[key] = value.trim()
  }
  return result
}

export function match(baseline: Fingerprint, current: Fingerprint, policy = defaults) {
  let compared = 0
  let matched = 0
  const items = features.map(key => {
    const weight = weights[key]
    const status: 'missing' | 'match' | 'different' = !baseline[key] || !current[key] ? 'missing' : baseline[key] === current[key] ? 'match' : 'different'
    if (status !== 'missing') compared += weight
    if (status === 'match') matched += weight
    return { key, weight, status, baseline: baseline[key], current: current[key] }
  })
  const coverage = compared * 100 / Object.values(weights).reduce((sum, weight) => sum + weight, 0)
  const rate = compared ? matched * 100 / compared : 0
  const decision: 'allow' | 'step_up' | 'deny' = coverage < policy.coverage ? 'step_up' : rate < policy.deny ? 'deny' : rate < policy.allow ? 'step_up' : 'allow'
  return { items, coverage, rate, decision, policy }
}
