import test from 'node:test'
import assert from 'node:assert/strict'
import { features, match, normalize } from '../shared/fingerprint.js'

const baseline = Object.fromEntries(features.map(key => [key, 'original']))
test('weighted match admits exactly 85% and reports each feature', () => {
  const result = match(baseline, { ...baseline, visitorId: 'changed' })
  assert.equal(result.rate, 85)
  assert.equal(result.coverage, 100)
  assert.equal(result.decision, 'allow')
  assert.equal(result.items.find(item => item.key === 'visitorId')?.status, 'different')
  assert.equal(result.items.length, features.length)
})
test('step-up range includes 65%, lower rates denied', () => {
  const changed = { ...baseline, visitorId: 'x', browser: 'x', colorDepth: 'x' }
  assert.equal(match(baseline, changed).rate, 65)
  assert.equal(match(baseline, changed).decision, 'step_up')
  assert.equal(match(baseline, { ...changed, touch: 'x' }).decision, 'deny')
})
test('coverage uses available weighted features and policy is configurable', () => {
  const result = match(baseline, { visitorId: 'original' })
  assert.equal(result.rate, 100)
  assert.equal(result.coverage, 15)
  assert.equal(result.decision, 'step_up')
  assert.equal(match(baseline, { visitorId: 'original' }, { coverage: 15, allow: 100, deny: 65 }).decision, 'allow')
  assert.deepEqual(normalize({ visitorId: ' sample ', unknown: 'discarded', cores: 4 }), { visitorId: 'sample' })
})
