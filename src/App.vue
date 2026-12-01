<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { api, ApiError, type Device, type Match, type State } from './api.js'
import { collect, deleteDevice, ensureDevice, readDevice, setDevice, signPayload } from './device.js'
import { features, match, weights, type Feature, type Fingerprint } from '../shared/fingerprint.js'

const state = ref<State | null>(null)
const devices = ref<Device[]>([])
const username = ref('')
const password = ref('')
const tab = ref<'device' | 'fingerprint' | 'tests'>('device')
const busy = ref(false)
const ready = ref(false)
const error = ref('')
const notice = ref('')
const output = ref('')
const current = ref<Fingerprint>({})
const simulated = ref<Match | null>(null)
const replay = ref<{ id: string; signature: string }>()
const labels: Record<Feature, string> = {
  visitorId: 'FingerprintJS ID', browser: '浏览器标识', platform: '平台', language: '语言',
  timezone: '时区', screen: '屏幕尺寸', colorDepth: '色深', cores: '逻辑核心数', touch: '触控点数',
}
const statuses = { pending: '待审批', approved: '已批准', frozen: '已冻结', revoked: '已解绑' }
const decisions = { allow: '允许访问', step_up: '需要额外验证', deny: '拒绝访问' }
const shownMatch = computed(() => state.value?.lastMatch)
const rows = computed(() => features.map(key => ({
  key, weight: weights[key],
  current: shownMatch.value?.items.find(item => item.key === key)?.current ?? current.value[key],
  baseline: shownMatch.value?.items.find(item => item.key === key)?.baseline,
  status: shownMatch.value?.items.find(item => item.key === key)?.status,
})))
const statusLabels = { match: '相同', different: '变化', missing: '缺失' }

async function refresh() {
  try {
    state.value = await api<State>('/state')
    if (state.value.role === 'admin') devices.value = await api<Device[]>('/admin/devices')
    else if (!state.value.device) await ensureDevice(state.value.username)
  } catch (cause) {
    if (!(cause instanceof ApiError && cause.status === 401)) throw cause
    state.value = null
  }
}
async function run(action: () => Promise<void>) {
  busy.value = true
  error.value = ''
  notice.value = ''
  try { await action() } catch (cause) {
    error.value = cause instanceof Error ? cause.message : String(cause)
  } finally { busy.value = false }
}
onMounted(async () => {
  await run(refresh)
  ready.value = true
})

async function login() {
  await api('/login', { username: username.value, password: password.value })
  password.value = ''
  tab.value = 'device'
  output.value = ''
  simulated.value = null
  replay.value = undefined
  await refresh()
}
async function logout() {
  await api('/logout', {})
  state.value = null
  current.value = {}
}
async function proof(purpose: 'register' | 'verify') {
  const account = state.value!.username
  const local = purpose === 'register' ? await ensureDevice(account) : await readDevice(account)
  if (!local) throw new Error('此浏览器缺少本地私钥。请联系管理员解除原绑定后重新申请。')
  current.value = await collect()
  const challenge = await api<{ id: string; payload: string; deviceId: string }>('/challenges', {
    purpose, fingerprint: current.value, ...(purpose === 'register' ? { publicKey: local.publicKey } : {}),
  })
  const submission = { id: challenge.id, signature: await signPayload(local.privateKey, challenge.payload) }
  try {
    await api('/challenges/complete', submission)
    replay.value = submission
    if (purpose === 'register') await setDevice(account, { ...local, deviceId: challenge.deviceId })
    notice.value = purpose === 'register' ? '申请已提交' : '设备验证通过'
  } finally {
    await refresh()
  }
}
async function adminAction(device: Device, action: string) {
  await api('/admin/devices/' + device.id + '/' + action, {})
  await refresh()
  notice.value = '设备状态已更新'
}
async function inspectKey(exportKey: boolean) {
  const local = await readDevice(state.value!.username)
  if (!local) { output.value = '当前账号没有 IndexedDB 设备记录。'; return }
  if (!exportKey) {
    output.value = JSON.stringify({
      deviceId: local.deviceId, publicKey: local.publicKey,
      privateKey: { type: local.privateKey.type, extractable: local.privateKey.extractable, algorithm: local.privateKey.algorithm, usages: local.privateKey.usages },
    }, null, 2)
    return
  }
  try {
    await crypto.subtle.exportKey('pkcs8', local.privateKey)
    output.value = '失败：浏览器意外允许导出私钥。'
  } catch (cause) {
    output.value = '导出被阻止 · ' + (cause instanceof Error ? cause.name + ' · ' + cause.message : String(cause))
  }
}
async function removeLocal() {
  await deleteDevice(state.value!.username)
  await logout()
  error.value = ''
  notice.value = '已删除 IndexedDB 设备数据并退出当前会话。请重新登录测试验证。'
}
async function clearCookie() {
  await api('/device/clear-cookie', {})
  await refresh()
  output.value = '服务端已清除设备 Cookie 并撤销当前会话的设备权限。'
}
async function simulate() {
  const baseline = shownMatch.value
    ? Object.fromEntries(shownMatch.value.items.filter(item => item.baseline !== undefined).map(item => [item.key, item.baseline]))
    : await collect()
  simulated.value = match(baseline, { ...baseline, visitorId: '模拟变化', browser: '模拟变化' }, shownMatch.value?.policy)
  output.value = '已在本地模拟 FingerprintJS ID 和浏览器标识变化。'
}
async function probe(replayChallenge: boolean) {
  if (replayChallenge && !replay.value) throw new Error('请先在此页面会话完成一次绑定申请或设备验证。')
  try {
    if (replayChallenge) await api('/challenges/complete', replay.value)
    else await api('/protected')
    output.value = replayChallenge ? '异常：重复提交被接受。' : 'HTTP 200 · 当前设备已有 API 访问权限。'
  } catch (cause) {
    if (!(cause instanceof ApiError)) throw cause
    output.value = `HTTP ${cause.status} · ${cause.message}`
  }
}
</script>

<template>
  <div class="shell">
    <header class="top">
      <div class="brand"><span class="brand-icon" aria-hidden="true">◇</span> Device Binding</div>
      <div v-if="state" class="account"><span>{{ state.username }}</span><button class="quiet" :disabled="busy" @click="run(logout)">退出</button></div>
    </header>

    <main v-if="ready">
      <div v-if="error" class="message danger" role="alert">{{ error }}</div>
      <div v-if="notice" class="message success" role="status">{{ notice }}</div>

      <section v-if="!state" class="card login">
        <h1>登录</h1>
        <p>登录后验证当前浏览器的设备身份。</p>
        <form @submit.prevent="run(login)">
          <label>账号<input v-model.trim="username" autocomplete="username" required></label>
          <label>密码<input v-model="password" type="password" autocomplete="current-password" required></label>
          <button :disabled="busy">登录</button>
        </form>
        <div class="credentials">
          <div>普通用户 <code>demo / DemoPass123!</code></div>
          <div>管理员 <code>admin / AdminPass123!</code></div>
        </div>
      </section>

      <section v-else-if="state.role === 'admin'" class="card">
        <div class="heading"><h1>设备管理</h1><button class="quiet" :disabled="busy" @click="run(refresh)">刷新</button></div>
        <p v-if="!devices.length">暂时没有设备绑定申请。</p>
        <div v-else class="table-wrap">
          <table>
            <thead><tr><th>账号</th><th>设备</th><th>申请时间</th><th>状态</th><th>操作</th></tr></thead>
            <tbody><tr v-for="device in devices" :key="device.id">
              <td>{{ device.username }}</td><td><code>{{ device.id.slice(0, 12) }}</code></td>
              <td>{{ new Date(device.created).toLocaleString() }}</td><td>{{ statuses[device.status] }}</td>
              <td><div v-if="device.status !== 'revoked'" class="actions">
                <button v-if="device.status !== 'approved'" :disabled="busy" @click="run(() => adminAction(device, 'approve'))">{{ device.status === 'frozen' ? '解冻' : '审批通过' }}</button>
                <button v-else class="quiet" :disabled="busy" @click="run(() => adminAction(device, 'freeze'))">冻结</button>
                <button class="quiet" :disabled="busy" @click="run(() => adminAction(device, 'revoke'))">解除绑定</button>
              </div></td>
            </tr></tbody>
          </table>
        </div>
      </section>

      <template v-else>
        <nav aria-label="设备导航">
          <button v-for="item in ([['device', '设备'], ['fingerprint', '指纹详情'], ['tests', '安全测试']] as const)"
            :key="item[0]" :aria-current="tab === item[0] ? 'page' : undefined" @click="tab = item[0]">{{ item[1] }}</button>
        </nav>
        <section v-if="tab === 'device'" class="card">
          <div class="heading">
            <h1>{{ state.authorized ? '已授权设备' : !state.device ? '申请绑定设备' : state.device.status === 'pending' ? '等待设备审批' : state.device.status === 'frozen' ? '设备已冻结' : '验证当前设备' }}</h1>
            <button class="quiet" :disabled="busy" @click="run(refresh)">刷新状态</button>
          </div>
          <p v-if="!state.device">首次进入申请页时，此浏览器会生成不可导出的私钥。每个账号只可绑定一台设备。</p>
          <p v-else-if="state.device.status === 'pending'">管理员审批后，请刷新状态并验证当前设备。</p>
          <p v-else-if="state.device.status === 'frozen'">请联系管理员处理设备状态。</p>
          <p v-else-if="!state.hasDeviceCookie">当前浏览器缺少设备 Cookie。请使用原浏览器，或由管理员解除绑定后重新申请。</p>
          <p v-else-if="!state.authorized">使用此浏览器保存的私钥签名，完成设备验证。</p>
          <dl v-if="state.device">
            <dt>设备 ID</dt><dd><code>{{ state.device.id }}</code></dd>
            <dt>绑定状态</dt><dd>{{ statuses[state.device.status] }}</dd>
            <dt>设备 Cookie</dt><dd>{{ state.hasDeviceCookie ? '已验证' : '缺失或不匹配' }}</dd>
          </dl>
          <div class="actions">
            <button v-if="!state.device" :disabled="busy" @click="run(() => proof('register'))">提交绑定申请</button>
            <button v-if="state.device?.status === 'approved' && state.hasDeviceCookie" :disabled="busy" @click="run(() => proof('verify'))">{{ state.authorized ? '重新验证' : '验证设备' }}</button>
            <button v-if="state.authorized" class="quiet" :disabled="busy" @click="run(async () => { notice = (await api<{ message: string }>('/protected')).message })">访问受保护 API</button>
          </div>
        </section>

        <section v-else-if="tab === 'fingerprint'" class="card">
          <div class="heading"><h1>浏览器指纹</h1><button class="quiet" :disabled="busy" @click="run(async () => { current = await collect() })">采集当前特征</button></div>
          <p v-if="shownMatch">{{ decisions[shownMatch.decision] }} · 匹配率 {{ shownMatch.rate.toFixed(1) }}% · 覆盖率 {{ shownMatch.coverage.toFixed(1) }}%</p>
          <p v-else>完成设备验证后，这里会显示服务端匹配结果。</p>
          <div class="table-wrap">
            <table>
              <thead><tr><th>特征</th><th>权重</th><th>基准</th><th>{{ shownMatch ? '验证数据' : '当前值' }}</th><th>匹配状态</th></tr></thead>
              <tbody><tr v-for="row in rows" :key="row.key">
                <td>{{ labels[row.key] }}</td><td>{{ row.weight }}</td><td>{{ row.baseline ?? '—' }}</td><td>{{ row.current ?? '—' }}</td>
                <td>{{ row.status ? statusLabels[row.status] : '—' }}</td>
              </tr></tbody>
            </table>
          </div>
          <p v-if="shownMatch && Object.keys(current).length" class="details">当前采集：{{ features.map(key => labels[key] + ' ' + (current[key] ?? '—')).join(' · ') }}</p>
        </section>

        <section v-else class="card">
          <h1>安全测试</h1>
          <p>指纹模拟在浏览器本地运行。其他操作会读取或修改当前浏览器的数据，或调用真实 API。</p>
          <div class="actions test-actions">
            <button class="quiet" :disabled="busy" @click="run(() => inspectKey(false))">查看 IndexedDB</button>
            <button class="quiet" :disabled="busy" @click="run(() => inspectKey(true))">尝试导出私钥</button>
            <button class="quiet" :disabled="busy" @click="run(simulate)">模拟指纹变化</button>
            <button class="quiet" :disabled="busy" @click="run(() => probe(true))">测试 Challenge 重放</button>
            <button class="quiet" :disabled="busy" @click="run(() => probe(false))">测试未授权 API 访问</button>
            <button class="quiet destructive" :disabled="busy" @click="run(removeLocal)">删除 IndexedDB 设备数据</button>
            <button class="quiet destructive" :disabled="busy" @click="run(clearCookie)">删除设备 Cookie</button>
          </div>
          <pre v-if="output" role="status">{{ output }}</pre>
          <template v-if="simulated">
            <h2>本地模拟结果</h2>
            <p>{{ decisions[simulated.decision] }} · 匹配率 {{ simulated.rate.toFixed(1) }}% · 覆盖率 {{ simulated.coverage.toFixed(1) }}%</p>
            <div class="table-wrap">
              <table>
                <thead><tr><th>特征</th><th>权重</th><th>基准</th><th>模拟值</th><th>匹配状态</th></tr></thead>
                <tbody><tr v-for="item in simulated.items" :key="item.key">
                  <td>{{ labels[item.key] }}</td><td>{{ item.weight }}</td><td>{{ item.baseline ?? '—' }}</td>
                  <td>{{ item.current ?? '—' }}</td><td>{{ statusLabels[item.status] }}</td>
                </tr></tbody>
              </table>
            </div>
          </template>
        </section>
      </template>
      <footer>技术验证 Demo · 完整浏览器环境迁移与指纹伪造仍可能发生。</footer>
    </main>
  </div>
</template>
