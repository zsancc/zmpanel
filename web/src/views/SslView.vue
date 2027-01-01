<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import {
  Copy,
  Download,
  KeyRound,
  Lock,
  Pencil,
  Plus,
  RefreshCw,
  ScrollText,
  Settings2,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-vue-next'
import { apiRequest, formatTimestamp } from '@/api/client'
import {
  acmeOptionsFromCert,
  acmeOptionsPayload,
  caLabel,
  isAcmeCert,
  isManualDns,
  MANUAL_DNS,
  sslApi,
  type AcmeOptions,
  type AcmeSettings,
  type DnsAccount,
  type DnsProviderInfo,
  type EabEntry,
  type SslCertificate,
} from '@/api/ssl'
import AcmeOptionsFields from '@/components/ssl/AcmeOptionsFields.vue'
import DnsAccountDialog from '@/components/ssl/DnsAccountDialog.vue'
import ManualDnsDialog from '@/components/ssl/ManualDnsDialog.vue'
import { copyTextToClipboard } from '@/utils/clipboard'

type Tab = 'certs' | 'dns' | 'acme'
const tab = ref<Tab>('certs')

const certs = ref<SslCertificate[]>([])
const notice = ref('')
const errorMsg = ref('')

// ---------- 证书列表与后台签发轮询 ----------
let pollTimer: number | null = null
const watchingIssuing = new Set<string>()

function showMsg(msg: string) {
  notice.value = msg
  errorMsg.value = ''
  setTimeout(() => {
    if (notice.value === msg) notice.value = ''
  }, 5000)
}

function remainDays(c: SslCertificate): number {
  return Math.floor((c.not_after - Date.now() / 1000) / 86400)
}

function issued(c: SslCertificate): boolean {
  return c.not_after > c.not_before
}

async function loadCerts() {
  try {
    certs.value = await sslApi.listCerts()
    // 后台任务结束时提示结果
    for (const id of [...watchingIssuing]) {
      const c = certs.value.find((x) => x.id === id)
      if (!c || !c.issuing) {
        watchingIssuing.delete(id)
        if (c) {
          if (c.last_renew_status.includes('失败')) errorMsg.value = `${c.name}：${c.last_renew_status}`
          else showMsg(`${c.name}：${c.last_renew_status}`)
        }
      }
    }
    for (const c of certs.value) if (c.issuing) watchingIssuing.add(c.id)
    schedulePoll()
  } catch (err: any) {
    errorMsg.value = err?.message || '加载证书列表失败'
  }
}

function schedulePoll() {
  const need = certs.value.some((c) => c.issuing)
  if (need && pollTimer === null) {
    pollTimer = window.setInterval(() => {
      loadCerts()
      if (logModal.value.open && logModal.value.certId) refreshLogs()
    }, 3000)
  } else if (!need && pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
    if (logModal.value.open) refreshLogs()
  }
}

// ---------- 日志 ----------
const logModal = ref({ open: false, title: '', certId: '', content: '' })

async function refreshLogs() {
  const id = logModal.value.certId
  try {
    logModal.value.content = await apiRequest<string>(
      id ? `/ssl/certs/${id}/logs?lines=300` : '/ssl/acme-logs?lines=300',
    )
  } catch (err: any) {
    logModal.value.content = err?.message || '读取日志失败'
  }
}

function openLogs(c?: SslCertificate) {
  logModal.value = {
    open: true,
    title: c ? `签发日志 · ${c.name}` : 'ACME 全局签发与续期日志',
    certId: c?.id || '',
    content: '正在加载日志...',
  }
  refreshLogs()
}

const logIssuing = computed(() => certs.value.some((c) => c.id === logModal.value.certId && c.issuing))

// ---------- 申请 / 修改 ACME 证书 ----------
const acmeModal = ref(false)
const acmeSubmitting = ref(false)
const acmeError = ref('')
const acmeForm = ref({
  id: '',
  name: '',
  domainsText: '',
  options: { provider: 'letsencrypt', acme_directory: '', challenge_type: 'http01', dns_mode: '' } as AcmeOptions,
  auto_renew: true,
  issue_now: true,
  renew_hook: '',
})
const acmeDomains = computed(() =>
  acmeForm.value.domainsText
    .split(/[\n,，;\s]+/)
    .map((s) => s.trim())
    .filter(Boolean),
)

function openCreateAcme() {
  acmeError.value = ''
  acmeForm.value = {
    id: '',
    name: '',
    domainsText: '',
    options: { provider: 'letsencrypt', acme_directory: '', challenge_type: 'http01', dns_mode: '' },
    auto_renew: true,
    issue_now: true,
    renew_hook: '',
  }
  acmeModal.value = true
}

function openEditAcme(c: SslCertificate) {
  acmeError.value = ''
  acmeForm.value = {
    id: c.id,
    name: c.name,
    domainsText: c.domains.join('\n'),
    options: acmeOptionsFromCert(c),
    auto_renew: c.auto_renew,
    issue_now: false,
    renew_hook: c.renew_hook,
  }
  acmeModal.value = true
}

async function submitAcme() {
  if (acmeDomains.value.length === 0) {
    acmeError.value = '请至少填写一个域名'
    return
  }
  acmeSubmitting.value = true
  acmeError.value = ''
  const manual = acmeForm.value.options.challenge_type === 'dns01' && acmeForm.value.options.dns_mode === MANUAL_DNS
  try {
    const body = JSON.stringify({
      name: acmeForm.value.name,
      domains: acmeDomains.value,
      ...acmeOptionsPayload(acmeForm.value.options),
      auto_renew: acmeForm.value.auto_renew,
      renew_hook: acmeForm.value.renew_hook,
      issue_now: acmeForm.value.issue_now && !manual,
    })
    const saved = acmeForm.value.id
      ? await apiRequest<SslCertificate>(`/ssl/certs/${acmeForm.value.id}/acme`, { method: 'PUT', body })
      : await apiRequest<SslCertificate>('/ssl/certs/acme', { method: 'POST', body })
    acmeModal.value = false
    await loadCerts()
    if (manual && acmeForm.value.issue_now) {
      manualTarget.value = saved
    } else if (saved.issuing) {
      watchingIssuing.add(saved.id)
      showMsg('已开始后台签发，可在日志中查看进度')
      openLogs(saved)
    } else {
      showMsg('证书配置已保存')
    }
  } catch (err: any) {
    acmeError.value = err?.message || '保存失败'
  } finally {
    acmeSubmitting.value = false
  }
}

async function issueNow(c: SslCertificate) {
  if (isManualDns(c)) {
    manualTarget.value = c
    return
  }
  errorMsg.value = ''
  try {
    await apiRequest(`/ssl/certs/${c.id}/renew`, { method: 'POST' })
    watchingIssuing.add(c.id)
    openLogs(c)
    await loadCerts()
  } catch (err: any) {
    errorMsg.value = err?.message || '发起签发失败'
  }
}

// ---------- 手动 DNS ----------
const manualTarget = ref<SslCertificate | null>(null)

function onManualStarted() {
  const c = manualTarget.value
  manualTarget.value = null
  if (c) {
    watchingIssuing.add(c.id)
    openLogs(c)
  }
  loadCerts()
}

// ---------- 导入 / 自签名 / 导出 / 删除 ----------
const modalMode = ref<'none' | 'import' | 'self'>('none')
const importForm = ref({ name: '', cert_pem: '', key_pem: '', renew_hook: '' })
const selfForm = ref({ name: '', domainsText: 'localhost\n*.local.test', valid_days: 365 })
const exportModal = ref({ open: false, cert_pem: '', key_pem: '', name: '' })

async function submitImport() {
  try {
    await apiRequest('/ssl/certs/import', { method: 'POST', body: JSON.stringify(importForm.value) })
    modalMode.value = 'none'
    importForm.value = { name: '', cert_pem: '', key_pem: '', renew_hook: '' }
    showMsg('证书解析并导入成功')
    await loadCerts()
  } catch (err: any) {
    errorMsg.value = err?.message || '导入证书失败'
  }
}

async function submitSelfSigned() {
  const domains = selfForm.value.domainsText
    .split(/[\n,\s]+/)
    .map((s) => s.trim())
    .filter(Boolean)
  try {
    await apiRequest('/ssl/certs/self-signed', {
      method: 'POST',
      body: JSON.stringify({ name: selfForm.value.name, domains, valid_days: Number(selfForm.value.valid_days) || 365 }),
    })
    modalMode.value = 'none'
    showMsg('自签名证书已生成')
    await loadCerts()
  } catch (err: any) {
    errorMsg.value = err?.message || '生成失败'
  }
}

async function openExport(c: SslCertificate) {
  try {
    const res = await apiRequest<{ cert_pem: string; key_pem: string }>(`/ssl/certs/${c.id}/export`)
    exportModal.value = { open: true, cert_pem: res.cert_pem, key_pem: res.key_pem, name: c.name }
  } catch (err: any) {
    errorMsg.value = err?.message || '导出失败'
  }
}

async function deleteCert(c: SslCertificate) {
  if (!window.confirm(`确定删除证书「${c.name}」及本地私钥文件吗？`)) return
  try {
    await apiRequest(`/ssl/certs/${c.id}`, { method: 'DELETE' })
    showMsg('已删除证书')
    await loadCerts()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除失败'
  }
}

function copyText(txt: string) {
  copyTextToClipboard(txt).then((ok) => {
    if (ok) showMsg('已复制到剪贴板')
    else errorMsg.value = '复制失败，请手动选中复制'
  })
}

// ---------- DNS 账号 ----------
const dnsAccounts = ref<DnsAccount[]>([])
const dnsProviders = ref<DnsProviderInfo[]>([])
const accountDialog = ref<{ open: boolean; account: DnsAccount | null }>({ open: false, account: null })

function providerName(id: string) {
  return dnsProviders.value.find((p) => p.id === id)?.name || id
}

function accountName(id?: string | null) {
  return dnsAccounts.value.find((a) => a.id === id)?.name || '（账号已删除）'
}

function validationLabel(c: SslCertificate): string {
  if (c.challenge_type === 'http01') return 'HTTP 验证'
  if (c.challenge_type !== 'dns01') return ''
  if (isManualDns(c)) return 'DNS 手动 TXT'
  return `DNS · ${accountName(c.dns_account_id)}`
}

async function loadDns() {
  try {
    const [a, p] = await Promise.all([sslApi.accounts(), sslApi.providers()])
    dnsAccounts.value = a
    dnsProviders.value = p
  } catch (err: any) {
    errorMsg.value = err?.message || '加载 DNS 账号失败'
  }
}

function onAccountSaved() {
  accountDialog.value = { open: false, account: null }
  showMsg('DNS 账号已保存')
  loadDns()
}

async function deleteAccount(a: DnsAccount) {
  if (!window.confirm(`确定删除 DNS 账号「${a.name}」吗？`)) return
  try {
    await apiRequest(`/ssl/dns-accounts/${a.id}`, { method: 'DELETE' })
    showMsg('已删除 DNS 账号')
    await loadDns()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除失败'
  }
}

// ---------- ACME 账户设置 ----------
const BUILTIN_EAB = ['zerossl', 'google']
const acmeSettings = ref<AcmeSettings>(withBuiltinEab({ email: '', use_proxy: false, eab: [] }))
const savingSettings = ref(false)

/** 保证 ZeroSSL / Google 两行始终存在，模板里直接绑定 */
function withBuiltinEab(s: AcmeSettings): AcmeSettings {
  for (const key of BUILTIN_EAB) {
    if (!s.eab.some((e) => e.key === key)) s.eab.push({ key, kid: '', hmac_key: '', has_hmac: false })
  }
  return s
}
const builtinEabRows = computed(() =>
  BUILTIN_EAB.map((key) => acmeSettings.value.eab.find((e) => e.key === key)!).filter(Boolean),
)
const customEabRows = computed(() => acmeSettings.value.eab.filter((e) => e.key !== 'zerossl' && e.key !== 'google'))

function addCustomEab() {
  acmeSettings.value.eab.push({ key: '', kid: '', hmac_key: '', has_hmac: false })
}

function removeEab(row: EabEntry) {
  acmeSettings.value.eab = acmeSettings.value.eab.filter((e) => e !== row)
}

async function loadAcmeSettings() {
  try {
    acmeSettings.value = withBuiltinEab(await apiRequest<AcmeSettings>('/ssl/acme-settings'))
  } catch (err: any) {
    errorMsg.value = err?.message || '加载 ACME 设置失败'
  }
}

async function saveAcmeSettings() {
  savingSettings.value = true
  try {
    acmeSettings.value = withBuiltinEab(
      await apiRequest<AcmeSettings>('/ssl/acme-settings', {
        method: 'PUT',
        body: JSON.stringify(acmeSettings.value),
      }),
    )
    showMsg('ACME 账户设置已保存')
  } catch (err: any) {
    errorMsg.value = err?.message || '保存失败'
  } finally {
    savingSettings.value = false
  }
}

onMounted(() => {
  loadCerts()
  loadDns()
  loadAcmeSettings()
})
onBeforeUnmount(() => {
  if (pollTimer !== null) window.clearInterval(pollTimer)
})
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold flex items-center gap-2">
          <Lock class="h-5 w-5" style="color: var(--zm-accent)" />
          SSL 证书中心
        </h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          ACME 自动申请与续期（Let's Encrypt / ZeroSSL / Google / 自定义 CA）、手动导入、自签名
        </p>
      </div>
      <div class="flex flex-wrap gap-2">
        <button class="zm-btn text-xs" @click="loadCerts">
          <RefreshCw class="h-3.5 w-3.5" /> 刷新
        </button>
        <button class="zm-btn text-xs" @click="openLogs()">
          <ScrollText class="h-3.5 w-3.5" /> ACME 日志
        </button>
        <button class="zm-btn text-xs" @click="modalMode = 'self'">
          <ShieldCheck class="h-3.5 w-3.5" /> 自签名证书
        </button>
        <button class="zm-btn text-xs" @click="modalMode = 'import'">
          <Upload class="h-3.5 w-3.5" /> 导入 PEM
        </button>
        <button class="zm-btn zm-btn-primary text-xs" @click="openCreateAcme">
          <Plus class="h-3.5 w-3.5" /> 申请证书
        </button>
      </div>
    </div>

    <div class="flex gap-1 text-xs border-b" style="border-color: var(--zm-border)">
      <button
        v-for="t in [
          { id: 'certs', label: '证书列表' },
          { id: 'dns', label: 'DNS API 账号' },
          { id: 'acme', label: 'ACME 账户设置' },
        ]"
        :key="t.id"
        class="px-3 py-2 -mb-px border-b-2 cursor-pointer"
        :style="tab === t.id ? 'border-color: var(--zm-accent); color: var(--zm-accent)' : 'border-color: transparent'"
        @click="tab = t.id as Tab"
      >
        {{ t.label }}
      </button>
    </div>

    <div v-if="notice" class="zm-card px-3.5 py-2 text-xs break-words" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      {{ notice }}
    </div>
    <div v-if="errorMsg" class="zm-card px-3.5 py-2 text-xs break-words flex items-start justify-between gap-2" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      <span>{{ errorMsg }}</span>
      <button class="opacity-70 hover:opacity-100" @click="errorMsg = ''"><X class="h-3.5 w-3.5" /></button>
    </div>

    <!-- 证书列表 -->
    <div v-if="tab === 'certs'" class="zm-card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">名称 / 域名</th>
              <th class="py-2.5 px-2">颁发机构 / 验证方式</th>
              <th class="py-2.5 px-2">有效期</th>
              <th class="py-2.5 px-3 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="certs.length === 0">
              <td colspan="4" class="py-12 text-center opacity-60">
                暂无证书。点右上角「申请证书」，或在添加网站时直接申请
              </td>
            </tr>
            <tr v-for="c in certs" :key="c.id" class="border-b zm-hover align-top" style="border-color: var(--zm-border)">
              <td class="py-2.5 px-3">
                <div class="font-semibold">{{ c.name }}</div>
                <div class="font-mono text-[0.8125rem] opacity-80 break-all">{{ c.domains.join(', ') }}</div>
                <button
                  class="font-mono text-[0.75rem] opacity-50 hover:underline cursor-pointer text-left break-all"
                  title="点击复制证书路径"
                  @click="copyText(c.cert_path)"
                >
                  {{ c.cert_path }}
                </button>
              </td>
              <td class="py-2.5 px-2">
                <div>{{ issued(c) ? c.issuer : caLabel(c.provider) }}</div>
                <div class="text-[0.8125rem] opacity-60">
                  {{ caLabel(c.provider) }}
                  <template v-if="isAcmeCert(c)"> · {{ validationLabel(c) }}</template>
                  <template v-if="c.auto_renew && isAcmeCert(c)"> · {{ isManualDns(c) ? '到期提醒' : '自动续期' }}</template>
                </div>
                <div v-if="c.issuing" class="text-[0.8125rem] mt-0.5 flex items-center gap-1" style="color: var(--zm-accent)">
                  <RefreshCw class="h-3 w-3 animate-spin" /> 后台签发中...
                </div>
                <div
                  v-else-if="c.last_renew_status"
                  class="text-[0.8125rem] break-words max-w-sm mt-0.5"
                  :class="c.last_renew_status.includes('失败') ? 'text-rose-400' : 'opacity-75'"
                >
                  {{ c.last_renew_status }}
                </div>
                <div v-if="c.manual_records.length > 0 && !c.issuing" class="text-[0.8125rem] mt-0.5" style="color: var(--zm-warning)">
                  有 {{ c.manual_records.length }} 条 TXT 记录待添加
                </div>
              </td>
              <td class="py-2.5 px-2 whitespace-nowrap">
                <template v-if="issued(c)">
                  <span v-if="remainDays(c) > 30" class="font-medium" style="color: var(--zm-badge-ok-fg)">剩余 {{ remainDays(c) }} 天</span>
                  <span v-else-if="remainDays(c) > 0" class="font-medium" style="color: var(--zm-warning)">即将过期（{{ remainDays(c) }} 天）</span>
                  <span v-else class="text-rose-400">已过期</span>
                  <div class="text-[0.75rem] opacity-60">止于 {{ formatTimestamp(c.not_after) }}</div>
                </template>
                <span v-else class="opacity-60">尚未签发</span>
              </td>
              <td class="py-2.5 px-3 text-right space-x-1 whitespace-nowrap">
                <template v-if="isAcmeCert(c)">
                  <button class="zm-btn zm-btn-primary !py-1 !px-2 text-[0.8125rem]" :disabled="c.issuing" @click="issueNow(c)">
                    <RefreshCw class="h-3 w-3" :class="{ 'animate-spin': c.issuing }" />
                    {{ c.issuing ? '签发中' : isManualDns(c) ? (c.manual_records.length ? '继续验证' : '手动验证签发') : issued(c) ? '立即续期' : '立即签发' }}
                  </button>
                  <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="修改申请设置" :disabled="c.issuing" @click="openEditAcme(c)">
                    <Settings2 class="h-3 w-3" />
                  </button>
                  <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="签发日志" @click="openLogs(c)">
                    <ScrollText class="h-3 w-3" />
                  </button>
                </template>
                <button v-if="issued(c)" class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="查看 / 导出" @click="openExport(c)">
                  <Download class="h-3 w-3" />
                </button>
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-[0.8125rem]" :disabled="c.issuing" @click="deleteCert(c)">
                  <Trash2 class="h-3 w-3" />
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- DNS API 账号 -->
    <div v-if="tab === 'dns'" class="zm-card p-4 space-y-3 text-xs">
      <div class="flex items-center justify-between">
        <p class="opacity-70">保存一次，申请证书时直接选择。密钥只保存在本机，列表中不回显。</p>
        <button class="zm-btn zm-btn-primary" @click="accountDialog = { open: true, account: null }">
          <Plus class="h-3.5 w-3.5" /> 添加账号
        </button>
      </div>
      <div v-if="dnsAccounts.length === 0" class="py-8 text-center opacity-60">
        还没有 DNS API 账号。没有 API 也可以在申请证书时选择「手动添加 TXT 记录」
      </div>
      <div
        v-for="a in dnsAccounts"
        :key="a.id"
        class="flex items-center justify-between rounded-lg border px-3 py-2"
        style="border-color: var(--zm-border)"
      >
        <div>
          <div class="font-medium flex items-center gap-1.5"><KeyRound class="h-3.5 w-3.5 opacity-60" /> {{ a.name }}</div>
          <div class="opacity-60">{{ providerName(a.provider) }} · 更新于 {{ formatTimestamp(a.updated_at) }}</div>
        </div>
        <div class="space-x-1">
          <button class="zm-btn !py-1 !px-2" @click="accountDialog = { open: true, account: a }">
            <Pencil class="h-3 w-3" /> 编辑
          </button>
          <button class="zm-btn zm-btn-danger !py-1 !px-2" @click="deleteAccount(a)">
            <Trash2 class="h-3 w-3" />
          </button>
        </div>
      </div>
    </div>

    <!-- ACME 账户设置 -->
    <div v-if="tab === 'acme'" class="zm-card p-4 space-y-4 text-xs max-w-2xl">
      <div>
        <label class="block mb-1 opacity-75">账户邮箱（到期提醒；ZeroSSL 用它自动获取 EAB）</label>
        <input v-model="acmeSettings.email" class="zm-input" placeholder="user@example.com" />
      </div>
      <label class="flex items-center gap-2 cursor-pointer">
        <input v-model="acmeSettings.use_proxy" type="checkbox" />
        ACME 与 DNS API 请求走「系统设置 → 出站代理」（国内机器申请 Google 证书时需要）
      </label>
      <div class="space-y-2">
        <div class="font-medium">外部账户绑定（EAB）</div>
        <p class="opacity-60 leading-relaxed">
          ZeroSSL 留空即可（填写邮箱后自动获取）；Google Trust Services 需在 Google Cloud 执行
          <code>gcloud publicca external-account-keys create</code> 获取 keyId 与 b64MacKey。HMAC Key 保存后不回显，留空表示不修改。
        </p>
        <div v-for="row in builtinEabRows" :key="row.key" class="grid grid-cols-[7rem_1fr_1fr] gap-2 items-center">
          <span>{{ row.key === 'zerossl' ? 'ZeroSSL' : 'Google' }}</span>
          <input v-model="row.kid" class="zm-input font-mono" placeholder="EAB Key ID" />
          <input
            v-model="row.hmac_key"
            type="password"
            autocomplete="off"
            class="zm-input font-mono"
            :placeholder="row.has_hmac ? '已保存（留空不修改）' : 'EAB HMAC Key'"
          />
        </div>
        <div v-for="(row, i) in customEabRows" :key="i" class="grid grid-cols-[1fr_1fr_1fr_auto] gap-2 items-center">
          <input v-model="row.key" class="zm-input font-mono" placeholder="自定义 ACME 目录地址" />
          <input v-model="row.kid" class="zm-input font-mono" placeholder="EAB Key ID" />
          <input
            v-model="row.hmac_key"
            type="password"
            autocomplete="off"
            class="zm-input font-mono"
            :placeholder="row.has_hmac ? '已保存（留空不修改）' : 'EAB HMAC Key'"
          />
          <button class="zm-btn zm-btn-danger !py-1 !px-2" @click="removeEab(row)"><Trash2 class="h-3 w-3" /></button>
        </div>
        <button class="zm-btn" @click="addCustomEab"><Plus class="h-3.5 w-3.5" /> 添加自定义 CA 的 EAB</button>
      </div>
      <div class="flex justify-end">
        <button class="zm-btn zm-btn-primary" :disabled="savingSettings" @click="saveAcmeSettings">保存设置</button>
      </div>
    </div>

    <!-- 申请 / 修改 ACME 证书 -->
    <div v-if="acmeModal" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-xl p-5 space-y-3 text-xs max-h-[90vh] overflow-y-auto">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>{{ acmeForm.id ? '修改证书申请设置' : '申请 SSL 证书' }}</span>
          <button :disabled="acmeSubmitting" @click="acmeModal = false"><X class="h-4 w-4" /></button>
        </div>
        <div>
          <label class="block mb-1 opacity-75">域名（每行一个，或用逗号、空格分隔）</label>
          <textarea
            v-model="acmeForm.domainsText"
            rows="3"
            class="zm-input font-mono"
            placeholder="example.com&#10;www.example.com&#10;*.example.com"
          />
        </div>
        <input v-model="acmeForm.name" class="zm-input" placeholder="备注名称（可选，默认取第一个域名）" />
        <AcmeOptionsFields v-model="acmeForm.options" :domains="acmeDomains" />
        <input v-model="acmeForm.renew_hook" class="zm-input font-mono" placeholder="签发/续期后执行的命令（可选；面板网站会自动重载 Nginx）" />
        <div class="flex flex-wrap items-center gap-4">
          <label class="flex items-center gap-2 cursor-pointer">
            <input v-model="acmeForm.issue_now" type="checkbox" />
            {{ acmeForm.options.challenge_type === 'dns01' && acmeForm.options.dns_mode === MANUAL_DNS ? '保存后获取 TXT 记录' : '保存后立即签发' }}
          </label>
          <label class="flex items-center gap-2 cursor-pointer">
            <input v-model="acmeForm.auto_renew" type="checkbox" />
            {{ acmeForm.options.challenge_type === 'dns01' && acmeForm.options.dns_mode === MANUAL_DNS ? '到期前提醒（手动 TXT 无法自动续期）' : '到期前 30 天自动续期' }}
          </label>
        </div>
        <div v-if="acmeError" class="rounded px-3 py-2 break-words border" style="border-color: var(--zm-danger); color: var(--zm-danger)">
          {{ acmeError }}
        </div>
        <div class="flex justify-end gap-2 pt-1">
          <button class="zm-btn" :disabled="acmeSubmitting" @click="acmeModal = false">取消</button>
          <button class="zm-btn zm-btn-primary" :disabled="acmeSubmitting" @click="submitAcme">
            {{ acmeSubmitting ? '提交中...' : '保存' }}
          </button>
        </div>
      </div>
    </div>

    <ManualDnsDialog v-if="manualTarget" :cert="manualTarget" @close="manualTarget = null; loadCerts()" @started="onManualStarted" />
    <DnsAccountDialog
      v-if="accountDialog.open"
      :account="accountDialog.account"
      @close="accountDialog = { open: false, account: null }"
      @saved="onAccountSaved"
    />

    <!-- 日志 -->
    <div v-if="logModal.open" class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div class="zm-card w-full max-w-3xl h-[70vh] flex flex-col overflow-hidden text-xs">
        <div class="flex items-center justify-between px-4 py-2.5 border-b" style="border-color: var(--zm-border)">
          <span class="font-semibold flex items-center gap-2">
            {{ logModal.title }}
            <RefreshCw v-if="logIssuing" class="h-3 w-3 animate-spin" style="color: var(--zm-accent)" />
          </span>
          <div class="flex items-center gap-2">
            <button class="zm-btn !py-1 text-xs" @click="refreshLogs"><RefreshCw class="h-3 w-3" /> 刷新</button>
            <button class="zm-btn !py-1 text-xs" @click="logModal.open = false">关闭</button>
          </div>
        </div>
        <pre
          class="flex-1 overflow-auto p-4 text-xs font-mono whitespace-pre-wrap break-all m-0"
          style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
        >{{ logModal.content }}</pre>
      </div>
    </div>

    <!-- 导入 PEM -->
    <div v-if="modalMode === 'import'" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-xl p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>手动导入 PEM 证书与私钥</span>
          <button @click="modalMode = 'none'"><X class="h-4 w-4" /></button>
        </div>
        <input v-model="importForm.name" class="zm-input" placeholder="证书备注名（留空自动从证书域名提取）" />
        <textarea v-model="importForm.cert_pem" rows="5" class="zm-input font-mono" placeholder="-----BEGIN CERTIFICATE-----" />
        <textarea v-model="importForm.key_pem" rows="5" class="zm-input font-mono" placeholder="-----BEGIN PRIVATE KEY-----" />
        <div class="flex justify-end gap-2">
          <button class="zm-btn" @click="modalMode = 'none'">取消</button>
          <button class="zm-btn zm-btn-primary" @click="submitImport">解析并导入</button>
        </div>
      </div>
    </div>

    <!-- 自签名 -->
    <div v-if="modalMode === 'self'" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-md p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>生成自签名证书</span>
          <button @click="modalMode = 'none'"><X class="h-4 w-4" /></button>
        </div>
        <input v-model="selfForm.name" class="zm-input" placeholder="证书名称（可选）" />
        <textarea v-model="selfForm.domainsText" rows="3" class="zm-input font-mono" placeholder="每行一个域名或 IP" />
        <div>
          <label class="block mb-1 opacity-75">有效天数</label>
          <input v-model.number="selfForm.valid_days" type="number" class="zm-input" />
        </div>
        <div class="flex justify-end gap-2">
          <button class="zm-btn" @click="modalMode = 'none'">取消</button>
          <button class="zm-btn zm-btn-primary" @click="submitSelfSigned">立即签发</button>
        </div>
      </div>
    </div>

    <!-- 导出 -->
    <div v-if="exportModal.open" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-2xl p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>查看 / 导出证书 · {{ exportModal.name }}</span>
          <button @click="exportModal.open = false"><X class="h-4 w-4" /></button>
        </div>
        <div class="flex items-center justify-between">
          <span class="font-medium">证书链 (fullchain.pem)</span>
          <button class="zm-btn !py-1 text-[0.8125rem]" @click="copyText(exportModal.cert_pem)"><Copy class="h-3 w-3" /> 复制证书</button>
        </div>
        <textarea readonly :value="exportModal.cert_pem" rows="6" class="zm-input font-mono text-[0.8125rem]" />
        <div class="flex items-center justify-between">
          <span class="font-medium">私钥 (privkey.pem)</span>
          <button class="zm-btn !py-1 text-[0.8125rem]" @click="copyText(exportModal.key_pem)"><Copy class="h-3 w-3" /> 复制私钥</button>
        </div>
        <textarea readonly :value="exportModal.key_pem" rows="5" class="zm-input font-mono text-[0.8125rem]" />
      </div>
    </div>
  </div>
</template>
