<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import { Bell, Download, Globe, KeyRound, Lock, Palette, Power, RotateCw, ScrollText, Shield, ShieldAlert, ShieldCheck, Zap } from 'lucide-vue-next'
import { apiRequest, formatTimestamp } from '@/api/client'
import { useAuthStore } from '@/stores/auth'
import { useNodeStore } from '@/stores/node'
import { ACCENT_PRESETS, FONT_SIZE_PRESETS, THEME_PRESETS, useThemeStore } from '@/stores/theme'

interface AuditLogItem {
  id: number
  timestamp: number
  actor: string
  ip: string
  action: string
  target: string
  detail: string
}

const router = useRouter()
const auth = useAuthStore()
const theme = useThemeStore()
const nodeStore = useNodeStore()

const securityEntry = ref(auth.profile?.security_entry?.replace(/^\/+/, '') || '')
const currentPassword = ref('')
const newPassword = ref('')
const totpSetupData = ref<{ secret: string; otpauth_url: string } | null>(null)
const totpCode = ref('')
const auditLogs = ref<AuditLogItem[]>([])
const feedback = ref('')
const feedbackErr = ref('')

// Self-update, GitHub Acceleration Proxy & Notifications (Stage 4)
const manifestUrl = ref('')
const updateManifest = ref<{ version: string; changelog: string; download_url: string; sha256: string } | null>(null)
const updating = ref(false)

interface DownloadProxyConfig {
  github_proxy_prefix: string
  http_proxy: string
  fallback_direct: boolean
}

interface ProxyTestResult {
  reachable: boolean
  elapsed_ms: number
  tested_url: string
  detected_version: string
  message: string
}

const PROXY_PRESETS: { label: string; value: string; note: string }[] = [
  { label: '直连官方源', value: '', note: '海外 VPS 推荐' },
  { label: 'gh-proxy.com', value: 'https://gh-proxy.com/', note: '开源 gh-proxy 主节点' },
  { label: 'cdn.gh-proxy.com', value: 'https://cdn.gh-proxy.com/', note: '开源 gh-proxy CDN' },
  { label: 'edgeone.gh-proxy.com', value: 'https://edgeone.gh-proxy.com/', note: 'EdgeOne 国内节点' },
  { label: 'hk.gh-proxy.com', value: 'https://hk.gh-proxy.com/', note: '香港中转节点' },
  { label: 'ghfast.top', value: 'https://ghfast.top/', note: '国内镜像加速' },
]

interface PanelTlsConfig {
  enabled: boolean
  mode: 'ssl_cert' | 'self_signed' | 'manual'
  ssl_cert_id: string | null
  self_signed_hosts: string[]
  force_https: boolean
  bind_domain: string
  hsts: boolean
}

interface PanelTlsStatus {
  config: PanelTlsConfig
  active: boolean
  subject_names: string[]
  issuer: string
  not_before: number
  not_after: number
  cert_path: string
  detected_ips: string[]
}

interface SslCertOption {
  id: string
  name: string
  domains: string[]
  issuer: string
  provider: string
  not_before: number
  not_after: number
}

const tlsStatus = ref<PanelTlsStatus | null>(null)
const tlsForm = ref<PanelTlsConfig>({
  enabled: false,
  mode: 'self_signed',
  ssl_cert_id: null,
  self_signed_hosts: [],
  force_https: true,
  bind_domain: '',
  hsts: false,
})
const tlsSelfSignedInput = ref('')
const tlsManualCertPem = ref('')
const tlsManualKeyPem = ref('')
const savingTls = ref(false)
const tlsRedirectUrl = ref('')
const sslCertOptions = ref<SslCertOption[]>([])

const usableSslCerts = computed(() =>
  sslCertOptions.value.filter((c) => c.not_after > c.not_before),
)

const tlsDaysLeft = computed(() => {
  if (!tlsStatus.value?.not_after) return 0
  return Math.max(0, Math.floor((tlsStatus.value.not_after - Date.now() / 1000) / 86400))
})

const proxyCfg = ref<DownloadProxyConfig>({
  github_proxy_prefix: '',
  http_proxy: '',
  fallback_direct: true,
})
const testingProxy = ref(false)
const savingProxy = ref(false)
const proxyTestRes = ref<ProxyTestResult | null>(null)

const previewRewrittenUrl = computed(() => {
  const sample = 'https://github.com/zsancc/zmpanel/releases/latest/download/zmpanel-x86_64-unknown-linux-musl'
  const pfx = proxyCfg.value.github_proxy_prefix.trim()
  if (!pfx) return sample
  if (pfx.includes('{url}')) return pfx.replace('{url}', sample)
  if (pfx.includes('{no_scheme}')) return pfx.replace('{no_scheme}', sample.replace(/^https?:\/\//, ''))
  if (pfx.endsWith('?') || pfx.endsWith('=') || pfx.endsWith('&')) return `${pfx}${sample}`
  return `${pfx.replace(/\/+$/, '')}/${sample}`
})

const notifyCfg = ref({
  enabled: false,
  webhook_url: '',
  telegram_bot_token: '',
  telegram_chat_id: '',
  notify_on_ban: true,
  notify_on_node_offline: true,
  notify_on_ssl: true,
  notify_on_traffic: true,
  notify_on_cron: false,
  notify_on_website: false,
  notify_on_disk: false,
  traffic_reset_day: 1,
  traffic_limit_gib: 0,
})

const notifySwitches = [
  { key: 'notify_on_ban', label: '安全中心封禁 IP' },
  { key: 'notify_on_node_offline', label: '集群节点离线' },
  { key: 'notify_on_ssl', label: 'SSL 续期失败 / 手动证书将到期' },
  { key: 'notify_on_website', label: '网站连续崩溃' },
  { key: 'notify_on_disk', label: '磁盘使用达到 90%' },
  { key: 'notify_on_cron', label: '计划任务失败' },
  { key: 'notify_on_traffic', label: '月流量达到阈值' },
] as const

function setMsg(ok: string, err = '') {
  feedback.value = ok
  feedbackErr.value = err
}

async function saveSecurityEntry() {
  setMsg('')
  try {
    const newPath = await apiRequest<string>('/settings/security', {
      method: 'PUT',
      body: JSON.stringify({ security_entry: securityEntry.value }),
    })
    setMsg(`安全入口已实时生效：${window.location.origin}${newPath}（旧入口已立即失效，正在跳转...）`)
    setTimeout(() => {
      window.location.href = `${window.location.origin}${newPath}/#/settings`
    }, 1500)
  } catch (err: any) {
    setMsg('', err?.message || '修改安全入口失败')
  }
}

async function savePassword() {
  setMsg('')
  try {
    await apiRequest('/auth/password', {
      method: 'PUT',
      body: JSON.stringify({
        current_password: currentPassword.value,
        new_password: newPassword.value,
      }),
    })
    currentPassword.value = ''
    newPassword.value = ''
    setMsg('管理员密码修改成功，请重新登录。')
    setTimeout(() => {
      auth.logout().then(() => window.location.reload())
    }, 1200)
  } catch (err: any) {
    setMsg('', err?.message || '修改密码失败')
  }
}

async function startTotpSetup() {
  setMsg('')
  try {
    totpSetupData.value = await apiRequest<{ secret: string; otpauth_url: string }>(
      '/auth/totp/setup',
      { method: 'POST' },
    )
  } catch (err: any) {
    setMsg('', err?.message || '生成 2FA 密钥失败')
  }
}

async function enableTotp() {
  setMsg('')
  try {
    await apiRequest('/auth/totp/enable', {
      method: 'POST',
      body: JSON.stringify({ code: totpCode.value }),
    })
    totpSetupData.value = null
    totpCode.value = ''
    await auth.fetchMe()
    setMsg('TOTP 双因素认证已开启')
  } catch (err: any) {
    setMsg('', err?.message || '开启 2FA 失败')
  }
}

async function disableTotp() {
  const code = window.prompt('请输入当前 6 位 2FA 动态码以关闭双因素认证：')
  if (!code) return
  setMsg('')
  try {
    await apiRequest('/auth/totp/disable', {
      method: 'POST',
      body: JSON.stringify({ code }),
    })
    await auth.fetchMe()
    setMsg('TOTP 双因素认证已关闭')
  } catch (err: any) {
    setMsg('', err?.message || '关闭 2FA 失败')
  }
}

async function loadAuditLogs() {
  try {
    auditLogs.value = await apiRequest<AuditLogItem[]>('/system/audit?limit=60')
  } catch {
    auditLogs.value = []
  }
}

async function loadPanelTls() {
  try {
    const [st, certs] = await Promise.all([
      apiRequest<PanelTlsStatus>('/settings/tls'),
      apiRequest<SslCertOption[]>('/ssl/certs').catch(() => [] as SslCertOption[]),
    ])
    tlsStatus.value = st
    sslCertOptions.value = certs
    tlsForm.value = {
      enabled: st.config.enabled,
      mode: (st.config.mode as PanelTlsConfig['mode']) || 'self_signed',
      ssl_cert_id: st.config.ssl_cert_id || null,
      self_signed_hosts: [...(st.config.self_signed_hosts || [])],
      force_https: st.config.force_https ?? true,
      bind_domain: st.config.bind_domain || '',
      hsts: st.config.hsts ?? false,
    }
    const defaultHosts: string[] = []
    if (st.config.self_signed_hosts?.length) {
      defaultHosts.push(...st.config.self_signed_hosts)
    } else {
      const curHost = window.location.hostname
      if (curHost) defaultHosts.push(curHost)
      for (const ip of st.detected_ips || []) {
        if (!defaultHosts.includes(ip)) defaultHosts.push(ip)
      }
      if (!defaultHosts.includes('127.0.0.1')) defaultHosts.push('127.0.0.1')
    }
    tlsSelfSignedInput.value = defaultHosts.join(', ')
    if (!tlsForm.value.ssl_cert_id && usableSslCerts.value.length > 0) {
      tlsForm.value.ssl_cert_id = usableSslCerts.value[0].id
    }
  } catch {}
}

async function savePanelTls(regenerateSelfSigned = false) {
  savingTls.value = true
  tlsRedirectUrl.value = ''
  setMsg('')
  try {
    const hosts = tlsSelfSignedInput.value
      .split(/[\s,，;]+/)
      .map((s) => s.trim())
      .filter(Boolean)
    const wasHttps = window.location.protocol === 'https:'
    const res = await apiRequest<PanelTlsStatus>('/settings/tls', {
      method: 'PUT',
      body: JSON.stringify({
        enabled: tlsForm.value.enabled,
        mode: tlsForm.value.mode,
        ssl_cert_id: tlsForm.value.mode === 'ssl_cert' ? tlsForm.value.ssl_cert_id : null,
        self_signed_hosts: hosts,
        force_https: tlsForm.value.force_https,
        bind_domain: tlsForm.value.bind_domain.trim(),
        hsts: tlsForm.value.mode === 'self_signed' ? false : tlsForm.value.hsts,
        manual_cert_pem: tlsForm.value.mode === 'manual' && tlsManualCertPem.value.trim() ? tlsManualCertPem.value : null,
        manual_key_pem: tlsForm.value.mode === 'manual' && tlsManualKeyPem.value.trim() ? tlsManualKeyPem.value : null,
        regenerate_self_signed: regenerateSelfSigned,
      }),
    })
    tlsStatus.value = res
    tlsManualCertPem.value = ''
    tlsManualKeyPem.value = ''
    if (res.config.self_signed_hosts?.length) {
      tlsSelfSignedInput.value = res.config.self_signed_hosts.join(', ')
    }

    const targetHost = res.config.bind_domain
      ? window.location.port
        ? `${res.config.bind_domain}:${window.location.port}`
        : res.config.bind_domain
      : window.location.host
    const pathAndHash = `${window.location.pathname}${window.location.hash || '#/settings'}`

    if (res.active && (!wasHttps || (res.config.bind_domain && window.location.hostname.toLowerCase() !== res.config.bind_domain.toLowerCase()))) {
      const targetUrl = `https://${targetHost}${pathAndHash}`
      tlsRedirectUrl.value = targetUrl
      setMsg(
        `面板原生 HTTPS 已热生效（无需重启），1.5 秒后自动切换至 ${targetUrl}（若使用自签名证书，请在浏览器点「高级 → 继续前往」；应急关闭命令：zmpanel ssl off）`,
      )
      setTimeout(() => {
        window.location.href = targetUrl
      }, 1500)
    } else if (!res.active && wasHttps) {
      const targetUrl = `http://${window.location.host}${pathAndHash}`
      tlsRedirectUrl.value = targetUrl
      setMsg(`面板原生 HTTPS 已关闭，1.5 秒后切回 ${targetUrl}`)
      setTimeout(() => {
        window.location.href = targetUrl
      }, 1500)
    } else {
      setMsg(
        res.active
          ? `面板 HTTPS 证书已热更新生效（${res.issuer}，涵盖 ${res.subject_names.join(', ')}）`
          : '面板 HTTPS 配置已保存（当前未启用）',
      )
    }
  } catch (err: any) {
    setMsg('', err?.message || '保存面板 HTTPS 配置失败')
  } finally {
    savingTls.value = false
  }
}

async function loadProxyConfig() {
  try {
    proxyCfg.value = await apiRequest<DownloadProxyConfig>('/settings/proxy')
  } catch {}
}

async function saveProxy() {
  savingProxy.value = true
  setMsg('')
  try {
    const saved = await apiRequest<DownloadProxyConfig>('/settings/proxy', {
      method: 'PUT',
      body: JSON.stringify(proxyCfg.value),
    })
    proxyCfg.value = saved
    setMsg(
      saved.github_proxy_prefix
        ? `已保存 GitHub 加速代理前缀：${saved.github_proxy_prefix}（已同步至面板更新、Agent 批量更新、uv 安装与命令行 zmpanel upgrade）`
        : '已保存设置：当前使用官方 GitHub 直连',
    )
  } catch (err: any) {
    setMsg('', err?.message || '保存代理设置失败')
  } finally {
    savingProxy.value = false
  }
}

async function testProxyNow() {
  testingProxy.value = true
  proxyTestRes.value = null
  setMsg('')
  try {
    proxyTestRes.value = await apiRequest<ProxyTestResult>('/settings/proxy/test', {
      method: 'POST',
      body: JSON.stringify(proxyCfg.value),
    })
  } catch (err: any) {
    setMsg('', err?.message || '测速请求失败')
  } finally {
    testingProxy.value = false
  }
}

async function loadNotifyConfig() {
  try {
    notifyCfg.value = await apiRequest<typeof notifyCfg.value>('/notify/config')
  } catch {}
}

async function saveNotify() {
  setMsg('')
  try {
    await apiRequest('/notify/config', { method: 'PUT', body: JSON.stringify(notifyCfg.value) })
    setMsg('告警通知配置已保存（默认零外联，仅在开启后推送）')
  } catch (err: any) {
    setMsg('', err?.message || '保存告警配置失败')
  }
}

async function testNotify() {
  setMsg('')
  try {
    const res = await apiRequest<string>('/notify/test', { method: 'POST' })
    setMsg(`测试告警发送成功：${res}`)
  } catch (err: any) {
    setMsg('', err?.message || '测试推送失败')
  }
}

async function checkUpdate() {
  setMsg('')
  try {
    updateManifest.value = await apiRequest('/update/check', {
      method: 'POST',
      body: JSON.stringify({ manifest_url: manifestUrl.value.trim() }),
    })
    setMsg(`检测到发布版本 v${updateManifest.value?.version}`)
  } catch (err: any) {
    setMsg('', err?.message || '检查更新失败')
  }
}

async function applySelfUpdate() {
  if (!updateManifest.value) return
  if (!window.confirm(`确定下载校验 SHA256 并升级至 v${updateManifest.value.version} 吗？（旧版将自动备份为 .bak）`)) return
  updating.value = true
  setMsg('')
  try {
    const res = await apiRequest<string>('/update/apply', {
      method: 'POST',
      body: JSON.stringify({
        download_url: updateManifest.value.download_url,
        sha256: updateManifest.value.sha256,
        target_version: updateManifest.value.version,
      }),
    })
    setMsg(res)
  } catch (err: any) {
    setMsg('', err?.message || '执行自更新失败')
  } finally {
    updating.value = false
  }
}

async function triggerPower(target: 'panel' | 'server') {
  const tip =
    target === 'panel'
      ? '确定重启 zmpanel 面板服务吗？（约 2~3 秒后恢复）'
      : '危险操作：确定立即重启整台服务器系统吗？（30~60 秒中断）'
  if (!window.confirm(tip)) return
  setMsg('')
  try {
    const msg = await apiRequest<string>('/system/power', {
      method: 'POST',
      body: JSON.stringify({ target }),
    })
    setMsg(msg)
  } catch (err: any) {
    setMsg('', err?.message || '触发重启失败')
  }
}

onMounted(() => {
  securityEntry.value = auth.profile?.security_entry?.replace(/^\/+/, '') || ''
  loadAuditLogs()
  loadPanelTls()
  loadProxyConfig()
  loadNotifyConfig()
})
</script>

<template>
  <div class="space-y-5 max-w-5xl">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold">面板设置与安全</h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          完全离线本地配置 · 零遥测零上传 · 多套高颜值主题自由切换
        </p>
      </div>
      <div class="flex items-center gap-2">
        <button class="zm-btn text-xs" @click="triggerPower('panel')">
          <RotateCw class="h-3.5 w-3.5" style="color: var(--zm-accent)" /> 重启面板
        </button>
        <button class="zm-btn zm-btn-danger text-xs" @click="triggerPower('server')">
          <Power class="h-3.5 w-3.5" /> 重启服务器
        </button>
      </div>
    </div>

    <div
      v-if="nodeStore.isRemote"
      class="zm-card p-3 text-xs"
      style="border-color: rgba(245, 158, 11, 0.45); color: var(--zm-warning)"
    >
      提示：当前处于远程节点视图。安全入口、修改密码、2FA 与「面板原生 HTTPS」始终只作用于当前登录的主控面板；下方的「GitHub 代理加速」「告警通知」「操作审计日志」将直接作用于所选远程节点。
    </div>

    <div v-if="feedback" class="zm-card p-3 text-xs" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      {{ feedback }}
    </div>
    <div v-if="feedbackErr" class="zm-card p-3 text-xs" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      {{ feedbackErr }}
    </div>

    <!-- Themes -->
    <div class="zm-card p-5 space-y-4">
      <div class="flex items-center gap-2 font-semibold text-sm">
        <Palette class="h-4 w-4" style="color: var(--zm-accent)" />
        外观与多主题皮肤
      </div>
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-3">
        <button
          v-for="t in THEME_PRESETS"
          :key="t.id"
          class="flex items-center gap-3 rounded-xl p-3 text-left border transition cursor-pointer"
          :style="{
            borderColor: theme.themeId === t.id ? 'var(--zm-accent)' : 'var(--zm-border)',
            background: theme.themeId === t.id ? 'var(--zm-accent-soft)' : 'var(--zm-surface-elevated)',
          }"
          @click="theme.setTheme(t.id)"
        >
          <div
            class="h-11 w-14 shrink-0 rounded-lg overflow-hidden border flex"
            :style="{ background: t.previewBg, borderColor: 'rgba(128,128,128,0.28)' }"
          >
            <div
              class="w-4 h-full"
              :style="{ background: t.previewSidebar, borderRight: '1px solid rgba(128,128,128,0.24)' }"
            />
            <div class="flex-1 p-1.5 flex flex-col gap-1">
              <div class="h-2 rounded-sm" :style="{ background: t.previewSurface }" />
              <div class="flex-1 rounded-sm" :style="{ background: t.previewSurface }" />
            </div>
          </div>
          <div class="min-w-0">
            <div class="text-xs font-semibold">{{ t.name }}</div>
            <div class="text-[0.8125rem] truncate mt-0.5" style="color: var(--zm-text-muted)">
              {{ t.desc }}
            </div>
          </div>
        </button>
      </div>

      <div class="pt-1">
        <div class="text-xs font-medium mb-2" style="color: var(--zm-text-muted)">字体大小</div>
        <div class="flex flex-wrap gap-2.5">
          <button
            v-for="f in FONT_SIZE_PRESETS"
            :key="f.id"
            type="button"
            class="flex items-center gap-2 rounded-lg px-3.5 py-2 text-xs border cursor-pointer transition"
            :style="{
              borderColor: theme.fontSizeId === f.id ? 'var(--zm-accent)' : 'var(--zm-border)',
              background: theme.fontSizeId === f.id ? 'var(--zm-accent-soft)' : 'var(--zm-surface-elevated)',
              color: theme.fontSizeId === f.id ? 'var(--zm-accent)' : 'var(--zm-text)',
            }"
            @click="theme.setFontSize(f.id)"
          >
            <span class="font-semibold">{{ f.name }}</span>
            <span class="opacity-75">{{ f.desc }}</span>
          </button>
        </div>
      </div>

      <div class="pt-1">
        <div class="text-xs font-medium mb-2" style="color: var(--zm-text-muted)">主强调色</div>
        <div class="flex flex-wrap gap-2.5">
          <button
            v-for="a in ACCENT_PRESETS"
            :key="a.id"
            class="flex items-center gap-2 rounded-lg px-3 py-1.5 text-xs border cursor-pointer"
            :style="{
              borderColor: theme.accentId === a.id ? a.color : 'var(--zm-border)',
              background: theme.accentId === a.id ? a.soft : 'var(--zm-surface-elevated)',
            }"
            @click="theme.setAccent(a.id)"
          >
            <span class="h-3.5 w-3.5 rounded-full" :style="{ background: a.color }" />
            <span>{{ a.name }}</span>
          </button>
        </div>
      </div>
    </div>

    <!-- Security Settings -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="zm-card p-5 space-y-3">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <Shield class="h-4 w-4" style="color: var(--zm-accent)" />
          随机安全入口路径
        </div>
        <p class="text-xs" style="color: var(--zm-text-muted)">
          访问非安全入口路径将直接返回伪装 404，避免公网扫描器发现面板。修改后即时生效，无需重启。
        </p>
        <div class="flex items-center gap-2">
          <span class="text-xs font-mono opacity-60">/</span>
          <input v-model="securityEntry" class="zm-input font-mono text-xs" placeholder="zm_myentry" />
          <button class="zm-btn zm-btn-primary shrink-0 text-xs" @click="saveSecurityEntry">
            保存生效
          </button>
        </div>
      </div>

      <div class="zm-card p-5 space-y-3">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <Lock class="h-4 w-4" style="color: var(--zm-accent)" />
          修改管理员密码
        </div>
        <input v-model="currentPassword" type="password" class="zm-input text-xs" placeholder="当前密码" />
        <input v-model="newPassword" type="password" class="zm-input text-xs" placeholder="新密码（至少 8 位）" />
        <button class="zm-btn zm-btn-primary text-xs" @click="savePassword">更新密码</button>
      </div>
    </div>

    <!-- 2FA -->
    <div class="zm-card p-5 space-y-3">
      <div class="flex items-center justify-between">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <ShieldCheck class="h-4 w-4" style="color: var(--zm-accent)" />
          双因素认证（TOTP 2FA）
        </div>
        <span
          class="rounded-full px-2.5 py-0.5 text-xs font-semibold"
          :style="
            auth.profile?.totp_enabled
              ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
              : { background: 'var(--zm-surface-elevated)', color: 'var(--zm-text-muted)' }
          "
        >
          {{ auth.profile?.totp_enabled ? '已开启' : '未开启' }}
        </span>
      </div>

      <div v-if="!auth.profile?.totp_enabled && !totpSetupData">
        <button class="zm-btn zm-btn-primary text-xs" @click="startTotpSetup">
          <KeyRound class="h-3.5 w-3.5" /> 生成 2FA 密钥
        </button>
      </div>

      <div v-if="totpSetupData" class="space-y-2.5 rounded-lg p-3.5" style="background: var(--zm-surface-elevated)">
        <div class="text-xs">
          请在 Authenticator（Google Authenticator / Bitwarden / 1Password）中手动添加以下密钥：
        </div>
        <div class="font-mono text-sm font-bold tracking-wider select-all" style="color: var(--zm-accent)">
          {{ totpSetupData.secret }}
        </div>
        <div class="text-[0.8125rem] font-mono break-all opacity-70">
          {{ totpSetupData.otpauth_url }}
        </div>
        <div class="flex items-center gap-2 pt-1">
          <input v-model="totpCode" maxlength="6" class="zm-input !w-40 font-mono text-xs" placeholder="输入 6 位验证码" />
          <button class="zm-btn zm-btn-primary text-xs" @click="enableTotp">验证并开启</button>
        </div>
      </div>

      <div v-if="auth.profile?.totp_enabled">
        <button class="zm-btn zm-btn-danger text-xs" @click="disableTotp">关闭 2FA</button>
      </div>
    </div>

    <!-- Panel Native HTTPS (TLS) -->
    <div class="zm-card p-5 space-y-4 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <ShieldCheck v-if="tlsStatus?.active" class="h-4 w-4" style="color: var(--zm-badge-ok-fg)" />
          <ShieldAlert v-else class="h-4 w-4" style="color: var(--zm-warning)" />
          面板原生 HTTPS（TLS 加密访问 · 不依赖 Nginx）
        </div>
        <span
          class="rounded-full px-2.5 py-0.5 text-[0.8125rem] font-semibold"
          :style="
            tlsStatus?.active
              ? { background: 'rgba(16, 185, 129, 0.16)', color: '#10b981' }
              : { background: 'rgba(245, 158, 11, 0.16)', color: '#f59e0b' }
          "
        >
          {{ tlsStatus?.active ? '● 原生 HTTPS 已保护' : '⚠ 当前为 HTTP 明文传输' }}
        </span>
      </div>

      <p style="color: var(--zm-text-muted)">
        开启后，<code>zmpanel</code> 进程直接在原端口原生提供 TLS 加密，不依赖 Nginx（即使 Nginx 异常也能安全进面板）；开启同端口强制跳转后，明文 <code>http://</code> 访问会自动 308 跳转至 <code>https://</code>，登录 Cookie 自动附加 <code>Secure</code> 属性。
      </p>

      <div
        v-if="tlsStatus?.active"
        class="rounded-lg p-3 space-y-1"
        style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
      >
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="font-semibold">当前生效证书：{{ tlsStatus.issuer || '-' }}</span>
          <span class="font-mono text-[0.8125rem]" :style="{ color: tlsDaysLeft < 15 ? 'var(--zm-warning)' : 'var(--zm-badge-ok-fg)' }">
            剩余 {{ tlsDaysLeft }} 天（到期 {{ formatTimestamp(tlsStatus.not_after) }}）
          </span>
        </div>
        <div class="font-mono text-[0.8125rem] opacity-80 break-all">
          涵盖域名 / IP：{{ tlsStatus.subject_names?.join(', ') || '-' }}
        </div>
        <div v-if="tlsStatus.config.bind_domain" class="text-[0.8125rem]" style="color: var(--zm-badge-ok-fg)">
          已锁定访问域名：{{ tlsStatus.config.bind_domain }}（直接扫 IP 访问将返回伪装 404）
        </div>
      </div>

      <label class="flex items-center gap-2.5 cursor-pointer select-none font-medium">
        <input v-model="tlsForm.enabled" type="checkbox" />
        <span>开启面板原生 HTTPS（点击下方保存后同端口即时热生效，无需重启服务）</span>
      </label>

      <div v-if="tlsForm.enabled" class="space-y-3.5 pt-1">
        <!-- Certificate source mode selector -->
        <div class="flex flex-wrap gap-2">
          <button
            type="button"
            class="zm-btn text-xs"
            :class="{ 'zm-btn-primary': tlsForm.mode === 'ssl_cert' }"
            @click="tlsForm.mode = 'ssl_cert'"
          >
            关联 SSL 证书中心（域名全绿锁推荐）
          </button>
          <button
            type="button"
            class="zm-btn text-xs"
            :class="{ 'zm-btn-primary': tlsForm.mode === 'self_signed' }"
            @click="tlsForm.mode = 'self_signed'; tlsForm.hsts = false"
          >
            纯 IP / 域名一键自签名
          </button>
          <button
            type="button"
            class="zm-btn text-xs"
            :class="{ 'zm-btn-primary': tlsForm.mode === 'manual' }"
            @click="tlsForm.mode = 'manual'"
          >
            手动粘贴 PEM 证书
          </button>
        </div>

        <!-- Mode 1: SSL Center Cert -->
        <div
          v-if="tlsForm.mode === 'ssl_cert'"
          class="rounded-lg p-3.5 space-y-2.5"
          style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
        >
          <div class="flex flex-wrap items-center justify-between gap-2">
            <label class="font-medium">选择已签发的 SSL 证书（支持单域名与 *.domain 泛域名）：</label>
            <button type="button" class="zm-btn !py-1 !px-2 text-[0.8125rem]" @click="router.push('/ssl')">
              前往 SSL 证书中心申请 →
            </button>
          </div>
          <select v-model="tlsForm.ssl_cert_id" class="zm-input font-mono text-xs">
            <option :value="null" disabled>-- 请选择已签发落盘的证书 --</option>
            <option v-for="c in usableSslCerts" :key="c.id" :value="c.id">
              {{ c.name }} [{{ c.domains.join(', ') }}] ({{ c.issuer }})
            </option>
          </select>
          <div v-if="usableSslCerts.length === 0" class="text-[0.8125rem]" style="color: var(--zm-warning)">
            当前暂无已签发落盘的域名证书：可先去「SSL 证书中心」用 DNS-01 申请一张泛域名证书（如 <code>*.example.com</code>），或先切换为「纯 IP 一键自签名」立即加密。
          </div>
          <div v-else class="text-[0.8125rem] opacity-75">
            绑定后，SSL 证书中心 ACME 自动续期成功时会自动热刷新面板 TLS 证书，全程免重启；在用证书也受防误删保护。
          </div>
        </div>

        <!-- Mode 2: Self-Signed IP / Host SAN -->
        <div
          v-if="tlsForm.mode === 'self_signed'"
          class="rounded-lg p-3.5 space-y-2.5"
          style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
        >
          <div>
            <label class="block font-medium mb-1">写入证书 SAN 的公网/内网 IP 或域名（逗号分隔，已自动预填当前访问地址）：</label>
            <input
              v-model="tlsSelfSignedInput"
              class="zm-input font-mono text-xs"
              placeholder="例如 203.0.113.10, 127.0.0.1"
            />
          </div>
          <div class="text-[0.8125rem] opacity-75">
            自签名证书使用完整 TLS 1.3 加密（密码、Cookie 与终端按键均不可被窃听），因非公共 CA 签发，浏览器首次打开时点击一次「高级 → 继续前往」即可。
          </div>
        </div>

        <!-- Mode 3: Manual PEM -->
        <div
          v-if="tlsForm.mode === 'manual'"
          class="rounded-lg p-3.5 grid grid-cols-1 lg:grid-cols-2 gap-3"
          style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
        >
          <div>
            <label class="block font-medium mb-1">PEM 证书链 (fullchain.pem)</label>
            <textarea
              v-model="tlsManualCertPem"
              rows="5"
              class="zm-input font-mono text-[0.8125rem]"
              placeholder="-----BEGIN CERTIFICATE-----&#10;...（若已导入过，留空则沿用现有证书）"
            />
          </div>
          <div>
            <label class="block font-medium mb-1">PEM 私钥 (privkey.pem)</label>
            <textarea
              v-model="tlsManualKeyPem"
              rows="5"
              class="zm-input font-mono text-[0.8125rem]"
              placeholder="-----BEGIN PRIVATE KEY-----&#10;...（启用前自动严格校验与证书匹配）"
            />
          </div>
        </div>

        <!-- Security options -->
        <div class="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
          <div class="space-y-2">
            <label class="flex items-center gap-2 cursor-pointer">
              <input v-model="tlsForm.force_https" type="checkbox" />
              <span>同端口强制将明文 HTTP 自动 308 跳转至 HTTPS（防裸奔推荐）</span>
            </label>
            <label
              class="flex items-center gap-2"
              :class="tlsForm.mode === 'self_signed' ? 'opacity-45 cursor-not-allowed' : 'cursor-pointer'"
            >
              <input
                v-model="tlsForm.hsts"
                type="checkbox"
                :disabled="tlsForm.mode === 'self_signed'"
              />
              <span>开启 HSTS 严格传输安全头（仅限受信任域名证书，自签自动禁用防锁死）</span>
            </label>
          </div>
          <div>
            <label class="block mb-1 opacity-80">可选：仅允许绑定域名访问（留空不限，填后扫 IP 直接返回伪装 404）</label>
            <input
              v-model="tlsForm.bind_domain"
              class="zm-input font-mono text-xs"
              placeholder="可选，例如 p1.example.com（不含端口和 https://）"
            />
          </div>
        </div>
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3 pt-1">
        <div class="text-[0.8125rem] opacity-70">
          防自锁应急恢复：若因证书/域名误配无法访问，SSH 终端运行 <code>zmpanel ssl off</code> 即可一键恢复 HTTP。
        </div>
        <div class="flex items-center gap-2">
          <button
            v-if="tlsForm.enabled && tlsForm.mode === 'self_signed' && tlsStatus?.active"
            type="button"
            class="zm-btn text-xs"
            :disabled="savingTls"
            @click="savePanelTls(true)"
          >
            重新生成自签证书
          </button>
          <button
            type="button"
            class="zm-btn zm-btn-primary text-xs"
            :disabled="savingTls"
            @click="savePanelTls(false)"
          >
            {{ savingTls ? '校验并加载中...' : '保存并热生效' }}
          </button>
        </div>
      </div>

      <div
        v-if="tlsRedirectUrl"
        class="rounded-lg p-2.5 text-xs"
        style="background: var(--zm-accent-soft); border: 1px solid var(--zm-accent)"
      >
        若浏览器未自动跳转，请点击直达：<a :href="tlsRedirectUrl" class="underline font-mono font-semibold">{{ tlsRedirectUrl }}</a>
      </div>
    </div>

    <!-- GitHub Acceleration Proxy Prefix -->
    <div class="zm-card p-5 space-y-3.5 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <Globe class="h-4 w-4" style="color: var(--zm-accent)" />
          GitHub 下载加速与代理前缀（支持开源 gh-proxy 及自建代理站）
        </div>
        <span
          class="rounded-full px-2.5 py-0.5 text-[0.8125rem] font-medium"
          :style="
            proxyCfg.github_proxy_prefix
              ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
              : { background: 'var(--zm-surface-elevated)', color: 'var(--zm-text-muted)' }
          "
        >
          {{ proxyCfg.github_proxy_prefix ? '● 已启用代理前缀加速' : '当前直连 GitHub' }}
        </span>
      </div>

      <p style="color: var(--zm-text-muted)">
        代理前缀可加速面板、Agent 和 <code>uv</code> 下载。官方更新清单和校验文件通过 HTTPS 从 GitHub 独立获取，不经过此前缀。
      </p>

      <div>
        <div class="mb-1.5 opacity-75">快捷选择实测可用开源节点（点击填入，也可在下方直接输入你自建的代理站前缀）：</div>
        <div class="flex flex-wrap gap-1.5">
          <button
            v-for="p in PROXY_PRESETS"
            :key="p.label"
            type="button"
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem]"
            :class="{ 'zm-btn-primary': proxyCfg.github_proxy_prefix.replace(/\/+$/, '') === p.value.replace(/\/+$/, '') }"
            :title="p.note"
            @click="proxyCfg.github_proxy_prefix = p.value; proxyTestRes = null"
          >
            {{ p.label }}
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-3 gap-3">
        <div class="lg:col-span-2">
          <label class="block mb-1 opacity-75">
            GitHub 代理站前缀（兼容标准前缀、<code>{url}</code> 或 <code>{no_scheme}</code> 模板）
          </label>
          <input
            v-model="proxyCfg.github_proxy_prefix"
            class="zm-input font-mono"
            placeholder="例如 https://gh-proxy.com/ 或自建 https://gh.yourdomain.com/"
          />
        </div>
        <div>
          <label class="block mb-1 opacity-75">可选：通用出站 HTTP / SOCKS5 代理</label>
          <input
            v-model="proxyCfg.http_proxy"
            class="zm-input font-mono"
            placeholder="可选，如 http://127.0.0.1:7890"
          />
        </div>
      </div>

      <div
        class="rounded-lg px-3 py-2 font-mono text-[0.8125rem] break-all"
        style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
      >
        <span class="opacity-65">下载 URL 拼接预览：</span>{{ previewRewrittenUrl }}
      </div>

      <div class="flex flex-wrap items-center justify-between gap-3 pt-0.5">
        <label class="flex items-center gap-2 cursor-pointer">
          <input v-model="proxyCfg.fallback_direct" type="checkbox" />
          <span>代理节点临时故障或超时时，自动回退尝试 GitHub 官方直连</span>
        </label>
        <div class="flex items-center gap-2">
          <button class="zm-btn text-xs" :disabled="testingProxy" @click="testProxyNow">
            <Zap class="h-3.5 w-3.5" style="color: var(--zm-accent)" />
            {{ testingProxy ? '测速中...' : '测速验证' }}
          </button>
          <button class="zm-btn zm-btn-primary text-xs" :disabled="savingProxy" @click="saveProxy">
            {{ savingProxy ? '保存中...' : '保存代理设置' }}
          </button>
        </div>
      </div>

      <div
        v-if="proxyTestRes"
        class="rounded-lg p-3 text-xs space-y-1"
        :style="
          proxyTestRes.reachable
            ? { background: 'var(--zm-accent-soft)', border: '1px solid var(--zm-accent)', color: 'var(--zm-accent)' }
            : { background: 'rgba(239, 68, 68, 0.12)', border: '1px solid var(--zm-danger)', color: 'var(--zm-danger)' }
        "
      >
        <div class="font-semibold">{{ proxyTestRes.reachable ? '✓ ' : '✗ ' }}{{ proxyTestRes.message }}</div>
        <div class="font-mono text-[0.8125rem] opacity-80 break-all">实测地址: {{ proxyTestRes.tested_url }}</div>
      </div>
    </div>

    <!-- Self Update & Notifications -->
    <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
      <div class="zm-card p-5 space-y-3">
        <div class="flex items-center justify-between">
          <div class="flex items-center gap-2 font-semibold text-sm">
            <Download class="h-4 w-4" style="color: var(--zm-accent)" />
            面板自主检查更新（零后台外联）
          </div>
          <span class="font-mono opacity-70">当前 v{{ auth.profile?.version || '0.1.0' }}</span>
        </div>
        <p style="color: var(--zm-text-muted)">
          留空使用当前架构的官方清单。更新前会校验 SHA256 和程序版本，并备份旧版。自定义清单请仅使用可信来源。
        </p>
        <div class="flex gap-2">
          <input v-model="manifestUrl" class="zm-input font-mono" placeholder="留空使用 GitHub 官方清单" />
          <button class="zm-btn shrink-0" @click="checkUpdate">检查更新</button>
        </div>
        <div v-if="updateManifest" class="rounded-lg p-3 space-y-2" style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)">
          <div class="font-semibold">发现版本：v{{ updateManifest.version }}</div>
          <div class="opacity-80 whitespace-pre-wrap">{{ updateManifest.changelog }}</div>
          <div class="font-mono text-[0.75rem] opacity-75 break-all">下载源: {{ updateManifest.download_url }}</div>
          <div class="font-mono text-[0.75rem] opacity-65 break-all">SHA256: {{ updateManifest.sha256 }}</div>
          <button class="zm-btn zm-btn-primary text-xs" :disabled="updating" @click="applySelfUpdate">
            {{ updating ? '校验替换中...' : '立即安全升级' }}
          </button>
        </div>
      </div>

      <div class="zm-card p-5 space-y-3">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <Bell class="h-4 w-4" style="color: var(--zm-accent)" />
          告警通知（Webhook / Telegram）
        </div>
        <label class="flex items-center gap-2 cursor-pointer">
          <input v-model="notifyCfg.enabled" type="checkbox" /> 启用告警推送（默认关闭，保持零外联）
        </label>
        <div class="grid grid-cols-2 gap-2 text-xs">
          <label>流量重置日（UTC）
            <input v-model.number="notifyCfg.traffic_reset_day" type="number" min="1" max="31" class="zm-input" />
          </label>
          <label>收发合计告警阈值（GiB，0 关闭）
            <input v-model.number="notifyCfg.traffic_limit_gib" type="number" min="0" class="zm-input" />
          </label>
        </div>
        <p class="opacity-70 text-xs">短月取月底。更换重置日会切换至独立统计周期，不回算历史流量。</p>
        <input v-model="notifyCfg.webhook_url" class="zm-input font-mono" placeholder="Webhook URL (可选)" />
        <div class="grid grid-cols-2 gap-2">
          <input v-model="notifyCfg.telegram_bot_token" type="password" class="zm-input font-mono" placeholder="Telegram Bot Token" />
          <input v-model="notifyCfg.telegram_chat_id" class="zm-input font-mono" placeholder="Telegram Chat ID" />
        </div>
        <div class="grid grid-cols-2 gap-x-4 gap-y-1 text-xs" :class="{ 'opacity-50': !notifyCfg.enabled }">
          <label v-for="s in notifySwitches" :key="s.key" class="flex items-center gap-2 cursor-pointer">
            <input v-model="notifyCfg[s.key]" type="checkbox" :disabled="!notifyCfg.enabled" /> {{ s.label }}
          </label>
        </div>
        <div class="flex gap-2">
          <button class="zm-btn zm-btn-primary text-xs" @click="saveNotify">保存配置</button>
          <button class="zm-btn text-xs" @click="testNotify">发送测试通知</button>
        </div>
      </div>
    </div>

    <!-- Audit Logs -->
    <div class="zm-card p-5 space-y-3">
      <div class="flex items-center justify-between">
        <div class="flex items-center gap-2 font-semibold text-sm">
          <ScrollText class="h-4 w-4" style="color: var(--zm-accent)" />
          操作审计日志（最近 60 条）
        </div>
        <button class="zm-btn !py-1 text-xs" @click="loadAuditLogs">刷新</button>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); color: var(--zm-text-muted)">
              <th class="py-2 px-2">时间</th>
              <th class="py-2 px-2">操作人</th>
              <th class="py-2 px-2">来源 IP</th>
              <th class="py-2 px-2">动作</th>
              <th class="py-2 px-2">对象</th>
              <th class="py-2 px-2">详情</th>
            </tr>
          </thead>
          <tbody>
            <tr
              v-for="log in auditLogs"
              :key="log.id"
              class="border-b"
              style="border-color: var(--zm-border)"
            >
              <td class="py-1.5 px-2 whitespace-nowrap opacity-75">{{ formatTimestamp(log.timestamp) }}</td>
              <td class="py-1.5 px-2 font-medium">{{ log.actor }}</td>
              <td class="py-1.5 px-2 font-mono">{{ log.ip }}</td>
              <td class="py-1.5 px-2 font-mono" style="color: var(--zm-accent)">{{ log.action }}</td>
              <td class="py-1.5 px-2 font-mono max-w-[180px] truncate">{{ log.target }}</td>
              <td class="py-1.5 px-2">{{ log.detail }}</td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>
  </div>
</template>
