<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  FileCode2,
  FolderOpen,
  Globe,
  Play,
  Plus,
  RefreshCw,
  RotateCw,
  ScrollText,
  Square,
  Terminal,
  Trash2,
  X,
} from 'lucide-vue-next'
import CodeEditor from '@/components/CodeEditor.vue'
import AcmeOptionsFields from '@/components/ssl/AcmeOptionsFields.vue'
import ManualDnsDialog from '@/components/ssl/ManualDnsDialog.vue'
import { apiRequest } from '@/api/client'
import {
  acmeEligibleDomains,
  acmeOptionsPayload,
  MANUAL_DNS,
  type AcmeOptions,
  type SslCertificate,
} from '@/api/ssl'
import { useThemeStore } from '@/stores/theme'

type WebsiteKind = 'rust' | 'go' | 'python' | 'proxy' | 'static'

interface WebsiteWithRuntime {
  id: string
  name: string
  kind: WebsiteKind
  domains: string[]
  listen_port: number
  root_dir: string
  start_cmd: string
  env_vars: string
  python_venv?: string | null
  proxy_target?: string | null
  websocket_enabled: boolean
  spa_fallback: boolean
  ssl_cert_id?: string | null
  force_https: boolean
  auto_restart: boolean
  client_max_body_mb?: number | null
  custom_nginx?: string | null
  remark: string
  runtime_status: string
  pid?: number | null
  restart_count: number
  nginx_conf_path: string
  ssl_issuing: boolean
}

interface SslOption {
  id: string
  name: string
  domains: string[]
  not_before: number
  not_after: number
}

/** SSL 下拉框里「申请新证书」选项的值 */
const NEW_CERT = '__new__'

function defaultAcmeOptions(): AcmeOptions {
  return { provider: 'letsencrypt', acme_directory: '', challenge_type: 'http01', dns_mode: '' }
}

interface VenvOption {
  id: string
  name: string
  path: string
  python_version: string
}

const KIND_TABS: { id: 'all' | WebsiteKind; label: string }[] = [
  { id: 'all', label: '全部项目' },
  { id: 'rust', label: 'Rust 项目' },
  { id: 'go', label: 'Go 项目' },
  { id: 'python', label: 'Python 项目' },
  { id: 'proxy', label: '反向代理' },
  { id: 'static', label: 'HTML 纯静态' },
]

const KIND_LABELS: Record<WebsiteKind, string> = {
  rust: 'Rust',
  go: 'Go',
  python: 'Python',
  proxy: '反向代理',
  static: 'HTML 静态',
}

const router = useRouter()
const theme = useThemeStore()

const activeTab = ref<'all' | WebsiteKind>('all')
const sites = ref<WebsiteWithRuntime[]>([])
const sslCerts = ref<SslOption[]>([])
const pythonVenvs = ref<VenvOption[]>([])
const notice = ref('')
const errorMsg = ref('')

// Create / Edit modal
const modalOpen = ref(false)
const saving = ref(false)
/** 编辑前已绑定的证书：申请新证书成功前继续使用它 */
const originalCertId = ref('')
const acmeOptions = ref<AcmeOptions>(defaultAcmeOptions())
const manualDns = ref<{ cert: SslCertificate; siteId: string; forceHttps: boolean } | null>(null)
let issuingTimer: number | null = null
const form = ref({
  id: '' as string | undefined,
  name: '',
  kind: 'rust' as WebsiteKind,
  domainsText: '',
  listen_port: 8080,
  root_dir: '/opt/apps/demo',
  start_cmd: './app',
  env_vars: '',
  python_venv: '',
  proxy_target: 'http://127.0.0.1:8080',
  websocket_enabled: true,
  spa_fallback: false,
  ssl_cert_id: '',
  force_https: false,
  auto_restart: true,
  client_max_body_mb: '' as number | string,
  has_custom_nginx: false,
  reset_custom_nginx: false,
  remark: '',
})

// Nginx editor modal
const nginxModalOpen = ref(false)
const nginxSiteId = ref('')
const nginxSiteName = ref('')
const nginxContent = ref('')

// Logs modal
const logsModalOpen = ref(false)
const logsSiteId = ref('')
const logsTitle = ref('')
const logsContent = ref('')

const filteredSites = computed(() =>
  activeTab.value === 'all' ? sites.value : sites.value.filter((s) => s.kind === activeTab.value),
)

const formDomains = computed(() =>
  form.value.domainsText
    .split(/[\n,，\s]+/)
    .map((d) => d.trim())
    .filter(Boolean),
)
const acmeDomains = computed(() => acmeEligibleDomains(formDomains.value))
const wantsNewCert = computed(() => form.value.ssl_cert_id === NEW_CERT)

/** 有网站正在后台签发证书时定时刷新，签发结束后自动停止 */
function scheduleIssuingPoll() {
  const need = sites.value.some((s) => s.ssl_issuing)
  if (need && issuingTimer === null) {
    issuingTimer = window.setInterval(loadAll, 4000)
  } else if (!need && issuingTimer !== null) {
    window.clearInterval(issuingTimer)
    issuingTimer = null
  }
}

function showMsg(msg: string) {
  notice.value = msg
  errorMsg.value = ''
  setTimeout(() => {
    if (notice.value === msg) notice.value = ''
  }, 3500)
}

async function loadAll() {
  try {
    const [s, certs, uv] = await Promise.all([
      apiRequest<WebsiteWithRuntime[]>('/websites'),
      apiRequest<SslOption[]>('/ssl/certs').catch(() => []),
      apiRequest<{ venvs: VenvOption[] }>('/store/uv/overview').catch(() => ({ venvs: [] })),
    ])
    const wasIssuing = sites.value.filter((x) => x.ssl_issuing)
    sites.value = s
    // 只列出已签发的证书供直接绑定（未签发的绑定会被后端拒绝）
    sslCerts.value = certs.filter((c) => c.not_after > c.not_before)
    pythonVenvs.value = uv.venvs || []
    for (const previous of wasIssuing) {
      const site = s.find((x) => x.id === previous.id)
      if (site && !site.ssl_issuing) {
        if (site.ssl_cert_id && site.ssl_cert_id !== previous.ssl_cert_id) showMsg(`网站「${site.name}」的证书已签发并绑定`)
        else errorMsg.value = `网站「${site.name}」的新证书未绑定，请到「SSL 证书」查看日志`
      }
    }
    scheduleIssuingPoll()
  } catch (err: any) {
    errorMsg.value = err?.message || '加载网站列表失败'
  }
}

function openCreate(kind?: WebsiteKind) {
  const k = kind || (activeTab.value === 'all' ? 'rust' : activeTab.value)
  form.value = {
    id: undefined,
    name: '',
    kind: k,
    domainsText: '',
    listen_port: k === 'python' ? 8000 : 8080,
    root_dir: `/opt/apps/my-${k}-app`,
    start_cmd:
      k === 'rust'
        ? './target/release/app'
        : k === 'go'
          ? './server'
          : k === 'python'
            ? 'uvicorn main:app --host 127.0.0.1 --port 8000'
            : '',
    env_vars: '',
    python_venv: '',
    proxy_target: 'http://127.0.0.1:8080',
    websocket_enabled: true,
    spa_fallback: k === 'static',
    ssl_cert_id: '',
    force_https: false,
    auto_restart: true,
    client_max_body_mb: '',
    has_custom_nginx: false,
    reset_custom_nginx: false,
    remark: '',
  }
  originalCertId.value = ''
  acmeOptions.value = defaultAcmeOptions()
  modalOpen.value = true
}

function openEdit(site: WebsiteWithRuntime) {
  originalCertId.value = site.ssl_cert_id || ''
  acmeOptions.value = defaultAcmeOptions()
  form.value = {
    id: site.id,
    name: site.name,
    kind: site.kind,
    domainsText: site.domains.join('\n'),
    listen_port: site.listen_port,
    root_dir: site.root_dir,
    start_cmd: site.start_cmd,
    env_vars: site.env_vars,
    python_venv: site.python_venv || '',
    proxy_target: site.proxy_target || 'http://127.0.0.1:8080',
    websocket_enabled: site.websocket_enabled,
    spa_fallback: site.spa_fallback,
    ssl_cert_id: site.ssl_cert_id || '',
    force_https: site.force_https,
    auto_restart: site.auto_restart,
    client_max_body_mb: site.client_max_body_mb ?? '',
    has_custom_nginx: Boolean(site.custom_nginx && site.custom_nginx.trim()),
    reset_custom_nginx: false,
    remark: site.remark,
  }
  modalOpen.value = true
}

async function saveSite() {
  errorMsg.value = ''
  const domains = formDomains.value
  const bodyMbNum = Number(form.value.client_max_body_mb)
  const clientMaxBodyMb = Number.isFinite(bodyMbNum) && bodyMbNum > 0 ? Math.round(bodyMbNum) : null
  const newCert = wantsNewCert.value
  if (newCert && acmeDomains.value.length === 0) {
    errorMsg.value = '绑定域名里没有可申请证书的域名（IP 不能申请 ACME 证书，可改用自签名证书）'
    return
  }
  saving.value = true
  try {
    // 申请新证书时先保存网站：编辑场景继续用原证书，签发成功后再自动换绑
    const site = await apiRequest<WebsiteWithRuntime>('/websites', {
      method: 'POST',
      body: JSON.stringify({
        id: form.value.id,
        name: form.value.name,
        kind: form.value.kind,
        domains,
        listen_port: Number(form.value.listen_port) || 8080,
        root_dir: form.value.root_dir,
        start_cmd: form.value.start_cmd,
        env_vars: form.value.env_vars,
        python_venv: form.value.python_venv || null,
        proxy_target: form.value.proxy_target || null,
        websocket_enabled: form.value.websocket_enabled,
        spa_fallback: form.value.spa_fallback,
        ssl_cert_id: newCert ? originalCertId.value || null : form.value.ssl_cert_id || null,
        force_https: newCert && !originalCertId.value ? false : form.value.force_https,
        auto_restart: form.value.auto_restart,
        client_max_body_mb: clientMaxBodyMb,
        reset_custom_nginx: form.value.reset_custom_nginx,
        remark: form.value.remark,
      }),
    })
    modalOpen.value = false
    if (!newCert) {
      showMsg('网站配置已保存并生成 Nginx 站点文件')
      await loadAll()
      return
    }
    const manual = acmeOptions.value.challenge_type === 'dns01' && acmeOptions.value.dns_mode === MANUAL_DNS
    try {
      const cert = await apiRequest<SslCertificate>('/ssl/certs/acme', {
        method: 'POST',
        body: JSON.stringify({
          name: site.name,
          domains: acmeDomains.value,
          ...acmeOptionsPayload(acmeOptions.value),
          auto_renew: true,
          issue_now: !manual,
          bind_site_id: site.id,
          bind_force_https: form.value.force_https,
        }),
      })
      if (manual) {
        manualDns.value = { cert, siteId: site.id, forceHttps: form.value.force_https }
      } else {
        showMsg('网站已保存，证书正在后台签发，成功后自动绑定（进度见「SSL 证书」日志）')
      }
    } catch (err: any) {
      errorMsg.value = `网站已保存，但证书申请未提交：${err?.message || '未知错误'}。可在网站设置里重新选择「申请新证书」`
    }
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存网站失败'
  } finally {
    saving.value = false
  }
}

function onManualStarted() {
  manualDns.value = null
  showMsg('已提交验证，证书正在后台签发，成功后自动绑定')
  loadAll()
}

async function deleteSite(site: WebsiteWithRuntime) {
  if (!window.confirm(`确定删除网站「${site.name}」吗？（不会删除项目源码目录）`)) return
  try {
    await apiRequest(`/websites/${site.id}`, { method: 'DELETE' })
    showMsg(`已删除网站 ${site.name}`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除失败'
  }
}

async function runAction(site: WebsiteWithRuntime, action: 'start' | 'stop' | 'restart') {
  try {
    const msg = await apiRequest<string>(`/websites/${site.id}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    })
    showMsg(`${site.name}: ${msg}`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '进程操作失败'
  }
}

async function openNginxEditor(site: WebsiteWithRuntime) {
  try {
    nginxContent.value = await apiRequest<string>(`/websites/${site.id}/nginx`)
    nginxSiteId.value = site.id
    nginxSiteName.value = site.name
    nginxModalOpen.value = true
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 Nginx 配置失败'
  }
}

async function saveNginxConfig() {
  try {
    await apiRequest(`/websites/${nginxSiteId.value}/nginx`, {
      method: 'PUT',
      body: JSON.stringify({ content: nginxContent.value }),
    })
    nginxModalOpen.value = false
    showMsg('已保存自定义 Nginx 站点配置并热重载生效')
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存 Nginx 配置失败'
  }
}

async function resetNginxConfig() {
  if (!window.confirm('确定清除手写自定义配置，恢复为面板按站点参数自动生成的标准 Nginx 配置吗？')) return
  try {
    await apiRequest(`/websites/${nginxSiteId.value}/nginx`, {
      method: 'PUT',
      body: JSON.stringify({ content: '' }),
    })
    nginxModalOpen.value = false
    showMsg('已恢复为标准自动生成 Nginx 配置并热重载生效')
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '恢复默认配置失败'
  }
}

async function openLogs(site: WebsiteWithRuntime) {
  try {
    logsSiteId.value = site.id
    logsTitle.value = `${site.name} 运行与访问日志`
    logsContent.value = await apiRequest<string>(`/websites/${site.id}/logs?lines=250`)
    logsModalOpen.value = true
  } catch (err: any) {
    errorMsg.value = err?.message || '读取日志失败'
  }
}

async function refreshSiteLogs() {
  if (!logsSiteId.value) return
  try {
    logsContent.value = await apiRequest<string>(`/websites/${logsSiteId.value}/logs?lines=250`)
  } catch (err: any) {
    errorMsg.value = err?.message || '刷新日志失败'
  }
}

onMounted(loadAll)
onBeforeUnmount(() => {
  if (issuingTimer !== null) window.clearInterval(issuingTimer)
})
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold flex items-center gap-2">
          <Globe class="h-5 w-5" style="color: var(--zm-accent)" />
          网站管理
        </h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          精简聚焦：Rust / Go / Python（联动 uv）/ 反向代理 / HTML 纯静态 · 内置跨系统进程守护
        </p>
      </div>
      <div class="flex gap-2">
        <button class="zm-btn text-xs" @click="loadAll">
          <RefreshCw class="h-3.5 w-3.5" /> 刷新
        </button>
        <button class="zm-btn zm-btn-primary text-xs" @click="openCreate()">
          <Plus class="h-3.5 w-3.5" /> 添加站点
        </button>
      </div>
    </div>

    <!-- Category Tabs -->
    <div class="flex flex-wrap gap-2">
      <button
        v-for="tab in KIND_TABS"
        :key="tab.id"
        class="zm-btn !py-1.5 text-xs"
        :class="{ 'zm-btn-primary': activeTab === tab.id }"
        @click="activeTab = tab.id"
      >
        {{ tab.label }}
      </button>
    </div>

    <div v-if="notice" class="zm-card px-3.5 py-2 text-xs" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      {{ notice }}
    </div>
    <div v-if="errorMsg" class="zm-card px-3.5 py-2 text-xs" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      {{ errorMsg }}
    </div>

    <!-- Sites Table -->
    <div class="zm-card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">站点 / 域名</th>
              <th class="py-2.5 px-2">类型</th>
              <th class="py-2.5 px-2">运行状态</th>
              <th class="py-2.5 px-2">目录 / 目标</th>
              <th class="py-2.5 px-2">HTTPS / SSL</th>
              <th class="py-2.5 px-3 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="filteredSites.length === 0">
              <td colspan="6" class="py-12 text-center opacity-60">
                暂无网站项目，点击右上角「添加站点」快速创建 Rust / Go / Python / 反代 / 静态站点
              </td>
            </tr>
            <tr
              v-for="s in filteredSites"
              :key="s.id"
              class="border-b zm-hover"
              style="border-color: var(--zm-border)"
            >
              <td class="py-2.5 px-3">
                <div class="font-semibold flex items-center gap-1.5 flex-wrap">
                  <span>{{ s.name }}</span>
                  <span
                    v-if="s.client_max_body_mb"
                    class="rounded px-1.5 py-0.2 text-[0.75rem] font-mono opacity-80"
                    style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
                  >
                    上传≤{{ s.client_max_body_mb }}M
                  </span>
                  <span
                    v-if="s.custom_nginx && s.custom_nginx.trim()"
                    class="rounded px-1.5 py-0.2 text-[0.75rem]"
                    style="background: rgba(245, 158, 11, 0.14); color: var(--zm-warning)"
                  >
                    自定义Nginx
                  </span>
                </div>
                <div class="font-mono text-[0.8125rem] opacity-75">{{ s.domains.join(', ') }}</div>
              </td>
              <td class="py-2.5 px-2">
                <span class="rounded px-2 py-0.5 text-[0.8125rem] font-medium" style="background: var(--zm-accent-soft); color: var(--zm-accent)">
                  {{ KIND_LABELS[s.kind] }}
                </span>
              </td>
              <td class="py-2.5 px-2">
                <span
                  v-if="s.runtime_status === 'running'"
                  class="inline-flex items-center gap-1 font-medium"
                  style="color: var(--zm-badge-ok-fg)"
                >
                  ● 运行中 (PID {{ s.pid }})
                </span>
                <span
                  v-else-if="s.runtime_status === 'nginx'"
                  class="inline-flex items-center gap-1 opacity-80"
                >
                  ● Nginx 托管
                </span>
                <span v-else style="color: var(--zm-warning)">○ 已停止</span>
              </td>
              <td class="py-2.5 px-2 max-w-xs truncate font-mono opacity-80" :title="s.root_dir">
                <div>{{ s.root_dir }}</div>
                <div v-if="s.kind === 'proxy'" class="text-[0.8125rem]" style="color: var(--zm-info)">
                  → {{ s.proxy_target }}
                </div>
                <div v-else-if="s.kind !== 'static'" class="text-[0.8125rem] opacity-70">
                  端口 :{{ s.listen_port }}
                </div>
              </td>
              <td class="py-2.5 px-2">
                <span v-if="s.ssl_issuing" class="inline-flex items-center gap-1" style="color: var(--zm-accent)">
                  <RefreshCw class="h-3 w-3 animate-spin" /> 证书签发中
                </span>
                <span v-else-if="s.ssl_cert_id" class="font-medium" style="color: var(--zm-badge-ok-fg)">
                  已绑定 SSL<span v-if="s.force_https" class="opacity-80"> · 强制 HTTPS</span>
                </span>
                <span v-else class="opacity-50">仅 HTTP</span>
              </td>
              <td class="py-2.5 px-3 text-right space-x-1 whitespace-nowrap">
                <template v-if="s.kind === 'rust' || s.kind === 'go' || s.kind === 'python'">
                  <button
                    v-if="s.runtime_status !== 'running'"
                    class="zm-btn !py-1 !px-2 text-[0.8125rem]"
                    title="启动进程"
                    @click="runAction(s, 'start')"
                  >
                    <Play class="h-3.5 w-3.5" style="color: var(--zm-badge-ok-fg)" />
                  </button>
                  <button
                    v-else
                    class="zm-btn !py-1 !px-2 text-[0.8125rem]"
                    title="停止进程"
                    @click="runAction(s, 'stop')"
                  >
                    <Square class="h-3 w-3 text-rose-400" />
                  </button>
                  <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="重启" @click="runAction(s, 'restart')">
                    <RotateCw class="h-3 w-3" />
                  </button>
                </template>
                <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="运行与 Nginx 访问/错误日志" @click="openLogs(s)">
                  <ScrollText class="h-3 w-3" />
                </button>
                <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" title="Nginx 配置" @click="openNginxEditor(s)">
                  <FileCode2 class="h-3 w-3" /> 配置
                </button>
                <button
                  class="zm-btn !py-1 !px-2 text-[0.8125rem]"
                  title="打开目录终端"
                  @click="router.push({ path: '/terminal', query: { cwd: s.root_dir } })"
                >
                  <Terminal class="h-3 w-3" />
                </button>
                <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" @click="openEdit(s)">设置</button>
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-[0.8125rem]" @click="deleteSite(s)">
                  <Trash2 class="h-3 w-3" />
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Create / Edit Modal -->
    <div v-if="modalOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 overflow-y-auto">
      <div class="zm-card w-full max-w-2xl p-5 space-y-4 my-auto">
        <div class="flex items-center justify-between">
          <div class="font-semibold text-sm">{{ form.id ? '编辑网站' : '添加网站项目' }}</div>
          <button class="opacity-60 hover:opacity-100 cursor-pointer" @click="modalOpen = false">
            <X class="h-4 w-4" />
          </button>
        </div>

        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div>
            <label class="block mb-1 opacity-75">项目名称</label>
            <input v-model="form.name" class="zm-input" placeholder="例如：my-rust-api" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">项目类型</label>
            <select v-model="form.kind" class="zm-input">
              <option value="rust">Rust 项目（单二进制 + 进程守护）</option>
              <option value="go">Go 项目（单二进制 + 进程守护）</option>
              <option value="python">Python 项目（uv 虚拟环境 + 进程守护）</option>
              <option value="proxy">反向代理</option>
              <option value="static">HTML 纯静态</option>
            </select>
          </div>
          <div class="sm:col-span-2">
            <label class="block mb-1 opacity-75">绑定域名（每行或逗号分隔）</label>
            <input v-model="form.domainsText" class="zm-input font-mono" placeholder="api.example.com" />
          </div>
          <div class="sm:col-span-2">
            <label class="block mb-1 opacity-75">项目根目录（不存在时自动创建）</label>
            <input v-model="form.root_dir" class="zm-input font-mono" placeholder="/opt/apps/demo" />
          </div>

          <template v-if="form.kind === 'rust' || form.kind === 'go' || form.kind === 'python'">
            <div>
              <label class="block mb-1 opacity-75">后端监听端口（供 Nginx 反代）</label>
              <input v-model.number="form.listen_port" type="number" class="zm-input font-mono" />
            </div>
            <div v-if="form.kind === 'python'">
              <label class="block mb-1 opacity-75">Python 虚拟环境（联动 uv）</label>
              <select v-model="form.python_venv" class="zm-input">
                <option value="">使用系统默认 Python</option>
                <option v-for="v in pythonVenvs" :key="v.id" :value="v.path">
                  {{ v.name }} ({{ v.python_version }}) - {{ v.path }}
                </option>
              </select>
            </div>
            <div class="sm:col-span-2">
              <label class="block mb-1 opacity-75">启动命令（直接参数执行，无需 bash 包装）</label>
              <input v-model="form.start_cmd" class="zm-input font-mono" placeholder="./server --port 8080" />
            </div>
            <div class="sm:col-span-2">
              <label class="block mb-1 opacity-75">环境变量（每行 KEY=VALUE）</label>
              <textarea v-model="form.env_vars" rows="2" class="zm-input font-mono" placeholder="RUST_LOG=info" />
            </div>
          </template>

          <div v-if="form.kind === 'proxy'" class="sm:col-span-2">
            <label class="block mb-1 opacity-75">上游目标地址 (proxy_pass)</label>
            <input v-model="form.proxy_target" class="zm-input font-mono" placeholder="http://127.0.0.1:8080" />
          </div>

          <div>
            <label class="block mb-1 opacity-75">SSL 证书</label>
            <select v-model="form.ssl_cert_id" class="zm-input">
              <option value="">暂不绑定（仅 HTTP）</option>
              <option :value="NEW_CERT">＋ 申请新证书（保存后自动签发并绑定）</option>
              <option v-for="c in sslCerts" :key="c.id" :value="c.id">
                {{ c.name }} ({{ c.domains.join(', ') }})
              </option>
            </select>
          </div>
          <div>
            <label class="block mb-1 opacity-75">单站点上传上限 (MB，留空继承全局设置)</label>
            <input
              v-model="form.client_max_body_mb"
              type="number"
              min="0"
              max="4096"
              class="zm-input font-mono"
              placeholder="留空继承 Nginx 全局上限 (默认 50MB)"
            />
          </div>
          <div
            v-if="wantsNewCert"
            class="sm:col-span-2 rounded-lg p-3 space-y-2"
            style="border: 1px solid var(--zm-border); background: var(--zm-surface-elevated)"
          >
            <div class="opacity-80">
              将为以下域名申请证书：
              <span class="font-mono">{{ acmeDomains.join(', ') || '（请先填写绑定域名）' }}</span>
            </div>
            <AcmeOptionsFields v-model="acmeOptions" :domains="acmeDomains" />
          </div>
          <div class="sm:col-span-2 flex flex-wrap items-center gap-4 pt-1">
            <label class="flex items-center gap-1.5 cursor-pointer">
              <input v-model="form.force_https" type="checkbox" /> 强制 HTTPS
            </label>
            <label v-if="form.kind !== 'static'" class="flex items-center gap-1.5 cursor-pointer">
              <input v-model="form.websocket_enabled" type="checkbox" /> WebSocket
            </label>
            <label v-if="form.kind === 'static'" class="flex items-center gap-1.5 cursor-pointer">
              <input v-model="form.spa_fallback" type="checkbox" /> SPA 路由回退
            </label>
          </div>
          <div
            v-if="form.has_custom_nginx"
            class="sm:col-span-2 rounded-lg p-3 space-y-1.5"
            style="background: rgba(245, 158, 11, 0.12); border: 1px solid rgba(245, 158, 11, 0.35)"
          >
            <div class="font-medium" style="color: var(--zm-warning)">
              当前站点正在使用手动编辑的「自定义 Nginx 配置」
            </div>
            <label class="flex items-center gap-2 cursor-pointer opacity-90">
              <input v-model="form.reset_custom_nginx" type="checkbox" />
              <span>按上方表单参数重新生成标准 Nginx 配置（取消勾选则保留您手写的自定义配置）</span>
            </label>
          </div>
        </div>

        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" :disabled="saving" @click="modalOpen = false">取消</button>
          <button class="zm-btn zm-btn-primary" :disabled="saving" @click="saveSite">
            {{ saving ? '保存中...' : wantsNewCert ? '保存并申请证书' : '保存站点' }}
          </button>
        </div>
      </div>
    </div>

    <ManualDnsDialog
      v-if="manualDns"
      :cert="manualDns.cert"
      :bind-site-id="manualDns.siteId"
      :bind-force-https="manualDns.forceHttps"
      @close="manualDns = null"
      @started="onManualStarted"
    />

    <!-- Nginx Config Editor Modal -->
    <div v-if="nginxModalOpen" class="fixed inset-0 z-50 flex flex-col p-4 bg-black/70">
      <div class="zm-card flex-1 flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-4 py-2.5 border-b" style="border-color: var(--zm-border)">
          <span class="text-xs font-semibold">Nginx 站点配置 · {{ nginxSiteName }}</span>
          <div class="flex gap-2">
            <button class="zm-btn !py-1 text-xs" @click="resetNginxConfig">恢复默认生成配置</button>
            <button class="zm-btn zm-btn-primary !py-1 text-xs" @click="saveNginxConfig">保存配置</button>
            <button class="zm-btn !py-1 text-xs" @click="nginxModalOpen = false">关闭</button>
          </div>
        </div>
        <div class="flex-1 min-h-0 p-2">
          <CodeEditor v-model="nginxContent" filename="site.conf" :dark="theme.isDark()" @save="saveNginxConfig" />
        </div>
      </div>
    </div>

    <!-- Site Logs Modal -->
    <div v-if="logsModalOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div class="zm-card w-full max-w-4xl h-[75vh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-4 py-2.5 border-b" style="border-color: var(--zm-border)">
          <span class="text-xs font-semibold">{{ logsTitle }}</span>
          <div class="flex items-center gap-2">
            <button class="zm-btn !py-1 text-xs" @click="refreshSiteLogs">
              <RefreshCw class="h-3 w-3" /> 刷新日志
            </button>
            <button class="zm-btn !py-1 text-xs" @click="logsModalOpen = false">关闭</button>
          </div>
        </div>
        <pre
          class="flex-1 overflow-auto p-4 text-xs font-mono m-0"
          style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
        >{{ logsContent }}</pre>
      </div>
    </div>
  </div>
</template>
