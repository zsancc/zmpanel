<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  ArrowRightCircle,
  CheckCircle2,
  Copy,
  Download,
  ExternalLink,
  HardDriveUpload,
  Link2,
  PenLine,
  Plus,
  RefreshCw,
  RotateCcw,
  Search,
  Send,
  Server,
  ShieldAlert,
  Terminal,
  Trash2,
  UploadCloud,
  X,
} from 'lucide-vue-next'
import { apiRequest, apiUrl, formatBytes, formatTimestamp, getBasePath, getStoredToken } from '@/api/client'
import { useNodeStore } from '@/stores/node'
import { copyTextToClipboard } from '@/utils/clipboard'

interface ClusterNodeRecord {
  id: string
  name: string
  group_name: string
  hostname: string
  os_name: string
  arch: string
  agent_version: string
  status: string
  cpu_usage: number
  mem_used_pct: number
  mem_total_bytes: number
  agent_rss_bytes: number
  net_rx_month: number
  net_tx_month: number
  last_seen: number
  panel_url: string
  access_scope: string
}

interface ClusterJobResult {
  node_id: string
  node_name: string
  success: boolean
  duration_ms: number
  output: string
}

interface ClusterJobRecord {
  id: string
  action: string
  payload_summary: string
  created_at: number
  results: ClusterJobResult[]
}

interface MasterBackupRecord {
  id: string
  node_id: string
  node_name: string
  name: string
  file_path: string
  size_bytes: number
  sha256: string
  summary: string
  created_at: number
}

interface ClusterLinkConfig {
  enabled: boolean
  master_url: string
  backup_master_url: string
  node_id: string
  node_token: string
  public_panel_url: string
  access_scope: 'full' | 'monitor_only'
  allow_insecure_tls: boolean
}

interface ClusterLinkStatus {
  config: ClusterLinkConfig
  connected: boolean
  active_master_url: string
  last_error: string
}

const router = useRouter()
const nodeStore = useNodeStore()

const activeTab = ref<'nodes' | 'backups' | 'jobs' | 'link'>('nodes')
const nodes = ref<ClusterNodeRecord[]>([])
const jobs = ref<ClusterJobRecord[]>([])
const masterBackups = ref<MasterBackupRecord[]>([])
const selectedIds = ref<string[]>([])
const searchQuery = ref('')
const activeGroup = ref('ALL')
const busy = ref(false)
const notice = ref('')
const errorMsg = ref('')

// Create node modal
const createOpen = ref(false)
const createForm = ref({ name: '', group_name: '生产服务器', panel_url: '' })
const createdCred = ref<{
  node_id: string
  token: string
  ws_url: string
  cmd: string
  join_code: string
} | null>(null)

// Edit node modal
const editNodeTarget = ref<{ id: string; name: string; group_name: string; panel_url: string } | null>(null)

// Batch modals
const batchCmdText = ref('')
const batchUpdateOpen = ref(false)
const fetchingAgentManifest = ref(false)
const selfUpdateForm = ref({
  auto_official: true,
  download_url: '',
  sha256: '',
  target_version: '',
})

// Push restore modal
const restoreTarget = ref<{ backup: MasterBackupRecord | null; targetNodeId: string; restoreDir: string }>({
  backup: null,
  targetNodeId: '',
  restoreDir: '',
})

// Dual-role outbound cluster link (Full panel -> upstream Master)
const linkStatus = ref<ClusterLinkStatus | null>(null)
const linkForm = ref<ClusterLinkConfig>({
  enabled: false,
  master_url: '',
  backup_master_url: '',
  node_id: '',
  node_token: '',
  public_panel_url: '',
  access_scope: 'full',
  allow_insecure_tls: false,
})
const joinCodeInput = ref('')
const savingLink = ref(false)

const onlineNodes = computed(() => nodes.value.filter((n) => n.status === 'online'))

const allGroups = computed(() => {
  const set = new Set<string>()
  for (const n of nodes.value) {
    set.add(n.group_name || '默认分组')
  }
  return Array.from(set)
})

const filteredNodes = computed(() => {
  const q = searchQuery.value.trim().toLowerCase()
  return nodes.value.filter((n) => {
    if (activeGroup.value !== 'ALL' && (n.group_name || '默认分组') !== activeGroup.value) {
      return false
    }
    if (!q) return true
    return (
      n.name.toLowerCase().includes(q) ||
      n.group_name.toLowerCase().includes(q) ||
      n.hostname.toLowerCase().includes(q) ||
      n.os_name.toLowerCase().includes(q) ||
      n.id.toLowerCase().includes(q)
    )
  })
})

function isIpHostname(host: string): boolean {
  return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || host.includes(':')
}

function encodeJoinCode(payload: Record<string, any>): string {
  const json = JSON.stringify(payload)
  const bytes = new TextEncoder().encode(json)
  let bin = ''
  bytes.forEach((b) => (bin += String.fromCharCode(b)))
  return `zmlink://${btoa(bin)}`
}

function decodeJoinCode(raw: string): Record<string, any> {
  const trimmed = raw.trim()
  const b64 = trimmed.startsWith('zmlink://') ? trimmed.slice('zmlink://'.length) : trimmed
  const bin = atob(b64)
  const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0))
  return JSON.parse(new TextDecoder().decode(bytes))
}

async function loadAll() {
  try {
    const [n, b, j, l] = await Promise.all([
      apiRequest<ClusterNodeRecord[]>('/cluster/nodes'),
      apiRequest<MasterBackupRecord[]>('/cluster/backups'),
      apiRequest<ClusterJobRecord[]>('/cluster/jobs'),
      apiRequest<ClusterLinkStatus>('/cluster/link').catch(() => null),
    ])
    nodes.value = n
    masterBackups.value = b
    jobs.value = j
    if (l) {
      linkStatus.value = l
      linkForm.value = {
        enabled: l.config.enabled,
        master_url: l.config.master_url || '',
        backup_master_url: l.config.backup_master_url || '',
        node_id: l.config.node_id || '',
        node_token: l.config.node_token || '',
        public_panel_url:
          l.config.public_panel_url || `${window.location.origin}${getBasePath()}`,
        access_scope: l.config.access_scope === 'monitor_only' ? 'monitor_only' : 'full',
        allow_insecure_tls: !!l.config.allow_insecure_tls,
      }
    }
    nodeStore.loadNodes()
  } catch (err: any) {
    errorMsg.value = err?.message || '加载节点集群失败'
  }
}

async function createNode() {
  errorMsg.value = ''
  try {
    const res = await apiRequest<{
      node: ClusterNodeRecord
      node_token: string
      agent_ws_path: string
      github_proxy_prefix?: string
    }>('/cluster/nodes', {
      method: 'POST',
      body: JSON.stringify({
        name: createForm.value.name,
        group_name: createForm.value.group_name,
        panel_url: createForm.value.panel_url.trim() || undefined,
      }),
    })
    const proto = window.location.protocol === 'https:' ? 'wss:' : 'ws:'
    const wsUrlFull = `${proto}//${window.location.host}${res.agent_ws_path}`
    const allowInsecure =
      window.location.protocol === 'https:' && isIpHostname(window.location.hostname)
    const joinCode = encodeJoinCode({
      master_url: wsUrlFull,
      node_id: res.node.id,
      node_token: res.node_token,
      allow_insecure_tls: allowInsecure,
    })

    const rawScriptUrl = 'https://raw.githubusercontent.com/zsancc/zmpanel/main/scripts/install.sh'
    const pfx = (res.github_proxy_prefix || '').trim()
    let scriptUrl = rawScriptUrl
    if (pfx) {
      if (pfx.includes('{url}')) {
        scriptUrl = pfx.replace('{url}', rawScriptUrl)
      } else if (pfx.includes('{no_scheme}')) {
        scriptUrl = pfx.replace('{no_scheme}', rawScriptUrl.replace(/^https?:\/\//, ''))
      } else if (pfx.endsWith('?') || pfx.endsWith('=') || pfx.endsWith('&')) {
        scriptUrl = `${pfx}${rawScriptUrl}`
      } else {
        scriptUrl = `${pfx.replace(/\/+$/, '')}/${rawScriptUrl}`
      }
    }
    const quoteArg = (value: string) => "'" + value.replaceAll("'", "'\\''") + "'"
    const proxyArg = pfx ? ' --gh-proxy ' + quoteArg(pfx) : ''
    const cmd = 'curl -fsSL -- ' + quoteArg(scriptUrl) + ' | sudo bash -s -- --mode agent --master-url ' + quoteArg(wsUrlFull) + ' --node-id ' + quoteArg(res.node.id) + ' --prompt-node-token' + proxyArg
    createdCred.value = {
      node_id: res.node.id,
      token: res.node_token,
      ws_url: wsUrlFull,
      cmd,
      join_code: joinCode,
    }
    createForm.value.name = ''
    createForm.value.panel_url = ''
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '创建节点失败'
  }
}

async function saveEditNode() {
  if (!editNodeTarget.value) return
  errorMsg.value = ''
  try {
    await apiRequest(`/cluster/nodes/${editNodeTarget.value.id}`, {
      method: 'PUT',
      body: JSON.stringify({
        name: editNodeTarget.value.name,
        group_name: editNodeTarget.value.group_name,
        panel_url: editNodeTarget.value.panel_url,
      }),
    })
    editNodeTarget.value = null
    notice.value = '节点信息已更新'
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '更新节点失败'
  }
}

function enterRemoteNode(n: ClusterNodeRecord) {
  nodeStore.selectNode(n.id)
  router.push('/')
}

async function removeNode(n: ClusterNodeRecord) {
  if (!window.confirm(`确定移除节点「${n.name}」吗？（仅从主控移除，不影响目标服务器运行）`)) return
  await apiRequest(`/cluster/nodes/${n.id}`, { method: 'DELETE' })
  selectedIds.value = selectedIds.value.filter((id) => id !== n.id)
  if (nodeStore.activeNodeId === n.id) {
    nodeStore.resetToLocal()
  }
  await loadAll()
}

function applyJoinCode() {
  errorMsg.value = ''
  try {
    const parsed = decodeJoinCode(joinCodeInput.value)
    if (!parsed.master_url || !parsed.node_id || !parsed.node_token) {
      throw new Error('接入码缺少必要字段')
    }
    linkForm.value.enabled = true
    linkForm.value.master_url = String(parsed.master_url)
    linkForm.value.node_id = String(parsed.node_id)
    linkForm.value.node_token = String(parsed.node_token)
    if (typeof parsed.allow_insecure_tls === 'boolean') {
      linkForm.value.allow_insecure_tls = parsed.allow_insecure_tls
    }
    if (!linkForm.value.public_panel_url) {
      linkForm.value.public_panel_url = `${window.location.origin}${getBasePath()}`
    }
    joinCodeInput.value = ''
    notice.value = '接入码解析成功！请确认权限等级与本机直连地址后，点击「保存并立即连接主控」。'
  } catch (err: any) {
    errorMsg.value = `解析接入码失败：${err?.message || '请检查是否完整复制了 zmlink://... 接入码'}`
  }
}

async function saveClusterLink() {
  savingLink.value = true
  errorMsg.value = ''
  notice.value = ''
  try {
    const res = await apiRequest<ClusterLinkStatus>('/cluster/link', {
      method: 'PUT',
      body: JSON.stringify(linkForm.value),
    })
    linkStatus.value = res
    notice.value = res.config.enabled
      ? '已保存并热启动后台反向连接协程（本机独立面板保持照常运行），2 秒后自动刷新连通状态...'
      : '已断开与上级主控的连接并恢复纯单机模式'
    setTimeout(() => {
      apiRequest<ClusterLinkStatus>('/cluster/link')
        .then((s) => (linkStatus.value = s))
        .catch(() => {})
    }, 2200)
  } catch (err: any) {
    errorMsg.value = err?.message || '保存上级主控接入配置失败'
  } finally {
    savingLink.value = false
  }
}

async function batchUpdateSoftware(pkg: string) {
  if (selectedIds.value.length === 0) {
    errorMsg.value = '请先勾选至少一个在线节点'
    return
  }
  if (!window.confirm(`确定向选中的 ${selectedIds.value.length} 台节点并发推送「更新 ${pkg}」吗？`)) return
  busy.value = true
  errorMsg.value = ''
  try {
    const job = await apiRequest<ClusterJobRecord>('/cluster/batch/update-software', {
      method: 'POST',
      body: JSON.stringify({ node_ids: selectedIds.value, package: pkg }),
    })
    const okCnt = job.results.filter((r) => r.success).length
    notice.value = `批量更新 ${pkg} 已完成：成功 ${okCnt}/${job.results.length} 台（可在「批量任务日志」查看每台详细输出）`
    activeTab.value = 'jobs'
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '批量软件更新失败'
  } finally {
    busy.value = false
  }
}

async function batchExecCommand() {
  if (selectedIds.value.length === 0 || !batchCmdText.value.trim()) {
    errorMsg.value = '请勾选目标节点并输入命令'
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const job = await apiRequest<ClusterJobRecord>('/cluster/batch/exec', {
      method: 'POST',
      body: JSON.stringify({ node_ids: selectedIds.value, command: batchCmdText.value }),
    })
    const okCnt = job.results.filter((r) => r.success).length
    notice.value = `批量命令执行完毕：成功 ${okCnt}/${job.results.length} 台`
    activeTab.value = 'jobs'
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '批量下发失败'
  } finally {
    busy.value = false
  }
}

async function fillLatestAgentManifest() {
  fetchingAgentManifest.value = true
  errorMsg.value = ''
  try {
    const m = await apiRequest<{ version: string; download_url: string; sha256: string }>('/update/check', {
      method: 'POST',
      body: JSON.stringify({ manifest_url: '' }),
    })
    selfUpdateForm.value = {
      ...selfUpdateForm.value,
      target_version: m.version,
      download_url: selfUpdateForm.value.auto_official ? '' : m.download_url,
      sha256: selfUpdateForm.value.auto_official ? '' : m.sha256,
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '拉取最新清单失败（可在系统设置配置 GitHub 代理前缀）'
  } finally {
    fetchingAgentManifest.value = false
  }
}

async function batchSelfUpdate() {
  if (selectedIds.value.length === 0) {
    errorMsg.value = '请先勾选要升级的节点'
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const payload = selfUpdateForm.value.auto_official
      ? {
          node_ids: selectedIds.value,
          auto_official: true,
          target_version: selfUpdateForm.value.target_version.trim(),
          download_url: '',
          sha256: '',
        }
      : {
          node_ids: selectedIds.value,
          auto_official: false,
          target_version: selfUpdateForm.value.target_version.trim(),
          download_url: selfUpdateForm.value.download_url.trim(),
          sha256: selfUpdateForm.value.sha256.trim(),
        }
    const job = await apiRequest<ClusterJobRecord>('/cluster/batch/self-update', {
      method: 'POST',
      body: JSON.stringify(payload),
    })
    batchUpdateOpen.value = false
    const okCnt = job.results.filter((r) => r.success).length
    notice.value = `批量自更新推送完成：成功 ${okCnt}/${job.results.length} 台`
    activeTab.value = 'jobs'
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '批量升级失败'
  } finally {
    busy.value = false
  }
}

async function pullNodeBackup(n: ClusterNodeRecord) {
  busy.value = true
  errorMsg.value = ''
  try {
    const bk = await apiRequest<MasterBackupRecord>(`/cluster/nodes/${n.id}/pull-backup`, {
      method: 'POST',
      body: JSON.stringify({
        include_websites: true,
        include_docker: true,
        include_ssl: true,
        include_panel_db: true,
      }),
    })
    notice.value = `已从「${n.name}」穿透 NAT 拉取备份至主控中央仓库：${bk.name} (${formatBytes(bk.size_bytes)})`
    activeTab.value = 'backups'
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '拉取节点备份失败'
  } finally {
    busy.value = false
  }
}

async function confirmPushRestore() {
  if (!restoreTarget.value.backup || !restoreTarget.value.targetNodeId) return
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>(`/cluster/backups/${restoreTarget.value.backup.id}/push-restore`, {
      method: 'POST',
      body: JSON.stringify({
        target_node_id: restoreTarget.value.targetNodeId,
        restore_dir: restoreTarget.value.restoreDir.trim() || undefined,
      }),
    })
    restoreTarget.value.backup = null
    notice.value = `跨机推送恢复成功：${msg}`
  } catch (err: any) {
    errorMsg.value = err?.message || '跨机恢复失败'
  } finally {
    busy.value = false
  }
}

function downloadMasterBk(b: MasterBackupRecord) {
  const token = getStoredToken()
  fetch(apiUrl(`/cluster/backups/${b.id}/download`), {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
    credentials: 'include',
  })
    .then((r) => r.blob())
    .then((blob) => {
      const a = document.createElement('a')
      a.href = URL.createObjectURL(blob)
      a.download = `${b.node_name}-${b.name}.tar.gz`
      a.click()
      URL.revokeObjectURL(a.href)
    })
}

async function deleteMasterBk(b: MasterBackupRecord) {
  if (!window.confirm(`确定删除主控仓库中的备份「${b.name}」吗？`)) return
  await apiRequest(`/cluster/backups/${b.id}`, { method: 'DELETE' })
  await loadAll()
}

function toggleSelectAll(ev: Event) {
  const checked = (ev.target as HTMLInputElement).checked
  selectedIds.value = checked ? filteredNodes.value.map((n) => n.id) : []
}

function copyText(t: string) {
  copyTextToClipboard(t).then((ok) => {
    notice.value = ok ? '已复制到剪贴板' : '复制失败，请手动选中复制'
  })
}

onMounted(loadAll)
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold flex items-center gap-2">
          <Server class="h-5 w-5" style="color: var(--zm-accent)" />
          多节点集群 · 单点花名册、远程全功能透传与备份仓库
        </h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          公网服务器可保持完整独立面板并挂入主控（主控宕机不失联），NAT 小鸡用极简 Agent 穿透接入；增删服务器只需在主控操作一次，顶部搜索切换即可远程管理全套功能
        </p>
      </div>
      <div class="flex flex-wrap gap-2">
        <button class="zm-btn text-xs" @click="loadAll">
          <RefreshCw class="h-3.5 w-3.5" /> 刷新
        </button>
        <button class="zm-btn zm-btn-primary text-xs" @click="createOpen = true; createdCred = null">
          <Plus class="h-3.5 w-3.5" /> 接入新节点
        </button>
      </div>
    </div>

    <!-- Tabs -->
    <div class="flex flex-wrap gap-2">
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': activeTab === 'nodes' }" @click="activeTab = 'nodes'">
        <Server class="h-3.5 w-3.5" /> 节点列表 ({{ onlineNodes.length }}/{{ nodes.length }} 在线)
      </button>
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': activeTab === 'backups' }" @click="activeTab = 'backups'">
        <HardDriveUpload class="h-3.5 w-3.5" /> 主控中央备份仓库 ({{ masterBackups.length }})
      </button>
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': activeTab === 'jobs' }" @click="activeTab = 'jobs'">
        <Terminal class="h-3.5 w-3.5" /> 批量任务日志 ({{ jobs.length }})
      </button>
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': activeTab === 'link' }" @click="activeTab = 'link'">
        <Link2 class="h-3.5 w-3.5" />
        接入上级主控
        <span
          v-if="linkStatus?.connected"
          class="ml-1 h-2 w-2 rounded-full bg-emerald-400 inline-block"
        />
      </button>
    </div>

    <div v-if="notice" class="zm-card p-3 text-xs" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      {{ notice }}
    </div>
    <div v-if="errorMsg" class="zm-card p-3 text-xs" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      {{ errorMsg }}
    </div>

    <!-- Tab 1: Nodes & Batch Controls -->
    <div v-if="activeTab === 'nodes'" class="space-y-4">
      <!-- Batch Action Bar -->
      <div class="zm-card p-4 space-y-3 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <span class="font-semibold">
            批量运维操作（已选 <span style="color: var(--zm-accent)">{{ selectedIds.length }}</span> 台节点）
          </span>
          <div class="flex flex-wrap gap-2">
            <button class="zm-btn zm-btn-primary !py-1.5 text-xs" :disabled="busy || selectedIds.length === 0" @click="batchUpdateSoftware('nginx')">
              <ShieldAlert class="h-3.5 w-3.5" /> 一键批量更新 Nginx (漏洞修复)
            </button>
            <button class="zm-btn !py-1.5 text-xs" :disabled="busy || selectedIds.length === 0" @click="batchUpdateSoftware('system-security')">
              批量系统安全更新
            </button>
            <button class="zm-btn !py-1.5 text-xs" :disabled="busy || selectedIds.length === 0" @click="batchUpdateOpen = true">
              <UploadCloud class="h-3.5 w-3.5" /> 批量自更新面板 / Agent
            </button>
          </div>
        </div>
        <div class="flex gap-2">
          <input
            v-model="batchCmdText"
            class="zm-input font-mono text-xs"
            placeholder="输入要批量并发下发至已选节点的命令，例如：nginx -v && uptime"
            @keyup.enter="batchExecCommand"
          />
          <button class="zm-btn zm-btn-primary shrink-0 text-xs" :disabled="busy || selectedIds.length === 0" @click="batchExecCommand">
            <Send class="h-3.5 w-3.5" /> 批量执行
          </button>
        </div>
      </div>

      <!-- Filter & Group Bar (Scales cleanly to 50+ servers) -->
      <div v-if="nodes.length > 0" class="flex flex-wrap items-center justify-between gap-2 text-xs">
        <div class="flex flex-wrap items-center gap-1.5">
          <button
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem]"
            :class="{ 'zm-btn-primary': activeGroup === 'ALL' }"
            @click="activeGroup = 'ALL'"
          >
            全部分组 ({{ nodes.length }})
          </button>
          <button
            v-for="g in allGroups"
            :key="g"
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem]"
            :class="{ 'zm-btn-primary': activeGroup === g }"
            @click="activeGroup = g"
          >
            {{ g }}
          </button>
        </div>
        <div class="relative w-full sm:w-64">
          <Search class="h-3.5 w-3.5 absolute left-2.5 top-1/2 -translate-y-1/2 opacity-55" />
          <input
            v-model="searchQuery"
            class="zm-input !pl-8 !py-1 text-xs"
            placeholder="搜索名称 / 主机名 / 系统..."
          />
        </div>
      </div>

      <!-- Nodes Table -->
      <div class="zm-card overflow-hidden">
        <div class="overflow-x-auto">
          <table class="w-full text-xs text-left border-collapse">
            <thead>
              <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
                <th class="py-2.5 px-3 w-8">
                  <input
                    type="checkbox"
                    :checked="filteredNodes.length > 0 && selectedIds.length === filteredNodes.length"
                    @change="toggleSelectAll"
                  />
                </th>
                <th class="py-2.5 px-2">节点 / 分组 / 模式</th>
                <th class="py-2.5 px-2">状态</th>
                <th class="py-2.5 px-2">系统 / 架构</th>
                <th class="py-2.5 px-2">CPU / 内存 / 进程占用</th>
                <th class="py-2.5 px-2">版本</th>
                <th class="py-2.5 px-3 text-right">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="filteredNodes.length === 0">
                <td colspan="7" class="py-12 text-center opacity-60">
                  {{ nodes.length === 0 ? '尚未接入远程节点，点击右上角「接入新节点」一键接入完整面板或 NAT 小鸡' : '当前筛选条件下无匹配节点' }}
                </td>
              </tr>
              <tr v-for="n in filteredNodes" :key="n.id" class="border-b zm-hover" style="border-color: var(--zm-border)">
                <td class="py-2.5 px-3">
                  <input v-model="selectedIds" type="checkbox" :value="n.id" />
                </td>
                <td class="py-2.5 px-2">
                  <div class="flex flex-wrap items-center gap-1.5">
                    <span class="font-semibold">{{ n.name }}</span>
                    <span
                      v-if="n.panel_url"
                      class="rounded px-1.5 py-0.5 text-[0.75rem] zm-badge-info"
                    >
                      独立面板
                    </span>
                    <span
                      v-else
                      class="rounded px-1.5 py-0.5 text-[0.75rem]"
                      style="background: var(--zm-hover-strong); color: var(--zm-text-muted)"
                    >
                      纯 Agent
                    </span>
                    <span
                      v-if="n.access_scope === 'monitor_only'"
                      class="rounded px-1.5 py-0.5 text-[0.75rem] zm-badge-warn"
                    >
                      仅监控
                    </span>
                  </div>
                  <div class="text-[0.75rem] opacity-65 font-mono mt-0.5">
                    {{ n.group_name }} · {{ n.hostname || n.id }}
                  </div>
                </td>
                <td class="py-2.5 px-2">
                  <span v-if="n.status === 'online'" class="font-semibold" style="color: var(--zm-badge-ok-fg)">● 在线</span>
                  <span v-else class="opacity-50">○ 离线</span>
                </td>
                <td class="py-2.5 px-2">
                  <div>{{ n.os_name || '等待接入' }}</div>
                  <div class="text-[0.75rem] font-mono opacity-65">{{ n.arch || '-' }}</div>
                </td>
                <td class="py-2.5 px-2 font-mono">
                  <div>CPU {{ n.cpu_usage.toFixed(1) }}% · RAM {{ n.mem_used_pct.toFixed(1) }}%</div>
                  <div class="text-[0.75rem] opacity-70">内存占用 {{ formatBytes(n.agent_rss_bytes) }}</div>
                </td>
                <td class="py-2.5 px-2 font-mono">v{{ n.agent_version || '-' }}</td>
                <td class="py-2.5 px-3 text-right space-x-1 whitespace-nowrap">
                  <button
                    class="zm-btn zm-btn-primary !py-1 !px-2 text-[0.8125rem]"
                    :disabled="n.status !== 'online'"
                    title="通过加密反向隧道直接管理该节点的概览/网站/Docker/文件/终端"
                    @click="enterRemoteNode(n)"
                  >
                    <ArrowRightCircle class="h-3 w-3" /> 远程管理
                  </button>
                  <a
                    v-if="n.panel_url"
                    :href="n.panel_url"
                    target="_blank"
                    rel="noopener noreferrer"
                    class="zm-btn !py-1 !px-2 text-[0.8125rem] inline-flex items-center gap-1"
                    title="在新标签页打开该节点的独立面板（适合大文件直传）"
                  >
                    <ExternalLink class="h-3 w-3" /> 直连
                  </a>
                  <button
                    class="zm-btn !py-1 !px-2 text-[0.8125rem]"
                    :disabled="busy || n.status !== 'online'"
                    title="打包并拉取备份到主控中央仓库"
                    @click="pullNodeBackup(n)"
                  >
                    <HardDriveUpload class="h-3 w-3" /> 备份
                  </button>
                  <button
                    class="zm-btn !py-1 !px-2 text-[0.8125rem]"
                    title="编辑节点名称、分组和直连面板地址"
                    @click="editNodeTarget = { id: n.id, name: n.name, group_name: n.group_name, panel_url: n.panel_url || '' }"
                  >
                    <PenLine class="h-3 w-3" />
                  </button>
                  <button class="zm-btn zm-btn-danger !py-1 !px-2 text-[0.8125rem]" @click="removeNode(n)">
                    <Trash2 class="h-3 w-3" />
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>
    </div>

    <!-- Tab 2: Master Central Backup Repository -->
    <div v-if="activeTab === 'backups'" class="zm-card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">来源节点</th>
              <th class="py-2.5 px-2">快照名称 / 内容</th>
              <th class="py-2.5 px-2">大小 / SHA256</th>
              <th class="py-2.5 px-2">备份时间</th>
              <th class="py-2.5 px-3 text-right">跨机搬家操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="masterBackups.length === 0">
              <td colspan="5" class="py-12 text-center opacity-60">
                主控中央备份仓库为空，在「节点列表」点击任意在线节点的「备份」即可穿透 NAT 拉回备份
              </td>
            </tr>
            <tr v-for="b in masterBackups" :key="b.id" class="border-b zm-hover" style="border-color: var(--zm-border)">
              <td class="py-2.5 px-3 font-semibold">{{ b.node_name }}</td>
              <td class="py-2.5 px-2">
                <div class="font-medium">{{ b.name }}</div>
                <div class="text-[0.8125rem] opacity-70">{{ b.summary }}</div>
              </td>
              <td class="py-2.5 px-2 font-mono">
                <div>{{ formatBytes(b.size_bytes) }}</div>
                <div class="text-[0.75rem] opacity-60">{{ b.sha256.slice(0, 16) }}...</div>
              </td>
              <td class="py-2.5 px-2 opacity-75">{{ formatTimestamp(b.created_at) }}</td>
              <td class="py-2.5 px-3 text-right space-x-1 whitespace-nowrap">
                <button
                  class="zm-btn zm-btn-primary !py-1 !px-2 text-[0.8125rem]"
                  @click="restoreTarget = { backup: b, targetNodeId: onlineNodes[0]?.id || '', restoreDir: '' }"
                >
                  <RotateCcw class="h-3 w-3" /> 推送恢复到新机器
                </button>
                <button class="zm-btn !py-1 !px-2 text-[0.8125rem]" @click="downloadMasterBk(b)">
                  <Download class="h-3 w-3" />
                </button>
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-[0.8125rem]" @click="deleteMasterBk(b)">
                  <Trash2 class="h-3 w-3" />
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Tab 3: Batch Job History -->
    <div v-if="activeTab === 'jobs'" class="space-y-3">
      <div v-if="jobs.length === 0" class="zm-card p-10 text-center text-xs opacity-60">暂无批量执行历史</div>
      <div v-for="job in jobs" :key="job.id" class="zm-card p-4 space-y-2.5 text-xs">
        <div class="flex flex-wrap items-center justify-between gap-2">
          <div class="font-semibold">{{ job.payload_summary }}</div>
          <span class="opacity-65">{{ formatTimestamp(job.created_at) }}</span>
        </div>
        <div class="space-y-2">
          <div
            v-for="r in job.results"
            :key="r.node_id"
            class="rounded-lg p-2.5 space-y-1"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
          >
            <div class="flex items-center justify-between">
              <span class="font-semibold">{{ r.node_name }}</span>
              <span :style="{ color: r.success ? 'var(--zm-badge-ok-fg)' : 'var(--zm-danger)' }">
                {{ r.success ? '成功' : '失败' }} ({{ r.duration_ms }}ms)
              </span>
            </div>
            <pre
              class="p-2 rounded text-[0.8125rem] font-mono overflow-auto max-h-36 m-0"
              style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
            >{{ r.output }}</pre>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 4: Dual-Role Outbound Link to Upstream Master -->
    <div v-if="activeTab === 'link'" class="zm-card p-5 space-y-4 text-xs max-w-3xl">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-semibold text-sm flex items-center gap-2">
          <Link2 class="h-4 w-4" style="color: var(--zm-accent)" />
          将本机完整面板挂入上级主控（双角色模式 · 保留本机独立面板）
        </div>
        <span
          class="rounded-full px-2.5 py-0.5 text-[0.8125rem] font-semibold"
          :style="
            linkStatus?.connected
              ? { background: 'rgba(16, 185, 129, 0.16)', color: '#10b981' }
              : linkForm.enabled
                ? { background: 'rgba(245, 158, 11, 0.16)', color: '#f59e0b' }
                : { background: 'var(--zm-surface-elevated)', color: 'var(--zm-text-muted)' }
          "
        >
          {{
            linkStatus?.connected
              ? `● 已连接主控`
              : linkForm.enabled
                ? '连接中 / 等待重连'
                : '未接入主控（纯独立运行）'
          }}
        </span>
      </div>

      <p style="color: var(--zm-text-muted)">
        开启后，本机将继续运行完整的独立 Web 面板与 HTTPS（即使主控宕机也丝毫不影响独立访问），同时在后台额外运行一条极轻量的加密反向通道接入主控，让你在主控一个界面里就能统一查看负载、批量更新和切换管理本机。
      </p>

      <div
        v-if="linkStatus?.connected"
        class="rounded-lg p-3"
        style="background: var(--zm-badge-ok-bg); color: var(--zm-badge-ok-fg); border: 1px solid rgba(16, 185, 129, 0.35)"
      >
        当前已实时在线连接至主控：<span class="font-mono">{{ linkStatus.active_master_url }}</span>
      </div>
      <div
        v-else-if="linkStatus?.last_error && linkForm.enabled"
        class="rounded-lg p-3"
        style="background: var(--zm-badge-warn-bg); color: var(--zm-warning); border: 1px solid rgba(245, 158, 11, 0.35)"
      >
        最近连接提示：{{ linkStatus.last_error }}
      </div>

      <!-- Quick Join Code Paste Box -->
      <div
        class="rounded-lg p-3.5 space-y-2"
        style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
      >
        <div class="font-medium">快捷方式：粘贴主控「接入新节点」生成的 <code>zmlink://</code> 接入码</div>
        <div class="flex gap-2">
          <input
            v-model="joinCodeInput"
            class="zm-input font-mono text-xs"
            placeholder="粘贴 zmlink://eyJtYXN0ZXJfdXJsIjoi... 一键自动填入下方配置"
          />
          <button type="button" class="zm-btn zm-btn-primary shrink-0 text-xs" @click="applyJoinCode">
            解析填入
          </button>
        </div>
      </div>

      <label class="flex items-center gap-2 font-medium cursor-pointer">
        <input v-model="linkForm.enabled" type="checkbox" />
        <span>开启接入上级主控（热生效，无需重启面板服务）</span>
      </label>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3">
        <div>
          <label class="block mb-1 opacity-80">主控 WebSocket 地址（必填）</label>
          <input
            v-model="linkForm.master_url"
            class="zm-input font-mono text-xs"
            placeholder="例如 wss://p1.example.com:8443/api/agent/ws"
          />
        </div>
        <div>
          <label class="block mb-1 opacity-80">备用主控地址（可选 · 主控 1 宕机自动容灾切换）</label>
          <input
            v-model="linkForm.backup_master_url"
            class="zm-input font-mono text-xs"
            placeholder="可选，例如 wss://p2.example.com:8443/api/agent/ws"
          />
        </div>
        <div>
          <label class="block mb-1 opacity-80">节点 ID</label>
          <input v-model="linkForm.node_id" class="zm-input font-mono text-xs" placeholder="node_xxxxxxxx" />
        </div>
        <div>
          <label class="block mb-1 opacity-80">节点令牌 (Node Token)</label>
          <input v-model="linkForm.node_token" type="password" class="zm-input font-mono text-xs" placeholder="48 位随机令牌" />
        </div>
      </div>

      <div>
        <label class="block mb-1 opacity-80">本机独立面板访问地址（上报给主控，方便需要传大文件时一键「直连 ↗」）</label>
        <input
          v-model="linkForm.public_panel_url"
          class="zm-input font-mono text-xs"
          placeholder="例如 https://p2.example.com:8443/your_entry"
        />
      </div>

      <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-1">
        <div>
          <label class="block mb-1 opacity-80">授予主控的本地安全权限（由本机强制校验）</label>
          <select v-model="linkForm.access_scope" class="zm-input text-xs">
            <option value="full">完整托管（远程文件/终端/网站/Docker + 批量更新）</option>
            <option value="monitor_only">仅监控与批量更新（本机强制拒绝远程终端/文件读取与修改）</option>
          </select>
        </div>
        <div class="flex items-end pb-1.5">
          <label class="flex items-center gap-2 cursor-pointer">
            <input v-model="linkForm.allow_insecure_tls" type="checkbox" />
            <span>允许连接自签名 HTTPS 主控（纯 IP 自签主控必勾）</span>
          </label>
        </div>
      </div>

      <div class="flex justify-end pt-1">
        <button class="zm-btn zm-btn-primary text-xs" :disabled="savingLink" @click="saveClusterLink">
          {{ savingLink ? '保存并连接中...' : '保存并立即生效' }}
        </button>
      </div>
    </div>

    <!-- Create Node Modal -->
    <div v-if="createOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-2xl p-5 space-y-3.5 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>接入新服务器节点（支持完整独立面板 & NAT 纯 Agent）</span>
          <button @click="createOpen = false"><X class="h-4 w-4" /></button>
        </div>
        <template v-if="!createdCred">
          <div class="space-y-2.5">
            <div>
              <label class="block mb-1 opacity-80">节点备注名</label>
              <input v-model="createForm.name" class="zm-input" placeholder="如：腾讯云 49.232 / 日本 256MB NAT 小鸡" />
            </div>
            <div>
              <label class="block mb-1 opacity-80">分组名称（方便几十台服务器分组检索）</label>
              <input v-model="createForm.group_name" class="zm-input" placeholder="如：国内生产 / 香港节点 / NAT 小鸡" />
            </div>
            <div>
              <label class="block mb-1 opacity-80">独立面板直连地址（可选，完整面板接入时也会自动上报）</label>
              <input v-model="createForm.panel_url" class="zm-input font-mono" placeholder="可选，如 https://p2.example.com:8443/entry" />
            </div>
          </div>
          <div class="flex justify-end gap-2 pt-2">
            <button class="zm-btn" @click="createOpen = false">取消</button>
            <button class="zm-btn zm-btn-primary" @click="createNode">生成接入凭证</button>
          </div>
        </template>
        <template v-else>
          <div class="flex items-center gap-2 font-semibold" style="color: var(--zm-badge-ok-fg)">
            <CheckCircle2 class="h-4 w-4" /> 节点凭证已生成（Token 仅显示一次，请立即复制下面任一接入方式）
          </div>

          <!-- Method 1: Existing Full Panel -->
          <div
            class="rounded-lg p-3.5 space-y-2"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-accent)"
          >
            <div class="font-semibold" style="color: var(--zm-accent)">
              方式一（推荐公网机）：接入已安装完整面板的服务器（保留独立 Web 界面，主控挂了不失联）
            </div>
            <div class="opacity-80">
              打开目标服务器面板 →「节点集群」→「接入上级主控」→ 粘贴下方接入码点保存，3 秒即可上线：
            </div>
            <pre
              class="p-2.5 rounded-lg font-mono text-[0.8125rem] overflow-x-auto select-all m-0 break-all whitespace-pre-wrap"
              style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
            >{{ createdCred.join_code }}</pre>
            <div class="flex justify-end">
              <button class="zm-btn zm-btn-primary !py-1 text-xs" @click="copyText(createdCred.join_code)">
                <Copy class="h-3.5 w-3.5" /> 复制一键接入码
              </button>
            </div>
          </div>

          <!-- Method 2: Lightweight NAT Agent -->
          <div
            class="rounded-lg p-3.5 space-y-2"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
          >
            <div class="font-semibold">
              方式二（推荐 256MB NAT 小鸡）：安装极简无前端 Agent（~10MB 内存，0 端口暴露）
            </div>
            <pre
              class="p-2.5 rounded-lg font-mono text-[0.8125rem] overflow-x-auto select-all m-0"
              style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
            >{{ createdCred.cmd }}</pre>
            <p>执行安装命令后，在终端提示时粘贴节点令牌（输入不回显）。</p>
            <button class="zm-btn text-xs" @click="copyText(createdCred.token)">复制节点令牌</button>
            <div class="flex justify-end">
              <button class="zm-btn !py-1 text-xs" @click="copyText(createdCred.cmd)">
                <Copy class="h-3.5 w-3.5" /> 复制 Agent 安装命令
              </button>
            </div>
          </div>

          <div class="flex justify-end pt-1">
            <button class="zm-btn zm-btn-primary" @click="createOpen = false">完成</button>
          </div>
        </template>
      </div>
    </div>

    <!-- Edit Node Modal -->
    <div v-if="editNodeTarget" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-md p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>编辑节点信息</span>
          <button @click="editNodeTarget = null"><X class="h-4 w-4" /></button>
        </div>
        <div class="space-y-2.5">
          <div>
            <label class="block mb-1 opacity-80">节点名称</label>
            <input v-model="editNodeTarget.name" class="zm-input" />
          </div>
          <div>
            <label class="block mb-1 opacity-80">分组名称</label>
            <input v-model="editNodeTarget.group_name" class="zm-input" />
          </div>
          <div>
            <label class="block mb-1 opacity-80">独立面板直连地址（可选）</label>
            <input
              v-model="editNodeTarget.panel_url"
              class="zm-input font-mono"
              placeholder="例如 https://p2.example.com:8443/entry"
            />
          </div>
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="editNodeTarget = null">取消</button>
          <button class="zm-btn zm-btn-primary" @click="saveEditNode">保存</button>
        </div>
      </div>
    </div>

    <!-- Batch Self Update Modal -->
    <div v-if="batchUpdateOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-lg p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>批量推送面板 / Agent 自更新（自动匹配架构 + SHA256 校验）</span>
          <button @click="batchUpdateOpen = false"><X class="h-4 w-4" /></button>
        </div>
        <label class="flex items-center gap-2 font-medium cursor-pointer">
          <input v-model="selfUpdateForm.auto_official" type="checkbox" />
          <span>按节点架构匹配官方版本（x86_64 / ARM64）。仅监控节点独立核验清单，只允许升级到更高版本。</span>
        </label>
        <div class="flex items-center justify-between gap-2">
          <span class="opacity-75">
            {{
              selfUpdateForm.auto_official
                ? '留空版本号默认升级至最新正式版，也可点右侧获取最新版本号：'
                : '高级自定义镜像包模式（仅监控权限节点会强制拦截非官方来源）：'
            }}
          </span>
          <button class="zm-btn !py-1 !px-2.5 text-[0.8125rem] shrink-0" :disabled="fetchingAgentManifest" @click="fillLatestAgentManifest">
            {{ fetchingAgentManifest ? '拉取中...' : '检测最新版' }}
          </button>
        </div>
        <input
          v-model="selfUpdateForm.target_version"
          class="zm-input font-mono"
          :placeholder="selfUpdateForm.auto_official ? '目标版本号（留空自动升级至最新 Release）' : '目标版本号（例如 0.2.2）'"
        />
        <template v-if="!selfUpdateForm.auto_official">
          <input v-model="selfUpdateForm.download_url" class="zm-input font-mono" placeholder="Linux musl 二进制下载地址 (https://...)" />
          <input v-model="selfUpdateForm.sha256" class="zm-input font-mono" placeholder="64 位 SHA256 校验值" />
        </template>
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="batchUpdateOpen = false">取消</button>
          <button class="zm-btn zm-btn-primary" :disabled="busy" @click="batchSelfUpdate">立即批量推送更新</button>
        </div>
      </div>
    </div>

    <!-- Cross-Machine Restore Modal -->
    <div v-if="restoreTarget.backup" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-md p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>跨机一键恢复 · {{ restoreTarget.backup.name }}</span>
          <button @click="restoreTarget.backup = null"><X class="h-4 w-4" /></button>
        </div>
        <div class="opacity-75">选择要将此备份推送恢复到的目标在线节点（适合换新机器一键搬家）：</div>
        <select v-model="restoreTarget.targetNodeId" class="zm-input">
          <option v-for="n in onlineNodes" :key="n.id" :value="n.id">
            {{ n.name }} ({{ n.os_name || n.id }})
          </option>
        </select>
        <input v-model="restoreTarget.restoreDir" class="zm-input font-mono" placeholder="目标节点恢复解压目录（留空使用默认目录）" />
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="restoreTarget.backup = null">取消</button>
          <button class="zm-btn zm-btn-primary" :disabled="busy || !restoreTarget.targetNodeId" @click="confirmPushRestore">
            开始跨机推送恢复
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
