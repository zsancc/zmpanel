<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import {
  Box,
  Download,
  Edit3,
  FolderOpen,
  Layers,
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
import { apiRequest } from '@/api/client'
import { useThemeStore } from '@/stores/theme'

interface RuntimeEnvInfo {
  virt_type: string
  virt_label: string
  inside_container: boolean
  docker_nesting_supported: boolean
  docker_mode: string
  docker_nesting_reason: string
}

interface DockerStatus {
  available: boolean
  version: string
  compose_available: boolean
  message: string
  env?: RuntimeEnvInfo
}

interface DockerProject {
  id: string
  name: string
  work_dir: string
  compose_file: string
  deploy_cmd: string
  description: string
}

interface DockerContainer {
  id: string
  name: string
  image: string
  state: string
  status: string
  ports: string
  cpu_pct: string
  mem_usage: string
  compose_project?: string
  compose_working_dir?: string
}

interface DockerImage {
  id: string
  repository: string
  tag: string
  size: string
  created: string
}

const router = useRouter()
const theme = useThemeStore()

const tab = ref<'projects' | 'containers' | 'images'>('projects')
const status = ref<DockerStatus | null>(null)
const projects = ref<DockerProject[]>([])
const containers = ref<DockerContainer[]>([])
const images = ref<DockerImage[]>([])
const loading = ref(false)
const busy = ref(false)
const busyKey = ref('')
const installingDocker = ref(false)
const notice = ref('')
const outputLog = ref('')
const showOutput = ref(false)
const errorMsg = ref('')

// Create / Edit Project Modal
const modalOpen = ref(false)
const form = ref({
  id: '' as string | undefined,
  name: '',
  work_dir: '',
  compose_file: '',
  deploy_cmd: 'docker compose up -d',
  description: '',
  compose_content: '',
  env_content: '',
})

// Inline Compose Editor Modal
const editComposeOpen = ref(false)
const editingComposePath = ref('')
const editingComposeText = ref('')

// Container / Compose logs modal
const logsOpen = ref(false)
const logsTitle = ref('')
const logsText = ref('')

const nestingBlocked = computed(
  () => Boolean(status.value?.env && !status.value.env.docker_nesting_supported),
)

const DEFAULT_DEPLOY_CMD = 'docker compose up -d'

function normDir(p: string | undefined): string {
  return (p || '').trim().replace(/\\/g, '/').replace(/\/+$/, '')
}

function baseName(p: string | undefined): string {
  const n = normDir(p)
  const parts = n.split('/')
  return (parts[parts.length - 1] || '').toLowerCase()
}

/** Match containers belonging to a Docker Compose project workspace. */
function projectContainers(p: DockerProject): DockerContainer[] {
  const pDir = normDir(p.work_dir)
  const pDirBase = baseName(p.work_dir)
  const pName = p.name.trim().toLowerCase()
  return containers.value.filter((c) => {
    const cDir = normDir(c.compose_working_dir)
    const cProj = (c.compose_project || '').trim().toLowerCase()
    if (cDir && pDir && cDir === pDir) return true
    if (cProj && (cProj === pDirBase || cProj === pName)) return true
    return false
  })
}

function projectState(p: DockerProject): {
  kind: 'running' | 'partial' | 'stopped' | 'empty'
  label: string
  runningCount: number
  totalCount: number
  list: DockerContainer[]
} {
  const list = projectContainers(p)
  const totalCount = list.length
  const runningCount = list.filter((c) => c.state === 'running').length
  if (totalCount === 0) {
    return { kind: 'empty', label: '未部署（无容器）', runningCount, totalCount, list }
  }
  if (runningCount === totalCount) {
    return { kind: 'running', label: `运行中 (${runningCount}/${totalCount})`, runningCount, totalCount, list }
  }
  if (runningCount > 0) {
    return { kind: 'partial', label: `部分运行 (${runningCount}/${totalCount})`, runningCount, totalCount, list }
  }
  return { kind: 'stopped', label: `已停止 (0/${totalCount})`, runningCount, totalCount, list }
}

/** Compact duplicate IPv4/IPv6 Docker port mappings into readable summaries. */
function formatPorts(raw: string): string {
  if (!raw || !raw.trim()) return '—'
  const seen = new Set<string>()
  const out: string[] = []
  for (const part of raw.split(',')) {
    const item = part.trim()
    if (!item) continue
    const m = /^(?:\[::\]|::|0\.0\.0\.0|127\.0\.0\.1|\d+\.\d+\.\d+\.\d+):(\d+)->(\d+)\/(tcp|udp)$/.exec(item)
    if (m) {
      const host = m[1]
      const target = m[2]
      const proto = m[3] === 'udp' ? '/udp' : ''
      const label = host === target ? `${host}${proto}` : `${host}→${target}${proto}`
      const localOnly = item.startsWith('127.0.0.1:') ? '仅本机 ' : ''
      const finalStr = `${localOnly}${label}`
      if (!seen.has(finalStr)) {
        seen.add(finalStr)
        out.push(finalStr)
      }
      continue
    }
    if (!item.includes('->')) continue
    if (!seen.has(item)) {
      seen.add(item)
      out.push(item)
    }
  }
  if (out.length === 0) return '仅容器内网'
  if (out.length <= 5) return out.join(', ')
  return `${out.slice(0, 5).join(', ')} 等 ${out.length} 个`
}

function formatResource(c: DockerContainer): string {
  const cpu = (c.cpu_pct || '').trim()
  const mem = (c.mem_usage || '').trim()
  if ((!cpu || cpu === '-') && (!mem || mem === '-')) return '—'
  if (!cpu || cpu === '-') return mem
  if (!mem || mem === '-') return cpu
  return `${cpu} · ${mem}`
}

function isCustomDeployCmd(cmd: string): boolean {
  const c = (cmd || '').trim().replace(/\s+/g, ' ')
  return c.length > 0 && c !== DEFAULT_DEPLOY_CMD
}

function stateLabel(c: DockerContainer): { text: string; ok: boolean } {
  if (c.state === 'running') return { text: `运行中 · ${c.status}`, ok: true }
  if (c.state === 'exited') return { text: `已停止 · ${c.status}`, ok: false }
  if (c.state === 'restarting') return { text: `重启中 · ${c.status}`, ok: false }
  return { text: c.status || c.state || '未知', ok: false }
}

function showNotice(msg: string) {
  notice.value = msg
  errorMsg.value = ''
}

async function loadAll() {
  loading.value = true
  errorMsg.value = ''
  try {
    const [st, projs] = await Promise.all([
      apiRequest<DockerStatus>('/docker/status'),
      apiRequest<DockerProject[]>('/docker/projects'),
    ])
    status.value = st
    projects.value = projs
    if (st.available) {
      const [cs, imgs] = await Promise.all([
        apiRequest<DockerContainer[]>('/docker/containers?all=true').catch(() => []),
        apiRequest<DockerImage[]>('/docker/images').catch(() => []),
      ])
      containers.value = cs
      images.value = imgs
    } else {
      containers.value = []
      images.value = []
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '加载 Docker 状态失败'
  } finally {
    loading.value = false
  }
}

function openCreateProject() {
  form.value = {
    id: undefined,
    name: '',
    work_dir: '',
    compose_file: '',
    deploy_cmd: DEFAULT_DEPLOY_CMD,
    description: '',
    compose_content: '',
    env_content: '',
  }
  modalOpen.value = true
}

function editProject(p: DockerProject) {
  form.value = { ...p, compose_content: '', env_content: '' }
  modalOpen.value = true
}

async function saveProject() {
  errorMsg.value = ''
  try {
    await apiRequest('/docker/projects', {
      method: 'POST',
      body: JSON.stringify({
        id: form.value.id,
        name: form.value.name,
        work_dir: form.value.work_dir || undefined,
        compose_file: form.value.compose_file,
        deploy_cmd: form.value.deploy_cmd,
        description: form.value.description,
        compose_content: form.value.compose_content || undefined,
        env_content: form.value.env_content || undefined,
      }),
    })
    modalOpen.value = false
    showNotice(`已保存工作区「${form.value.name}」`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存 Docker 项目失败'
  }
}

async function deleteProject(p: DockerProject) {
  if (!window.confirm(`确定移除工作区记录「${p.name}」吗？（不会删除目录中的源码与数据，也不会停止运行中的容器）`)) return
  await apiRequest(`/docker/projects/${p.id}`, { method: 'DELETE' })
  showNotice(`已移除工作区记录「${p.name}」`)
  await loadAll()
}

async function runProjectAction(
  p: DockerProject,
  action: 'deploy_cmd' | 'start' | 'stop' | 'restart' | 'pull' | 'down' | 'logs',
) {
  if (action === 'down') {
    const ok = window.confirm(
      `确定移除项目「${p.name}」的容器与网络（docker compose down）吗？\n\n提示：只想暂停服务请点「停止」；此操作会移除容器记录，但不会删除挂载的数据卷与配置目录。`,
    )
    if (!ok) return
  }
  if (action === 'stop') {
    if (!window.confirm(`确定停止项目「${p.name}」的容器吗？（会保留容器记录，随时可一键启动）`)) return
  }

  busy.value = true
  busyKey.value = `${p.id}:${action}`
  errorMsg.value = ''
  try {
    const out = await apiRequest<string>(`/docker/projects/${p.id}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    })
    if (action === 'logs') {
      logsTitle.value = `项目日志 · ${p.name}`
      logsText.value = out || '（暂无日志输出）'
      logsOpen.value = true
      return
    }
    outputLog.value = out || ''
    showOutput.value = Boolean(out && out.trim().length > 0 && action !== 'start' && action !== 'stop')
    const msgMap: Record<string, string> = {
      deploy_cmd: `已部署并启动「${p.name}」`,
      start: `已启动「${p.name}」`,
      stop: `已停止「${p.name}」（容器已保留，状态已更新）`,
      restart: `已重启「${p.name}」`,
      pull: `已拉取「${p.name}」最新镜像`,
      down: `已移除「${p.name}」的容器与网络（数据目录已保留）`,
    }
    showNotice(msgMap[action] || `已完成操作：${action}`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '执行失败'
  } finally {
    busy.value = false
    busyKey.value = ''
  }
}

async function openComposeFile(p: DockerProject) {
  const path = `${normDir(p.work_dir)}/${p.compose_file || 'docker-compose.yml'}`
  try {
    const res = await apiRequest<{ content: string }>(`/files/content?path=${encodeURIComponent(path)}`)
    editingComposePath.value = path
    editingComposeText.value = res.content
    editComposeOpen.value = true
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 Compose 文件失败'
  }
}

async function saveComposeFile() {
  try {
    await apiRequest('/files/content', {
      method: 'PUT',
      body: JSON.stringify({ path: editingComposePath.value, content: editingComposeText.value }),
    })
    editComposeOpen.value = false
    showNotice(`已保存 ${editingComposePath.value}`)
  } catch (err: any) {
    errorMsg.value = err?.message || '保存失败'
  }
}

async function containerAct(c: DockerContainer, action: 'start' | 'stop' | 'restart' | 'remove') {
  if (action === 'remove' && !window.confirm(`确定删除容器「${c.name}」吗？`)) return
  busy.value = true
  busyKey.value = `${c.id}:${action}`
  errorMsg.value = ''
  try {
    const out = await apiRequest<string>(`/docker/containers/${c.id}/action`, {
      method: 'POST',
      body: JSON.stringify({ action }),
    })
    outputLog.value = out || ''
    const labelMap: Record<string, string> = {
      start: '已启动容器',
      stop: '已停止容器',
      restart: '已重启容器',
      remove: '已删除容器',
    }
    showNotice(`${labelMap[action]}「${c.name}」`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '容器操作失败'
  } finally {
    busy.value = false
    busyKey.value = ''
  }
}

async function viewContainerLogs(c: DockerContainer) {
  try {
    logsTitle.value = `容器日志 · ${c.name} (${c.id.slice(0, 12)})`
    const out = await apiRequest<string>(`/docker/containers/${c.id}/logs?tail=300`)
    logsText.value = out || '（暂无日志输出）'
    logsOpen.value = true
  } catch (err: any) {
    errorMsg.value = err?.message || '获取容器日志失败'
  }
}

async function removeImg(img: DockerImage) {
  if (!window.confirm(`确定删除镜像 ${img.repository}:${img.tag} 吗？`)) return
  try {
    outputLog.value = await apiRequest<string>(`/docker/images/${img.id}`, { method: 'DELETE' })
    showOutput.value = Boolean(outputLog.value.trim())
    showNotice(`已删除镜像 ${img.repository}:${img.tag}`)
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除镜像失败'
  }
}

async function pruneDocker() {
  if (!window.confirm('确定清理所有已停止容器、悬空镜像和未使用构建缓存吗？')) return
  try {
    outputLog.value = await apiRequest<string>('/docker/prune', { method: 'POST' })
    showOutput.value = true
    showNotice('已完成无用 Docker 资源清理')
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '清理失败'
  }
}

async function installDockerEngine() {
  if (!window.confirm('确定通过系统包管理器一键安装 Docker 引擎与 Compose 插件并启动服务吗？（约需 15~60 秒）')) return
  installingDocker.value = true
  errorMsg.value = ''
  showNotice('正在安装 Docker 引擎与 Compose，请稍候...')
  try {
    outputLog.value = await apiRequest<string>('/docker/install', { method: 'POST' })
    showOutput.value = true
    showNotice('Docker 引擎安装完成')
    await loadAll()
  } catch (err: any) {
    errorMsg.value = err?.message || '安装 Docker 引擎失败'
  } finally {
    installingDocker.value = false
  }
}

onMounted(loadAll)
</script>

<template>
  <div class="space-y-4">
    <!-- Header -->
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold flex items-center gap-2">
          <Box class="h-5 w-5" style="color: var(--zm-accent)" />
          Docker 工作区
        </h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          一站式查看项目实时运行状态、端口映射、资源占用与容器日志
        </p>
      </div>
      <div class="flex items-center gap-2">
        <span
          v-if="status"
          class="rounded-full px-3 py-1 text-xs font-medium"
          :style="
            status.available
              ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
              : nestingBlocked
                ? { background: 'rgba(239,68,68,0.14)', color: 'var(--zm-danger)' }
                : { background: 'var(--zm-badge-warn-bg)', color: 'var(--zm-warning)' }
          "
        >
          {{
            status.available
              ? `Docker ${status.version}${status.env?.docker_mode === 'dood' ? ' (DooD)' : status.env?.docker_mode === 'dind' ? ' (DinD)' : ''}`
              : nestingBlocked
                ? `${status.env?.virt_label} · 禁止套娃 Docker`
                : 'Docker 未运行/未安装'
          }}
        </span>
        <button class="zm-btn text-xs" :disabled="loading" @click="loadAll">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" /> 刷新
        </button>
        <button class="zm-btn zm-btn-primary text-xs" @click="openCreateProject">
          <Plus class="h-3.5 w-3.5" /> 新建项目工作区
        </button>
      </div>
    </div>

    <!-- Nesting blocked banner -->
    <div
      v-if="status && status.env && !status.env.docker_nesting_supported"
      class="zm-card p-4 space-y-2.5 text-xs"
      style="border-color: var(--zm-danger)"
    >
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-semibold" style="color: var(--zm-danger)">
          检测到当前服务器为「{{ status.env.virt_label }}」，不支持再嵌套运行 Docker（无法套娃）
        </div>
        <span
          class="rounded px-2 py-0.5 text-[0.8125rem] font-mono"
          style="background: rgba(239,68,68,0.12); color: var(--zm-danger)"
        >
          virt={{ status.env.virt_type }} · mode={{ status.env.docker_mode }}
        </span>
      </div>
      <p class="leading-relaxed opacity-85 m-0">
        {{ status.env.docker_nesting_reason }}
      </p>
      <div class="flex flex-wrap gap-2 pt-0.5">
        <button class="zm-btn zm-btn-primary !py-1 text-xs" @click="router.push('/websites')">
          前往「网站管理」原生进程部署 (Rust/Go/Python)
        </button>
        <button class="zm-btn !py-1 text-xs" @click="router.push('/store')">
          前往「软件商店」原生包安装
        </button>
      </div>
    </div>

    <!-- Docker not installed banner -->
    <div
      v-else-if="status && !status.available"
      class="zm-card p-3.5 text-xs flex flex-wrap items-center justify-between gap-3"
      style="border-color: var(--zm-warning); color: var(--zm-warning)"
    >
      <span>{{ status.message }}（你仍可先管理项目工作区目录与 Compose 文件）</span>
      <button
        class="zm-btn zm-btn-primary !py-1.5 text-xs shrink-0"
        :disabled="installingDocker"
        @click="installDockerEngine"
      >
        <Download class="h-3.5 w-3.5" />
        {{ installingDocker ? '正在安装 Docker...' : '一键安装 Docker 引擎' }}
      </button>
    </div>

    <!-- Tabs -->
    <div class="flex flex-wrap items-center gap-2">
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': tab === 'projects' }" @click="tab = 'projects'">
        <Layers class="h-3.5 w-3.5" /> 项目工作区 ({{ projects.length }})
      </button>
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': tab === 'containers' }" @click="tab = 'containers'">
        全部容器 ({{ containers.length }})
      </button>
      <button class="zm-btn !py-1.5 text-xs" :class="{ 'zm-btn-primary': tab === 'images' }" @click="tab = 'images'">
        镜像与清理 ({{ images.length }})
      </button>
    </div>

    <!-- Feedback banners -->
    <div
      v-if="notice"
      class="zm-card px-4 py-2.5 text-xs flex items-center justify-between gap-2"
      style="border-color: var(--zm-accent); color: var(--zm-accent); background: var(--zm-accent-soft)"
    >
      <span>{{ notice }}</span>
      <div class="flex items-center gap-2 shrink-0">
        <button
          v-if="outputLog"
          type="button"
          class="underline cursor-pointer"
          @click="showOutput = !showOutput"
        >
          {{ showOutput ? '收起输出' : '查看输出' }}
        </button>
        <button type="button" class="opacity-70 hover:opacity-100 cursor-pointer" @click="notice = ''">
          <X class="h-3.5 w-3.5" />
        </button>
      </div>
    </div>

    <div
      v-if="errorMsg"
      class="zm-card p-3.5 text-xs whitespace-pre-wrap"
      style="border-color: var(--zm-danger); color: var(--zm-danger)"
    >
      {{ errorMsg }}
    </div>

    <div v-if="showOutput && outputLog" class="zm-card p-3.5 space-y-2">
      <div class="flex items-center justify-between text-xs font-semibold">
        <span>最近命令输出</span>
        <button class="opacity-65 hover:opacity-100 cursor-pointer" @click="showOutput = false">收起</button>
      </div>
      <pre
        class="p-3 rounded-lg text-[0.8125rem] font-mono overflow-auto max-h-56 m-0 whitespace-pre-wrap"
        style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
      >{{ outputLog }}</pre>
    </div>

    <!-- Tab 1: Projects Workspace -->
    <div
      v-if="tab === 'projects'"
      class="grid grid-cols-1 gap-4"
    >
      <div v-if="projects.length === 0" class="zm-card p-10 text-center text-xs opacity-65">
        还没有 Docker 项目工作区，点击右上角「新建项目工作区」创建目录并配置 Compose 或部署命令。
      </div>

      <div
        v-for="p in projects"
        :key="p.id"
        class="zm-card overflow-hidden flex flex-col"
      >
        <!-- Card header: Name + Live State Badge + Path -->
        <div
          class="p-4 flex flex-wrap items-start justify-between gap-3 border-b"
          style="border-color: var(--zm-border)"
        >
          <div class="min-w-0 space-y-1">
            <div class="flex flex-wrap items-center gap-2.5">
              <span class="font-bold text-base truncate">{{ p.name }}</span>
              <span
                class="inline-flex items-center gap-1 rounded-full px-2.5 py-0.5 text-[0.75rem] font-semibold"
                :class="
                  projectState(p).kind === 'running'
                    ? 'zm-badge-ok'
                    : projectState(p).kind === 'partial'
                      ? 'zm-badge-warn'
                      : ''
                "
                :style="
                  projectState(p).kind === 'stopped'
                    ? { background: 'var(--zm-badge-warn-bg)', color: 'var(--zm-warning)' }
                    : projectState(p).kind === 'empty'
                      ? { background: 'var(--zm-surface-elevated)', color: 'var(--zm-text-muted)', border: '1px solid var(--zm-border)' }
                      : {}
                "
              >
                <span v-if="projectState(p).kind === 'running'">●</span>
                <span v-else-if="projectState(p).kind === 'partial'">◐</span>
                <span v-else-if="projectState(p).kind === 'stopped'">○</span>
                <span v-else>◌</span>
                {{ projectState(p).label }}
              </span>
            </div>
            <div class="flex flex-wrap items-center gap-x-3 gap-y-0.5 text-[0.8125rem]" style="color: var(--zm-text-muted)">
              <span class="font-mono">{{ p.work_dir }}</span>
              <span class="font-mono">· {{ p.compose_file || 'docker-compose.yml' }}</span>
              <span v-if="p.description">· {{ p.description }}</span>
            </div>
            <div
              v-if="isCustomDeployCmd(p.deploy_cmd)"
              class="text-[0.8125rem] font-mono pt-0.5"
              style="color: var(--zm-text-muted)"
            >
              自定义部署命令：{{ p.deploy_cmd }}
            </div>
          </div>

          <div class="flex items-center gap-1.5 shrink-0">
            <button class="zm-btn !py-1 !px-2.5 text-xs" @click="editProject(p)">编辑项目</button>
            <button class="zm-btn zm-btn-danger !py-1 !px-2" title="仅移除工作区记录（不删除文件）" @click="deleteProject(p)">
              <Trash2 class="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <!-- Card body: Live linked containers -->
        <div class="p-4 flex-1">
          <div v-if="projectState(p).list.length > 0" class="overflow-x-auto">
            <table class="w-full text-xs text-left border-collapse">
              <thead>
                <tr class="border-b" style="border-color: var(--zm-border); color: var(--zm-text-muted)">
                  <th class="pb-2 pr-3 font-medium">容器</th>
                  <th class="pb-2 pr-3 font-medium">镜像</th>
                  <th class="pb-2 pr-3 font-medium">状态</th>
                  <th class="pb-2 pr-3 font-medium">CPU / 内存</th>
                  <th class="pb-2 pr-3 font-medium">端口</th>
                  <th class="pb-2 text-right font-medium">日志</th>
                </tr>
              </thead>
              <tbody>
                <tr
                  v-for="c in projectState(p).list"
                  :key="c.id"
                  class="border-b last:border-b-0 zm-hover"
                  style="border-color: var(--zm-border)"
                >
                  <td class="py-2 pr-3">
                    <div class="font-semibold">{{ c.name }}</div>
                    <div class="font-mono text-[0.75rem] opacity-60">{{ c.id.slice(0, 12) }}</div>
                  </td>
                  <td class="py-2 pr-3 font-mono opacity-85">{{ c.image }}</td>
                  <td class="py-2 pr-3 whitespace-nowrap">
                    <span
                      class="font-medium"
                      :style="{ color: stateLabel(c).ok ? 'var(--zm-badge-ok-fg)' : 'var(--zm-warning)' }"
                    >
                      {{ stateLabel(c).ok ? '●' : '○' }} {{ stateLabel(c).text }}
                    </span>
                  </td>
                  <td class="py-2 pr-3 font-mono whitespace-nowrap">{{ formatResource(c) }}</td>
                  <td class="py-2 pr-3 font-mono max-w-[360px] truncate" :title="c.ports">
                    {{ formatPorts(c.ports) }}
                  </td>
                  <td class="py-2 text-right whitespace-nowrap">
                    <button class="zm-btn !py-1 !px-2 text-xs" @click="viewContainerLogs(c)">
                      <ScrollText class="h-3.5 w-3.5" /> 日志
                    </button>
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
          <div
            v-else
            class="rounded-lg border border-dashed px-4 py-5 text-center text-xs"
            style="border-color: var(--zm-border); color: var(--zm-text-muted); background: var(--zm-surface-elevated)"
          >
            当前项目暂无容器（尚未部署，或容器已被移除）。点击下方「部署启动」即可按 Compose 配置创建并运行。
          </div>
        </div>

        <!-- Card footer: State-driven actions -->
        <div
          class="px-4 py-3 flex flex-wrap items-center justify-between gap-2 border-t"
          style="border-color: var(--zm-border); background: var(--zm-surface-elevated)"
        >
          <div class="flex flex-wrap items-center gap-2">
            <!-- Empty: Deploy -->
            <button
              v-if="projectState(p).kind === 'empty'"
              class="zm-btn zm-btn-primary !py-1.5 !px-3 text-xs"
              :disabled="busy || nestingBlocked"
              @click="runProjectAction(p, 'deploy_cmd')"
            >
              <Play class="h-3.5 w-3.5" />
              {{ busyKey === `${p.id}:deploy_cmd` ? '正在部署...' : '部署启动' }}
            </button>

            <!-- Stopped: Start + Redeploy -->
            <template v-else-if="projectState(p).kind === 'stopped'">
              <button
                class="zm-btn zm-btn-primary !py-1.5 !px-3 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'start')"
              >
                <Play class="h-3.5 w-3.5" />
                {{ busyKey === `${p.id}:start` ? '正在启动...' : '启动' }}
              </button>
              <button
                class="zm-btn !py-1.5 !px-2.5 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'deploy_cmd')"
              >
                <RotateCw class="h-3.5 w-3.5" /> 重新部署
              </button>
              <button
                class="zm-btn !py-1.5 !px-2.5 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'logs')"
              >
                <ScrollText class="h-3.5 w-3.5" /> 日志
              </button>
            </template>

            <!-- Running / Partial: Stop (keeps containers!) + Restart + Logs -->
            <template v-else>
              <button
                class="zm-btn !py-1.5 !px-3 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'stop')"
              >
                <Square class="h-3.5 w-3.5" style="color: var(--zm-warning)" />
                {{ busyKey === `${p.id}:stop` ? '正在停止...' : '停止' }}
              </button>
              <button
                class="zm-btn !py-1.5 !px-2.5 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'restart')"
              >
                <RotateCw class="h-3.5 w-3.5" />
                {{ busyKey === `${p.id}:restart` ? '重启中...' : '重启' }}
              </button>
              <button
                class="zm-btn !py-1.5 !px-2.5 text-xs"
                :disabled="busy || nestingBlocked"
                @click="runProjectAction(p, 'logs')"
              >
                <ScrollText class="h-3.5 w-3.5" /> 日志
              </button>
            </template>
          </div>

          <div class="flex flex-wrap items-center gap-1.5">
            <button
              class="zm-btn !py-1 !px-2.5 text-xs"
              :disabled="busy || nestingBlocked"
              @click="runProjectAction(p, 'pull')"
            >
              <Download class="h-3.5 w-3.5" />
              {{ busyKey === `${p.id}:pull` ? '拉取中...' : '更新镜像' }}
            </button>
            <button class="zm-btn !py-1 !px-2.5 text-xs" @click="openComposeFile(p)">
              <Edit3 class="h-3.5 w-3.5" /> Compose
            </button>
            <button class="zm-btn !py-1 !px-2.5 text-xs" @click="router.push({ path: '/terminal', query: { cwd: p.work_dir } })">
              <Terminal class="h-3.5 w-3.5" /> 终端
            </button>
            <button class="zm-btn !py-1 !px-2.5 text-xs" @click="router.push('/files')">
              <FolderOpen class="h-3.5 w-3.5" /> 文件
            </button>
            <button
              v-if="projectState(p).kind !== 'empty'"
              class="zm-btn zm-btn-danger !py-1 !px-2.5 text-xs"
              :disabled="busy || nestingBlocked"
              title="执行 docker compose down：删除容器与网络（保留挂载的数据目录）"
              @click="runProjectAction(p, 'down')"
            >
              移除容器
            </button>
          </div>
        </div>
      </div>
    </div>

    <!-- Tab 2: All Containers -->
    <div v-if="tab === 'containers'" class="zm-card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">容器名称</th>
              <th class="py-2.5 px-2">所属项目</th>
              <th class="py-2.5 px-2">镜像</th>
              <th class="py-2.5 px-2">状态</th>
              <th class="py-2.5 px-2">CPU / 内存</th>
              <th class="py-2.5 px-2">端口映射</th>
              <th class="py-2.5 px-3 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="containers.length === 0">
              <td colspan="7" class="py-10 text-center opacity-60">暂无容器</td>
            </tr>
            <tr v-for="c in containers" :key="c.id" class="border-b zm-hover" style="border-color: var(--zm-border)">
              <td class="py-2.5 px-3">
                <div class="font-semibold">{{ c.name }}</div>
                <div class="font-mono text-[0.75rem] opacity-60">{{ c.id.slice(0, 12) }}</div>
              </td>
              <td class="py-2.5 px-2">
                <span
                  v-if="c.compose_project"
                  class="rounded px-2 py-0.5 text-[0.75rem] font-medium"
                  style="background: var(--zm-accent-soft); color: var(--zm-accent)"
                >
                  {{ c.compose_project }}
                </span>
                <span v-else class="opacity-55">独立容器</span>
              </td>
              <td class="py-2.5 px-2 font-mono">{{ c.image }}</td>
              <td class="py-2.5 px-2">
                <span
                  class="font-medium"
                  :style="{ color: stateLabel(c).ok ? 'var(--zm-badge-ok-fg)' : 'var(--zm-warning)' }"
                >
                  {{ stateLabel(c).ok ? '●' : '○' }} {{ stateLabel(c).text }}
                </span>
              </td>
              <td class="py-2.5 px-2 font-mono whitespace-nowrap">{{ formatResource(c) }}</td>
              <td class="py-2.5 px-2 font-mono max-w-[220px] truncate" :title="c.ports">
                {{ formatPorts(c.ports) }}
              </td>
              <td class="py-2.5 px-3 text-right space-x-1 whitespace-nowrap">
                <button class="zm-btn !py-1 !px-2 text-xs" @click="viewContainerLogs(c)">
                  <ScrollText class="h-3 w-3" /> 日志
                </button>
                <button v-if="c.state !== 'running'" class="zm-btn !py-1 !px-2 text-xs" :disabled="busy" @click="containerAct(c, 'start')">启动</button>
                <button v-else class="zm-btn !py-1 !px-2 text-xs" :disabled="busy" @click="containerAct(c, 'stop')">停止</button>
                <button class="zm-btn !py-1 !px-2 text-xs" :disabled="busy" @click="containerAct(c, 'restart')">重启</button>
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-xs" :disabled="busy" @click="containerAct(c, 'remove')">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Tab 3: Images & Prune -->
    <div v-if="tab === 'images'" class="space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <span class="text-xs" style="color: var(--zm-text-muted)">
          清理会移除已停止容器、悬空镜像与未使用构建缓存（不影响正在运行的容器）。
        </span>
        <button class="zm-btn zm-btn-danger text-xs" @click="pruneDocker">
          <Trash2 class="h-3.5 w-3.5" /> 一键清理无用资源 (system prune)
        </button>
      </div>
      <div class="zm-card overflow-hidden">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">仓库</th>
              <th class="py-2.5 px-2">标签</th>
              <th class="py-2.5 px-2">ID</th>
              <th class="py-2.5 px-2">大小</th>
              <th class="py-2.5 px-3 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="images.length === 0">
              <td colspan="5" class="py-10 text-center opacity-60">暂无镜像</td>
            </tr>
            <tr v-for="img in images" :key="img.id + img.tag" class="border-b zm-hover" style="border-color: var(--zm-border)">
              <td class="py-2.5 px-3 font-mono">{{ img.repository }}</td>
              <td class="py-2.5 px-2 font-mono">{{ img.tag }}</td>
              <td class="py-2.5 px-2 font-mono opacity-70">{{ img.id.slice(0, 12) }}</td>
              <td class="py-2.5 px-2 font-mono">{{ img.size }}</td>
              <td class="py-2.5 px-3 text-right">
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-xs" @click="removeImg(img)">删除</button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Create / Edit Project Modal -->
    <div v-if="modalOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4 overflow-y-auto">
      <div class="zm-card w-full max-w-2xl p-5 space-y-3 my-auto">
        <div class="flex items-center justify-between">
          <div class="font-semibold text-sm">{{ form.id ? '编辑' : '新建' }} Docker 项目工作区</div>
          <button class="opacity-60 hover:opacity-100 cursor-pointer" @click="modalOpen = false"><X class="h-4 w-4" /></button>
        </div>
        <div class="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
          <div>
            <label class="block mb-1 opacity-75">项目名称</label>
            <input v-model="form.name" class="zm-input" placeholder="例如：memos-blog" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">工作目录（留空则自动建在数据目录）</label>
            <input v-model="form.work_dir" class="zm-input font-mono" placeholder="/opt/docker/memos" />
          </div>
          <div class="sm:col-span-2">
            <label class="block mb-1 opacity-75">自定义部署命令（默认 docker compose up -d，也可粘贴 docker run 命令）</label>
            <input v-model="form.deploy_cmd" class="zm-input font-mono" placeholder="docker compose up -d" />
          </div>
          <div class="sm:col-span-2">
            <label class="block mb-1 opacity-75">项目说明</label>
            <input v-model="form.description" class="zm-input" placeholder="可选备注" />
          </div>
          <div v-if="!form.id" class="sm:col-span-2">
            <label class="block mb-1 opacity-75">docker-compose.yml 初始内容（可选，留空自动识别已有 Compose 文件）</label>
            <textarea v-model="form.compose_content" rows="7" class="zm-input font-mono text-xs" />
          </div>
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="modalOpen = false">取消</button>
          <button class="zm-btn zm-btn-primary" @click="saveProject">{{ form.id ? '保存修改' : '创建工作区' }}</button>
        </div>
      </div>
    </div>

    <!-- Compose CodeMirror Modal -->
    <div v-if="editComposeOpen" class="fixed inset-0 z-50 flex flex-col p-4 bg-black/70">
      <div class="zm-card flex-1 flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-4 py-2.5 border-b" style="border-color: var(--zm-border)">
          <span class="font-mono text-xs font-semibold">{{ editingComposePath }}</span>
          <div class="flex gap-2">
            <button class="zm-btn zm-btn-primary !py-1 text-xs" @click="saveComposeFile">保存 (Ctrl+S)</button>
            <button class="zm-btn !py-1 text-xs" @click="editComposeOpen = false">关闭</button>
          </div>
        </div>
        <div class="flex-1 min-h-0 p-2">
          <CodeEditor v-model="editingComposeText" filename="docker-compose.yml" :dark="theme.isDark()" @save="saveComposeFile" />
        </div>
      </div>
    </div>

    <!-- Container / Project Logs Modal -->
    <div v-if="logsOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4">
      <div class="zm-card w-full max-w-4xl h-[75vh] flex flex-col overflow-hidden">
        <div class="flex items-center justify-between px-4 py-2.5 border-b" style="border-color: var(--zm-border)">
          <span class="text-xs font-semibold">{{ logsTitle }}</span>
          <button class="zm-btn !py-1 text-xs" @click="logsOpen = false">关闭</button>
        </div>
        <pre
          class="flex-1 overflow-auto p-4 text-xs font-mono m-0 whitespace-pre-wrap"
          style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
        >{{ logsText }}</pre>
      </div>
    </div>
  </div>
</template>
