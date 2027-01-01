<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  CheckCircle2,
  Copy,
  Database,
  Download,
  KeyRound,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
} from 'lucide-vue-next'
import { apiRequest, formatBytes, formatTimestamp } from '@/api/client'
import { copyToClipboard, downloadAuthorizedFile, randomDbPassword } from '@/utils/dbAdmin'

interface MongoDatabaseInfo {
  name: string
  size_bytes: number
  size_pretty: string
  empty: boolean
  collections: number
}

interface MongoUserInfo {
  user: string
  db: string
  roles: string[]
}

interface MongoBackupFile {
  filename: string
  size_bytes: number
  created_at: number
}

interface MongoOverview {
  installed: boolean
  running: boolean
  can_manage: boolean
  version: string
  config_path: string
  bind_ip: string
  port: number
  auth_enabled: boolean
  cache_size_gb: number
  auth_configured: boolean
  auth_username: string
  auth_source: string
  databases: MongoDatabaseInfo[]
  users: MongoUserInfo[]
  backups: MongoBackupFile[]
  error?: string | null
}

const RESERVED_DBS = new Set(['admin', 'config', 'local'])
const loading = ref(false)
const busy = ref(false)
const notice = ref('')
const errorMsg = ref('')
const lastUri = ref('')
const overview = ref<MongoOverview | null>(null)

const authForm = ref({
  username: '',
  password: '',
  auth_source: 'admin',
})
const dbForm = ref({
  name: '',
  init_collection: '_init',
  create_user: true,
  username: '',
  password: '',
})
const userForm = ref({
  db: 'admin',
  username: '',
  password: '',
  role: 'readWrite',
})
const settingsForm = ref({
  bind_ip: '127.0.0.1',
  port: 27017,
  cache_size_gb: 0.25,
  auth_enabled: false,
})

async function loadOverview() {
  loading.value = true
  try {
    const data = await apiRequest<MongoOverview>('/store/mongo/overview')
    overview.value = data
    settingsForm.value = {
      bind_ip: data.bind_ip || '127.0.0.1',
      port: data.port || 27017,
      cache_size_gb: data.cache_size_gb || 0.25,
      auth_enabled: Boolean(data.auth_enabled),
    }
    if (!authForm.value.username && data.auth_username) {
      authForm.value.username = data.auth_username
      authForm.value.auth_source = data.auth_source || 'admin'
    }
    if (data.databases.length && !data.databases.some((d) => d.name === userForm.value.db)) {
      userForm.value.db = data.databases[0].name
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 MongoDB 状态失败'
  } finally {
    loading.value = false
  }
}

async function serviceAction(action: 'start' | 'stop' | 'restart') {
  if (action === 'stop' && !window.confirm('确定停止 MongoDB 服务吗？依赖该数据库的应用将暂时断开。')) {
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/mongo/control', {
      method: 'POST',
      body: JSON.stringify({ action }),
    })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '服务操作失败'
  } finally {
    busy.value = false
  }
}

async function saveAdminAuth() {
  if (!authForm.value.username.trim() || !authForm.value.password) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/mongo/auth', {
      method: 'PUT',
      body: JSON.stringify(authForm.value),
    })
    authForm.value.password = ''
    notice.value = '已安全保存管理员连接凭据（权限 0600，不回传明文）'
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存凭据失败'
  } finally {
    busy.value = false
  }
}

async function clearAdminAuth() {
  if (!window.confirm('确定清除已保存的 MongoDB 管理员连接凭据吗？')) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/mongo/auth', { method: 'DELETE' })
    authForm.value.username = ''
    authForm.value.password = ''
    notice.value = '已清除管理员连接凭据'
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '清除凭据失败'
  } finally {
    busy.value = false
  }
}

async function createDb() {
  if (!dbForm.value.name.trim()) return
  busy.value = true
  errorMsg.value = ''
  lastUri.value = ''
  try {
    const res = await apiRequest<{ name: string; username: string; uri_hint: string }>(
      '/store/mongo/databases',
      {
        method: 'POST',
        body: JSON.stringify(dbForm.value),
      },
    )
    lastUri.value =
      dbForm.value.create_user && dbForm.value.password
        ? res.uri_hint.replace('<密码>', encodeURIComponent(dbForm.value.password))
        : res.uri_hint
    notice.value = res.username
      ? `已创建数据库「${res.name}」并同步创建专属用户「${res.username}」`
      : `已创建数据库「${res.name}」`
    dbForm.value = { name: '', init_collection: '_init', create_user: true, username: '', password: '' }
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '创建数据库失败'
  } finally {
    busy.value = false
  }
}

async function dropDb(name: string) {
  if (!window.confirm(`确定永久删除 MongoDB 数据库「${name}」吗？\n\n此操作将清空该库所有集合与数据！`)) {
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(`/store/mongo/databases/${encodeURIComponent(name)}`, { method: 'DELETE' })
    notice.value = `已删除数据库「${name}」`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除数据库失败'
  } finally {
    busy.value = false
  }
}

async function backupDb(name: string) {
  busy.value = true
  errorMsg.value = ''
  try {
    const file = await apiRequest<MongoBackupFile>(
      `/store/mongo/databases/${encodeURIComponent(name)}/backup`,
      { method: 'POST' },
    )
    notice.value = `已导出归档备份 ${file.filename}（${formatBytes(file.size_bytes)}）`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '备份数据库失败'
  } finally {
    busy.value = false
  }
}

async function downloadBackup(filename: string) {
  errorMsg.value = ''
  try {
    await downloadAuthorizedFile(`/store/mongo/backups/${encodeURIComponent(filename)}`, filename)
  } catch (err: any) {
    errorMsg.value = err?.message || '下载备份失败'
  }
}

async function deleteBackup(filename: string) {
  if (!window.confirm(`确定删除备份文件 ${filename} 吗？`)) return
  await apiRequest(`/store/mongo/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' })
  await loadOverview()
}

async function createUser() {
  if (!userForm.value.username.trim() || !userForm.value.password) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/mongo/users', {
      method: 'POST',
      body: JSON.stringify(userForm.value),
    })
    notice.value = `已创建用户「${userForm.value.username}@${userForm.value.db}」`
    userForm.value.username = ''
    userForm.value.password = ''
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '创建用户失败'
  } finally {
    busy.value = false
  }
}

async function resetUserPassword(u: MongoUserInfo) {
  const pw = window.prompt(`请输入用户「${u.user}@${u.db}」的新密码（至少 8 位）：`, randomDbPassword())
  if (!pw) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(`/store/mongo/users/${encodeURIComponent(u.user)}/password`, {
      method: 'PUT',
      body: JSON.stringify({ db: u.db, password: pw }),
    })
    notice.value = `已更新用户「${u.user}@${u.db}」密码`
  } catch (err: any) {
    errorMsg.value = err?.message || '修改密码失败'
  } finally {
    busy.value = false
  }
}

async function dropUser(u: MongoUserInfo) {
  if (!window.confirm(`确定删除用户「${u.user}@${u.db}」吗？`)) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(
      `/store/mongo/users/${encodeURIComponent(u.user)}?db=${encodeURIComponent(u.db)}`,
      { method: 'DELETE' },
    )
    notice.value = `已删除用户「${u.user}@${u.db}」`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除用户失败'
  } finally {
    busy.value = false
  }
}

async function saveSettings() {
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/mongo/settings', {
      method: 'PUT',
      body: JSON.stringify(settingsForm.value),
    })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存 MongoDB 参数失败'
  } finally {
    busy.value = false
  }
}

async function copyText(text: string) {
  if (await copyToClipboard(text)) {
    notice.value = '已复制到剪贴板'
  }
}

onMounted(loadOverview)
</script>

<template>
  <div class="space-y-4 text-xs">
    <!-- Service status header -->
    <div class="zm-card p-4 flex flex-wrap items-center justify-between gap-3">
      <div class="space-y-1">
        <div class="flex items-center gap-2 flex-wrap">
          <Database class="h-4 w-4" style="color: var(--zm-accent)" />
          <span class="font-semibold text-sm">原生 MongoDB 文档数据库管理</span>
          <span
            v-if="overview"
            class="rounded-full px-2 py-0.5 text-[0.75rem] font-semibold"
            :style="
              overview.running
                ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
                : { background: 'rgba(244,63,94,0.15)', color: 'var(--zm-danger)' }
            "
          >
            {{ overview.running ? '运行中' : '已停止' }}
          </span>
          <span v-if="overview?.port" class="font-mono opacity-75">
            {{ overview.bind_ip || '127.0.0.1' }}:{{ overview.port }}
          </span>
          <span
            v-if="overview"
            class="rounded px-1.5 py-0.5 text-[0.75rem]"
            :style="
              overview.auth_enabled
                ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
                : { background: 'rgba(245, 158, 11, 0.14)', color: 'var(--zm-warning)' }
            "
          >
            {{ overview.auth_enabled ? '已开鉴权' : '免鉴权模式' }}
          </span>
        </div>
        <div v-if="overview?.version" class="text-[0.8125rem] font-mono opacity-70 truncate max-w-2xl">
          {{ overview.version }}
          <span v-if="overview.config_path"> · {{ overview.config_path }}</span>
        </div>
      </div>
      <div class="flex flex-wrap gap-1.5">
        <button class="zm-btn !py-1 !px-2.5" :disabled="busy" @click="loadOverview">
          <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loading }" /> 刷新
        </button>
        <button
          v-if="overview && !overview.running"
          class="zm-btn zm-btn-primary !py-1 !px-2.5"
          :disabled="busy"
          @click="serviceAction('start')"
        >
          启动
        </button>
        <button class="zm-btn !py-1 !px-2.5" :disabled="busy" @click="serviceAction('restart')">
          重启
        </button>
        <button
          v-if="overview?.running"
          class="zm-btn zm-btn-danger !py-1 !px-2.5"
          :disabled="busy"
          @click="serviceAction('stop')"
        >
          停止
        </button>
      </div>
    </div>

    <div
      v-if="notice"
      class="zm-card p-3 whitespace-pre-wrap break-all"
      style="border-color: var(--zm-accent); color: var(--zm-accent)"
    >
      <div>{{ notice }}</div>
      <div
        v-if="lastUri"
        class="mt-2 flex items-center gap-2 rounded-lg p-2 font-mono text-[0.8125rem]"
        style="background: var(--zm-surface-elevated); color: var(--zm-text)"
      >
        <span class="truncate flex-1">{{ lastUri }}</span>
        <button type="button" class="zm-btn !py-0.5 !px-2 shrink-0" @click="copyText(lastUri)">
          <Copy class="h-3 w-3" /> 复制连接串
        </button>
      </div>
    </div>
    <div
      v-if="errorMsg || overview?.error"
      class="zm-card p-3 whitespace-pre-wrap"
      style="border-color: var(--zm-danger); color: var(--zm-danger)"
    >
      {{ errorMsg || overview?.error }}
    </div>

    <!-- Admin connection credentials (saved 0600, never returned in plaintext) -->
    <div v-if="overview?.installed" class="zm-card p-4 space-y-2.5">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-semibold text-sm flex items-center gap-1.5">
          <ShieldCheck class="h-4 w-4" style="color: var(--zm-accent)" />
          管理员连接凭据（开启鉴权后用于本机管理）
        </div>
        <span class="text-[0.8125rem] opacity-70">
          {{
            overview.auth_configured
              ? `已配置：${overview.auth_username}@${overview.auth_source}`
              : '未配置（尝试本机免密直连）'
          }}
        </span>
      </div>
      <div class="grid grid-cols-1 md:grid-cols-12 gap-2 items-end">
        <div class="md:col-span-3">
          <label class="block mb-1 opacity-75">管理员用户名</label>
          <input v-model="authForm.username" class="zm-input font-mono" placeholder="例如 admin" />
        </div>
        <div class="md:col-span-4">
          <label class="block mb-1 opacity-75">密码（仅写入 0600 文件，不回显）</label>
          <input v-model="authForm.password" type="password" class="zm-input font-mono" placeholder="输入密码" />
        </div>
        <div class="md:col-span-2">
          <label class="block mb-1 opacity-75">认证库</label>
          <input v-model="authForm.auth_source" class="zm-input font-mono" placeholder="admin" />
        </div>
        <div class="md:col-span-3 flex gap-1.5">
          <button
            class="zm-btn zm-btn-primary flex-1"
            :disabled="busy || !authForm.username.trim() || !authForm.password"
            @click="saveAdminAuth"
          >
            保存凭据
          </button>
          <button
            v-if="overview.auth_configured"
            class="zm-btn zm-btn-danger"
            :disabled="busy"
            @click="clearAdminAuth"
          >
            清除
          </button>
        </div>
      </div>
    </div>

    <template v-if="overview?.can_manage">
      <!-- Create database -->
      <div class="zm-card p-4 space-y-3">
        <div class="font-semibold text-sm flex items-center gap-1.5">
          <Plus class="h-4 w-4" style="color: var(--zm-accent)" /> 创建数据库
        </div>
        <div class="grid grid-cols-1 md:grid-cols-4 gap-2.5">
          <div>
            <label class="block mb-1 opacity-75">数据库名</label>
            <input v-model="dbForm.name" class="zm-input font-mono" placeholder="例如 app_mongo" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">初始化集合名</label>
            <input v-model="dbForm.init_collection" class="zm-input font-mono" placeholder="_init" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">专属用户名（留空自动生成）</label>
            <input v-model="dbForm.username" class="zm-input font-mono" placeholder="db_user" :disabled="!dbForm.create_user" />
          </div>
          <div class="flex items-end pb-1.5">
            <label class="flex items-center gap-2 cursor-pointer">
              <input v-model="dbForm.create_user" type="checkbox" />
              同步创建 readWrite 用户
            </label>
          </div>
        </div>
        <div v-if="dbForm.create_user" class="flex flex-wrap items-end gap-2">
          <div class="flex-1 min-w-52">
            <label class="block mb-1 opacity-75">新用户密码（至少 8 位）</label>
            <input v-model="dbForm.password" type="text" class="zm-input font-mono" placeholder="输入强密码或随机生成" />
          </div>
          <button type="button" class="zm-btn" @click="dbForm.password = randomDbPassword()">
            <KeyRound class="h-3.5 w-3.5" /> 随机生成
          </button>
          <button type="button" class="zm-btn zm-btn-primary" :disabled="busy || !dbForm.name.trim()" @click="createDb">
            <CheckCircle2 class="h-3.5 w-3.5" /> 创建数据库
          </button>
        </div>
        <div v-else>
          <button type="button" class="zm-btn zm-btn-primary" :disabled="busy || !dbForm.name.trim()" @click="createDb">
            <CheckCircle2 class="h-3.5 w-3.5" /> 创建数据库
          </button>
        </div>
      </div>

      <!-- Databases list -->
      <div class="zm-card p-4 space-y-2.5 overflow-x-auto">
        <div class="font-semibold text-sm">数据库列表 ({{ overview.databases.length }})</div>
        <table class="w-full text-left border-collapse">
          <thead>
            <tr class="opacity-65 border-b" style="border-color: var(--zm-border)">
              <th class="py-2 pr-3">数据库名</th>
              <th class="py-2 pr-3">集合数</th>
              <th class="py-2 pr-3">磁盘占用</th>
              <th class="py-2 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="db in overview.databases" :key="db.name" class="border-b" style="border-color: var(--zm-border)">
              <td class="py-2 pr-3 font-mono font-semibold">{{ db.name }}</td>
              <td class="py-2 pr-3 tabular-nums">{{ db.collections }}</td>
              <td class="py-2 pr-3 tabular-nums">{{ db.size_pretty }}</td>
              <td class="py-2 text-right">
                <div class="inline-flex gap-1.5">
                  <button
                    class="zm-btn !py-0.5 !px-2"
                    @click="copyText(`mongodb://127.0.0.1:${overview.port}/${db.name}`)"
                  >
                    <Copy class="h-3 w-3" /> 连接串
                  </button>
                  <button class="zm-btn !py-0.5 !px-2" :disabled="busy" @click="backupDb(db.name)">
                    <Download class="h-3 w-3" /> 备份归档
                  </button>
                  <button
                    v-if="!RESERVED_DBS.has(db.name)"
                    class="zm-btn zm-btn-danger !py-0.5 !px-2"
                    :disabled="busy"
                    @click="dropDb(db.name)"
                  >
                    <Trash2 class="h-3 w-3" /> 删除
                  </button>
                </div>
              </td>
            </tr>
          </tbody>
        </table>
      </div>

      <!-- Users -->
      <div class="zm-card p-4 space-y-3">
        <div class="font-semibold text-sm">用户管理 ({{ overview.users.length }})</div>
        <div v-if="overview.users.length === 0" class="opacity-60">暂无可见用户（或当前凭据无权读取 admin.system.users）</div>
        <div class="space-y-1.5">
          <div
            v-for="u in overview.users"
            :key="`${u.user}@${u.db}`"
            class="flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-2"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
          >
            <div class="flex items-center gap-2 flex-wrap">
              <span class="font-mono font-semibold">{{ u.user }}@{{ u.db }}</span>
              <span
                v-for="role in u.roles"
                :key="role"
                class="rounded px-1.5 py-0.5 text-[0.75rem]"
                style="background: var(--zm-accent-soft); color: var(--zm-accent)"
              >
                {{ role }}
              </span>
            </div>
            <div class="flex gap-1.5">
              <button class="zm-btn !py-0.5 !px-2" :disabled="busy" @click="resetUserPassword(u)">
                <KeyRound class="h-3 w-3" /> 改密码
              </button>
              <button class="zm-btn zm-btn-danger !py-0.5 !px-2" :disabled="busy" @click="dropUser(u)">
                <Trash2 class="h-3 w-3" />
              </button>
            </div>
          </div>
        </div>

        <div class="pt-2 border-t grid grid-cols-1 md:grid-cols-12 gap-2 items-end" style="border-color: var(--zm-border)">
          <div class="md:col-span-2">
            <label class="block mb-1 opacity-75">所属库</label>
            <input v-model="userForm.db" class="zm-input font-mono" placeholder="admin" />
          </div>
          <div class="md:col-span-2">
            <label class="block mb-1 opacity-75">用户名</label>
            <input v-model="userForm.username" class="zm-input font-mono" placeholder="app_user" />
          </div>
          <div class="md:col-span-3">
            <label class="block mb-1 opacity-75">密码 (≥8 位)</label>
            <div class="flex gap-1">
              <input v-model="userForm.password" class="zm-input font-mono flex-1" placeholder="强密码" />
              <button type="button" class="zm-btn !px-2 shrink-0" @click="userForm.password = randomDbPassword()">随机</button>
            </div>
          </div>
          <div class="md:col-span-3">
            <label class="block mb-1 opacity-75">角色</label>
            <select v-model="userForm.role" class="zm-input">
              <option value="readWrite">readWrite（读写业务库）</option>
              <option value="read">read（只读）</option>
              <option value="dbOwner">dbOwner（库所有者）</option>
              <option value="dbAdmin">dbAdmin</option>
              <option value="userAdmin">userAdmin</option>
              <option value="readWriteAnyDatabase">readWriteAnyDatabase</option>
              <option value="userAdminAnyDatabase">userAdminAnyDatabase</option>
              <option value="root">root（超级管理员）</option>
            </select>
          </div>
          <div class="md:col-span-2">
            <button
              class="zm-btn zm-btn-primary w-full"
              :disabled="busy || !userForm.username.trim() || !userForm.password"
              @click="createUser"
            >
              <Plus class="h-3.5 w-3.5" /> 添加用户
            </button>
          </div>
        </div>
      </div>
    </template>

    <!-- Native tuning & archive backups -->
    <div v-if="overview?.installed" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="zm-card p-4 space-y-3">
        <div class="font-semibold text-sm">原生参数调优（原子写入 mongod.conf）</div>
        <div class="grid grid-cols-2 gap-2.5">
          <div>
            <label class="block mb-1 opacity-75">net.bindIp（逗号分隔）</label>
            <input v-model="settingsForm.bind_ip" class="zm-input font-mono" placeholder="127.0.0.1" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">net.port</label>
            <input v-model.number="settingsForm.port" type="number" min="1" max="65535" class="zm-input font-mono" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">WiredTiger 缓存上限 (GB)</label>
            <input v-model.number="settingsForm.cache_size_gb" type="number" step="0.05" min="0.1" max="64" class="zm-input font-mono" />
          </div>
          <div class="flex items-end pb-1.5">
            <label class="flex items-center gap-2 cursor-pointer">
              <input v-model="settingsForm.auth_enabled" type="checkbox" />
              开启鉴权 (security.authorization)
            </label>
          </div>
        </div>
        <p class="opacity-65 leading-relaxed">
          提示：开启鉴权前请先在 <code>admin</code> 库创建 <code>root</code> 管理员并保存连接凭据，防止重启后锁死。修改参数后点击上方「重启」生效。
        </p>
        <button class="zm-btn zm-btn-primary" :disabled="busy" @click="saveSettings">保存原生参数</button>
      </div>

      <div class="zm-card p-4 space-y-2.5">
        <div class="font-semibold text-sm">归档备份记录 ({{ overview.backups.length }})</div>
        <div v-if="overview.backups.length === 0" class="opacity-60">
          暂无备份，点击数据库列表中的「备份归档」即可通过 mongodump 导出 <code>.archive.gz</code>
        </div>
        <div
          v-for="b in overview.backups"
          :key="b.filename"
          class="flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-2"
          style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
        >
          <div class="min-w-0">
            <div class="font-mono truncate">{{ b.filename }}</div>
            <div class="text-[0.75rem] opacity-60">{{ formatBytes(b.size_bytes) }} · {{ formatTimestamp(b.created_at) }}</div>
          </div>
          <div class="flex gap-1.5 shrink-0">
            <button class="zm-btn !py-0.5 !px-2" @click="downloadBackup(b.filename)">
              <Download class="h-3 w-3" /> 下载
            </button>
            <button class="zm-btn zm-btn-danger !py-0.5 !px-2" @click="deleteBackup(b.filename)">
              <Trash2 class="h-3 w-3" />
            </button>
          </div>
        </div>
      </div>
    </div>
  </div>
</template>
