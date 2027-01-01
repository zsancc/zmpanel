<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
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

interface PgDatabaseInfo {
  name: string
  owner: string
  encoding: string
  size_bytes: number
  size_pretty: string
  connections: number
}

interface PgRoleInfo {
  name: string
  is_superuser: boolean
  can_login: boolean
  conn_limit: number
  is_system: boolean
}

interface PgBackupFile {
  filename: string
  size_bytes: number
  created_at: number
}

interface PgOverview {
  installed: boolean
  running: boolean
  can_manage: boolean
  version: string
  port: number
  listen_addresses: string
  shared_buffers: string
  max_connections: number
  work_mem: string
  config_file: string
  hba_file: string
  error?: string | null
  databases: PgDatabaseInfo[]
  roles: PgRoleInfo[]
  backups: PgBackupFile[]
}

const loading = ref(false)
const busy = ref(false)
const notice = ref('')
const errorMsg = ref('')
const lastDsn = ref('')
const overview = ref<PgOverview | null>(null)

const dbForm = ref({
  name: '',
  owner: '',
  create_owner: true,
  password: '',
  encoding: 'UTF8',
})
const roleForm = ref({
  name: '',
  password: '',
  conn_limit: -1,
})
const grantForm = ref({
  database: '',
  role: '',
  action: 'grant',
})
const settingsForm = ref({
  listen_addresses: 'localhost',
  shared_buffers_mb: 128,
  max_connections: 100,
  work_mem_mb: 4,
})

const userRoles = computed(() => (overview.value?.roles || []).filter((r) => r.can_login))
const userDbs = computed(() =>
  (overview.value?.databases || []).filter((d) => d.name !== 'postgres'),
)

const randomPassword = randomDbPassword

function parseMb(raw: string, fallback: number): number {
  const m = /^(\d+)\s*(MB|kB|GB)?$/i.exec((raw || '').trim())
  if (!m) return fallback
  const n = Number(m[1])
  const unit = (m[2] || 'MB').toUpperCase()
  if (unit === 'GB') return n * 1024
  if (unit === 'KB') return Math.max(1, Math.round(n / 1024))
  return n
}

async function loadOverview() {
  loading.value = true
  try {
    const data = await apiRequest<PgOverview>('/store/pg/overview')
    overview.value = data
    if (data.can_manage) {
      settingsForm.value = {
        listen_addresses: data.listen_addresses || 'localhost',
        shared_buffers_mb: parseMb(data.shared_buffers, 128),
        max_connections: data.max_connections || 100,
        work_mem_mb: parseMb(data.work_mem, 4),
      }
      if (!grantForm.value.database && data.databases.length) {
        grantForm.value.database = (userDbs.value[0] || data.databases[0]).name
      }
      if (!grantForm.value.role && userRoles.value.length) {
        grantForm.value.role = userRoles.value[0].name
      }
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 PostgreSQL 状态失败'
  } finally {
    loading.value = false
  }
}

async function createDb() {
  if (!dbForm.value.name.trim()) return
  busy.value = true
  errorMsg.value = ''
  notice.value = ''
  lastDsn.value = ''
  try {
    const res = await apiRequest<{ name: string; owner: string; dsn_hint: string }>(
      '/store/pg/databases',
      {
        method: 'POST',
        body: JSON.stringify({
          name: dbForm.value.name.trim(),
          owner: dbForm.value.owner.trim(),
          create_owner: dbForm.value.create_owner,
          password: dbForm.value.password,
          encoding: dbForm.value.encoding,
        }),
      },
    )
    const fullDsn =
      dbForm.value.create_owner && dbForm.value.password
        ? res.dsn_hint.replace('<密码>', encodeURIComponent(dbForm.value.password))
        : res.dsn_hint
    lastDsn.value = fullDsn
    notice.value = `已创建数据库「${res.name}」（属主：${res.owner}）`
    dbForm.value.name = ''
    dbForm.value.owner = ''
    dbForm.value.password = ''
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '创建数据库失败'
  } finally {
    busy.value = false
  }
}

async function dropDb(name: string) {
  const force = window.confirm(
    `确定永久删除数据库「${name}」吗？\n\n提示：将自动断开该库的活跃连接并永久清空所有数据，建议先导出 SQL 备份！`,
  )
  if (!force) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(`/store/pg/databases/${encodeURIComponent(name)}?force=true`, {
      method: 'DELETE',
    })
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
    const file = await apiRequest<PgBackupFile>(
      `/store/pg/databases/${encodeURIComponent(name)}/backup`,
      { method: 'POST' },
    )
    notice.value = `已导出备份 ${file.filename}（${formatBytes(file.size_bytes)}）`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '导出备份失败'
  } finally {
    busy.value = false
  }
}

async function downloadBackup(filename: string) {
  errorMsg.value = ''
  try {
    await downloadAuthorizedFile(`/store/pg/backups/${encodeURIComponent(filename)}`, filename)
  } catch (err: any) {
    errorMsg.value = err?.message || '下载备份失败'
  }
}

async function deleteBackup(filename: string) {
  if (!window.confirm(`确定删除备份文件 ${filename} 吗？`)) return
  await apiRequest(`/store/pg/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' })
  await loadOverview()
}

async function createRole() {
  if (!roleForm.value.name.trim()) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/pg/roles', {
      method: 'POST',
      body: JSON.stringify(roleForm.value),
    })
    notice.value = `已创建用户「${roleForm.value.name.trim()}」`
    roleForm.value = { name: '', password: '', conn_limit: -1 }
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '创建用户失败'
  } finally {
    busy.value = false
  }
}

async function resetPassword(name: string) {
  const pw = window.prompt(`请输入用户「${name}」的新密码（至少 8 位）：`, randomPassword())
  if (!pw) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(`/store/pg/roles/${encodeURIComponent(name)}/password`, {
      method: 'PUT',
      body: JSON.stringify({ password: pw }),
    })
    notice.value = `已更新用户「${name}」密码`
  } catch (err: any) {
    errorMsg.value = err?.message || '修改密码失败'
  } finally {
    busy.value = false
  }
}

async function dropRole(name: string) {
  if (!window.confirm(`确定删除用户「${name}」吗？（若仍拥有数据库需先删除或转移属主）`)) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest(`/store/pg/roles/${encodeURIComponent(name)}`, { method: 'DELETE' })
    notice.value = `已删除用户「${name}」`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除用户失败'
  } finally {
    busy.value = false
  }
}

async function applyGrant() {
  if (!grantForm.value.database || !grantForm.value.role) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/pg/grant', {
      method: 'POST',
      body: JSON.stringify(grantForm.value),
    })
    notice.value = `已执行 ${grantForm.value.action === 'grant' ? '授权' : '回收权限'}：${grantForm.value.role} ↔ ${grantForm.value.database}`
  } catch (err: any) {
    errorMsg.value = err?.message || '权限变更失败'
  } finally {
    busy.value = false
  }
}

async function saveSettings() {
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/pg/settings', {
      method: 'PUT',
      body: JSON.stringify(settingsForm.value),
    })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存原生参数失败'
  } finally {
    busy.value = false
  }
}

async function serviceAction(action: 'start' | 'stop' | 'restart' | 'reload') {
  if (action === 'stop' && !window.confirm('确定停止 PostgreSQL 服务吗？使用该数据库的应用将暂时断开。')) {
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/pg/control', {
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
          <span class="font-semibold text-sm">原生 PostgreSQL 数据库管理</span>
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
            {{ overview.listen_addresses || 'localhost' }}:{{ overview.port }}
          </span>
        </div>
        <div v-if="overview?.version" class="text-[0.8125rem] font-mono opacity-70 truncate max-w-2xl">
          {{ overview.version }}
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
        <button v-else class="zm-btn !py-1 !px-2.5" :disabled="busy" @click="serviceAction('reload')">
          重载配置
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

    <div v-if="notice" class="zm-card p-3 whitespace-pre-wrap break-all" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      <div class="flex items-start justify-between gap-2">
        <span>{{ notice }}</span>
      </div>
      <div v-if="lastDsn" class="mt-2 flex items-center gap-2 rounded-lg p-2 font-mono text-[0.8125rem]" style="background: var(--zm-surface-elevated); color: var(--zm-text)">
        <span class="truncate flex-1">{{ lastDsn }}</span>
        <button type="button" class="zm-btn !py-0.5 !px-2 shrink-0" @click="copyText(lastDsn)">
          <Copy class="h-3 w-3" /> 复制连接串
        </button>
      </div>
    </div>
    <div v-if="errorMsg || overview?.error" class="zm-card p-3 whitespace-pre-wrap" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      {{ errorMsg || overview?.error }}
    </div>

    <template v-if="overview?.can_manage">
      <!-- Create database + optional matching owner role -->
      <div class="zm-card p-4 space-y-3">
        <div class="font-semibold text-sm flex items-center gap-1.5">
          <Plus class="h-4 w-4" style="color: var(--zm-accent)" /> 创建数据库
        </div>
        <div class="grid grid-cols-1 md:grid-cols-4 gap-2.5">
          <div>
            <label class="block mb-1 opacity-75">数据库名</label>
            <input v-model="dbForm.name" class="zm-input font-mono" placeholder="例如 myapp_db" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">属主用户名（留空同名/postgres）</label>
            <input v-model="dbForm.owner" class="zm-input font-mono" placeholder="例如 myapp_user" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">字符编码</label>
            <select v-model="dbForm.encoding" class="zm-input">
              <option value="UTF8">UTF8（推荐）</option>
              <option value="SQL_ASCII">SQL_ASCII</option>
              <option value="LATIN1">LATIN1</option>
            </select>
          </div>
          <div class="flex items-end pb-1.5">
            <label class="flex items-center gap-2 cursor-pointer">
              <input v-model="dbForm.create_owner" type="checkbox" />
              同步新建登录用户并隔离权限
            </label>
          </div>
        </div>
        <div v-if="dbForm.create_owner" class="flex flex-wrap items-end gap-2">
          <div class="flex-1 min-w-52">
            <label class="block mb-1 opacity-75">新用户密码（至少 8 位）</label>
            <input v-model="dbForm.password" type="text" class="zm-input font-mono" placeholder="输入强密码或点右侧生成" />
          </div>
          <button type="button" class="zm-btn" @click="dbForm.password = randomPassword()">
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
              <th class="py-2 pr-3">属主</th>
              <th class="py-2 pr-3">编码</th>
              <th class="py-2 pr-3">大小</th>
              <th class="py-2 pr-3">连接数</th>
              <th class="py-2 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="db in overview.databases" :key="db.name" class="border-b" style="border-color: var(--zm-border)">
              <td class="py-2 pr-3 font-mono font-semibold">{{ db.name }}</td>
              <td class="py-2 pr-3 font-mono">{{ db.owner }}</td>
              <td class="py-2 pr-3 opacity-80">{{ db.encoding }}</td>
              <td class="py-2 pr-3 tabular-nums">{{ db.size_pretty }}</td>
              <td class="py-2 pr-3 tabular-nums">{{ db.connections }}</td>
              <td class="py-2 text-right">
                <div class="inline-flex gap-1.5">
                  <button
                    class="zm-btn !py-0.5 !px-2"
                    @click="copyText(`postgresql://${db.owner}:<密码>@127.0.0.1:${overview.port}/${db.name}`)"
                  >
                    <Copy class="h-3 w-3" /> 连接串
                  </button>
                  <button class="zm-btn !py-0.5 !px-2" :disabled="busy" @click="backupDb(db.name)">
                    <Download class="h-3 w-3" /> 备份 SQL
                  </button>
                  <button
                    v-if="db.name !== 'postgres'"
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

      <!-- Roles & privileges -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <div class="zm-card p-4 space-y-3">
          <div class="font-semibold text-sm">用户 / 角色管理 ({{ overview.roles.length }})</div>
          <div class="space-y-1.5">
            <div
              v-for="r in overview.roles"
              :key="r.name"
              class="flex flex-wrap items-center justify-between gap-2 rounded-lg px-2.5 py-2"
              style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
            >
              <div class="flex items-center gap-2">
                <span class="font-mono font-semibold">{{ r.name }}</span>
                <span v-if="r.is_superuser" class="rounded px-1.5 py-0.5 text-[0.75rem]" style="background: var(--zm-accent-soft); color: var(--zm-accent)">
                  超级用户
                </span>
                <span v-if="!r.can_login" class="rounded px-1.5 py-0.5 text-[0.75rem] opacity-65">禁登录</span>
              </div>
              <div class="flex gap-1.5">
                <button class="zm-btn !py-0.5 !px-2" :disabled="busy" @click="resetPassword(r.name)">
                  <KeyRound class="h-3 w-3" /> 改密码
                </button>
                <button v-if="!r.is_system" class="zm-btn zm-btn-danger !py-0.5 !px-2" :disabled="busy" @click="dropRole(r.name)">
                  <Trash2 class="h-3 w-3" />
                </button>
              </div>
            </div>
          </div>

          <div class="pt-2 border-t space-y-2" style="border-color: var(--zm-border)">
            <div class="font-medium opacity-85">新建登录用户</div>
            <div class="grid grid-cols-1 sm:grid-cols-2 gap-2">
              <input v-model="roleForm.name" class="zm-input font-mono" placeholder="用户名" />
              <div class="flex gap-1.5">
                <input v-model="roleForm.password" class="zm-input font-mono flex-1" placeholder="密码 (≥8 位)" />
                <button type="button" class="zm-btn !px-2 shrink-0" @click="roleForm.password = randomPassword()">随机</button>
              </div>
            </div>
            <button type="button" class="zm-btn zm-btn-primary" :disabled="busy || !roleForm.name.trim()" @click="createRole">
              <Plus class="h-3.5 w-3.5" /> 添加用户
            </button>
          </div>

          <div class="pt-2 border-t space-y-2" style="border-color: var(--zm-border)">
            <div class="font-medium opacity-85 flex items-center gap-1.5">
              <ShieldCheck class="h-3.5 w-3.5" style="color: var(--zm-accent)" /> 数据库授权
            </div>
            <div class="grid grid-cols-3 gap-2">
              <select v-model="grantForm.database" class="zm-input font-mono">
                <option v-for="d in overview.databases" :key="d.name" :value="d.name">{{ d.name }}</option>
              </select>
              <select v-model="grantForm.role" class="zm-input font-mono">
                <option v-for="r in userRoles" :key="r.name" :value="r.name">{{ r.name }}</option>
              </select>
              <select v-model="grantForm.action" class="zm-input">
                <option value="grant">授予全部权限</option>
                <option value="revoke">收回权限</option>
              </select>
            </div>
            <button type="button" class="zm-btn" :disabled="busy || !grantForm.database || !grantForm.role" @click="applyGrant">
              执行权限变更
            </button>
          </div>
        </div>

        <!-- Native tuning & SQL backups -->
        <div class="space-y-4">
          <div class="zm-card p-4 space-y-3">
            <div class="font-semibold text-sm">原生参数调优（安全写入 ALTER SYSTEM）</div>
            <div class="grid grid-cols-2 gap-2.5">
              <div>
                <label class="block mb-1 opacity-75">listen_addresses</label>
                <input v-model="settingsForm.listen_addresses" class="zm-input font-mono" placeholder="localhost 或 *" />
              </div>
              <div>
                <label class="block mb-1 opacity-75">max_connections</label>
                <input v-model.number="settingsForm.max_connections" type="number" min="10" max="2000" class="zm-input font-mono" />
              </div>
              <div>
                <label class="block mb-1 opacity-75">shared_buffers (MB)</label>
                <input v-model.number="settingsForm.shared_buffers_mb" type="number" min="16" max="16384" class="zm-input font-mono" />
              </div>
              <div>
                <label class="block mb-1 opacity-75">work_mem (MB)</label>
                <input v-model.number="settingsForm.work_mem_mb" type="number" min="1" max="512" class="zm-input font-mono" />
              </div>
            </div>
            <p class="opacity-65 leading-relaxed">
              建议保持 <code>localhost</code> 仅本机访问（不要把 5432 暴露公网）；修改 <code>listen_addresses</code> / <code>shared_buffers</code> / <code>max_connections</code> 后点击上方「重启」生效。
            </p>
            <button type="button" class="zm-btn zm-btn-primary" :disabled="busy" @click="saveSettings">
              保存原生参数
            </button>
          </div>

          <div class="zm-card p-4 space-y-2.5">
            <div class="font-semibold text-sm">SQL 备份记录 ({{ overview.backups.length }})</div>
            <div v-if="overview.backups.length === 0" class="opacity-60">暂无备份，点击数据库列表中的「备份 SQL」即可导出</div>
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
  </div>
</template>
