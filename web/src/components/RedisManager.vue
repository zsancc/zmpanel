<script setup lang="ts">
import { onMounted, ref } from 'vue'
import {
  Database,
  Download,
  Eye,
  KeyRound,
  Plus,
  RefreshCw,
  Save,
  Search,
  Trash2,
} from 'lucide-vue-next'
import { apiRequest, formatBytes, formatTimestamp } from '@/api/client'
import { downloadAuthorizedFile, formatUptime, randomDbPassword } from '@/utils/dbAdmin'

interface RedisKeyspaceDb {
  db: number
  keys: number
  expires: number
  avg_ttl: number
}

interface RedisBackupFile {
  filename: string
  size_bytes: number
  created_at: number
}

interface RedisOverview {
  installed: boolean
  running: boolean
  can_manage: boolean
  version: string
  config_path: string
  bind: string
  port: number
  has_password: boolean
  maxmemory_mb: number
  maxmemory_human: string
  maxmemory_policy: string
  appendonly: boolean
  used_memory_human: string
  connected_clients: number
  uptime_seconds: number
  rdb_path: string
  keyspace: RedisKeyspaceDb[]
  backups: RedisBackupFile[]
  error?: string | null
}

interface RedisKeyItem {
  key: string
  key_type: string
  ttl: number
}

interface RedisScanResult {
  db: number
  cursor: string
  finished: boolean
  keys: RedisKeyItem[]
}

interface RedisKeyDetail {
  db: number
  key: string
  key_type: string
  ttl: number
  value: string
  truncated: boolean
}

const loading = ref(false)
const busy = ref(false)
const notice = ref('')
const errorMsg = ref('')
const overview = ref<RedisOverview | null>(null)

const settingsForm = ref({
  bind: '127.0.0.1',
  port: 6379,
  maxmemory_mb: 64,
  maxmemory_policy: 'allkeys-lru',
  appendonly: true,
  password_mode: 'keep' as 'keep' | 'set' | 'clear',
  password: '',
})

const selectedDb = ref(0)
const scanPattern = ref('*')
const scanCursor = ref('0')
const scanFinished = ref(true)
const keys = ref<RedisKeyItem[]>([])
const activeKey = ref<RedisKeyDetail | null>(null)
const setForm = ref({
  key: '',
  value: '',
  ttl_seconds: 0,
})

async function loadOverview() {
  loading.value = true
  try {
    const data = await apiRequest<RedisOverview>('/store/redis/overview')
    overview.value = data
    settingsForm.value = {
      bind: data.bind || '127.0.0.1',
      port: data.port || 6379,
      maxmemory_mb: data.maxmemory_mb || 0,
      maxmemory_policy: data.maxmemory_policy || 'noeviction',
      appendonly: Boolean(data.appendonly),
      password_mode: 'keep',
      password: '',
    }
    if (data.can_manage && keys.value.length === 0) {
      await scanKeys(true)
    }
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 Redis 状态失败'
  } finally {
    loading.value = false
  }
}

async function serviceAction(action: 'start' | 'stop' | 'restart') {
  if (action === 'stop' && !window.confirm('确定停止 Redis 服务吗？依赖该缓存的应用将暂时断开。')) {
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/redis/control', {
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

async function saveSettings() {
  if (settingsForm.value.password_mode === 'clear') {
    if (!window.confirm('确定清空 requirepass 密码吗？请确保监听地址仅限本机 127.0.0.1！')) {
      return
    }
  }
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/redis/settings', {
      method: 'PUT',
      body: JSON.stringify(settingsForm.value),
    })
    notice.value = msg
    settingsForm.value.password_mode = 'keep'
    settingsForm.value.password = ''
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '保存 Redis 参数失败'
  } finally {
    busy.value = false
  }
}

async function scanKeys(reset = true) {
  busy.value = true
  errorMsg.value = ''
  const cursor = reset ? '0' : scanCursor.value
  try {
    const q = new URLSearchParams({
      db: String(selectedDb.value),
      pattern: scanPattern.value.trim() || '*',
      cursor,
      count: '50',
    })
    const res = await apiRequest<RedisScanResult>(`/store/redis/keys?${q.toString()}`)
    keys.value = res.keys
    scanCursor.value = res.cursor
    scanFinished.value = res.finished
  } catch (err: any) {
    errorMsg.value = err?.message || '扫描 Key 失败'
  } finally {
    busy.value = false
  }
}

async function inspectKey(key: string) {
  busy.value = true
  errorMsg.value = ''
  try {
    const q = new URLSearchParams({ db: String(selectedDb.value), key })
    activeKey.value = await apiRequest<RedisKeyDetail>(`/store/redis/key?${q.toString()}`)
  } catch (err: any) {
    errorMsg.value = err?.message || '读取 Key 详情失败'
  } finally {
    busy.value = false
  }
}

async function saveKey() {
  if (!setForm.value.key.trim()) return
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/redis/keys', {
      method: 'POST',
      body: JSON.stringify({
        db: selectedDb.value,
        key: setForm.value.key,
        value: setForm.value.value,
        ttl_seconds: setForm.value.ttl_seconds > 0 ? setForm.value.ttl_seconds : null,
      }),
    })
    notice.value = `已写入 db${selectedDb.value} 键「${setForm.value.key}」`
    setForm.value = { key: '', value: '', ttl_seconds: 0 }
    await scanKeys(true)
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '写入 Key 失败'
  } finally {
    busy.value = false
  }
}

async function deleteKey(key: string) {
  if (!window.confirm(`确定删除 db${selectedDb.value} 中的键「${key}」吗？`)) return
  busy.value = true
  errorMsg.value = ''
  try {
    const q = new URLSearchParams({ db: String(selectedDb.value), key })
    await apiRequest(`/store/redis/keys?${q.toString()}`, { method: 'DELETE' })
    if (activeKey.value?.key === key) activeKey.value = null
    notice.value = `已删除键「${key}」`
    await scanKeys(true)
  } catch (err: any) {
    errorMsg.value = err?.message || '删除 Key 失败'
  } finally {
    busy.value = false
  }
}

async function flushCurrentDb() {
  if (
    !window.confirm(
      `确定清空 Redis 逻辑库 db${selectedDb.value} 的全部数据吗？\n\n此操作不可撤销！`,
    )
  ) {
    return
  }
  busy.value = true
  errorMsg.value = ''
  try {
    await apiRequest('/store/redis/flushdb', {
      method: 'POST',
      body: JSON.stringify({ db: selectedDb.value }),
    })
    activeKey.value = null
    keys.value = []
    notice.value = `已清空 db${selectedDb.value}`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '清空库失败'
  } finally {
    busy.value = false
  }
}

async function triggerBgSave() {
  busy.value = true
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/store/redis/bgsave', { method: 'POST' })
    notice.value = msg
  } catch (err: any) {
    errorMsg.value = err?.message || '触发 BGSAVE 失败'
  } finally {
    busy.value = false
  }
}

async function backupRdb() {
  busy.value = true
  errorMsg.value = ''
  try {
    const file = await apiRequest<RedisBackupFile>('/store/redis/backup', { method: 'POST' })
    notice.value = `已导出 RDB 快照 ${file.filename}（${formatBytes(file.size_bytes)}）`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '备份 RDB 失败'
  } finally {
    busy.value = false
  }
}

async function downloadBackup(filename: string) {
  errorMsg.value = ''
  try {
    await downloadAuthorizedFile(`/store/redis/backups/${encodeURIComponent(filename)}`, filename)
  } catch (err: any) {
    errorMsg.value = err?.message || '下载备份失败'
  }
}

async function deleteBackup(filename: string) {
  if (!window.confirm(`确定删除 RDB 备份 ${filename} 吗？`)) return
  await apiRequest(`/store/redis/backups/${encodeURIComponent(filename)}`, { method: 'DELETE' })
  await loadOverview()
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
          <span class="font-semibold text-sm">原生 Redis 缓存管理</span>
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
            {{ overview.bind || '127.0.0.1' }}:{{ overview.port }}
          </span>
          <span
            v-if="overview"
            class="rounded px-1.5 py-0.5 text-[0.75rem]"
            :style="
              overview.has_password
                ? { background: 'var(--zm-accent-soft)', color: 'var(--zm-accent)' }
                : { background: 'rgba(245, 158, 11, 0.14)', color: 'var(--zm-warning)' }
            "
          >
            {{ overview.has_password ? '已设密码' : '无密码' }}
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
          v-if="overview?.can_manage"
          class="zm-btn !py-1 !px-2.5"
          :disabled="busy"
          @click="triggerBgSave"
        >
          <Save class="h-3.5 w-3.5" /> BGSAVE
        </button>
        <button
          v-if="overview?.can_manage"
          class="zm-btn !py-1 !px-2.5"
          :disabled="busy"
          @click="backupRdb"
        >
          <Download class="h-3.5 w-3.5" /> 导出 RDB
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
      {{ notice }}
    </div>
    <div
      v-if="errorMsg || overview?.error"
      class="zm-card p-3 whitespace-pre-wrap"
      style="border-color: var(--zm-danger); color: var(--zm-danger)"
    >
      {{ errorMsg || overview?.error }}
    </div>

    <!-- Stats cards -->
    <div v-if="overview?.can_manage" class="grid grid-cols-2 lg:grid-cols-4 gap-3">
      <div class="zm-card p-3.5">
        <div class="opacity-65 text-[0.8125rem]">内存占用 / 上限</div>
        <div class="text-sm font-semibold font-mono mt-1">
          {{ overview.used_memory_human || '—' }} / {{ overview.maxmemory_human }}
        </div>
      </div>
      <div class="zm-card p-3.5">
        <div class="opacity-65 text-[0.8125rem]">活跃客户端连接</div>
        <div class="text-sm font-semibold font-mono mt-1">{{ overview.connected_clients }}</div>
      </div>
      <div class="zm-card p-3.5">
        <div class="opacity-65 text-[0.8125rem]">运行时长</div>
        <div class="text-sm font-semibold font-mono mt-1">{{ formatUptime(overview.uptime_seconds) }}</div>
      </div>
      <div class="zm-card p-3.5">
        <div class="opacity-65 text-[0.8125rem]">有数据逻辑库</div>
        <div class="text-sm font-semibold font-mono mt-1">
          {{ overview.keyspace.length }} 个
          <span v-if="overview.keyspace.length" class="text-[0.8125rem] font-normal opacity-75">
            ({{ overview.keyspace.map((k) => `db${k.db}:${k.keys}`).join(', ') }})
          </span>
        </div>
      </div>
    </div>

    <!-- Safe SCAN key browser -->
    <div v-if="overview?.can_manage" class="zm-card p-4 space-y-3">
      <div class="flex flex-wrap items-center justify-between gap-2">
        <div class="font-semibold text-sm flex items-center gap-1.5">
          <Search class="h-4 w-4" style="color: var(--zm-accent)" />
          键浏览器（基于 SCAN 游标，不阻塞生产）
        </div>
        <div class="flex flex-wrap items-center gap-2">
          <select v-model.number="selectedDb" class="zm-input !w-24 font-mono" @change="scanKeys(true)">
            <option v-for="i in 16" :key="i - 1" :value="i - 1">db{{ i - 1 }}</option>
          </select>
          <input
            v-model="scanPattern"
            class="zm-input !w-44 font-mono"
            placeholder="匹配表达式，如 app:*"
            @keyup.enter="scanKeys(true)"
          />
          <button class="zm-btn zm-btn-primary !py-1.5" :disabled="busy" @click="scanKeys(true)">
            扫描
          </button>
          <button
            v-if="!scanFinished"
            class="zm-btn !py-1.5"
            :disabled="busy"
            @click="scanKeys(false)"
          >
            下一页
          </button>
          <button class="zm-btn zm-btn-danger !py-1.5" :disabled="busy" @click="flushCurrentDb">
            清空 db{{ selectedDb }}
          </button>
        </div>
      </div>

      <div class="grid grid-cols-1 lg:grid-cols-2 gap-3">
        <div class="overflow-x-auto max-h-80 overflow-y-auto rounded-lg border" style="border-color: var(--zm-border)">
          <table class="w-full text-left border-collapse">
            <thead>
              <tr class="opacity-65 border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated)">
                <th class="py-1.5 px-2.5">Key</th>
                <th class="py-1.5 px-2">类型</th>
                <th class="py-1.5 px-2">TTL</th>
                <th class="py-1.5 px-2 text-right">操作</th>
              </tr>
            </thead>
            <tbody>
              <tr v-if="keys.length === 0">
                <td colspan="4" class="py-4 text-center opacity-60">当前 db{{ selectedDb }} 未扫描到匹配的键</td>
              </tr>
              <tr
                v-for="item in keys"
                :key="item.key"
                class="border-b"
                style="border-color: var(--zm-border)"
              >
                <td class="py-1.5 px-2.5 font-mono truncate max-w-52" :title="item.key">{{ item.key }}</td>
                <td class="py-1.5 px-2 font-mono opacity-80">{{ item.key_type }}</td>
                <td class="py-1.5 px-2 font-mono opacity-80">{{ item.ttl === -1 ? '永久' : `${item.ttl}s` }}</td>
                <td class="py-1.5 px-2 text-right whitespace-nowrap">
                  <button class="zm-btn !py-0.5 !px-1.5 mr-1" @click="inspectKey(item.key)">
                    <Eye class="h-3 w-3" />
                  </button>
                  <button class="zm-btn zm-btn-danger !py-0.5 !px-1.5" @click="deleteKey(item.key)">
                    <Trash2 class="h-3 w-3" />
                  </button>
                </td>
              </tr>
            </tbody>
          </table>
        </div>

        <div class="rounded-lg border p-3 flex flex-col gap-2" style="border-color: var(--zm-border); background: var(--zm-surface-elevated)">
          <div class="font-medium flex items-center justify-between">
            <span>键内容预览</span>
            <span v-if="activeKey" class="font-mono text-[0.8125rem] opacity-70">
              {{ activeKey.key_type }} · TTL {{ activeKey.ttl === -1 ? '永久' : `${activeKey.ttl}s` }}
            </span>
          </div>
          <template v-if="activeKey">
            <div class="font-mono text-[0.8125rem] break-all font-semibold">{{ activeKey.key }}</div>
            <pre
              class="flex-1 overflow-auto max-h-60 rounded p-2.5 font-mono text-[0.8125rem] m-0 whitespace-pre-wrap break-all"
              style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
            >{{ activeKey.value }}</pre>
            <div v-if="activeKey.truncated" class="text-[0.8125rem]" style="color: var(--zm-warning)">
              内容超过 64 KB，已安全截断展示。
            </div>
          </template>
          <div v-else class="opacity-60 py-6 text-center">点击左侧列表中的眼睛图标查看详情</div>
        </div>
      </div>

      <!-- Set string key -->
      <div class="pt-2 border-t grid grid-cols-1 md:grid-cols-12 gap-2 items-end" style="border-color: var(--zm-border)">
        <div class="md:col-span-3">
          <label class="block mb-1 opacity-75">新增/覆盖 String Key</label>
          <input v-model="setForm.key" class="zm-input font-mono" placeholder="例如 cache:demo" />
        </div>
        <div class="md:col-span-5">
          <label class="block mb-1 opacity-75">值 (Value)</label>
          <input v-model="setForm.value" class="zm-input font-mono" placeholder="字符串内容" />
        </div>
        <div class="md:col-span-2">
          <label class="block mb-1 opacity-75">TTL 秒（0 永久）</label>
          <input v-model.number="setForm.ttl_seconds" type="number" min="0" class="zm-input font-mono" />
        </div>
        <div class="md:col-span-2">
          <button class="zm-btn zm-btn-primary w-full" :disabled="busy || !setForm.key.trim()" @click="saveKey">
            <Plus class="h-3.5 w-3.5" /> 写入
          </button>
        </div>
      </div>
    </div>

    <!-- Settings & RDB backups -->
    <div v-if="overview?.installed" class="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <div class="zm-card p-4 space-y-3">
        <div class="font-semibold text-sm">原生参数调优（原子写入 redis.conf）</div>
        <div class="grid grid-cols-2 gap-2.5">
          <div>
            <label class="block mb-1 opacity-75">bind 监听地址（空格分隔）</label>
            <input v-model="settingsForm.bind" class="zm-input font-mono" placeholder="127.0.0.1 -::1" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">端口 (port)</label>
            <input v-model.number="settingsForm.port" type="number" min="1" max="65535" class="zm-input font-mono" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">最大内存上限 (MB，0 不限)</label>
            <input v-model.number="settingsForm.maxmemory_mb" type="number" min="0" max="65536" class="zm-input font-mono" />
          </div>
          <div>
            <label class="block mb-1 opacity-75">内存淘汰策略</label>
            <select v-model="settingsForm.maxmemory_policy" class="zm-input">
              <option value="allkeys-lru">allkeys-lru（推荐）</option>
              <option value="volatile-lru">volatile-lru</option>
              <option value="allkeys-lfu">allkeys-lfu</option>
              <option value="volatile-lfu">volatile-lfu</option>
              <option value="volatile-ttl">volatile-ttl</option>
              <option value="allkeys-random">allkeys-random</option>
              <option value="volatile-random">volatile-random</option>
              <option value="noeviction">noeviction</option>
            </select>
          </div>
        </div>
        <label class="flex items-center gap-2 cursor-pointer">
          <input v-model="settingsForm.appendonly" type="checkbox" /> 开启 AOF 持久化 (appendonly yes)
        </label>
        <div class="pt-2 border-t space-y-2" style="border-color: var(--zm-border)">
          <div class="flex flex-wrap items-center gap-3">
            <span class="opacity-75">访问密码 (requirepass)：</span>
            <label class="flex items-center gap-1 cursor-pointer">
              <input v-model="settingsForm.password_mode" type="radio" value="keep" /> 保持不变
            </label>
            <label class="flex items-center gap-1 cursor-pointer">
              <input v-model="settingsForm.password_mode" type="radio" value="set" /> 修改/设置
            </label>
            <label class="flex items-center gap-1 cursor-pointer">
              <input v-model="settingsForm.password_mode" type="radio" value="clear" /> 清空密码
            </label>
          </div>
          <div v-if="settingsForm.password_mode === 'set'" class="flex gap-1.5">
            <input
              v-model="settingsForm.password"
              type="text"
              class="zm-input font-mono flex-1"
              placeholder="至少 8 位强密码"
            />
            <button type="button" class="zm-btn shrink-0" @click="settingsForm.password = randomDbPassword()">
              <KeyRound class="h-3.5 w-3.5" /> 随机
            </button>
          </div>
        </div>
        <p class="opacity-65 leading-relaxed">
          建议保持仅监听 <code>127.0.0.1</code>。内存与 AOF 参数可实时热生效；修改 <code>bind</code> / <code>port</code> / 密码后点击上方「重启」生效。
        </p>
        <button class="zm-btn zm-btn-primary" :disabled="busy" @click="saveSettings">保存原生参数</button>
      </div>

      <div class="zm-card p-4 space-y-2.5">
        <div class="font-semibold text-sm">RDB 快照备份 ({{ overview.backups.length }})</div>
        <div v-if="overview.rdb_path" class="text-[0.8125rem] font-mono opacity-65 truncate">
          当前 RDB 路径：{{ overview.rdb_path }}
        </div>
        <div v-if="overview.backups.length === 0" class="opacity-60">
          暂无快照，点击上方「导出 RDB」即可触发 BGSAVE 并保存副本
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
