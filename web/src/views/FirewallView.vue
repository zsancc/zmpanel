<script setup lang="ts">
import { onMounted, ref } from 'vue'
import { AlertTriangle, ChevronDown, ChevronUp, Plus, RefreshCw, ShieldAlert, ShieldCheck, Trash2, X, Zap } from 'lucide-vue-next'
import { apiRequest, formatTimestamp } from '@/api/client'

interface FirewallStatus {
  backend: string
  active: boolean
  default_policy: 'accept' | 'drop'
  protected_ports: number[]
  ssh_port: number
  panel_port: number
  message: string
  conflict_firewall: string
  conflict_warning: string
  system_rules_preview: string
}

interface FirewallRule {
  id: string
  port: string
  protocol: string
  action: string
  source: string
  remark: string
  enabled: boolean
  created_at: number
}

const status = ref<FirewallStatus | null>(null)
const rules = ref<FirewallRule[]>([])
const notice = ref('')
const errorMsg = ref('')
const busy = ref(false)
const showKernelPreview = ref(false)
const modalOpen = ref(false)
const form = ref({
  port: '',
  protocol: 'tcp',
  action: 'allow',
  source: 'any',
  remark: '',
})

async function loadOverview() {
  try {
    const res = await apiRequest<{ status: FirewallStatus; rules: FirewallRule[] }>('/firewall/overview')
    status.value = res.status
    rules.value = res.rules
  } catch (err: any) {
    errorMsg.value = err?.message || '加载防火墙信息失败'
  }
}

async function addRule() {
  errorMsg.value = ''
  notice.value = ''
  try {
    const msg = await apiRequest<string>('/firewall/rules', {
      method: 'POST',
      body: JSON.stringify(form.value),
    })
    modalOpen.value = false
    form.value = { port: '', protocol: 'tcp', action: 'allow', source: 'any', remark: '' }
    notice.value = `规则已添加：${msg}`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '添加防火墙规则失败'
  }
}

async function removeRule(r: FirewallRule) {
  if (!window.confirm(`确定删除端口 ${r.port}/${r.protocol} (${r.action}) 的规则吗？`)) return
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>(`/firewall/rules/${r.id}`, { method: 'DELETE' })
    notice.value = `已删除规则：${msg}`
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '删除失败'
  }
}

async function changePolicy(nextPolicy: 'accept' | 'drop') {
  if (status.value?.default_policy === nextPolicy) return
  if (nextPolicy === 'drop') {
    const ok = window.confirm(
      '切换为「严格白名单 (policy drop)」后，仅放行下方规则列表中的端口（系统会自动保底放行本机回环、已建立连接、SSH 与面板端口，不影响 Docker 容器转发）。请确认你的业务端口（如 80、443 等）已添加到规则表中，确定切换吗？',
    )
    if (!ok) return
  }
  busy.value = true
  errorMsg.value = ''
  notice.value = ''
  try {
    const msg = await apiRequest<string>('/firewall/policy', {
      method: 'PUT',
      body: JSON.stringify({ default_policy: nextPolicy }),
    })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '切换默认策略失败'
  } finally {
    busy.value = false
  }
}

async function takeoverFirewall() {
  const fwName = (status.value?.conflict_firewall || '外部防火墙').toUpperCase()
  const ok = window.confirm(
    `确定由 zmpanel 一键安全接管防火墙并停用 ${fwName} 吗？\n\n执行步骤（零断网、零裸奔）：\n1. 自动导入 ${fwName} 中现有的全部放行/拒绝端口及源 IP 白名单到 zmpanel；\n2. 自动保底放行 SSH 与面板端口（若 SSH 已配置源 IP 白名单则严格保留白名单，不再对全网开放），先原子下发原生 nftables 严格白名单 (policy drop)；\n3. 停用并禁用 ${fwName}（保留 Docker 网络链不受影响）。`,
  )
  if (!ok) return

  busy.value = true
  errorMsg.value = ''
  notice.value = ''
  try {
    const msg = await apiRequest<string>('/firewall/takeover', { method: 'POST' })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '一键接管防火墙失败'
  } finally {
    busy.value = false
  }
}

async function syncNow() {
  errorMsg.value = ''
  try {
    const msg = await apiRequest<string>('/firewall/sync', { method: 'POST' })
    notice.value = msg
    await loadOverview()
  } catch (err: any) {
    errorMsg.value = err?.message || '同步失败'
  }
}

onMounted(loadOverview)
</script>

<template>
  <div class="space-y-4">
    <div class="flex flex-wrap items-center justify-between gap-3">
      <div>
        <h1 class="text-lg font-bold flex items-center gap-2">
          <ShieldCheck class="h-5 w-5" style="color: var(--zm-accent)" />
          防火墙管理
        </h1>
        <p class="text-xs mt-0.5" style="color: var(--zm-text-muted)">
          纯粹原生 nftables (table inet zmpanel) 独占管控，内置 SSH 与面板防自锁保护、Docker 转发零干扰
        </p>
      </div>
      <div class="flex flex-wrap gap-2">
        <button class="zm-btn text-xs" :disabled="busy" @click="syncNow">
          <RefreshCw class="h-3.5 w-3.5" /> 立即同步至系统
        </button>
        <button class="zm-btn zm-btn-primary text-xs" @click="modalOpen = true">
          <Plus class="h-3.5 w-3.5" /> 添加端口规则
        </button>
      </div>
    </div>

    <!-- Conflict Warning Banner (UFW / firewalld / external policy drop) -->
    <div
      v-if="status?.conflict_warning"
      class="zm-card p-4 flex flex-wrap items-center justify-between gap-3 text-xs"
      style="border-color: rgba(245, 158, 11, 0.7); background: rgba(245, 158, 11, 0.1)"
    >
      <div class="flex items-start gap-2.5 min-w-0 flex-1">
        <AlertTriangle class="h-4 w-4 shrink-0 mt-0.5" style="color: var(--zm-warning)" />
        <div class="space-y-1">
          <div class="font-semibold" style="color: var(--zm-warning)">
            检测到系统防火墙冲突（{{ status.conflict_firewall.toUpperCase() }} 与原生 nftables 并存）
          </div>
          <div class="opacity-90 leading-relaxed">{{ status.conflict_warning }}</div>
        </div>
      </div>
      <button
        v-if="status.conflict_firewall === 'ufw' || status.conflict_firewall === 'firewalld'"
        class="zm-btn zm-btn-primary text-xs shrink-0"
        :disabled="busy"
        @click="takeoverFirewall"
      >
        <Zap class="h-3.5 w-3.5" />
        {{ busy ? '安全接管中...' : `一键导入端口并停用 ${status.conflict_firewall.toUpperCase()}` }}
      </button>
    </div>

    <!-- Status & Policy Banner -->
    <div v-if="status" class="zm-card p-4 space-y-3 text-xs">
      <div class="flex flex-wrap items-center justify-between gap-3">
        <div class="space-y-1">
          <div class="flex flex-wrap items-center gap-2 font-semibold">
            <span>底层引擎：</span>
            <span class="rounded px-2 py-0.5 font-mono" style="background: var(--zm-accent-soft); color: var(--zm-accent)">
              {{ status.backend }}
            </span>
            <span
              class="rounded px-2 py-0.5 text-[0.8125rem] font-semibold"
              :style="
                status.default_policy === 'drop'
                  ? { background: 'rgba(16, 185, 129, 0.15)', color: '#10b981' }
                  : { background: 'var(--zm-surface-elevated)', color: 'var(--zm-text-muted)' }
              "
            >
              {{ status.default_policy === 'drop' ? '严格白名单 (policy drop)' : '宽松模式 (policy accept)' }}
            </span>
          </div>
          <div style="color: var(--zm-text-muted)">{{ status.message }}</div>
        </div>
        <div
          class="flex items-center gap-2 rounded-lg px-3 py-2"
          style="background: rgba(16, 185, 129, 0.1); border: 1px solid rgba(16, 185, 129, 0.3)"
        >
          <ShieldAlert class="h-4 w-4 shrink-0" style="color: var(--zm-badge-ok-fg)" />
          <div>
            <div class="font-semibold" style="color: var(--zm-badge-ok-fg)">防自锁保护已生效</div>
            <div class="opacity-80 font-mono">
              保底放行: SSH {{ status.ssh_port }} / 面板 {{ status.panel_port }}
            </div>
          </div>
        </div>
      </div>

      <!-- Default Inbound Policy Switcher -->
      <div
        class="pt-3 border-t flex flex-wrap items-center justify-between gap-2"
        style="border-color: var(--zm-border)"
      >
        <div style="color: var(--zm-text-muted)">
          默认入站策略：
          <span v-if="status.default_policy === 'drop'">
            仅放行规则列表内端口（自动放行本机回环、已建立连接、ICMP、SSH 与面板端口）
          </span>
          <span v-else>
            未列出的端口默认放行，仅拦截显式 DENY 端口与安全中心黑名单 IP（适合未录全端口的新机）
          </span>
        </div>
        <div class="flex items-center gap-1.5 shrink-0">
          <button
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem]"
            :class="{ 'zm-btn-primary': status.default_policy === 'accept' }"
            :disabled="busy"
            @click="changePolicy('accept')"
          >
            宽松模式 (accept)
          </button>
          <button
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem]"
            :class="{ 'zm-btn-primary': status.default_policy === 'drop' }"
            :disabled="busy"
            @click="changePolicy('drop')"
          >
            严格白名单 (drop)
          </button>
        </div>
      </div>
    </div>

    <div v-if="notice" class="zm-card p-3 text-xs" style="border-color: var(--zm-accent); color: var(--zm-accent)">
      {{ notice }}
    </div>
    <div v-if="errorMsg" class="zm-card p-3 text-xs" style="border-color: var(--zm-danger); color: var(--zm-danger)">
      {{ errorMsg }}
    </div>

    <!-- Rules Table -->
    <div class="zm-card overflow-hidden">
      <div class="overflow-x-auto">
        <table class="w-full text-xs text-left border-collapse">
          <thead>
            <tr class="border-b" style="border-color: var(--zm-border); background: var(--zm-surface-elevated); color: var(--zm-text-muted)">
              <th class="py-2.5 px-3">端口 / 范围</th>
              <th class="py-2.5 px-2">协议</th>
              <th class="py-2.5 px-2">策略</th>
              <th class="py-2.5 px-2">来源</th>
              <th class="py-2.5 px-2">备注</th>
              <th class="py-2.5 px-2">创建时间</th>
              <th class="py-2.5 px-3 text-right">操作</th>
            </tr>
          </thead>
          <tbody>
            <tr v-if="rules.length === 0">
              <td colspan="7" class="py-10 text-center opacity-60">暂无自定义端口规则，可点击右上角添加</td>
            </tr>
            <tr v-for="r in rules" :key="r.id" class="border-b zm-hover" style="border-color: var(--zm-border)">
              <td class="py-2.5 px-3 font-mono font-semibold">{{ r.port }}</td>
              <td class="py-2.5 px-2 uppercase font-mono">{{ r.protocol }}</td>
              <td class="py-2.5 px-2">
                <span
                  class="rounded px-2 py-0.5 text-[0.8125rem] font-semibold"
                  :style="
                    r.action === 'allow'
                      ? { background: 'rgba(16,185,129,0.14)', color: '#10b981' }
                      : { background: 'rgba(239,68,68,0.14)', color: '#ef4444' }
                  "
                >
                  {{ r.action === 'allow' ? '放行 (ALLOW)' : '拦截 (DENY)' }}
                </span>
              </td>
              <td class="py-2.5 px-2 font-mono">{{ r.source === 'bridge' ? '网桥 (docker0 / br-*)' : r.source }}</td>
              <td class="py-2.5 px-2">{{ r.remark || '-' }}</td>
              <td class="py-2.5 px-2 opacity-70">{{ formatTimestamp(r.created_at) }}</td>
              <td class="py-2.5 px-3 text-right">
                <button class="zm-btn zm-btn-danger !py-1 !px-2 text-[0.8125rem]" @click="removeRule(r)">
                  <Trash2 class="h-3 w-3" /> 删除
                </button>
              </td>
            </tr>
          </tbody>
        </table>
      </div>
    </div>

    <!-- Read-only Kernel Rules Preview -->
    <div v-if="status?.system_rules_preview" class="zm-card overflow-hidden text-xs">
      <button
        type="button"
        class="w-full px-4 py-2.5 flex items-center justify-between font-medium zm-hover transition cursor-pointer"
        @click="showKernelPreview = !showKernelPreview"
      >
        <span>内核当前生效规则预览 ({{ status.backend }})</span>
        <ChevronUp v-if="showKernelPreview" class="h-4 w-4 opacity-70" />
        <ChevronDown v-else class="h-4 w-4 opacity-70" />
      </button>
      <pre
        v-if="showKernelPreview"
        class="p-3.5 text-[0.8125rem] font-mono overflow-x-auto m-0 border-t"
        style="background: var(--zm-term-bg); color: var(--zm-term-fg); border-color: var(--zm-border)"
      >{{ status.system_rules_preview }}</pre>
    </div>

    <!-- Add Rule Modal -->
    <div v-if="modalOpen" class="fixed inset-0 z-50 flex items-center justify-center bg-black/65 p-4">
      <div class="zm-card w-full max-w-md p-5 space-y-3 text-xs">
        <div class="flex items-center justify-between font-semibold text-sm">
          <span>新增防火墙端口规则</span>
          <button @click="modalOpen = false"><X class="h-4 w-4" /></button>
        </div>
        <div>
          <label class="block mb-1 opacity-75">端口或范围（例如 80、443 或 8000-8010）</label>
          <input v-model="form.port" class="zm-input font-mono" placeholder="443" />
        </div>
        <div class="grid grid-cols-2 gap-2">
          <div>
            <label class="block mb-1 opacity-75">协议</label>
            <select v-model="form.protocol" class="zm-input">
              <option value="tcp">TCP</option>
              <option value="udp">UDP</option>
              <option value="both">TCP + UDP</option>
            </select>
          </div>
          <div>
            <label class="block mb-1 opacity-75">动作</label>
            <select v-model="form.action" class="zm-input">
              <option value="allow">放行 (allow)</option>
              <option value="deny">拦截 (deny)</option>
            </select>
          </div>
        </div>
        <div>
          <label for="rule-source" class="block mb-1 opacity-75">来源 IP / CIDR（留空或 any 表示所有来源）</label>
          <input id="rule-source" v-model="form.source" class="zm-input font-mono" placeholder="any" />
          <label class="flex items-center gap-2 mt-2 cursor-pointer">
            <input v-model="form.source" type="checkbox" true-value="bridge" false-value="any" />
            仅匹配网桥接口（docker0 和 br-*）
          </label>
          <p class="mt-1 opacity-75">网桥可能包含非 Docker 网络。只允许某个容器网段时，请直接填写 CIDR。</p>
        </div>
        <div>
          <label class="block mb-1 opacity-75">备注</label>
          <input v-model="form.remark" class="zm-input" placeholder="例如：HTTPS Web 服务" />
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="modalOpen = false">取消</button>
          <button class="zm-btn zm-btn-primary" @click="addRule">保存并生效</button>
        </div>
      </div>
    </div>
  </div>
</template>
