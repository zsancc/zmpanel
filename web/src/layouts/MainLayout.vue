<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import {
  Activity,
  Box,
  ChevronDown,
  Clock,
  ExternalLink,
  FileCode2,
  FolderOpen,
  Globe,
  HardDriveUpload,
  LayoutDashboard,
  Lock,
  LogOut,
  Menu,
  Palette,
  Power,
  RefreshCw,
  RotateCw,
  ScrollText,
  Search,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Store,
  Terminal,
  X,
} from 'lucide-vue-next'
import {
  apiRequest,
  openTaskDrawer,
  pendingOperations,
  recentOperations,
  refreshOperations,
} from '@/api/client'
import TaskDrawer from '@/components/TaskDrawer.vue'
import { useAuthStore } from '@/stores/auth'
import { type NodeSummary, useNodeStore } from '@/stores/node'
import { ACCENT_PRESETS, FONT_SIZE_PRESETS, THEME_PRESETS, useThemeStore } from '@/stores/theme'

const route = useRoute()
const router = useRouter()
const auth = useAuthStore()
const theme = useThemeStore()
const nodeStore = useNodeStore()

const collapsed = ref(false)
const mobileOpen = ref(false)
const themePickerOpen = ref(false)
const powerMenuOpen = ref(false)
const nodeMenuOpen = ref(false)
const nodeSearch = ref('')
const powerBusyText = ref('')
let nodeRefreshTimer: number | null = null

interface NavItem {
  label: string
  to: string
  icon: any
  ready: boolean
  stage?: string
}

const navGroups: { label: string; items: NavItem[] }[] = [
  {
    label: '核心运维',
    items: [
      { label: '概览', to: '/', icon: LayoutDashboard, ready: true },
      { label: '监控与进程', to: '/monitor', icon: Activity, ready: true },
      { label: '文件管理', to: '/files', icon: FolderOpen, ready: true },
      { label: 'Web 终端', to: '/terminal', icon: Terminal, ready: true },
    ],
  },
  {
    label: '应用与容器',
    items: [
      { label: '网站管理', to: '/websites', icon: Globe, ready: true },
      { label: 'Docker 工作区', to: '/docker', icon: Box, ready: true },
      { label: 'SSL 证书', to: '/ssl', icon: Lock, ready: true },
      { label: '软件商店', to: '/store', icon: Store, ready: true },
      { label: '备份与迁移', to: '/backup', icon: HardDriveUpload, ready: true },
    ],
  },
  {
    label: '安全与集群',
    items: [
      { label: '防火墙', to: '/firewall', icon: ShieldCheck, ready: true },
      { label: '安全中心', to: '/security', icon: ShieldAlert, ready: true },
      { label: '日志中心', to: '/logs', icon: ScrollText, ready: true },
      { label: '计划任务', to: '/cron', icon: Clock, ready: true },
      { label: '节点集群', to: '/nodes', icon: Server, ready: true },
    ],
  },
  {
    label: '面板',
    items: [{ label: '系统设置', to: '/settings', icon: Settings, ready: true }],
  },
]

const currentNode = computed(() => nodeStore.activeNode)

const localNode = computed(() => nodeStore.nodes.find((n) => n.is_local))

const filteredRemoteGroups = computed(() => {
  const q = nodeSearch.value.trim().toLowerCase()
  const matched = nodeStore.remoteNodes.filter((n) => {
    if (!q) return true
    return (
      n.name.toLowerCase().includes(q) ||
      n.group_name.toLowerCase().includes(q) ||
      n.os_name.toLowerCase().includes(q) ||
      n.arch.toLowerCase().includes(q) ||
      n.id.toLowerCase().includes(q)
    )
  })
  const map = new Map<string, NodeSummary[]>()
  for (const n of matched) {
    const g = n.group_name || '默认分组'
    if (!map.has(g)) map.set(g, [])
    map.get(g)!.push(n)
  }
  return Array.from(map.entries()).map(([group, items]) => ({ group, items }))
})

const routeViewKey = computed(() => {
  // Master cluster management view always targets the Master itself
  if (route.path === '/nodes') return route.fullPath
  return `${nodeStore.activeNodeId}::${route.fullPath}`
})

function chooseNode(id: string) {
  nodeStore.selectNode(id)
  nodeMenuOpen.value = false
  nodeSearch.value = ''
  if (id !== 'local' && route.path === '/nodes') {
    router.push('/')
  }
}

function toggleNodeMenu() {
  nodeMenuOpen.value = !nodeMenuOpen.value
  powerMenuOpen.value = false
  themePickerOpen.value = false
  if (nodeMenuOpen.value) {
    nodeStore.loadNodes()
  }
}

async function handleLogout() {
  nodeStore.resetToLocal()
  await auth.logout()
  router.replace({ name: 'login' })
}

async function triggerPower(target: 'panel' | 'server') {
  powerMenuOpen.value = false
  const targetLabel = nodeStore.isRemote
    ? `远程节点「${currentNode.value?.name || nodeStore.activeNodeId}」`
    : '本机'
  const msg =
    target === 'panel'
      ? `确定要重启 ${targetLabel} 的 zmpanel 面板服务吗？（约 2~3 秒后自动恢复，不影响网站和容器运行）`
      : `危险操作：确定要立即重启 ${targetLabel} 整台服务器系统吗？（所有正在运行的服务与 SSH 连接都会中断 30~60 秒）`
  if (!window.confirm(msg)) return

  try {
    const res = await apiRequest<string>('/system/power', {
      method: 'POST',
      body: JSON.stringify({ target }),
    })
    if (nodeStore.isRemote) {
      window.alert(`已向 ${targetLabel} 下发指令：${res}`)
      return
    }
    powerBusyText.value = res
    // Poll auth status until server comes back online
    const waitInitial = target === 'panel' ? 2000 : 10000
    setTimeout(() => {
      const poll = window.setInterval(async () => {
        try {
          await apiRequest('/auth/status')
          window.clearInterval(poll)
          powerBusyText.value = ''
          window.location.reload()
        } catch {
          // still restarting
        }
      }, 2000)
    }, waitInitial)
  } catch (err: any) {
    window.alert(err?.message || '触发重启失败')
  }
}

function isActive(to: string) {
  if (to === '/') return route.path === '/'
  return route.path === to || route.path.startsWith(`${to}/`)
}

onMounted(() => {
  nodeStore.loadNodes()
  void refreshOperations()
  nodeRefreshTimer = window.setInterval(() => {
    nodeStore.loadNodes()
  }, 15000)
})

onBeforeUnmount(() => {
  if (nodeRefreshTimer) clearInterval(nodeRefreshTimer)
})
</script>

<template>
  <div class="flex h-screen overflow-hidden" style="background: var(--zm-bg); color: var(--zm-text)">
    <!-- Mobile backdrop -->
    <div
      v-if="mobileOpen"
      class="fixed inset-0 z-30 bg-black/50 lg:hidden"
      @click="mobileOpen = false"
    />

    <!-- Sidebar -->
    <aside
      :class="[
        'fixed inset-y-0 left-0 z-40 flex flex-col transition-all duration-200 lg:static',
        collapsed ? 'w-16' : 'w-60',
        mobileOpen ? 'translate-x-0' : '-translate-x-full lg:translate-x-0',
      ]"
      style="background: var(--zm-sidebar); color: var(--zm-sidebar-text); border-right: 1px solid var(--zm-sidebar-border)"
    >
      <!-- Brand -->
      <div
        class="flex h-15 items-center justify-between px-4"
        style="border-bottom: 1px solid var(--zm-sidebar-border)"
      >
        <div class="flex items-center gap-2.5 overflow-hidden">
          <div
            class="flex h-9 w-9 shrink-0 items-center justify-center rounded-xl font-bold text-white shadow-sm"
            style="background: var(--zm-accent)"
          >
            <FileCode2 class="h-[18px] w-[18px]" />
          </div>
          <div v-if="!collapsed" class="truncate">
            <div class="text-base font-bold tracking-tight" style="color: var(--zm-sidebar-title)">
              zmpanel
            </div>
            <div class="text-[0.75rem]" style="color: var(--zm-sidebar-muted)">
              v{{ auth.profile?.version || '0.1.0' }} · 无外联
            </div>
          </div>
        </div>
        <button
          class="lg:hidden p-1.5 rounded-lg zm-hover cursor-pointer"
          style="color: var(--zm-sidebar-muted)"
          @click="mobileOpen = false"
        >
          <X class="h-4 w-4" />
        </button>
      </div>

      <!-- Nav -->
      <nav class="flex-1 overflow-y-auto px-2.5 py-3.5 space-y-4">
        <div v-for="group in navGroups" :key="group.label">
          <div
            v-if="!collapsed"
            class="px-2.5 mb-1.5 text-[0.75rem] font-semibold tracking-wider"
            style="color: var(--zm-sidebar-muted)"
          >
            {{ group.label }}
          </div>
          <div class="space-y-1">
            <router-link
              v-for="item in group.items"
              :key="item.to"
              :to="item.to"
              class="zm-sidebar-item flex items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm"
              :class="{ 'zm-sidebar-item-active': isActive(item.to) }"
              @click="mobileOpen = false"
            >
              <component :is="item.icon" class="h-[18px] w-[18px] shrink-0" />
              <span v-if="!collapsed" class="flex-1 truncate">{{ item.label }}</span>
              <span
                v-if="!collapsed && !item.ready"
                class="rounded px-1.5 py-0.5 text-[0.75rem] font-medium"
                style="background: var(--zm-hover-strong); color: var(--zm-sidebar-muted)"
              >
                {{ item.stage }}
              </span>
            </router-link>
          </div>
        </div>
      </nav>

      <!-- Footer -->
      <div class="p-2.5" style="border-top: 1px solid var(--zm-sidebar-border)">
        <button
          class="zm-sidebar-item flex w-full items-center gap-2.5 rounded-lg px-2.5 py-2 text-sm cursor-pointer"
          @click="handleLogout"
        >
          <LogOut class="h-[18px] w-[18px] shrink-0" />
          <span v-if="!collapsed">退出登录</span>
        </button>
      </div>
    </aside>

    <!-- Main Area -->
    <div class="flex flex-1 flex-col min-w-0 overflow-hidden">
      <!-- Topbar -->
      <header
        class="flex h-15 shrink-0 items-center justify-between px-4 gap-3"
        style="background: var(--zm-surface); border-bottom: 1px solid var(--zm-border)"
      >
        <div class="flex items-center gap-3 min-w-0">
          <button
            class="zm-btn !p-1.5"
            title="展开/收起侧边栏"
            @click="mobileOpen = !mobileOpen; collapsed = !collapsed"
          >
            <Menu class="h-4 w-4" />
          </button>

          <!-- Searchable & Grouped Node Switcher (Scales cleanly to 50+ servers) -->
          <div class="relative flex items-center gap-2 min-w-0">
            <button
              type="button"
              class="zm-btn !py-1.5 !px-2.5 text-xs max-w-[260px] sm:max-w-xs"
              :style="
                nodeStore.isRemote
                  ? { borderColor: 'var(--zm-accent)', background: 'var(--zm-accent-soft)' }
                  : {}
              "
              @click="toggleNodeMenu"
            >
              <span
                class="h-2 w-2 rounded-full shrink-0"
                :class="currentNode?.status === 'online' ? 'bg-emerald-500' : 'bg-zinc-400'"
              />
              <span class="truncate font-medium">
                {{ currentNode ? currentNode.name : '本机节点' }}
              </span>
              <span
                v-if="nodeStore.isRemote"
                class="rounded px-1 py-0.5 text-[0.75rem] font-semibold shrink-0"
                style="background: var(--zm-accent); color: #fff"
              >
                远程
              </span>
              <span
                v-else-if="nodeStore.remoteNodes.length > 0"
                class="rounded px-1.5 py-0.5 text-[0.75rem] opacity-75 shrink-0"
                style="background: var(--zm-surface-elevated)"
              >
                +{{ nodeStore.onlineRemoteCount }}/{{ nodeStore.remoteNodes.length }}
              </span>
              <ChevronDown class="h-3.5 w-3.5 opacity-70 shrink-0" />
            </button>

            <button
              v-if="nodeStore.isRemote"
              type="button"
              class="zm-btn !py-1 !px-2 text-[0.8125rem] shrink-0"
              @click="chooseNode('local')"
            >
              回本机
            </button>

            <a
              v-if="nodeStore.isRemote && currentNode?.panel_url"
              :href="currentNode.panel_url"
              target="_blank"
              rel="noopener noreferrer"
              class="zm-btn !py-1 !px-2 text-[0.8125rem] shrink-0"
              title="在新标签页直连该节点独立面板（适合大文件直传）"
            >
              <ExternalLink class="h-3 w-3" /> 直连
            </a>

            <span
              v-if="currentNode && !nodeStore.isRemote"
              class="hidden lg:inline-block text-xs truncate max-w-xs"
              style="color: var(--zm-text-muted)"
            >
              {{ currentNode.os_name }} ({{ currentNode.arch }})
            </span>

            <!-- Click-outside backdrop -->
            <div
              v-if="nodeMenuOpen"
              class="fixed inset-0 z-40"
              @click="nodeMenuOpen = false"
            />

            <!-- Node Switcher Popover -->
            <div
              v-if="nodeMenuOpen"
              class="absolute left-0 top-11 z-50 w-80 sm:w-96 zm-card shadow-2xl overflow-hidden text-xs"
            >
              <div
                class="p-2.5 flex items-center gap-2 border-b"
                style="border-color: var(--zm-border); background: var(--zm-surface-elevated)"
              >
                <Search class="h-3.5 w-3.5 opacity-60 shrink-0" />
                <input
                  v-model="nodeSearch"
                  class="w-full bg-transparent outline-none text-xs"
                  placeholder="搜索服务器名称、分组、系统或架构..."
                  @keydown.esc="nodeMenuOpen = false"
                />
                <button
                  type="button"
                  class="opacity-65 hover:opacity-100 p-1 cursor-pointer"
                  title="刷新节点状态"
                  @click="nodeStore.loadNodes()"
                >
                  <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': nodeStore.loading }" />
                </button>
              </div>

              <div class="max-h-96 overflow-y-auto p-2 space-y-2">
                <!-- Local node -->
                <button
                  v-if="localNode"
                  type="button"
                  class="w-full flex items-center justify-between gap-2 rounded-lg px-2.5 py-2 text-left transition cursor-pointer"
                  :style="
                    nodeStore.activeNodeId === 'local'
                      ? { background: 'var(--zm-accent-soft)', border: '1px solid var(--zm-accent)' }
                      : { background: 'var(--zm-surface-elevated)' }
                  "
                  @click="chooseNode('local')"
                >
                  <div class="flex items-center gap-2 min-w-0">
                    <span class="h-2 w-2 rounded-full bg-emerald-500 shrink-0" />
                    <div class="min-w-0">
                      <div class="font-semibold truncate">{{ localNode.name }}</div>
                      <div class="text-[0.75rem] opacity-65 truncate">
                        {{ localNode.os_name }} · {{ localNode.arch }} · v{{ localNode.version }}
                      </div>
                    </div>
                  </div>
                  <div class="text-right font-mono text-[0.75rem] opacity-75 shrink-0">
                    <div>CPU {{ localNode.cpu_usage.toFixed(0) }}%</div>
                    <div>MEM {{ localNode.mem_used_pct.toFixed(0) }}%</div>
                  </div>
                </button>

                <!-- Grouped remote nodes -->
                <div v-for="grp in filteredRemoteGroups" :key="grp.group" class="space-y-1">
                  <div class="px-1.5 pt-1 text-[0.75rem] font-semibold uppercase tracking-wider opacity-55">
                    {{ grp.group }} ({{ grp.items.length }})
                  </div>
                  <div
                    v-for="n in grp.items"
                    :key="n.id"
                    class="flex items-center justify-between gap-2 rounded-lg px-2.5 py-2 transition cursor-pointer zm-hover"
                    :style="
                      nodeStore.activeNodeId === n.id
                        ? { background: 'var(--zm-accent-soft)', border: '1px solid var(--zm-accent)' }
                        : {}
                    "
                    @click="chooseNode(n.id)"
                  >
                    <div class="flex items-center gap-2 min-w-0">
                      <span
                        class="h-2 w-2 rounded-full shrink-0"
                        :class="n.status === 'online' ? 'bg-emerald-500' : 'bg-zinc-500'"
                      />
                      <div class="min-w-0">
                        <div class="flex items-center gap-1.5">
                          <span class="font-medium truncate">{{ n.name }}</span>
                          <span
                            v-if="n.access_scope === 'monitor_only'"
                            class="zm-badge-warn rounded px-1.5 py-0.5 text-[0.75rem] font-medium shrink-0"
                          >
                            仅监控
                          </span>
                          <span
                            v-if="n.mode === 'panel'"
                            class="zm-badge-info rounded px-1.5 py-0.5 text-[0.75rem] font-medium shrink-0"
                          >
                            独立面板
                          </span>
                        </div>
                        <div class="text-[0.75rem] opacity-65 truncate">
                          {{ n.os_name }} · {{ n.arch }}<span v-if="n.version"> · v{{ n.version }}</span>
                        </div>
                      </div>
                    </div>
                    <div class="flex items-center gap-1.5 shrink-0">
                      <div v-if="n.status === 'online'" class="text-right font-mono text-[0.75rem] opacity-75">
                        <div>CPU {{ n.cpu_usage.toFixed(0) }}%</div>
                        <div>MEM {{ n.mem_used_pct.toFixed(0) }}%</div>
                      </div>
                      <span v-else class="text-[0.75rem] opacity-50">离线</span>
                      <a
                        v-if="n.panel_url"
                        :href="n.panel_url"
                        target="_blank"
                        rel="noopener noreferrer"
                        class="p-1 rounded zm-hover-strong opacity-75 hover:opacity-100"
                        title="独立窗口直连该节点面板"
                        @click.stop
                      >
                        <ExternalLink class="h-3.5 w-3.5" style="color: var(--zm-accent)" />
                      </a>
                    </div>
                  </div>
                </div>

                <div
                  v-if="nodeStore.remoteNodes.length === 0"
                  class="py-4 text-center text-[0.8125rem] opacity-60"
                >
                  暂无远程节点，前往「节点集群」一键接入完整面板或 NAT 小鸡
                </div>
                <div
                  v-else-if="filteredRemoteGroups.length === 0 && nodeSearch.trim()"
                  class="py-4 text-center text-[0.8125rem] opacity-60"
                >
                  未找到匹配「{{ nodeSearch }}」的服务器
                </div>
              </div>

              <div
                class="p-2 border-t flex items-center justify-between text-[0.8125rem]"
                style="border-color: var(--zm-border); background: var(--zm-surface-elevated)"
              >
                <span class="opacity-65">
                  远程在线 {{ nodeStore.onlineRemoteCount }} / {{ nodeStore.remoteNodes.length }}
                </span>
                <button
                  type="button"
                  class="font-medium hover:underline cursor-pointer"
                  style="color: var(--zm-accent)"
                  @click="nodeMenuOpen = false; router.push('/nodes')"
                >
                  管理 / 接入节点 →
                </button>
              </div>
            </div>
          </div>
        </div>

        <div class="flex items-center gap-2 relative">
          <button
            type="button"
            class="zm-btn !py-1.5 !px-2.5 text-xs"
            title="查看后台任务与实时日志"
            @click="openTaskDrawer()"
          >
            <RefreshCw
              v-if="pendingOperations.size > 0"
              class="h-3.5 w-3.5 animate-spin"
              style="color: var(--zm-accent)"
            />
            <ScrollText v-else class="h-3.5 w-3.5" style="color: var(--zm-accent)" />
            <span class="hidden sm:inline">任务</span>
            <span
              v-if="pendingOperations.size > 0 || recentOperations.some((op) => op.status === 'running')"
              class="rounded-full px-1.5 py-0.2 text-[0.75rem] font-semibold"
              style="background: var(--zm-accent-soft); color: var(--zm-accent)"
            >
              {{ Math.max(pendingOperations.size, recentOperations.filter((op) => op.status === 'running').length) }}
            </span>
          </button>

          <button
            class="zm-btn !py-1.5 !px-2.5 text-xs"
            title="重启面板或服务器"
            @click="powerMenuOpen = !powerMenuOpen; themePickerOpen = false"
          >
            <Power class="h-4 w-4" style="color: var(--zm-warning)" />
            <span class="hidden sm:inline">重启</span>
          </button>

          <button
            class="zm-btn !py-1.5 !px-2.5 text-xs"
            @click="themePickerOpen = !themePickerOpen; powerMenuOpen = false"
          >
            <Palette class="h-4 w-4" style="color: var(--zm-accent)" />
            <span class="hidden sm:inline">主题</span>
          </button>

          <!-- Quick power dropdown -->
          <div
            v-if="powerMenuOpen"
            class="absolute right-16 top-11 z-50 w-52 p-2 shadow-xl zm-card space-y-1 text-xs"
          >
            <button
              class="w-full flex items-center gap-2 rounded-lg px-2.5 py-2 text-left zm-hover transition cursor-pointer"
              @click="triggerPower('panel')"
            >
              <RotateCw class="h-3.5 w-3.5" style="color: var(--zm-accent)" />
              <div>
                <div class="font-medium">重启面板</div>
                <div class="text-[0.75rem] opacity-65">仅重启 zmpanel，2~3 秒恢复</div>
              </div>
            </button>
            <button
              class="w-full flex items-center gap-2 rounded-lg px-2.5 py-2 text-left hover:bg-rose-500/15 transition cursor-pointer"
              style="color: var(--zm-danger)"
              @click="triggerPower('server')"
            >
              <Power class="h-3.5 w-3.5" />
              <div>
                <div class="font-medium">重启服务器系统</div>
                <div class="text-[0.75rem] opacity-75">整机 reboot（内核补丁生效）</div>
              </div>
            </button>
          </div>

          <div
            class="hidden sm:flex items-center gap-2 rounded-lg px-2.5 py-1 text-xs"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
          >
            <span class="font-medium">{{ auth.profile?.username || 'admin' }}</span>
            <span
              v-if="auth.profile?.totp_enabled"
              class="rounded px-1.5 py-0.5 text-[0.75rem] font-semibold"
              style="background: var(--zm-accent-soft); color: var(--zm-accent)"
            >
              2FA
            </span>
          </div>

          <!-- Quick theme dropdown -->
          <div
            v-if="themePickerOpen"
            class="absolute right-0 top-12 z-50 w-80 p-3.5 shadow-xl zm-card"
          >
            <div class="flex items-center justify-between mb-2.5">
              <span class="text-xs font-semibold">界面主题（6 套）</span>
              <button class="text-xs opacity-65 hover:opacity-100 cursor-pointer" @click="themePickerOpen = false">
                关闭
              </button>
            </div>
            <div class="grid grid-cols-2 gap-2 mb-3">
              <button
                v-for="t in THEME_PRESETS"
                :key="t.id"
                class="flex items-center gap-2 rounded-lg p-2 text-left text-xs border transition cursor-pointer"
                :style="{
                  borderColor: theme.themeId === t.id ? 'var(--zm-accent)' : 'var(--zm-border)',
                  background: theme.themeId === t.id ? 'var(--zm-accent-soft)' : 'var(--zm-surface-elevated)',
                }"
                @click="theme.setTheme(t.id)"
              >
                <span
                  class="flex h-5 w-6 shrink-0 overflow-hidden rounded border"
                  :style="{ background: t.previewBg, borderColor: 'rgba(128,128,128,0.28)' }"
                >
                  <span
                    class="w-2 h-full"
                    :style="{ background: t.previewSidebar, borderRight: '1px solid rgba(128,128,128,0.24)' }"
                  />
                </span>
                <span class="truncate font-medium">{{ t.name }}</span>
              </button>
            </div>
            <div class="text-xs font-semibold mb-1.5">字体大小</div>
            <div class="grid grid-cols-3 gap-1.5 mb-3">
              <button
                v-for="f in FONT_SIZE_PRESETS"
                :key="f.id"
                type="button"
                class="rounded-lg px-2 py-1.5 text-xs font-medium border transition cursor-pointer"
                :style="{
                  borderColor: theme.fontSizeId === f.id ? 'var(--zm-accent)' : 'var(--zm-border)',
                  background: theme.fontSizeId === f.id ? 'var(--zm-accent-soft)' : 'var(--zm-surface-elevated)',
                  color: theme.fontSizeId === f.id ? 'var(--zm-accent)' : 'var(--zm-text)',
                }"
                @click="theme.setFontSize(f.id)"
              >
                {{ f.name }}
              </button>
            </div>
            <div class="text-xs font-semibold mb-1.5">强调色</div>
            <div class="flex items-center gap-2.5">
              <button
                v-for="a in ACCENT_PRESETS"
                :key="a.id"
                :title="a.name"
                class="h-6 w-6 rounded-full cursor-pointer transition-transform"
                :style="{
                  background: a.color,
                  transform: theme.accentId === a.id ? 'scale(1.18)' : 'scale(1)',
                  outline: theme.accentId === a.id ? '2px solid var(--zm-text)' : 'none',
                  outlineOffset: '2px',
                }"
                @click="theme.setAccent(a.id)"
              />
            </div>
          </div>
        </div>
      </header>

      <!-- Page Content -->
      <main class="flex-1 overflow-y-auto p-4 lg:p-6">
        <div
          v-if="powerBusyText"
          class="mb-4 zm-card p-3 text-xs flex items-center gap-2"
          style="border-color: var(--zm-warning); color: var(--zm-warning)"
        >
          <RotateCw class="h-3.5 w-3.5 animate-spin shrink-0" />
          <span>{{ powerBusyText }}（页面将在恢复连通后自动刷新）</span>
        </div>
        <div
          v-if="nodeStore.isRemote && route.path !== '/nodes'"
          class="mb-4 zm-card px-3.5 py-2.5 text-xs flex flex-wrap items-center justify-between gap-2"
          style="border-color: var(--zm-accent); background: var(--zm-accent-soft)"
        >
          <div class="flex items-center gap-2 min-w-0">
            <span
              class="h-2 w-2 rounded-full shrink-0"
              :class="currentNode?.status === 'online' ? 'bg-emerald-400' : 'bg-rose-400'"
            />
            <span class="truncate">
              正在通过反向加密隧道远程管理：<strong>[{{ currentNode?.group_name }}] {{ currentNode?.name }}</strong>
              <span v-if="currentNode?.status !== 'online'" class="text-rose-400 ml-1">（当前离线）</span>
              <span v-else-if="currentNode?.access_scope === 'monitor_only'" class="ml-1 font-medium" style="color: var(--zm-warning)">
                （该节点已设为仅监控权限，修改操作将被节点本地拦截）
              </span>
            </span>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <a
              v-if="currentNode?.panel_url"
              :href="currentNode.panel_url"
              target="_blank"
              rel="noopener noreferrer"
              class="zm-btn !py-1 !px-2 text-[0.8125rem]"
            >
              <ExternalLink class="h-3 w-3" /> 独立面板直连
            </a>
            <button type="button" class="zm-btn !py-1 !px-2 text-[0.8125rem]" @click="chooseNode('local')">
              切回本机
            </button>
          </div>
        </div>
        <div
          v-if="pendingOperations.size"
          class="zm-card mb-3 px-4 py-2 text-xs flex flex-wrap items-center justify-between gap-3"
          role="status"
          style="border-color: var(--zm-accent); background: var(--zm-accent-soft)"
        >
          <div class="flex flex-wrap gap-4 items-center min-w-0">
            <button
              v-for="[id, op] in pendingOperations"
              :key="id"
              type="button"
              class="flex gap-2 items-center text-left hover:underline cursor-pointer"
              @click="openTaskDrawer(id)"
            >
              <RefreshCw class="h-3 w-3 animate-spin shrink-0" style="color: var(--zm-accent)" />
              <span class="font-medium">{{ op.label }}</span>
              <span class="opacity-75 truncate max-w-xs">{{ op.step }}</span>
              <span class="opacity-65 tabular-nums">· {{ op.elapsed }} 秒</span>
            </button>
          </div>
          <button
            type="button"
            class="zm-btn !py-1 !px-2.5 text-[0.8125rem] shrink-0"
            @click="openTaskDrawer([...pendingOperations.keys()][0])"
          >
            <ScrollText class="h-3 w-3" /> 查看实时日志
          </button>
        </div>
        <router-view :key="routeViewKey" />
        <TaskDrawer />
      </main>
    </div>
  </div>
</template>
