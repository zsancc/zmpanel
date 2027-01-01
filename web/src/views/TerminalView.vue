<script setup lang="ts">
import { nextTick, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import { Terminal } from '@xterm/xterm'
import { FitAddon } from '@xterm/addon-fit'
import { WebLinksAddon } from '@xterm/addon-web-links'
import {
  Bookmark,
  ClipboardCopy,
  ClipboardPaste,
  Eraser,
  MousePointerClick,
  Play,
  Plus,
  RefreshCw,
  Trash2,
  X,
} from 'lucide-vue-next'
import { apiRequest, getActiveNodeId, getStoredToken, wsUrl } from '@/api/client'
import { useNodeStore } from '@/stores/node'
import { useThemeStore } from '@/stores/theme'
import { copyTextToClipboard, readTextFromClipboard } from '@/utils/clipboard'

interface CommandSnippet {
  id: string
  name: string
  category: string
  command: string
  description: string
}

interface TermTab {
  id: string
  title: string
  cwd: string
  connected: boolean
  term: Terminal | null
  fit: FitAddon | null
  ws: WebSocket | null
}

interface ContextMenuState {
  visible: boolean
  x: number
  y: number
  hasSelection: boolean
  hint: string
}

const route = useRoute()
const theme = useThemeStore()
const nodeStore = useNodeStore()

const PREF_COPY_ON_SELECT = 'zmpanel_term_copy_on_select'
const PREF_RIGHT_CLICK_SMART = 'zmpanel_term_right_click_smart'

const tabs = ref<TermTab[]>([])
const activeTabId = ref('')
const containerRefs = new Map<string, HTMLElement>()
const copyOnSelect = ref(localStorage.getItem(PREF_COPY_ON_SELECT) === '1')
// Default ON: right-click copies when text is selected, pastes when nothing is selected (Xshell / Windows Terminal style)
// Hold Shift + Right-Click or turn this off to open the full terminal context menu.
const rightClickSmart = ref(localStorage.getItem(PREF_RIGHT_CLICK_SMART) !== '0')
const snippetsOpen = ref(true)
const snippets = ref<CommandSnippet[]>([])
const toastMsg = ref('')

const ctxMenu = ref<ContextMenuState>({
  visible: false,
  x: 0,
  y: 0,
  hasSelection: false,
  hint: '',
})

// Add snippet modal
const addModal = ref(false)
const newSnippet = ref({ name: '', category: 'Docker', command: '', description: '' })

watch(copyOnSelect, (v) => localStorage.setItem(PREF_COPY_ON_SELECT, v ? '1' : '0'))
watch(rightClickSmart, (v) => localStorage.setItem(PREF_RIGHT_CLICK_SMART, v ? '1' : '0'))

function showToast(msg: string) {
  toastMsg.value = msg
  setTimeout(() => {
    if (toastMsg.value === msg) toastMsg.value = ''
  }, 2400)
}

function closeContextMenu() {
  if (ctxMenu.value.visible) {
    ctxMenu.value.visible = false
    ctxMenu.value.hint = ''
  }
}

function getTermColors() {
  const style = getComputedStyle(document.documentElement)
  const bg = style.getPropertyValue('--zm-term-bg').trim() || '#0f172a'
  const fg = style.getPropertyValue('--zm-term-fg').trim() || '#e2e8f0'
  const accent = style.getPropertyValue('--zm-accent').trim() || '#10b981'
  return {
    background: bg,
    foreground: fg,
    cursor: accent,
    selectionBackground: 'rgba(59, 130, 246, 0.35)',
  }
}

function setContainerRef(id: string, el: any) {
  if (el instanceof HTMLElement) {
    containerRefs.set(id, el)
  } else {
    containerRefs.delete(id)
  }
}

async function createTab(cwd = '') {
  const id = `tab-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`
  const nodePrefix = nodeStore.isRemote && nodeStore.activeNode ? `${nodeStore.activeNode.name} · ` : ''
  const baseTitle = cwd ? cwd.split('/').filter(Boolean).pop() || '终端' : `终端 ${tabs.value.length + 1}`
  const tab: TermTab = {
    id,
    title: `${nodePrefix}${baseTitle}`,
    cwd,
    connected: false,
    term: null,
    fit: null,
    ws: null,
  }
  tabs.value.push(tab)
  activeTabId.value = id

  await nextTick()
  mountTab(tab)
}

function connectTabSocket(tab: TermTab, term: Terminal) {
  tab.ws?.close()

  const token = getStoredToken()
  const activeNodeId = getActiveNodeId()
  const params = new URLSearchParams({
    cols: String(term.cols),
    rows: String(term.rows),
  })
  if (tab.cwd) params.set('cwd', tab.cwd)
  if (token) params.set('token', token)
  if (activeNodeId && activeNodeId !== 'local') params.set('node_id', activeNodeId)

  const ws = new WebSocket(`${wsUrl('/terminal/ws')}?${params.toString()}`)
  tab.ws = ws

  ws.onopen = () => {
    tab.connected = true
    term.focus()
  }

  ws.onmessage = (ev) => {
    try {
      const msg = JSON.parse(ev.data)
      if (msg.type === 'output') {
        term.write(msg.data)
      } else if (msg.type === 'error') {
        term.writeln(`\r\n\x1b[31m[错误] ${msg.message}\x1b[0m`)
      } else if (msg.type === 'exit') {
        tab.connected = false
        term.writeln(`\r\n\x1b[33m[${msg.message}]\x1b[0m`)
      }
    } catch {
      term.write(String(ev.data))
    }
  }

  ws.onclose = () => {
    tab.connected = false
  }
}

function mountTab(tab: TermTab) {
  const el = containerRefs.get(tab.id)
  if (!el) return

  const term = new Terminal({
    cursorBlink: true,
    fontSize: 15,
    fontFamily: '"JetBrains Mono", "Fira Code", Consolas, monospace',
    scrollback: 5000,
    rightClickSelectsWord: false,
    theme: getTermColors(),
  })
  const fit = new FitAddon()
  term.loadAddon(fit)
  term.loadAddon(new WebLinksAddon())
  term.open(el)
  fit.fit()

  // Native-feeling keyboard shortcuts (Windows Terminal / Xshell / macOS Terminal parity):
  // - Ctrl+C (when text selected), Ctrl+Shift+C, Cmd+C, Ctrl+Insert => Copy (with HTTP fallback)
  // - Ctrl+C (no selection) => pass through as SIGINT (^C)
  // - Ctrl+V / Cmd+V => return false WITHOUT preventDefault so browser fires native `paste` directly
  //   into xterm's textarea (works on HTTP & self-signed HTTPS, zero permission prompt, never double-pastes!)
  // - Ctrl+Shift+V / Shift+Insert => preventDefault + explicit clipboard read via term.paste()
  term.attachCustomKeyEventHandler((ev: KeyboardEvent) => {
    if (ev.type !== 'keydown') return true

    const key = ev.key.toLowerCase()
    const isPrimaryCtrl = (ev.ctrlKey && !ev.altKey) || (ev.metaKey && !ev.altKey)

    // Copy: Ctrl+Shift+C | Cmd+C (with selection) | Ctrl+C (with selection) | Ctrl+Insert
    const isExplicitCopy =
      (ev.ctrlKey && ev.shiftKey && !ev.altKey && (ev.code === 'KeyC' || key === 'c')) ||
      (ev.ctrlKey && !ev.shiftKey && !ev.altKey && ev.code === 'Insert')
    const isSmartCopy =
      isPrimaryCtrl && !ev.shiftKey && (ev.code === 'KeyC' || key === 'c') && term.hasSelection()

    if (isExplicitCopy || isSmartCopy) {
      ev.preventDefault()
      const sel = term.getSelection()
      if (sel) {
        copyTextToClipboard(sel).then((ok) => {
          term.focus()
          if (ok) {
            term.clearSelection()
            showToast('已复制选中内容')
          } else {
            showToast('复制失败，请重试')
          }
        })
      }
      return false
    }

    // Native Ctrl+V / Cmd+V: let browser emit genuine ClipboardEvent('paste') to xterm's textarea!
    // Never call preventDefault() or navigator.clipboard.readText() here to prevent permission errors & double paste.
    if (isPrimaryCtrl && !ev.shiftKey && (ev.code === 'KeyV' || key === 'v')) {
      return false
    }

    // Ctrl+Shift+V or Shift+Insert: prevent default and invoke clipboard paste explicitly
    const isShiftPaste =
      (ev.ctrlKey && ev.shiftKey && !ev.altKey && (ev.code === 'KeyV' || key === 'v')) ||
      (ev.shiftKey && !ev.ctrlKey && !ev.altKey && ev.code === 'Insert')
    if (isShiftPaste) {
      ev.preventDefault()
      pasteToActive()
      return false
    }

    return true
  })

  term.onSelectionChange(() => {
    if (copyOnSelect.value) {
      const sel = term.getSelection()
      if (sel) {
        copyTextToClipboard(sel).then((ok) => {
          if (ok) showToast('已自动复制选中内容')
        })
      }
    }
  })

  tab.term = term
  tab.fit = fit
  connectTabSocket(tab, term)

  term.onData((data) => {
    if (tab.ws && tab.ws.readyState === WebSocket.OPEN) {
      tab.ws.send(JSON.stringify({ type: 'input', data }))
    }
  })

  term.onResize(({ cols, rows }) => {
    if (tab.ws && tab.ws.readyState === WebSocket.OPEN) {
      tab.ws.send(JSON.stringify({ type: 'resize', cols, rows }))
    }
  })
}

function getActiveTab(): TermTab | undefined {
  return tabs.value.find((t) => t.id === activeTabId.value)
}

function sendInputToActive(text: string, useBracketedPaste = false) {
  const tab = getActiveTab()
  if (!tab || !tab.ws || tab.ws.readyState !== WebSocket.OPEN) {
    showToast('当前终端未连接')
    return
  }
  if (useBracketedPaste && tab.term) {
    tab.term.paste(text)
  } else {
    tab.ws.send(JSON.stringify({ type: 'input', data: text }))
  }
  tab.term?.focus()
}

async function copySelectionFromActive() {
  closeContextMenu()
  const tab = getActiveTab()
  const sel = tab?.term?.getSelection()
  if (!sel) {
    showToast('请先在终端中拖拽选中文本')
    tab?.term?.focus()
    return
  }
  const ok = await copyTextToClipboard(sel)
  tab?.term?.focus()
  if (ok) {
    tab?.term?.clearSelection()
    showToast('已复制到剪贴板')
  } else {
    showToast('复制失败，请尝试 Ctrl+C')
  }
}

async function pasteToActive(openMenuOnDenied?: { x: number; y: number }) {
  closeContextMenu()
  const tab = getActiveTab()
  if (!tab || !tab.ws || tab.ws.readyState !== WebSocket.OPEN) {
    showToast('当前终端未连接')
    return
  }
  const res = await readTextFromClipboard()
  if (res.ok) {
    if (res.text) {
      if (tab.term) {
        tab.term.paste(res.text)
      } else {
        tab.ws.send(JSON.stringify({ type: 'input', data: res.text }))
      }
    }
    tab.term?.focus()
    return
  }
  const msg = res.reason || '请直接按 Ctrl+V 粘贴'
  showToast(msg)
  if (openMenuOnDenied) {
    openCustomContextMenu(openMenuOnDenied.x, openMenuOnDenied.y, !!tab.term?.hasSelection(), msg)
  }
  tab.term?.focus()
}

function openCustomContextMenu(clientX: number, clientY: number, hasSelection: boolean, hint = '') {
  const menuW = 220
  const menuH = hint ? 290 : 230
  const x = Math.min(clientX, Math.max(8, window.innerWidth - menuW - 8))
  const y = Math.min(clientY, Math.max(8, window.innerHeight - menuH - 8))
  ctxMenu.value = { visible: true, x, y, hasSelection, hint }
}

async function handleTerminalContextMenu(ev: MouseEvent, tab: TermTab) {
  ev.preventDefault()
  ev.stopPropagation()
  activeTabId.value = tab.id

  const term = tab.term
  const hasSel = !!term?.hasSelection()

  // Smart right-click mode (Xshell / Windows Terminal style) unless Shift is held to force menu
  if (rightClickSmart.value && !ev.shiftKey) {
    if (hasSel && term) {
      const sel = term.getSelection()
      const ok = await copyTextToClipboard(sel)
      term.focus()
      if (ok) {
        term.clearSelection()
        showToast('右键已复制选中内容')
      } else {
        showToast('复制失败，请尝试 Ctrl+C')
      }
      return
    }
    await pasteToActive({ x: ev.clientX, y: ev.clientY })
    return
  }

  openCustomContextMenu(ev.clientX, ev.clientY, hasSel)
}

function selectAllActive() {
  closeContextMenu()
  const tab = getActiveTab()
  tab?.term?.selectAll()
  tab?.term?.focus()
}

function clearActiveScreen() {
  closeContextMenu()
  const tab = getActiveTab()
  if (tab?.ws && tab.ws.readyState === WebSocket.OPEN) {
    tab.ws.send(JSON.stringify({ type: 'input', data: '\x0c' }))
  }
  tab?.term?.focus()
}

function reconnectActiveTab() {
  closeContextMenu()
  const tab = getActiveTab()
  if (!tab || !tab.term) return
  tab.term.writeln('\r\n\x1b[36m[正在重新连接终端会话...]\x1b[0m')
  connectTabSocket(tab, tab.term)
}

function closeTab(id: string) {
  const idx = tabs.value.findIndex((t) => t.id === id)
  if (idx === -1) return
  const tab = tabs.value[idx]
  tab.ws?.close()
  tab.term?.dispose()
  tabs.value.splice(idx, 1)
  if (activeTabId.value === id) {
    activeTabId.value = tabs.value[Math.max(0, idx - 1)]?.id || ''
  }
}

function fitActive() {
  nextTick(() => {
    const tab = getActiveTab()
    tab?.fit?.fit()
    tab?.term?.focus()
  })
}

async function loadSnippets() {
  try {
    snippets.value = await apiRequest<CommandSnippet[]>('/terminal/snippets')
  } catch {
    snippets.value = []
  }
}

async function saveSnippet() {
  if (!newSnippet.value.name.trim() || !newSnippet.value.command.trim()) return
  await apiRequest('/terminal/snippets', {
    method: 'POST',
    body: JSON.stringify(newSnippet.value),
  })
  newSnippet.value = { name: '', category: 'Docker', command: '', description: '' }
  addModal.value = false
  await loadSnippets()
  showToast('已保存到命令收藏夹')
}

async function removeSnippet(id: string) {
  await apiRequest(`/terminal/snippets/${id}`, { method: 'DELETE' })
  await loadSnippets()
}

watch(activeTabId, fitActive)
watch(snippetsOpen, () => setTimeout(fitActive, 120))
watch(
  () => theme.themeId,
  () => {
    const colors = getTermColors()
    for (const t of tabs.value) {
      if (t.term) t.term.options.theme = colors
    }
  },
)

onMounted(() => {
  loadSnippets()
  const initCwd = typeof route.query.cwd === 'string' ? route.query.cwd : ''
  createTab(initCwd)
  window.addEventListener('resize', fitActive)
  window.addEventListener('click', closeContextMenu)
})

onBeforeUnmount(() => {
  window.removeEventListener('resize', fitActive)
  window.removeEventListener('click', closeContextMenu)
  for (const t of tabs.value) {
    t.ws?.close()
    t.term?.dispose()
  }
})
</script>

<template>
  <div class="flex flex-col h-[calc(100vh-6.5rem)] gap-3">
    <!-- Top bar -->
    <div class="zm-card px-3 py-2 flex flex-wrap items-center justify-between gap-2">
      <div class="flex items-center gap-1.5 overflow-x-auto">
        <div
          v-for="tab in tabs"
          :key="tab.id"
          class="flex items-center gap-2 rounded-lg px-2.5 py-1.5 text-xs cursor-pointer border"
          :style="{
            borderColor: activeTabId === tab.id ? 'var(--zm-accent)' : 'var(--zm-border)',
            background: activeTabId === tab.id ? 'var(--zm-accent-soft)' : 'var(--zm-surface-elevated)',
          }"
          @click="activeTabId = tab.id"
        >
          <span
            class="h-2 w-2 rounded-full"
            :class="tab.connected ? 'bg-emerald-500' : 'bg-rose-500'"
          />
          <span class="font-medium">{{ tab.title }}</span>
          <button class="opacity-60 hover:opacity-100" @click.stop="closeTab(tab.id)">
            <X class="h-3 w-3" />
          </button>
        </div>
        <button class="zm-btn !py-1 !px-2 text-xs" @click="createTab()">
          <Plus class="h-3.5 w-3.5" /> 新标签
        </button>
      </div>

      <div class="flex flex-wrap items-center gap-2.5">
        <span v-if="toastMsg" class="text-xs font-medium" style="color: var(--zm-accent)">
          {{ toastMsg }}
        </span>
        <label
          class="flex items-center gap-1.5 text-xs cursor-pointer select-none"
          title="开启后：有选中时右键立即复制，无选中时右键立即粘贴（按住 Shift+右键 或关闭此项可弹出终端右键菜单）"
        >
          <input v-model="rightClickSmart" type="checkbox" />
          <MousePointerClick class="h-3.5 w-3.5 opacity-75" />
          右键复制/粘贴
        </label>
        <label
          class="flex items-center gap-1.5 text-xs cursor-pointer select-none"
          title="拖拽选中文本后自动写入剪贴板"
        >
          <input v-model="copyOnSelect" type="checkbox" />
          选中即复制
        </label>
        <button class="zm-btn !py-1 !px-2 text-xs" title="复制选中文本 (Ctrl+C / Ctrl+Shift+C)" @click="copySelectionFromActive">
          <ClipboardCopy class="h-3.5 w-3.5" /> 复制
        </button>
        <button class="zm-btn !py-1 !px-2 text-xs" title="粘贴剪贴板 (Ctrl+V / Ctrl+Shift+V)" @click="pasteToActive()">
          <ClipboardPaste class="h-3.5 w-3.5" /> 粘贴
        </button>
        <button class="zm-btn !py-1 !px-2 text-xs" @click="snippetsOpen = !snippetsOpen">
          <Bookmark class="h-3.5 w-3.5" /> 命令收藏夹
        </button>
      </div>
    </div>

    <!-- Main Split: Terminal + Command Snippets -->
    <div class="flex-1 min-h-0 flex gap-3">
      <div
        class="flex-1 min-w-0 rounded-xl overflow-hidden border p-2 relative"
        style="background: var(--zm-term-bg); border-color: var(--zm-border)"
        @contextmenu.prevent
      >
        <div
          v-for="tab in tabs"
          :key="tab.id"
          v-show="activeTabId === tab.id"
          :ref="(el) => setContainerRef(tab.id, el)"
          class="h-full w-full"
          @contextmenu="handleTerminalContextMenu($event, tab)"
        />
        <div
          v-if="tabs.length === 0"
          class="h-full flex flex-col items-center justify-center gap-3 text-xs opacity-70"
        >
          <div>没有打开的终端会话</div>
          <button class="zm-btn zm-btn-primary" @click="createTab()">打开新终端</button>
        </div>
      </div>

      <!-- Command Snippets Sidebar -->
      <div
        v-if="snippetsOpen"
        class="w-72 shrink-0 zm-card p-3 flex flex-col gap-2.5 overflow-hidden"
      >
        <div class="flex items-center justify-between">
          <span class="text-xs font-semibold">常用命令收藏夹</span>
          <button class="zm-btn zm-btn-primary !py-1 !px-2 text-[0.8125rem]" @click="addModal = true">
            <Plus class="h-3 w-3" /> 添加
          </button>
        </div>
        <div class="flex-1 overflow-y-auto space-y-2 pr-0.5">
          <div
            v-for="s in snippets"
            :key="s.id"
            class="rounded-lg p-2.5 space-y-1.5"
            style="background: var(--zm-surface-elevated); border: 1px solid var(--zm-border)"
          >
            <div class="flex items-center justify-between gap-1">
              <span class="text-xs font-semibold truncate">{{ s.name }}</span>
              <span class="text-[0.75rem] px-1.5 py-0.5 rounded opacity-80" style="background: var(--zm-surface)">
                {{ s.category }}
              </span>
            </div>
            <pre
              class="text-[0.8125rem] font-mono p-1.5 rounded overflow-x-auto m-0"
              style="background: var(--zm-term-bg); color: var(--zm-term-fg)"
            >{{ s.command }}</pre>
            <div class="flex items-center justify-between pt-1">
              <button
                class="zm-btn !py-0.5 !px-2 text-[0.8125rem]"
                @click="sendInputToActive(s.command, true)"
              >
                填入命令
              </button>
              <div class="flex gap-1">
                <button
                  class="zm-btn zm-btn-primary !py-0.5 !px-2 text-[0.8125rem]"
                  @click="sendInputToActive(s.command + '\n')"
                >
                  <Play class="h-3 w-3" /> 执行
                </button>
                <button class="zm-btn zm-btn-danger !py-0.5 !px-1.5" @click="removeSnippet(s.id)">
                  <Trash2 class="h-3 w-3" />
                </button>
              </div>
            </div>
          </div>
        </div>
      </div>
    </div>

    <!-- Custom Terminal Context Menu (never shows browser's View Source / Save As menu) -->
    <div
      v-if="ctxMenu.visible"
      class="fixed z-50 w-56 zm-card p-1.5 shadow-2xl text-xs space-y-0.5"
      :style="{ left: `${ctxMenu.x}px`, top: `${ctxMenu.y}px` }"
      @click.stop
      @contextmenu.prevent
    >
      <div
        v-if="ctxMenu.hint"
        class="px-2.5 py-1.5 mb-1 rounded text-[0.8125rem] leading-snug"
        style="background: var(--zm-badge-warn-bg); color: var(--zm-warning)"
      >
        {{ ctxMenu.hint }}
      </div>
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
        :disabled="!ctxMenu.hasSelection"
        @click="copySelectionFromActive"
      >
        <span class="flex items-center gap-2"><ClipboardCopy class="h-3.5 w-3.5" /> 复制</span>
        <span class="text-[0.75rem] opacity-60 font-mono">Ctrl+C</span>
      </button>
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer"
        @click="pasteToActive()"
      >
        <span class="flex items-center gap-2"><ClipboardPaste class="h-3.5 w-3.5" /> 粘贴</span>
        <span class="text-[0.75rem] opacity-60 font-mono">Ctrl+V</span>
      </button>
      <div class="my-1 border-t" style="border-color: var(--zm-border)" />
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer"
        @click="selectAllActive"
      >
        <span>全选终端内容</span>
      </button>
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer"
        @click="clearActiveScreen"
      >
        <span class="flex items-center gap-2"><Eraser class="h-3.5 w-3.5" /> 清屏</span>
        <span class="text-[0.75rem] opacity-60 font-mono">Ctrl+L</span>
      </button>
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer"
        @click="closeContextMenu(); createTab()"
      >
        <span class="flex items-center gap-2"><Plus class="h-3.5 w-3.5" /> 新建终端标签</span>
      </button>
      <button
        type="button"
        class="w-full flex items-center justify-between rounded-lg px-2.5 py-1.5 zm-hover-strong transition cursor-pointer"
        @click="reconnectActiveTab"
      >
        <span class="flex items-center gap-2"><RefreshCw class="h-3.5 w-3.5" /> 重新连接</span>
      </button>
    </div>

    <!-- Add Snippet Modal -->
    <div v-if="addModal" class="fixed inset-0 z-50 flex items-center justify-center bg-black/60 p-4">
      <div class="zm-card w-full max-w-md p-5 space-y-3">
        <div class="font-semibold text-sm">新增常用命令</div>
        <div>
          <label class="text-xs block mb-1" style="color: var(--zm-text-muted)">命令名称</label>
          <input v-model="newSnippet.name" class="zm-input" placeholder="例如：Compose 重新构建启动" />
        </div>
        <div>
          <label class="text-xs block mb-1" style="color: var(--zm-text-muted)">分类</label>
          <input v-model="newSnippet.category" class="zm-input" placeholder="Docker / 系统运维 / Nginx" />
        </div>
        <div>
          <label class="text-xs block mb-1" style="color: var(--zm-text-muted)">命令内容</label>
          <textarea v-model="newSnippet.command" rows="3" class="zm-input font-mono text-xs" placeholder="docker compose up -d --build" />
        </div>
        <div class="flex justify-end gap-2 pt-2">
          <button class="zm-btn" @click="addModal = false">取消</button>
          <button class="zm-btn zm-btn-primary" @click="saveSnippet">保存</button>
        </div>
      </div>
    </div>
  </div>
</template>
