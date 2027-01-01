<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, ref, watch } from 'vue'
import {
  CheckCircle2,
  Clipboard,
  RefreshCw,
  ScrollText,
  TriangleAlert,
  X,
} from 'lucide-vue-next'
import {
  type OperationDetail,
  fetchOperationDetail,
  formatTimestamp,
  recentOperations,
  refreshOperations,
  selectedTaskId,
  taskDrawerOpen,
} from '@/api/client'
import { useNodeStore } from '@/stores/node'

const nodeStore = useNodeStore()
const detail = ref<OperationDetail | null>(null)
const loadingList = ref(false)
const detailError = ref('')
const autoScroll = ref(true)
const copied = ref(false)
const logEl = ref<HTMLElement | null>(null)

let pollTimer: number | null = null

const runningCount = computed(
  () => recentOperations.value.filter((op) => op.status === 'running').length,
)

function stopPolling() {
  if (pollTimer !== null) {
    window.clearInterval(pollTimer)
    pollTimer = null
  }
}

async function scrollToBottom() {
  if (!autoScroll.value) return
  await nextTick()
  if (logEl.value) {
    logEl.value.scrollTop = logEl.value.scrollHeight
  }
}

async function loadSelectedDetail() {
  const id = selectedTaskId.value
  if (!id) {
    detail.value = null
    detailError.value = ''
    return
  }
  try {
    const data = await fetchOperationDetail(id)
    detail.value = data
    detailError.value = ''
    await scrollToBottom()
  } catch (err: any) {
    detailError.value = err?.message || '读取任务详情失败（可能已过期）'
  }
}

async function refreshAll(manual = false) {
  if (manual) loadingList.value = true
  try {
    const list = await refreshOperations()
    if (!selectedTaskId.value || !list.some((item) => item.id === selectedTaskId.value)) {
      const running = list.find((item) => item.status === 'running')
      selectedTaskId.value = running?.id || list[0]?.id || null
    }
    await loadSelectedDetail()
  } finally {
    if (manual) loadingList.value = false
  }
}

function startPolling() {
  stopPolling()
  pollTimer = window.setInterval(async () => {
    if (!taskDrawerOpen.value) {
      stopPolling()
      return
    }
    const needTick =
      detail.value?.status === 'running' ||
      recentOperations.value.some((op) => op.status === 'running')
    if (needTick) {
      await refreshAll(false)
    }
  }, 1000)
}

function selectTask(id: string) {
  selectedTaskId.value = id
  autoScroll.value = true
  void loadSelectedDetail()
}

async function copyLogs() {
  if (!detail.value?.logs) return
  try {
    await navigator.clipboard.writeText(detail.value.logs)
    copied.value = true
    window.setTimeout(() => (copied.value = false), 1500)
  } catch {
    // ignore clipboard failures in insecure HTTP context
  }
}

function closeDrawer() {
  taskDrawerOpen.value = false
}

watch(taskDrawerOpen, (open) => {
  if (open) {
    void refreshAll(true)
    startPolling()
  } else {
    stopPolling()
  }
})

watch(
  () => nodeStore.activeNodeId,
  () => {
    detail.value = null
    selectedTaskId.value = null
    if (taskDrawerOpen.value) {
      void refreshAll(true)
    } else {
      void refreshOperations()
    }
  },
)

onBeforeUnmount(() => {
  stopPolling()
})
</script>

<template>
  <Teleport to="body">
    <div v-if="taskDrawerOpen" class="fixed inset-0 z-50 flex justify-end">
      <div class="absolute inset-0 bg-black/50 backdrop-blur-[1px]" @click="closeDrawer" />
      <aside
        class="relative z-10 flex h-full w-full max-w-4xl flex-col shadow-2xl"
        style="background: var(--zm-surface); border-left: 1px solid var(--zm-border); color: var(--zm-text)"
      >
        <div
          class="flex items-center justify-between px-5 py-3.5 shrink-0"
          style="border-bottom: 1px solid var(--zm-border)"
        >
          <div class="flex items-center gap-2.5 min-w-0">
            <ScrollText class="h-4 w-4 shrink-0" style="color: var(--zm-accent)" />
            <span class="font-semibold text-sm truncate">后台任务与实时日志</span>
            <span
              v-if="runningCount > 0"
              class="rounded-full px-2 py-0.5 text-[0.8125rem] font-medium"
              style="background: var(--zm-accent-soft); color: var(--zm-accent)"
            >
              {{ runningCount }} 项运行中
            </span>
          </div>
          <div class="flex items-center gap-2 shrink-0">
            <button
              type="button"
              class="zm-btn !py-1 !px-2.5 text-xs"
              :disabled="loadingList"
              @click="refreshAll(true)"
            >
              <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': loadingList }" />
              刷新
            </button>
            <button
              type="button"
              class="zm-btn !py-1 !px-2 text-xs"
              aria-label="关闭"
              @click="closeDrawer"
            >
              <X class="h-4 w-4" />
            </button>
          </div>
        </div>

        <div class="flex-1 min-h-0 flex flex-col md:flex-row">
          <!-- Task list -->
          <div
            class="md:w-72 shrink-0 overflow-y-auto p-3 space-y-1.5 border-b md:border-b-0 md:border-r max-h-56 md:max-h-none"
            style="border-color: var(--zm-border)"
          >
            <div v-if="recentOperations.length === 0" class="p-4 text-xs opacity-60 text-center">
              暂无运行中或最近 15 分钟内的后台任务
            </div>
            <button
              v-for="item in recentOperations"
              :key="item.id"
              type="button"
              class="w-full rounded-lg p-2.5 text-left text-xs transition border cursor-pointer"
              :style="{
                borderColor:
                  selectedTaskId === item.id ? 'var(--zm-accent)' : 'var(--zm-border)',
                background:
                  selectedTaskId === item.id
                    ? 'var(--zm-accent-soft)'
                    : 'var(--zm-surface-elevated)',
              }"
              @click="selectTask(item.id)"
            >
              <div class="flex items-center justify-between gap-2 mb-1">
                <span class="flex items-center gap-1.5 font-medium truncate">
                  <RefreshCw
                    v-if="item.status === 'running'"
                    class="h-3.5 w-3.5 shrink-0 animate-spin"
                    style="color: var(--zm-accent)"
                  />
                  <CheckCircle2
                    v-else-if="item.status === 'success'"
                    class="h-3.5 w-3.5 shrink-0"
                    style="color: var(--zm-badge-ok-fg)"
                  />
                  <TriangleAlert
                    v-else
                    class="h-3.5 w-3.5 shrink-0 text-rose-400"
                  />
                  <span class="truncate">{{ item.label }}</span>
                </span>
                <span class="text-[0.8125rem] opacity-65 shrink-0 tabular-nums">
                  {{ item.elapsed }}s
                </span>
              </div>
              <div class="text-[0.8125rem] opacity-70 truncate">{{ item.step }}</div>
              <div class="text-[0.75rem] opacity-50 mt-0.5">
                {{ formatTimestamp(item.started_at) }}
              </div>
            </button>
          </div>

          <!-- Detail / live log viewer -->
          <div class="flex-1 min-w-0 min-h-0 flex flex-col p-4 gap-3">
            <div v-if="detailError" class="rounded-lg px-3 py-2 text-xs text-rose-300 bg-rose-500/15 border border-rose-500/30">
              {{ detailError }}
            </div>
            <div v-else-if="!detail" class="flex-1 flex items-center justify-center text-xs opacity-60">
              请选择左侧任务查看运行阶段与实时输出
            </div>
            <template v-else>
              <div class="flex flex-wrap items-center justify-between gap-2">
                <div class="min-w-0">
                  <div class="flex items-center gap-2 flex-wrap">
                    <span class="font-semibold text-sm">{{ detail.label }}</span>
                    <span
                      class="rounded-full px-2 py-0.5 text-[0.75rem] font-semibold"
                      :class="{
                        'zm-badge-info': detail.status === 'running',
                        'zm-badge-ok': detail.status === 'success',
                        'bg-rose-500/20 text-rose-300': detail.status === 'failed',
                      }"
                    >
                      {{
                        detail.status === 'running'
                          ? '执行中'
                          : detail.status === 'success'
                            ? '已完成'
                            : '执行失败'
                      }}
                    </span>
                    <span class="text-xs opacity-65 tabular-nums">耗时 {{ detail.elapsed }} 秒</span>
                  </div>
                  <div class="text-xs opacity-75 mt-1">{{ detail.step }}</div>
                </div>
                <div class="flex items-center gap-2 shrink-0 text-xs">
                  <label class="flex items-center gap-1.5 cursor-pointer opacity-80">
                    <input v-model="autoScroll" type="checkbox" />
                    自动滚底
                  </label>
                  <button
                    type="button"
                    class="zm-btn !py-1 !px-2 text-xs"
                    :disabled="!detail.logs"
                    @click="copyLogs"
                  >
                    <Clipboard class="h-3.5 w-3.5" />
                    {{ copied ? '已复制' : '复制日志' }}
                  </button>
                </div>
              </div>

              <div
                v-if="detail.error"
                class="rounded-lg px-3 py-2 text-xs text-rose-200 bg-rose-500/15 border border-rose-500/35 whitespace-pre-wrap break-words max-h-28 overflow-y-auto"
              >
                {{ detail.error }}
              </div>

              <div
                v-if="detail.truncated"
                class="text-[0.8125rem] opacity-65"
              >
                提示：输出超过 192 KB，仅保留最新内容。
              </div>

              <pre
                ref="logEl"
                class="flex-1 min-h-0 overflow-auto rounded-xl p-3.5 text-[11.5px] leading-relaxed font-mono whitespace-pre-wrap break-words select-text"
                style="background: #0b1020; color: #dbeafe; border: 1px solid var(--zm-border)"
              >{{ detail.logs || '（等待命令输出...）' }}</pre>
            </template>
          </div>
        </div>
      </aside>
    </div>
  </Teleport>
</template>
