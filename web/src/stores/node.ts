import { computed, ref } from 'vue'
import { defineStore } from 'pinia'
import { apiRequest, getActiveNodeId, setActiveNodeId } from '@/api/client'

export interface NodeSummary {
  id: string
  name: string
  group_name: string
  mode: string
  status: string
  os_name: string
  arch: string
  version: string
  cpu_usage: number
  mem_used_pct: number
  last_seen: number
  is_local: boolean
  panel_url: string
  access_scope: string
}

export const useNodeStore = defineStore('node', () => {
  const nodes = ref<NodeSummary[]>([])
  const activeNodeId = ref<string>(getActiveNodeId())
  const loading = ref(false)

  const activeNode = computed<NodeSummary | undefined>(() =>
    nodes.value.find((n) => n.id === activeNodeId.value) || nodes.value.find((n) => n.is_local),
  )

  const isRemote = computed(() => activeNodeId.value !== 'local')

  const remoteNodes = computed(() => nodes.value.filter((n) => !n.is_local))

  const onlineRemoteCount = computed(
    () => remoteNodes.value.filter((n) => n.status === 'online').length,
  )

  async function loadNodes() {
    loading.value = true
    try {
      const list = await apiRequest<NodeSummary[]>('/nodes')
      nodes.value = list
      if (activeNodeId.value !== 'local' && !list.some((n) => n.id === activeNodeId.value)) {
        selectNode('local')
      }
    } catch {
      // Keep previous list on transient network error
    } finally {
      loading.value = false
    }
  }

  function selectNode(id: string) {
    const clean = (id || '').trim() || 'local'
    activeNodeId.value = clean
    setActiveNodeId(clean)
  }

  function resetToLocal() {
    selectNode('local')
  }

  return {
    nodes,
    activeNodeId,
    activeNode,
    isRemote,
    remoteNodes,
    onlineRemoteCount,
    loading,
    loadNodes,
    selectNode,
    resetToLocal,
  }
})
