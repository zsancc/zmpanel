<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { X } from 'lucide-vue-next'
import { apiRequest } from '@/api/client'
import { sslApi, type DnsAccount, type DnsProviderInfo } from '@/api/ssl'

const props = defineProps<{
  /** 编辑已有账号时传入（密钥字段为空，留空表示不修改） */
  account?: DnsAccount | null
}>()
const emit = defineEmits<{
  (e: 'close'): void
  (e: 'saved', account: DnsAccount): void
}>()

const providers = ref<DnsProviderInfo[]>([])
const form = ref({
  id: props.account?.id || '',
  name: props.account?.name || '',
  provider: props.account?.provider || 'cloudflare',
  fields: { ...(props.account?.fields || {}) } as Record<string, string>,
})
const busy = ref(false)
const testMsg = ref('')
const errorMsg = ref('')

const current = computed(() => providers.value.find((p) => p.id === form.value.provider))
const isEdit = computed(() => Boolean(form.value.id))

function isConfigured(key: string): boolean {
  return Boolean(
    props.account &&
      props.account.provider === form.value.provider &&
      props.account.configured.includes(key),
  )
}

function payload() {
  return JSON.stringify({
    id: form.value.id || null,
    name: form.value.name,
    provider: form.value.provider,
    fields: form.value.fields,
  })
}

async function testAccount() {
  busy.value = true
  testMsg.value = ''
  errorMsg.value = ''
  try {
    testMsg.value = await apiRequest<string>('/ssl/dns-accounts/test', { method: 'POST', body: payload() })
  } catch (err: any) {
    errorMsg.value = err?.message || '测试失败'
  } finally {
    busy.value = false
  }
}

async function save() {
  busy.value = true
  errorMsg.value = ''
  try {
    const saved = await apiRequest<DnsAccount>('/ssl/dns-accounts', { method: 'POST', body: payload() })
    emit('saved', saved)
  } catch (err: any) {
    errorMsg.value = err?.message || '保存失败'
  } finally {
    busy.value = false
  }
}

onMounted(async () => {
  try {
    providers.value = await sslApi.providers()
  } catch (err: any) {
    errorMsg.value = err?.message || '加载 DNS 服务商列表失败'
  }
})
</script>

<template>
  <div class="fixed inset-0 z-[60] flex items-center justify-center bg-black/65 p-4">
    <div class="zm-card w-full max-w-md p-5 space-y-3 text-xs">
      <div class="flex items-center justify-between font-semibold text-sm">
        <span>{{ isEdit ? '编辑 DNS API 账号' : '添加 DNS API 账号' }}</span>
        <button :disabled="busy" @click="emit('close')"><X class="h-4 w-4" /></button>
      </div>
      <div>
        <label class="block mb-1 opacity-75">DNS 服务商</label>
        <select v-model="form.provider" class="zm-input">
          <option v-for="p in providers" :key="p.id" :value="p.id">{{ p.name }}</option>
        </select>
        <p v-if="current" class="mt-1 opacity-60 leading-relaxed">{{ current.help }}</p>
      </div>
      <div>
        <label class="block mb-1 opacity-75">账号备注名</label>
        <input v-model="form.name" class="zm-input" placeholder="例如：主账号 Cloudflare（留空自动命名）" />
      </div>
      <div v-for="f in current?.fields || []" :key="f.key">
        <label class="block mb-1 opacity-75">
          {{ f.label }}
          <span v-if="f.secret && isConfigured(f.key)" class="opacity-60">（已保存，留空表示不修改）</span>
        </label>
        <input
          v-model="form.fields[f.key]"
          :type="f.secret ? 'password' : 'text'"
          class="zm-input font-mono"
          autocomplete="off"
          :placeholder="f.secret && isConfigured(f.key) ? '••••••••' : f.placeholder"
        />
      </div>
      <div v-if="testMsg" class="rounded px-3 py-2 border break-words" style="border-color: var(--zm-accent); color: var(--zm-accent)">
        {{ testMsg }}
      </div>
      <div v-if="errorMsg" class="rounded px-3 py-2 border break-words" style="border-color: var(--zm-danger); color: var(--zm-danger)">
        {{ errorMsg }}
      </div>
      <div class="flex justify-end gap-2 pt-1">
        <button class="zm-btn" :disabled="busy" @click="emit('close')">取消</button>
        <button class="zm-btn" :disabled="busy" @click="testAccount">测试连接</button>
        <button class="zm-btn zm-btn-primary" :disabled="busy" @click="save">保存</button>
      </div>
    </div>
  </div>
</template>
