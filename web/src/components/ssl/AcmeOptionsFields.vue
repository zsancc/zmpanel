<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { Plus } from 'lucide-vue-next'
import DnsAccountDialog from '@/components/ssl/DnsAccountDialog.vue'
import { CA_OPTIONS, MANUAL_DNS, sslApi, type AcmeOptions, type DnsAccount, type DnsProviderInfo } from '@/api/ssl'

const props = defineProps<{
  /** 申请的域名，用于提示通配符只能用 DNS 验证 */
  domains: string[]
}>()
const model = defineModel<AcmeOptions>({ required: true })

const accounts = ref<DnsAccount[]>([])
const providers = ref<DnsProviderInfo[]>([])
const accountDialog = ref(false)

const hasWildcard = computed(() => props.domains.some((d) => d.trim().startsWith('*.')))
const caHint = computed(() => CA_OPTIONS.find((c) => c.id === model.value.provider)?.hint || '')

function providerName(id: string) {
  return providers.value.find((p) => p.id === id)?.name || id
}

async function loadAccounts() {
  try {
    const [a, p] = await Promise.all([sslApi.accounts(), sslApi.providers()])
    accounts.value = a
    providers.value = p
    if (
      model.value.challenge_type === 'dns01' &&
      !model.value.dns_mode &&
      accounts.value.length > 0
    ) {
      model.value.dns_mode = accounts.value[0].id
    }
  } catch {
    // 列表加载失败时仍可选择手动 TXT
  }
}

function onAccountSaved(acc: DnsAccount) {
  accountDialog.value = false
  loadAccounts().then(() => {
    model.value.dns_mode = acc.id
  })
}

function setChallenge(t: 'http01' | 'dns01') {
  model.value.challenge_type = t
  if (t === 'dns01' && !model.value.dns_mode) {
    model.value.dns_mode = accounts.value[0]?.id || MANUAL_DNS
  }
}

onMounted(loadAccounts)
</script>

<template>
  <div class="space-y-2.5">
    <div>
      <label class="block mb-1 opacity-75">证书颁发机构</label>
      <select v-model="model.provider" class="zm-input">
        <option v-for="c in CA_OPTIONS" :key="c.id" :value="c.id">{{ c.label }}</option>
      </select>
      <p v-if="caHint" class="mt-1 opacity-60">{{ caHint }}</p>
    </div>
    <input
      v-if="model.provider === 'custom'"
      v-model="model.acme_directory"
      class="zm-input font-mono"
      placeholder="https://acme.example.com/directory"
    />
    <div>
      <label class="block mb-1 opacity-75">验证方式</label>
      <div class="grid grid-cols-2 gap-2">
        <button
          type="button"
          class="zm-btn justify-center"
          :class="{ 'zm-btn-primary': model.challenge_type === 'http01' }"
          :disabled="hasWildcard"
          @click="setChallenge('http01')"
        >
          HTTP 验证（80 端口）
        </button>
        <button
          type="button"
          class="zm-btn justify-center"
          :class="{ 'zm-btn-primary': model.challenge_type === 'dns01' }"
          @click="setChallenge('dns01')"
        >
          DNS 验证（支持通配符）
        </button>
      </div>
      <p class="mt-1 opacity-60 leading-relaxed">
        <template v-if="model.challenge_type === 'http01'">
          域名需已解析到本机且 80 端口可从公网访问；未建站的域名会临时生成验证配置。NAT 小鸡请用 DNS 验证。
        </template>
        <template v-else>
          通过 DNS API 自动添加 TXT 记录；没有 API 时选「手动添加 TXT 记录」，按提示到域名控制台添加即可。
        </template>
      </p>
      <p v-if="hasWildcard && model.challenge_type !== 'dns01'" class="mt-1" style="color: var(--zm-warning)">
        含通配符域名，只能使用 DNS 验证
      </p>
    </div>
    <div v-if="model.challenge_type === 'dns01'">
      <label class="block mb-1 opacity-75">DNS 账号</label>
      <div class="flex gap-2">
        <select v-model="model.dns_mode" class="zm-input flex-1">
          <option :value="MANUAL_DNS">手动添加 TXT 记录（任何 DNS 服务商都可用）</option>
          <option v-for="a in accounts" :key="a.id" :value="a.id">
            {{ a.name }} · {{ providerName(a.provider) }}
          </option>
        </select>
        <button type="button" class="zm-btn whitespace-nowrap" @click="accountDialog = true">
          <Plus class="h-3.5 w-3.5" /> 新建账号
        </button>
      </div>
    </div>
    <DnsAccountDialog v-if="accountDialog" @close="accountDialog = false" @saved="onAccountSaved" />
  </div>
</template>
