<script setup lang="ts">
import { computed, onMounted, ref } from 'vue'
import { CheckCircle2, Copy, RefreshCw, X, XCircle } from 'lucide-vue-next'
import { copyTextToClipboard } from '@/utils/clipboard'
import { recordHost, sslApi, type ManualDnsCheck, type ManualDnsRecord, type SslCertificate } from '@/api/ssl'

const props = defineProps<{
  cert: SslCertificate
  /** 签发成功后自动绑定的网站 */
  bindSiteId?: string | null
  bindForceHttps?: boolean
}>()
const emit = defineEmits<{
  (e: 'close'): void
  (e: 'started'): void
}>()

const records = ref<ManualDnsRecord[]>([...(props.cert.manual_records || [])])
const checks = ref<Record<string, ManualDnsCheck>>({})
const prepared = ref(records.value.length > 0)
const busy = ref('')
const errorMsg = ref('')
const tip = ref('')
const force = ref(false)

const allVisible = computed(
  () => records.value.length > 0 && records.value.every((r) => checks.value[r.fqdn + r.value]?.visible),
)

async function prepare() {
  busy.value = 'prepare'
  errorMsg.value = ''
  checks.value = {}
  try {
    records.value = await sslApi.manualPrepare(props.cert.id)
    prepared.value = true
    tip.value =
      records.value.length === 0
        ? '这些域名近期已验证通过，无需添加 TXT 记录，直接点「提交验证并签发」即可。'
        : ''
  } catch (err: any) {
    errorMsg.value = err?.message || '获取 TXT 记录失败'
  } finally {
    busy.value = ''
  }
}

async function check() {
  busy.value = 'check'
  errorMsg.value = ''
  try {
    const list = await sslApi.manualCheck(props.cert.id)
    const map: Record<string, ManualDnsCheck> = {}
    for (const c of list) map[c.fqdn + c.value] = c
    checks.value = map
    tip.value = list.every((c) => c.visible)
      ? '全部记录已生效，可以提交验证了。'
      : '还有记录未生效。DNS 生效通常需要几十秒到几分钟，稍后再检测。'
  } catch (err: any) {
    errorMsg.value = err?.message || '检测失败'
  } finally {
    busy.value = ''
  }
}

async function complete() {
  busy.value = 'complete'
  errorMsg.value = ''
  try {
    await sslApi.manualComplete(props.cert.id, {
      force: force.value,
      bind_site_id: props.bindSiteId || null,
      bind_force_https: props.bindForceHttps,
    })
    emit('started')
  } catch (err: any) {
    errorMsg.value = err?.message || '提交失败'
  } finally {
    busy.value = ''
  }
}

function copy(text: string) {
  copyTextToClipboard(text).then((ok) => {
    tip.value = ok ? `已复制：${text}` : '复制失败，请手动选中复制'
  })
}

onMounted(() => {
  if (!prepared.value) prepare()
})
</script>

<template>
  <div class="fixed inset-0 z-[60] flex items-center justify-center bg-black/65 p-4">
    <div class="zm-card w-full max-w-2xl p-5 space-y-3 text-xs max-h-[90vh] overflow-y-auto">
      <div class="flex items-center justify-between font-semibold text-sm">
        <span>手动 DNS 验证 · {{ cert.name }}</span>
        <button :disabled="busy === 'complete'" @click="emit('close')"><X class="h-4 w-4" /></button>
      </div>
      <ol class="list-decimal pl-5 space-y-1 opacity-80 leading-relaxed">
        <li>到域名的 DNS 控制台，按下表添加 <b>TXT</b> 记录（同名多条都要加，不要互相覆盖）。</li>
        <li>「主机记录」填下表给出的前半部分（如 <code>_acme-challenge</code> 或 <code>_acme-challenge.www</code>），控制台会自动补上主域名。</li>
        <li>添加后点「检测是否生效」，全部生效再提交；提交后会在后台完成签发，可关闭本窗口。</li>
      </ol>

      <div v-if="busy === 'prepare'" class="py-6 text-center opacity-70">
        <RefreshCw class="h-4 w-4 animate-spin inline" /> 正在向 CA 创建订单并获取 TXT 记录...
      </div>

      <div v-else-if="records.length > 0" class="space-y-2">
        <div
          v-for="r in records"
          :key="r.fqdn + r.value"
          class="rounded-lg border p-2.5 space-y-1.5"
          style="border-color: var(--zm-border)"
        >
          <div class="flex items-center justify-between gap-2">
            <span class="font-medium">{{ r.domain }}</span>
            <span v-if="checks[r.fqdn + r.value]" class="flex items-center gap-1">
              <CheckCircle2 v-if="checks[r.fqdn + r.value].visible" class="h-3.5 w-3.5" style="color: var(--zm-badge-ok-fg)" />
              <XCircle v-else class="h-3.5 w-3.5" style="color: var(--zm-warning)" />
              <span class="opacity-75">{{ checks[r.fqdn + r.value].detail }}</span>
            </span>
          </div>
          <div class="grid grid-cols-[5.5rem_1fr_auto] items-center gap-x-2 gap-y-1 font-mono">
            <span class="opacity-60 font-sans">记录类型</span>
            <span>TXT</span>
            <span></span>
            <span class="opacity-60 font-sans">主机记录</span>
            <span class="break-all">
              {{ recordHost(r) }}
              <span v-if="r.zone" class="opacity-50 font-sans">（主域名 {{ r.zone }}，完整记录名 {{ r.fqdn }}）</span>
              <span v-else class="opacity-50 font-sans">（未识别主域名，部分控制台只需填写去掉主域名的前半部分）</span>
            </span>
            <button class="zm-btn !py-0.5 !px-1.5" title="复制主机记录" @click="copy(recordHost(r))">
              <Copy class="h-3 w-3" />
            </button>
            <span class="opacity-60 font-sans">记录值</span>
            <span class="break-all">{{ r.value }}</span>
            <button class="zm-btn !py-0.5 !px-1.5" title="复制记录值" @click="copy(r.value)">
              <Copy class="h-3 w-3" />
            </button>
          </div>
        </div>
      </div>

      <div v-if="tip" class="rounded px-3 py-2 border break-words" style="border-color: var(--zm-accent); color: var(--zm-accent)">
        {{ tip }}
      </div>
      <div v-if="errorMsg" class="rounded px-3 py-2 border break-words" style="border-color: var(--zm-danger); color: var(--zm-danger)">
        {{ errorMsg }}
      </div>

      <div class="flex flex-wrap items-center justify-between gap-2 pt-1">
        <label class="flex items-center gap-1.5 cursor-pointer opacity-80" title="本机查询 DNS 受限时使用，CA 仍会严格校验">
          <input v-model="force" type="checkbox" /> 跳过本地检测直接提交
        </label>
        <div class="flex gap-2">
          <button class="zm-btn" :disabled="!!busy" @click="prepare">重新获取记录</button>
          <button class="zm-btn" :disabled="!!busy || records.length === 0" @click="check">
            <RefreshCw class="h-3.5 w-3.5" :class="{ 'animate-spin': busy === 'check' }" /> 检测是否生效
          </button>
          <button
            class="zm-btn zm-btn-primary"
            :disabled="!!busy || !prepared || (records.length > 0 && !allVisible && !force)"
            @click="complete"
          >
            {{ busy === 'complete' ? '提交中...' : '提交验证并签发' }}
          </button>
        </div>
      </div>
    </div>
  </div>
</template>
