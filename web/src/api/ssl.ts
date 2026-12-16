import { apiRequest } from '@/api/client'

export interface ManualDnsRecord {
  domain: string
  fqdn: string
  value: string
  /** 记录所在的托管区域（主域名），未识别时为空 */
  zone: string
}

/** DNS 控制台里「主机记录」应填写的部分（去掉主域名）；未识别主域名时返回完整名称 */
export function recordHost(r: ManualDnsRecord): string {
  if (r.zone && r.fqdn.endsWith(`.${r.zone}`)) return r.fqdn.slice(0, -(r.zone.length + 1))
  if (r.zone && r.fqdn === r.zone) return '@'
  return r.fqdn
}

export interface ManualDnsCheck {
  fqdn: string
  value: string
  visible: boolean
  detail: string
}

export interface SslCertificate {
  id: string
  name: string
  domains: string[]
  issuer: string
  provider: string
  challenge_type: string
  dns_provider?: string | null
  dns_account_id?: string | null
  acme_directory: string
  auto_renew: boolean
  renew_hook: string
  not_before: number
  not_after: number
  cert_path: string
  key_path: string
  last_renew_status: string
  issuing: boolean
  manual_records: ManualDnsRecord[]
}

export interface DnsProviderField {
  key: string
  label: string
  secret: boolean
  required: boolean
  placeholder: string
}

export interface DnsProviderInfo {
  id: string
  name: string
  fields: DnsProviderField[]
  help: string
}

export interface DnsAccount {
  id: string
  name: string
  provider: string
  fields: Record<string, string>
  configured: string[]
  created_at: number
  updated_at: number
}

export interface EabEntry {
  key: string
  kid: string
  hmac_key: string
  has_hmac: boolean
}

export interface AcmeSettings {
  email: string
  use_proxy: boolean
  eab: EabEntry[]
}

/** 证书申请方式（CA + 验证方式 + DNS 账号），证书中心与建站表单共用 */
export interface AcmeOptions {
  provider: string
  acme_directory: string
  challenge_type: 'http01' | 'dns01'
  /** 'manual' 或 DNS 账号 ID */
  dns_mode: string
}

export const MANUAL_DNS = 'manual'

export const CA_OPTIONS: { id: string; label: string; hint: string }[] = [
  { id: 'letsencrypt', label: "Let's Encrypt", hint: '免注册，最常用' },
  { id: 'zerossl', label: 'ZeroSSL', hint: '需在「ACME 账户」填写邮箱，面板自动获取 EAB' },
  { id: 'google', label: 'Google Trust Services', hint: '需在「ACME 账户」填写 Google 的 EAB' },
  { id: 'letsencrypt_staging', label: "Let's Encrypt 测试环境", hint: '证书不受浏览器信任，仅用于调试' },
  { id: 'custom', label: '自定义 ACME 目录', hint: '填写 CA 提供的 ACME directory 地址' },
]

export function caLabel(provider: string): string {
  if (provider === 'manual') return '手动导入'
  if (provider === 'self_signed') return '自签名'
  return CA_OPTIONS.find((c) => c.id === provider)?.label || provider
}

export function isAcmeCert(c: SslCertificate): boolean {
  return c.provider !== 'manual' && c.provider !== 'self_signed'
}

export function isManualDns(c: SslCertificate): boolean {
  return c.challenge_type === 'dns01' && c.dns_provider === MANUAL_DNS
}

/** 证书申请请求体中与申请方式相关的字段 */
export function acmeOptionsPayload(o: AcmeOptions) {
  const dns = o.challenge_type === 'dns01'
  return {
    provider: o.provider,
    acme_directory: o.provider === 'custom' ? o.acme_directory : '',
    challenge_type: o.challenge_type,
    dns_provider: dns && o.dns_mode === MANUAL_DNS ? MANUAL_DNS : null,
    dns_account_id: dns && o.dns_mode !== MANUAL_DNS ? o.dns_mode || null : null,
  }
}

export function acmeOptionsFromCert(c: SslCertificate): AcmeOptions {
  return {
    provider: c.provider,
    acme_directory: c.acme_directory || '',
    challenge_type: c.challenge_type === 'dns01' ? 'dns01' : 'http01',
    dns_mode: c.dns_provider === MANUAL_DNS ? MANUAL_DNS : c.dns_account_id || '',
  }
}

/** 从网站域名中挑出能申请 ACME 证书的（排除 IP 与 `_`） */
export function acmeEligibleDomains(domains: string[]): string[] {
  return domains.filter((d) => {
    const v = d.trim()
    if (!v || v === '_') return false
    if (v.includes(':')) return false // IPv6 或带端口
    return !/^\d{1,3}(\.\d{1,3}){3}$/.test(v)
  })
}

export const sslApi = {
  listCerts: () => apiRequest<SslCertificate[]>('/ssl/certs'),
  providers: () => apiRequest<DnsProviderInfo[]>('/ssl/dns-providers'),
  accounts: () => apiRequest<DnsAccount[]>('/ssl/dns-accounts'),
  manualPrepare: (id: string) =>
    apiRequest<ManualDnsRecord[]>(`/ssl/certs/${id}/manual/prepare`, { method: 'POST' }),
  manualCheck: (id: string) =>
    apiRequest<ManualDnsCheck[]>(`/ssl/certs/${id}/manual/check`, { method: 'POST' }),
  manualComplete: (
    id: string,
    body: { force: boolean; bind_site_id?: string | null; bind_force_https?: boolean },
  ) =>
    apiRequest<SslCertificate>(`/ssl/certs/${id}/manual/complete`, {
      method: 'POST',
      body: JSON.stringify(body),
    }),
}
