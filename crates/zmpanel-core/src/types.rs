use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct RuntimeEnvInfo {
    /// baremetal | kvm | vmware | hyperv | virtualbox | xen | wsl | docker | podman | lxc | openvz | kubernetes | windows | unknown
    pub virt_type: String,
    /// 人类可读环境标签，如 "Docker 容器 (NAT Docker 鸡)"、"LXC 容器"、"KVM 虚拟机"
    pub virt_label: String,
    /// 当前系统本身是否运行在容器内（Docker / Podman / Kubernetes / LXC / OpenVZ）
    pub inside_container: bool,
    /// 当前环境是否允许运行/嵌套 Docker
    pub docker_nesting_supported: bool,
    /// native | dood | dind | unsupported
    pub docker_mode: String,
    /// 面向用户的清晰中文说明与建议
    pub docker_nesting_reason: String,
}

impl Default for RuntimeEnvInfo {
    fn default() -> Self {
        Self {
            virt_type: "unknown".to_string(),
            virt_label: "未知环境".to_string(),
            inside_container: false,
            docker_nesting_supported: true,
            docker_mode: "native".to_string(),
            docker_nesting_reason: "常规环境，支持运行 Docker".to_string(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SystemSnapshot {
    pub timestamp: i64,
    pub hostname: String,
    pub os_name: String,
    pub os_version: String,
    pub kernel_version: String,
    pub arch: String,
    pub uptime_secs: u64,
    pub load_avg: [f64; 3],
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub cpu_usage: f32,
    pub mem_total: u64,
    pub mem_used: u64,
    pub mem_available: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub net_rx_rate: u64,
    pub net_tx_rate: u64,
    pub net_rx_month: u64,
    pub net_tx_month: u64,
    pub disks: Vec<DiskInfo>,
    pub panel_rss_bytes: u64,
    #[serde(default)]
    pub runtime_env: RuntimeEnvInfo,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DiskInfo {
    pub name: String,
    pub mount_point: String,
    pub fs_type: String,
    pub total_bytes: u64,
    pub available_bytes: u64,
    pub used_bytes: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MetricPoint {
    pub timestamp: i64,
    pub cpu_usage: f32,
    pub mem_used_pct: f32,
    pub swap_used_pct: f32,
    pub load_1m: f64,
    pub net_rx_rate: u64,
    pub net_tx_rate: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProcessItem {
    pub pid: u32,
    pub name: String,
    pub cpu_usage: f32,
    pub memory_bytes: u64,
    pub status: String,
    pub cmd: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortListenItem {
    pub protocol: String, // tcp / tcp6 / udp / udp6
    pub local_addr: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub process_name: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileEntry {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub is_symlink: bool,
    pub size: u64,
    pub modified: i64,
    pub permissions: String,
    pub mode_octal: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrashItem {
    pub id: String,
    pub original_path: String,
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
    pub deleted_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandSnippet {
    pub id: String,
    pub name: String,
    pub category: String,
    pub command: String,
    pub description: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditLogItem {
    pub id: i64,
    pub timestamp: i64,
    pub actor: String,
    pub ip: String,
    pub action: String,
    pub target: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NodeSummary {
    pub id: String,
    pub name: String,
    #[serde(default)]
    pub group_name: String,
    pub mode: String,
    pub status: String,
    pub os_name: String,
    pub arch: String,
    #[serde(default)]
    pub version: String,
    pub cpu_usage: f32,
    pub mem_used_pct: f32,
    pub last_seen: i64,
    pub is_local: bool,
    #[serde(default)]
    pub panel_url: String,
    #[serde(default)]
    pub access_scope: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub username: String,
    pub totp_enabled: bool,
    pub security_entry: String,
    pub version: String,
    pub mode: String,
}

// ---------- Stage 2: Websites ----------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum WebsiteKind {
    Rust,
    Go,
    Python,
    Proxy,
    Static,
}

impl WebsiteKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Rust => "rust",
            Self::Go => "go",
            Self::Python => "python",
            Self::Proxy => "proxy",
            Self::Static => "static",
        }
    }

    pub fn from_str(s: &str) -> Option<Self> {
        match s.to_lowercase().as_str() {
            "rust" => Some(Self::Rust),
            "go" => Some(Self::Go),
            "python" => Some(Self::Python),
            "proxy" => Some(Self::Proxy),
            "static" => Some(Self::Static),
            _ => None,
        }
    }
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebsiteRecord {
    pub id: String,
    pub name: String,
    pub kind: WebsiteKind,
    pub domains: Vec<String>,
    pub listen_port: u16,
    pub root_dir: String,
    pub start_cmd: String,
    pub env_vars: String,
    pub python_venv: Option<String>,
    pub proxy_target: Option<String>,
    pub websocket_enabled: bool,
    pub spa_fallback: bool,
    pub ssl_cert_id: Option<String>,
    pub force_https: bool,
    pub auto_restart: bool,
    #[serde(default = "default_true")]
    pub desired_running: bool,
    /// Optional per-site upload body limit in MB (`None` = inherit global `http_security.conf`).
    #[serde(default)]
    pub client_max_body_mb: Option<u32>,
    pub custom_nginx: Option<String>,
    pub remark: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WebsiteWithRuntime {
    #[serde(flatten)]
    pub site: WebsiteRecord,
    pub runtime_status: String,
    pub pid: Option<u32>,
    pub restart_count: u32,
    pub nginx_conf_path: String,
    /// 为本站申请的证书正在后台签发
    #[serde(default)]
    pub ssl_issuing: bool,
}

// ---------- Stage 2: Docker Workspace ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerProject {
    pub id: String,
    pub name: String,
    pub work_dir: String,
    pub compose_file: String,
    pub deploy_cmd: String,
    pub description: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerContainerInfo {
    pub id: String,
    pub name: String,
    pub image: String,
    pub state: String,
    pub status: String,
    pub ports: String,
    pub created: String,
    pub cpu_pct: String,
    pub mem_usage: String,
    #[serde(default)]
    pub compose_project: String,
    #[serde(default)]
    pub compose_working_dir: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerImageInfo {
    pub id: String,
    pub repository: String,
    pub tag: String,
    pub size: String,
    pub created: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DockerStatusResponse {
    pub available: bool,
    pub version: String,
    pub compose_available: bool,
    pub message: String,
    #[serde(default)]
    pub env: RuntimeEnvInfo,
}

// ---------- Stage 2: SSL Certificates ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SslCertificate {
    pub id: String,
    pub name: String,
    pub domains: Vec<String>,
    pub issuer: String,
    /// manual / self_signed / letsencrypt / letsencrypt_staging / zerossl / google / custom
    pub provider: String,
    pub challenge_type: String, // none / http01 / dns01
    /// DNS-01 验证方式：`manual`（手动添加 TXT）或所用 DNS 账号的服务商标识
    pub dns_provider: Option<String>,
    pub auto_renew: bool,
    pub renew_hook: String,
    pub not_before: i64,
    pub not_after: i64,
    pub cert_path: String,
    pub key_path: String,
    pub last_renew_status: String,
    pub created_at: i64,
    pub updated_at: i64,
    /// DNS-01 API 验证引用的 DNS 账号
    #[serde(default)]
    pub dns_account_id: Option<String>,
    /// `provider == "custom"` 时使用的 ACME 目录地址
    #[serde(default)]
    pub acme_directory: String,
    /// 运行时字段：后台签发任务进行中（不落库）
    #[serde(default)]
    pub issuing: bool,
    /// 运行时字段：手动 DNS 验证待添加的 TXT 记录（不落库）
    #[serde(default)]
    pub manual_records: Vec<ManualDnsRecord>,
}

/// 手动 DNS-01 验证需要用户自行添加的一条 TXT 记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ManualDnsRecord {
    /// 证书中的域名（通配符域名保留 `*.` 前缀）
    pub domain: String,
    /// 完整记录名，如 `_acme-challenge.example.com`
    pub fqdn: String,
    /// TXT 记录值
    pub value: String,
    /// 记录所在的 DNS 托管区域（主域名），未能识别时为空
    #[serde(default)]
    pub zone: String,
}

/// 手动 TXT 记录的解析检测结果。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ManualDnsCheck {
    pub fqdn: String,
    pub value: String,
    pub visible: bool,
    pub detail: String,
}

/// DNS 服务商表单字段描述（前端据此动态渲染，不再要求用户手拼逗号格式）。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProviderField {
    pub key: String,
    pub label: String,
    pub secret: bool,
    pub required: bool,
    pub placeholder: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsProviderInfo {
    pub id: String,
    pub name: String,
    pub fields: Vec<DnsProviderField>,
    pub help: String,
}

/// 可复用的 DNS API 账号。列表接口中敏感字段值会被清空，`configured` 列出已填写的字段。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DnsAccount {
    pub id: String,
    pub name: String,
    pub provider: String,
    pub fields: std::collections::BTreeMap<String, String>,
    #[serde(default)]
    pub configured: Vec<String>,
    pub created_at: i64,
    pub updated_at: i64,
}

/// ACME 外部账户绑定（EAB）凭据。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct EabCredential {
    pub kid: String,
    pub hmac_key: String,
}

/// ACME 账户全局设置：联系邮箱与各 CA 的 EAB 凭据（键为 CA 标识或自定义目录地址）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct AcmeSettings {
    #[serde(default)]
    pub email: String,
    #[serde(default)]
    pub eab: std::collections::BTreeMap<String, EabCredential>,
    /// ACME 与 DNS API 请求走「系统设置 → 出站代理」（国内机器申请 Google 证书时需要）
    #[serde(default)]
    pub use_proxy: bool,
}

// ---------- Stage 2: Software Store, Nginx & Python uv ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoreAppItem {
    pub id: String,
    pub name: String,
    pub category: String,
    pub description: String,
    pub min_mem_mb: u64,
    pub supported_os: Vec<String>,
    pub install_modes: Vec<String>,
    pub installed: bool,
    pub running: bool,
    pub version: String,
    pub has_manager: bool,
    pub compat_warning: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NginxSecurityConfig {
    pub hide_version: bool,
    pub gzip_enabled: bool,
    pub client_max_body_mb: u32,
    pub rate_limit_enabled: bool,
    pub rate_limit_rps: u32,
    pub rate_limit_burst: u32,
    pub block_sensitive_paths: bool,
    pub block_bad_ua: bool,
    pub blocked_ips: Vec<String>,
    pub custom_rules: String,
}

impl Default for NginxSecurityConfig {
    fn default() -> Self {
        Self {
            hide_version: true,
            gzip_enabled: true,
            client_max_body_mb: 50,
            rate_limit_enabled: true,
            rate_limit_rps: 20,
            rate_limit_burst: 40,
            block_sensitive_paths: true,
            block_bad_ua: true,
            blocked_ips: vec![],
            custom_rules: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PythonVenvItem {
    pub id: String,
    pub name: String,
    pub path: String,
    pub python_version: String,
    pub index_url: String,
    pub created_at: i64,
}

// ---------- Stage 2: Backup & Migration ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupItem {
    pub id: String,
    pub name: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub target_repo: String, // local / master
    pub scopes: Vec<String>,
    pub summary: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BackupManifest {
    pub format_version: u32,
    pub created_at: i64,
    pub source_hostname: String,
    pub panel_version: String,
    pub scopes: Vec<String>,
    pub website_ids: Vec<String>,
    pub docker_project_ids: Vec<String>,
    pub ssl_cert_ids: Vec<String>,
    pub custom_dirs: Vec<String>,
    #[serde(default)]
    pub custom_is_file: Vec<bool>,
    pub include_panel_db: bool,
}

// ---------- Stage 3: Firewall ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallStatus {
    pub backend: String, // nftables / iptables / local-rules / none
    pub active: bool,
    /// Inbound default policy of zmpanel table: `accept` (permissive) | `drop` (strict whitelist)
    #[serde(default = "default_fw_policy")]
    pub default_policy: String,
    pub protected_ports: Vec<u16>,
    pub ssh_port: u16,
    pub panel_port: u16,
    pub message: String,
    /// Name of detected conflicting system firewall frontend if active: `ufw` | `firewalld` | `external_drop` | ""
    #[serde(default)]
    pub conflict_firewall: String,
    /// Human-readable conflict warning shown in UI when another firewall may block zmpanel rules
    #[serde(default)]
    pub conflict_warning: String,
    /// Read-only snapshot of active kernel firewall rules
    #[serde(default)]
    pub system_rules_preview: String,
}

fn default_fw_policy() -> String {
    "accept".to_string()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirewallRule {
    pub id: String,
    pub port: String,     // e.g. "80", "443", "8000-8010"
    pub protocol: String, // tcp / udp / both
    pub action: String,   // allow / deny
    pub source: String,   // any or IP/CIDR
    pub remark: String,
    pub enabled: bool,
    pub created_at: i64,
}

// ---------- Stage 3: Security Center (Built-in Lightweight IPS) ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortRateRule {
    pub id: String,
    pub port: String,     // e.g. "33389", "5622", "17718-17720"
    pub protocol: String, // tcp / udp / both
    pub max_conns_per_min: u32,
    pub burst: u32,
    pub ban_minutes: u32,
    #[serde(default)]
    pub remark: String,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityConfig {
    pub enabled: bool,
    pub ssh_guard_enabled: bool,
    pub ssh_max_failures: u32,
    pub ssh_window_secs: i64,
    pub port_scan_enabled: bool,
    pub port_scan_threshold: u32,
    pub web_guard_enabled: bool,
    pub web_scan_threshold: u32,
    pub ban_duration_secs: i64,
    pub nginx_log_path: String,
    #[serde(default)]
    pub port_rate_guard_enabled: bool,
    #[serde(default)]
    pub port_rate_rules: Vec<PortRateRule>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            ssh_guard_enabled: true,
            ssh_max_failures: 5,
            ssh_window_secs: 600,
            port_scan_enabled: true,
            port_scan_threshold: 8,
            web_guard_enabled: true,
            web_scan_threshold: 12,
            ban_duration_secs: 3600,
            nginx_log_path: "/var/log/nginx/access.log".to_string(),
            port_rate_guard_enabled: false,
            port_rate_rules: vec![],
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityBanItem {
    pub ip: String,
    pub reason: String,
    pub category: String, // ssh / port_scan / web / manual
    pub hits: u32,
    pub banned_at: i64,
    pub expires_at: i64, // 0 = permanent
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityEventItem {
    pub id: i64,
    pub timestamp: i64,
    pub category: String,
    pub source_ip: String,
    pub summary: String,
    pub action_taken: String,
    pub sample: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityWhitelistItem {
    pub ip: String,
    pub remark: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SshHardeningStatus {
    pub config_path: String,
    pub readable: bool,
    /// 主监听端口（`ports` 第一个）
    pub port: u16,
    /// 全部监听端口（sshd 的 Port 可重复）
    #[serde(default)]
    pub ports: Vec<u16>,
    pub password_auth: bool,
    pub permit_root_login: String, // yes / prohibit-password / no
    pub pubkey_auth: bool,
    /// 数据来源：`sshd -T` 实际生效值，或解析配置文件
    #[serde(default)]
    pub source: String,
    /// 是否由 ssh.socket 套接字激活（Ubuntu 22.10+）
    #[serde(default)]
    pub socket_activated: bool,
    /// 等待确认的改动截止时间（Unix 秒），0 表示没有
    #[serde(default)]
    pub pending_deadline: i64,
    #[serde(default)]
    pub pending_summary: String,
}

// ---------- Stage 3: Log Center ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogSourceItem {
    pub id: String,
    pub name: String,
    pub category: String, // system / ssh / nginx / site / panel
    pub path: String,
    pub exists: bool,
    pub size_bytes: u64,
}

// ---------- Stage 3: Cron Jobs ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronJobItem {
    pub id: String,
    pub name: String,
    pub kind: String,     // shell / backup / http / cleanup / site_restart
    pub schedule: String, // 5-field cron expression
    pub target: String,   // command / url / site_id / backup JSON config
    pub enabled: bool,
    pub keep_count: u32,
    pub last_run_at: i64,
    pub last_status: String,
    pub created_at: i64,
    pub updated_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CronRunRecord {
    pub id: i64,
    pub job_id: String,
    pub job_name: String,
    pub started_at: i64,
    pub duration_ms: i64,
    pub success: bool,
    pub output: String,
}

// ---------- Stage 3: Store Database/Cache Service Config ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RedisServiceConfig {
    pub bind: String,
    pub port: u16,
    pub password: String,
    pub maxmemory_mb: u32,
    pub maxmemory_policy: String,
    pub appendonly: bool,
}

impl Default for RedisServiceConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_string(),
            port: 6379,
            password: String::new(),
            maxmemory_mb: 64,
            maxmemory_policy: "allkeys-lru".to_string(),
            appendonly: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PostgresServiceConfig {
    pub bind: String,
    pub port: u16,
    pub superuser: String,
    pub password: String,
    pub default_db: String,
    pub shared_buffers_mb: u32,
    pub max_connections: u32,
}

impl Default for PostgresServiceConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_string(),
            port: 5432,
            superuser: "postgres".to_string(),
            password: String::new(),
            default_db: "appdb".to_string(),
            shared_buffers_mb: 32,
            max_connections: 40,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MongoServiceConfig {
    pub bind: String,
    pub port: u16,
    pub root_user: String,
    pub root_password: String,
    pub cache_size_gb: f32,
    pub image_tag: String, // e.g. "4.4" (no AVX required) or "7"
}

impl Default for MongoServiceConfig {
    fn default() -> Self {
        Self {
            bind: "127.0.0.1".to_string(),
            port: 27017,
            root_user: "admin".to_string(),
            root_password: String::new(),
            cache_size_gb: 0.25,
            image_tag: "4.4".to_string(),
        }
    }
}

// ---------- Stage 4: Master / Agent Cluster, Central Backup & Self-Update ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterNodeRecord {
    pub id: String,
    pub name: String,
    pub group_name: String,
    pub hostname: String,
    pub os_name: String,
    pub arch: String,
    pub agent_version: String,
    pub status: String, // online / offline
    pub cpu_usage: f32,
    pub mem_used_pct: f32,
    pub mem_total_bytes: u64,
    pub agent_rss_bytes: u64,
    pub net_rx_month: u64,
    pub net_tx_month: u64,
    pub last_seen: i64,
    pub created_at: i64,
    /// Optional direct standalone panel URL for quick open (e.g. `https://p2.example.com:8443/entry`)
    #[serde(default)]
    pub panel_url: String,
    /// Local-enforced permission scope granted to Master: `full` | `monitor_only`
    #[serde(default)]
    pub access_scope: String,
}

fn default_access_scope() -> String {
    "full".to_string()
}

/// Configuration for a full standalone/master panel to also connect outbound to an upstream Master
/// as a managed node (while keeping its own independent Web UI & HTTPS intact).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterLinkConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Primary Master reverse WS URL, e.g. `wss://p1.example.com:8443/api/agent/ws`
    #[serde(default)]
    pub master_url: String,
    /// Optional backup Master reverse WS URL for automatic HA failover
    #[serde(default)]
    pub backup_master_url: String,
    #[serde(default)]
    pub node_id: String,
    #[serde(default)]
    pub node_token: String,
    /// Optional public URL of THIS panel advertised to Master for "Direct Open" shortcut
    #[serde(default)]
    pub public_panel_url: String,
    /// Local-enforced permission scope granted to Master: `full` | `monitor_only`
    #[serde(default = "default_access_scope")]
    pub access_scope: String,
    /// Allow TLS connection to a Master using a self-signed HTTPS certificate
    #[serde(default)]
    pub allow_insecure_tls: bool,
}

impl Default for ClusterLinkConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            master_url: String::new(),
            backup_master_url: String::new(),
            node_id: String::new(),
            node_token: String::new(),
            public_panel_url: String::new(),
            access_scope: default_access_scope(),
            allow_insecure_tls: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterLinkStatus {
    pub config: ClusterLinkConfig,
    pub connected: bool,
    pub active_master_url: String,
    pub last_error: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterJobResult {
    pub node_id: String,
    pub node_name: String,
    pub success: bool,
    pub duration_ms: i64,
    pub output: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClusterJobRecord {
    pub id: String,
    pub action: String,
    pub payload_summary: String,
    pub created_at: i64,
    pub results: Vec<ClusterJobResult>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MasterBackupRecord {
    pub id: String,
    pub node_id: String,
    pub node_name: String,
    pub name: String,
    pub file_path: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub summary: String,
    pub created_at: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateManifest {
    pub version: String,
    pub changelog: String,
    pub download_url: String,
    pub sha256: String,
}

/// Download acceleration & proxy settings for GitHub releases / raw assets (zero background telemetry).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DownloadProxyConfig {
    /// Prefix prepended to GitHub URLs, e.g. `https://gh-proxy.com/` or custom `https://gh.example.com/`
    /// Also supports `{url}` or `{no_scheme}` placeholders for custom self-hosted proxy servers.
    #[serde(default)]
    pub github_proxy_prefix: String,
    /// Optional outbound HTTP/HTTPS/SOCKS5 proxy passed to `curl -x`, e.g. `http://127.0.0.1:7890`
    #[serde(default)]
    pub http_proxy: String,
    /// Automatically retry direct GitHub connection once if the configured proxy prefix fails
    #[serde(default = "default_true")]
    pub fallback_direct: bool,
}

impl Default for DownloadProxyConfig {
    fn default() -> Self {
        Self {
            github_proxy_prefix: String::new(),
            http_proxy: String::new(),
            fallback_direct: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyTestResult {
    pub reachable: bool,
    pub elapsed_ms: u64,
    pub tested_url: String,
    pub detected_version: String,
    pub message: String,
}

fn default_panel_tls_mode() -> String {
    "self_signed".to_string()
}

/// Native panel HTTPS (TLS) settings persisted in SQLite and hot-reloaded without restarting.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelTlsConfig {
    /// Enable native TLS listener on the panel port
    #[serde(default)]
    pub enabled: bool,
    /// Certificate source: `ssl_cert` | `self_signed` | `manual`
    #[serde(default = "default_panel_tls_mode")]
    pub mode: String,
    /// Linked SSL certificate ID from SSL Center when `mode == "ssl_cert"`
    #[serde(default)]
    pub ssl_cert_id: Option<String>,
    /// IP addresses / hostnames embedded into SAN when `mode == "self_signed"`
    #[serde(default)]
    pub self_signed_hosts: Vec<String>,
    /// Redirect plain HTTP requests on the same port to `https://` with HTTP 308
    #[serde(default = "default_true")]
    pub force_https: bool,
    /// Optional bound domain restriction (empty = allow any Host/IP; non-matching Host gets stealth 404)
    #[serde(default)]
    pub bind_domain: String,
    /// Send Strict-Transport-Security header on trusted HTTPS responses (disabled automatically for self_signed)
    #[serde(default)]
    pub hsts: bool,
}

impl Default for PanelTlsConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            mode: default_panel_tls_mode(),
            ssl_cert_id: None,
            self_signed_hosts: Vec::new(),
            force_https: true,
            bind_domain: String::new(),
            hsts: false,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PanelTlsStatus {
    pub config: PanelTlsConfig,
    /// Whether TLS acceptor is currently active in memory
    pub active: bool,
    pub subject_names: Vec<String>,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
    pub cert_path: String,
    pub detected_ips: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NotifyConfig {
    pub enabled: bool,
    pub webhook_url: String,
    pub telegram_bot_token: String,
    pub telegram_chat_id: String,
    pub notify_on_ban: bool,
    pub notify_on_node_offline: bool,
    /// 证书自动续期失败 / 手动验证证书即将到期
    #[serde(default = "default_true")]
    pub notify_on_ssl: bool,
    /// 月流量达到阈值
    #[serde(default = "default_true")]
    pub notify_on_traffic: bool,
    #[serde(default)]
    pub notify_on_cron: bool,
    #[serde(default)]
    pub notify_on_website: bool,
    #[serde(default)]
    pub notify_on_disk: bool,
    #[serde(default = "default_reset_day")]
    pub traffic_reset_day: u32,
    #[serde(default)]
    pub traffic_limit_gib: u64,
}

fn default_reset_day() -> u32 {
    1
}

impl Default for NotifyConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            webhook_url: String::new(),
            telegram_bot_token: String::new(),
            telegram_chat_id: String::new(),
            notify_on_ban: true,
            notify_on_node_offline: true,
            notify_on_ssl: true,
            notify_on_traffic: true,
            notify_on_cron: false,
            notify_on_website: false,
            notify_on_disk: false,
            traffic_reset_day: 1,
            traffic_limit_gib: 0,
        }
    }
}

/// Bidirectional WebSocket RPC wire protocol between Agent (outbound) and Master.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum AgentToMasterMsg {
    Hello {
        node_id: String,
        hostname: String,
        os_name: String,
        arch: String,
        version: String,
        mem_total_bytes: u64,
        #[serde(default)]
        panel_url: String,
        #[serde(default)]
        access_scope: String,
    },
    Heartbeat {
        node_id: String,
        cpu_usage: f32,
        mem_used_pct: f32,
        mem_total_bytes: u64,
        agent_rss_bytes: u64,
        net_rx_month: u64,
        net_tx_month: u64,
    },
    /// Streamed chunk for large backup archives so 256MB NAT VPS never buffers entire archive in RAM
    BackupChunk {
        request_id: String,
        seq: u32,
        data_b64: String,
    },
    TaskResult {
        request_id: String,
        success: bool,
        output: String,
        /// Optional base64-encoded backup archive payload (empty when streamed via BackupChunk)
        archive_b64: Option<String>,
        archive_sha256: Option<String>,
        archive_name: Option<String>,
        archive_summary: Option<String>,
    },
    /// Tunneled HTTP response back to Master for full remote node management
    ProxyHttpResp {
        request_id: String,
        status: u16,
        headers: Vec<(String, String)>,
        body_b64: String,
    },
    /// Tunneled remote PTY terminal output/lifecycle event
    TerminalEvent {
        session_id: String,
        /// `output` | `error` | `exit`
        event_type: String,
        data: String,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum MasterToAgentMsg {
    Ping,
    ExecCommand {
        request_id: String,
        command: String,
    },
    UpdateSoftware {
        request_id: String,
        package: String, // nginx / redis / postgresql / system-security
    },
    PullBackup {
        request_id: String,
        name: Option<String>,
        include_websites: bool,
        include_docker: bool,
        include_ssl: bool,
        include_panel_db: bool,
        custom_dirs: Vec<String>,
    },
    PushRestoreChunk {
        request_id: String,
        seq: u32,
        data_b64: String,
    },
    PushRestore {
        request_id: String,
        archive_name: String,
        archive_sha256: String,
        /// Empty when chunks were already streamed via PushRestoreChunk
        archive_b64: String,
        restore_dir: Option<String>,
    },
    SelfUpdate {
        request_id: String,
        download_url: String,
        sha256: String,
        target_version: String,
        #[serde(default)]
        manifest_url: String,
    },
    /// Tunneled HTTP API request executed against the node's local Axum router in-memory
    ProxyHttpReq {
        request_id: String,
        method: String,
        path_and_query: String,
        headers: Vec<(String, String)>,
        body_b64: String,
        #[serde(default)]
        actor: String,
        #[serde(default)]
        client_ip: String,
    },
    /// Open an interactive PTY shell over the reverse tunnel
    TerminalOpen {
        session_id: String,
        cwd: Option<String>,
        cols: u16,
        rows: u16,
        #[serde(default)]
        actor: String,
        #[serde(default)]
        client_ip: String,
    },
    TerminalInput {
        session_id: String,
        data: String,
    },
    TerminalResize {
        session_id: String,
        cols: u16,
        rows: u16,
    },
    TerminalClose {
        session_id: String,
    },
}

// ---------- Vulnerability Scan & Security Baseline ----------

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnPackageItem {
    pub package: String,
    /// kernel | privilege | ssh | web | runtime | container | database | system
    pub category: String,
    /// critical | high | medium | low
    pub severity: String,
    pub current_version: String,
    pub candidate_version: String,
    pub is_security_repo: bool,
    pub advisory: String,
    #[serde(default)]
    pub cves: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SecurityBaselineCheck {
    pub id: String,
    /// kernel | privilege | ssh | web | runtime | network
    pub category: String,
    pub title: String,
    /// critical | high | medium | info | pass
    pub severity: String,
    /// risk | warn | pass
    pub status: String,
    pub detail: String,
    pub remediation: String,
    #[serde(default)]
    pub cves: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnWatchConfig {
    pub enabled: bool,
    pub interval_hours: u32,
    /// "high" (default: alert on critical + high, suppress medium/low) | "critical"
    pub alert_min_severity: String,
    pub auto_fix_non_kernel: bool,
    #[serde(default)]
    pub last_scan_at: i64,
    #[serde(default)]
    pub last_alert_at: i64,
    #[serde(default)]
    pub last_summary: String,
}

impl Default for VulnWatchConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            interval_hours: 6,
            alert_min_severity: "high".to_string(),
            auto_fix_non_kernel: false,
            last_scan_at: 0,
            last_alert_at: 0,
            last_summary: String::new(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VulnScanReport {
    pub scanned_at: i64,
    pub os_family: String,
    pub kernel_running: String,
    pub reboot_required: bool,
    pub security_score: u8,
    pub critical_count: usize,
    pub high_count: usize,
    pub total_upgradable: usize,
    pub packages: Vec<VulnPackageItem>,
    pub baselines: Vec<SecurityBaselineCheck>,
    pub summary: String,
}
