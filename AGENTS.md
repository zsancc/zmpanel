# zmpanel 项目备忘 (AGENTS.md)

## 1. 项目定位与核心目标
- **项目名称**：`zmpanel` — 面向个人多服务器（含 256MB 内存 NAT 小鸡）的极简、安全、无外联、无广告、低资源占用现代化 Linux 运维面板。
- **目标系统**：Debian、Ubuntu、Alpine Linux（生产环境采用 `musl` 静态编译单二进制）；Windows 支持本地编译运行以便开发调试与前端预览。
- **资源目标**：受控 Agent 常驻内存 8~15 MB，完整单机/主控模式 15~30 MB。
- **安全红线**：
  - 零遥测、零云端绑定、零强制登录。
  - 严禁拼接 Shell 字符串执行系统命令（使用原生 Rust API 或参数数组 `Command::new().args([...])`）。
  - 默认启用随机安全入口路径（未匹配直接返回 404，不泄露面板特征）。
  - 密码使用 Argon2id 哈希，支持 TOTP 2FA、登录失败锁定、敏感操作审计日志。

## 2. 技术栈与架构约定
- **后端**：Rust（Workspace：`zmpanel-core` + `zmpanel-server`）
  - Web/WS：`axum` + `tokio`
  - 存储：`rusqlite`（bundled 静态内置 SQLite）
  - 认证：`argon2` + `totp-rs` + HttpOnly/SameSite Cookie + Bearer Token
  - 系统采集：`sysinfo` + Linux `/proc` 扩展
  - 终端：`portable-pty` + WebSocket
  - 压缩解压：纯 Rust `zip` + `flate2` + `tar`
  - 静态资源：`rust-embed` 内嵌 `web/dist`
- **前端**：Vue 3 + TypeScript + Vite + Tailwind CSS v4 + CodeMirror 6 + xterm.js + ECharts
- **统一二进制三模式**：
  - `standalone`（单机）
  - `master`（主控，含 Web UI + 多节点管理 + 批量下发/更新）
  - `agent`（纯受控节点，无前端，主动反向连接 Master 穿透 NAT）

## 3. 功能范围（已确认）
1. 概览（CPU/内存/Swap/磁盘/实时流量与月累计流量/Swap 一键管理）
2. 网站管理（仅保留 **Go、Python、Rust、反向代理、HTML 纯静态** 5 类）
3. Docker 工作区（建项目目录 -> 传源码/Compose/命令片段部署 -> 容器状态/实时日志/终端/清理）
4. 监控与进程（历史降采样趋势图 + 进程 TOP/端口查看/结束进程）
5. 防火墙（nftables 优先、兼容 iptables/ufw，带防自锁保护）
6. 安全中心（Rust 内置轻量引擎：SSH 防爆破、端口扫描检测、异常 Web 访问拦截、SSH 加固）
7. 文件管理（CodeMirror 6 编辑器修复复制截断、上传下载、压缩解压、回收站、右键终端）
8. 终端（xterm.js + PTY、完美复制粘贴、多标签页、命令收藏夹）
9. SSL 证书中心（完全独立于建站，纯 Rust ACME HTTP-01/DNS-01、自动续期、自定义 Hook）
10. 日志中心（实时追踪系统/SSH/Nginx/项目/计划任务日志）
11. 计划任务（Cron 定时脚本/备份/清理/重启与执行历史）
12. 软件商店（声明式 TOML 清单：Nginx 含轻量安全/限流设置、Redis、PostgreSQL、MongoDB、Python `uv` 管理器）
13. 备份与跨机迁移（支持勾选网站/Docker 配置/SSL/自定义目录一键打包，支持本地下载或经反向通道直接推送备份到主控鸡仓库、换新小鸡后一键恢复迁移，支持计划任务定时推送）
14. 多节点批量管理与自更新（批量更新软件如 Nginx 漏洞修复、面板与 Agent 一键/批量自更新）
15. 系统设置与多套精致主题（6 套主题 + 自定义强调色）

## 4. 目录结构
- `crates/zmpanel-core/` — 共享配置、数据模型、错误与协议类型
- `crates/zmpanel-server/` — 主服务（Standalone / Master / Agent 入口、SQLite、认证、监控、文件、终端、路由）
- `web/` — Vue 3 + TS + Vite + Tailwind v4 前端项目（构建输出至 `web/dist`，由后端 `rust-embed` 嵌入）

## 5. 本地构建与运行约定
> 当前 Windows 开发环境沙箱中 `USERPROFILE` 被重定向且存在未启用的系统代理，需显式指定环境变量：
```powershell
$env:RUSTUP_HOME="D:\Rust\rustup"
$env:CARGO_HOME="E:\multi-cli-data\home\cargo"
$env:PATH="D:\Rust\cargo\bin;$env:PATH"
$env:NO_PROXY="*"
```
- **前端开发/构建**：
  ```powershell
  cd web && pnpm install && pnpm build
  ```
- **后端测试与构建**：
  ```powershell
  cargo test
  cargo build --release
  ```
- **运行面板**：
  ```powershell
  cargo run -p zmpanel-server -- --port 18080 --data-dir ./dev-data
  ```

## 6. 当前进度与里程碑
- [x] **阶段 1（已完成）**：工程骨架（Rust + Vue3 + 6 套主题 + 6 种强调色）、动态安全入口与登录/2FA、首页概览与监控/进程/Swap、文件管理（CodeMirror 6 无损编辑复制/上传下载/压缩解压/回收站）、Web 终端（xterm.js + 原生 PTY + 完美复制粘贴 + 命令收藏夹）、系统设置与审计日志
- [x] **阶段 2（已完成）**：Docker 工作区与容器/镜像运维、网站管理（Rust/Go/Python/反代/静态 + 内置跨平台进程守护 + Nginx 站点配置生成与 CodeMirror 编辑）、软件商店声明式 TOML 框架（Nginx 轻量安全/限流配置面板 + Python `uv` 管理器）、SSL 独立证书中心（纯 Rust X.509 解析 + 自签名 + ACME 配置）、本地备份打包与 SHA256 校验安全恢复框架
- [x] **阶段 3（已完成）**：防火墙（nftables/ufw/iptables 跨系统适配 + SSH/面板端口防自锁保护）、Rust 内置轻量安全中心（SSH 防爆破/端口扫描/异常 Web 拦截 + 白名单 + SSH 加固与 `sshd -t` 回滚）、日志中心（聚合发现/关键字过滤/实时追踪/安全截断）、计划任务（纯 Rust 5 字段 Cron 调度器 + 定时自动备份轮转/脚本/HTTP/清理/站点重启）、软件商店补齐（Redis/PostgreSQL/MongoDB 参数调优与一键生成 Docker 工作区）
- [x] **阶段 4（已完成）**：Master/Agent 反向 WebSocket 加密连接（穿透 NAT 零端口映射）、主控中央备份仓库（小鸡一键拉取备份至主控 + 换新机一键推送恢复）、多节点批量下发命令与批量更新软件（如一键批量更新 Nginx 修复漏洞）、面板/Agent 自更新机制（SHA256 校验 + `--version` 自检 + `.bak` 备份原子替换）、可选 Webhook/Telegram 告警通知、Linux `musl` 静态构建脚本 (`scripts/build-linux-musl.sh`) 与 Debian/Ubuntu/Alpine 一键安装脚本 (`scripts/install.sh`)
- [x] **专项增强（已完成）**：宿主机虚拟化与 Docker 嵌套能力自动检测（[runtime_env.rs](crates/zmpanel-server/src/runtime_env.rs)，识别 Docker 鸡/LXC/OpenVZ 禁止套娃、DooD/DinD 并联动界面）；低内存极致优化（受限 Tokio 运行时免疫 32/64 核容器母鸡线程膨胀、Agent 跳过管理员 Argon2id、glibc `malloc_trim(0)` 即时归还堆页、SQLite `cache_size=-1024`，WSL Release 实测 **Agent 常驻/峰值 `9.5 MB`、Master 登录后常驻 `10.7 MB`**，单二进制 `14 MB`）
- [x] **Nginx 挂载链路根因修复与全量联动审查 v0.1.7（已完成）**：根治 `http_security.conf` / `server_waf.conf` 在未手动点保存前未初始化落盘及 `/etc/nginx/nginx.conf` 桥接挂载脆弱问题（实现花括号深度感知的 `nginx.conf` 解析器：自动按真实 `include` 定位 `conf.d`/`http.d`、缺失时自动注入 `include`、自动消解 Alpine 等内置 `client_max_body_size 1m;` 重复指令冲突、适配 Nginx 1.25.1+ `http2 on;` 语法）；新增单站点 `client_max_body_mb` 独立上传上限与 `custom_nginx` 编辑保护/一键重置；补齐面板启动期自动对齐（Nginx 全局及站点配置自愈挂载 + 重启后内核 `nftables`/`iptables` 防火墙与封禁规则自动重下发）、SSL 签发/续期后自动热重载 Nginx 与在用证书防误删、安全中心 Web 防护扫描托管站点独立 `access.log`、定时任务清理 `logs/nginx` 与卸载脚本清理 `00-zmpanel.conf`。
- [x] **全链路 GitHub 下载加速与代理前缀系统 v0.1.8（已完成）**：新增 `DownloadProxyConfig`（内置实测可用的开源 `gh-proxy.com` / `cdn.gh-proxy.com` / `edgeone.gh-proxy.com` / `hk.gh-proxy.com` / `ghfast.top` 一键切换，并支持任意自建代理站前缀及 `{url}`、`{no_scheme}` 路由模板、可选通用 HTTP/SOCKS5 出站代理、代理故障自动回退直连与实时延迟测速 `/api/settings/proxy/test`）；统一覆盖面板检查更新、二进制下载、多节点集群批量升级 Agent、接入命令生成、软件商店安装 `uv` 以及命令行 `zmpanel proxy` / `zmpanel upgrade` 双向同步（全程保持 64 位 SHA256 强制校验防篡改）。
- [x] **面板原生 HTTPS（TLS 加密访问）v0.1.9（已完成）**：基于已有 `rustls (ring)` + `tokio-rustls` + `hyper-util` 实现不依赖 Nginx 的同端口动态热重载 TLS 引擎（[panel_tls.rs](crates/zmpanel-server/src/panel_tls.rs)），支持 3 种证书模式（关联 SSL 证书中心域名/泛域名证书且 ACME 续期自动热重载、纯 IP/域名带 IP SAN 一键自签名、手动 PEM 严格配对校验），同端口明文 HTTP 自动 308 强制跳转 HTTPS、HTTPS 登录 Cookie 自动附加 `Secure` 属性、可选绑定访问域名防 IP 扫描（非匹配 Host 返回伪装 404）与在用证书防误删保护，并补齐命令行应急恢复开关 `zmpanel ssl off` / `disable-ssl`。
- [x] **终极多机统一架构（单主控花名册 + 全能独立节点 + 反向隧道全功能透传）v0.2.0（已完成）**：解除 Standalone/Master 与 Agent 的模式互斥——任意完整独立面板可在「节点集群 → 接入上级主控」通过 `zmlink://` 一键接入码热挂入主控（支持主/备双主控故障切换、`allow_insecure_tls` 兼容纯 IP 自签 HTTPS 主控、上报独立直连 URL），同时保留自身独立 Web UI 与 HTTPS（主控宕机零失联）；主控通过 `X-Target-Node` 透明将全部节点运维 HTTP API 与 WebSocket PTY 终端经加密反向长连接透传至目标节点（256MB NAT 纯 Agent 同步解锁完整文件/终端/Docker/网站界面，0 端口暴露）；支持被管端本地强制执行的 `full` / `monitor_only` 安全权限分级；顶部切换器升级为支持 50+ 台服务器的「实时搜索 + 分组折叠」弹层并自带「独立直连 ↗」入口。
- [x] **原生 `nftables` 防火墙独占管控与 UFW/firewalld 冲突一键接管 v0.2.1（已完成）**：彻底移除双前端兼容历史包袱（清理 `ufw` 同步与状态文件），统一独占操作原生 `nftables`（`table inet zmpanel`，极端无 `nft` 环境回退 `iptables`）；新增 `accept`/`drop` 默认入站策略切换（严格白名单模式下自动保底放行 `lo`、`established,related`、`icmp/icmpv6`、SSH 与面板端口且不干扰 Docker 转发）；自动检测并存的 `ufw`/`firewalld` 或外部 `policy drop` 入站表并在界面高亮预警，提供「一键导入现有端口并停用 UFW/firewalld」零中断安全接管与内核生效规则实时只读预览。
- [x] **审计修复及二次复核 v0.2.2**：仅监控隧道使用独立 `routes/readonly.rs`，仅开放六个状态接口；纯 Agent 与完整面板共享六项后台服务。已修复连接替换、流量重复累计、2FA、终端解码与 Origin 校验、归档解压、Docker 日志与参数解析等问题。
- Linux 网站独立进程组配合 waitid(WNOWAIT) 先清子进程后回收，重启按 boot_id、启动时钟、进程组和继承标记核对，禁止按名称杀进程或依赖 Tokio 父线程寿命。防火墙严格模式不再全放网桥；来源 bridge 仅按端口匹配 docker0 和 br-*（包括非 Docker 网桥），更细粒度用 CIDR。日志游标按检测类型和路径隔离。
- 备份优先用清单明确的文件类型，仅旧包推断。面板快照六类配置在同一事务中恢复，文件系统操作不在事务内。官方更新清单和校验值独立走 GitHub HTTPS，镜像仅加速二进制，受限节点拒绝降级及同版本重装。尚未配置发行签名密钥。
- 验证环境为 Windows 与 WSL Ubuntu 22.04。Linux 防火墙测试使用 `unshare -n` 隔离网络，WSL 复用 `CARGO_TARGET_DIR=/tmp/zmpanel-wsl-target`。尚未在生产节点、Alpine 或 ARM 上实测。

## 6.1 v0.2.3（2026-12-16）
- 发布前核查源码、前端产物与双架构二进制。已发布的历史附件独立管理，删除前需单独确认。不要把真实地址或账户写入备忘。
- 证书相关实现见 acme.rs、dns_probe.rs、dns_providers.rs、httpc.rs 和 web/src/components/ssl。支持多 CA、EAB、手动 TXT、多服务商账号、建站关联及后台续期。手动 TXT 只能到期提醒。真实公网 CA 和服务商尚未实测。
- SSH 加固与 180 秒确认回滚见 ssh_config.rs。端口优先使用活动 ssh.socket 监听值，其次取 sshd -T 的 ListenAddress 和 Port。Cron 脚本 15 分钟、双流各 32 KiB、并发上限 4。备份按任务 ID 轮转，旧包不推断归属，跳过链接。回收过期会话、90 天前审计，10 MiB 日志保留上一份。
- 已接入告警、UTC 账单日、Docker 官方源及 Compose 导入和编辑、uv 官方校验、上传进度和原子替换、原生下载。耗时接口支持 Prefer: respond-async，状态按用户和节点隔离。安装与 CLI 改从受限文件加载凭据，可选 --systemd-sites 跨面板重启保留网站进程。WSL 无 systemd，仅模拟管理器实测。
- v0.2.3 已发布并核验 GitHub Actions、latest、两个架构和 SHA256。开发验证记录见本地 docs/worklog.md，不随发布上传。尚需真实 Linux 发行版验证 SSH、systemd、Docker 安装、ACME 和通知通道。
- 2026-12-20 已按授权清理历史文档并移除旧发布及标签，当前仅保留 v0.2.3，文件树不变。后续改写历史需另获授权。推送时明确指定新版本标签，避免从旧克隆批量推回历史标签。旧链接和平台缓存的处理进度仅记在本地 docs/worklog.md。
- v0.2.4（已发布并上线核验）：`firewall.rs` 在严格模式及接管 UFW 时保留受保护端口（如 SSH）已有的源 IP/CIDR 白名单，不再无条件追加全网放行（删空时自动保底防自锁）；安全中心新增通用端口/转发原生 `nftables` 动态限速防爆破（`PortRateRule`，白名单 IP 自动豁免，触发事件记为 `rate_limit`）。
- v0.2.5（已发布并上线核验）：`operations.rs` 升级为宝塔式「后台任务与实时日志」中心（`GET /operations` 与 `/detail`、双管道流式 stdout/stderr、192 KB 环形缓冲、顶栏常驻「任务」按钮与 `TaskDrawer.vue`）；`store.rs` 补齐 Debian/Ubuntu `/usr/lib/postgresql/*/bin/postgres` 多版本探测与 `systemctl`/`rc-service` 真实运行状态探测，前端明确区分「已装原生」与「Docker 模板」；`websites.rs` 在挂载桥接前自动去重 `http_security.conf` 中与后装 `/etc/nginx/nginx.conf` 冲突的顶层指令（如 `gzip on;`）。
- v0.2.6（已发布并上线核验）：新增软件商店原生数据库管理——抽取公共模块 `db_common.rs` 与 `web/src/utils/dbAdmin.ts`，补齐 PostgreSQL（`pg_admin.rs` / `routes/pg.rs` / `PgManager.vue`：peer 认证、stdin SQL、建库/角色/授权/调优/`pg_dump` 备份）、Redis（`redis_admin.rs` / `routes/redis.rs` / `RedisManager.vue`：纯 Rust 本机 RESP2 TCP 直连零密码泄露、`SCAN` 键浏览/增删/清空、原子更新 `redis.conf`、`BGSAVE`/RDB 备份）、MongoDB（`mongo_admin.rs` / `routes/mongo.rs` / `MongoManager.vue`：`0600` 凭据与临时 JS/YAML 脚本、缩进感知 `mongod.conf` 更新、建库/用户/`mongodump` 归档备份），并在 `StoreView.vue` 为三者提供「原生管理 / Docker Compose 模板」切换。
- v0.2.7（已发布）：界面字号与主题系统重塑——`style.css` 统一抬升 Tailwind v4 `@theme` 字号阶梯（`text-xs` 13px / `text-sm` 15px），全站移除硬编码 `text-[9px]`/`[10px]`/`[11px]` 改为 `rem` 并新增三档字号切换（`theme.ts`：`compact` 15px / `comfortable` 16px 默认 / `large` 17.5px）；重写 6 套主题配色使浅色/暖纸侧边栏与右侧完全统一协调、暗色系层次柔和，补齐 `color-scheme` 与语义化悬停/徽章变量并清理全站 `hover:bg-white/*`、`text-amber-300/400`、`text-emerald-400` 等硬编码深色类；侧栏激活态改为柔和底色加左边缘 3px 指示条。
- v0.2.8：Docker 工作区重构与停止 bug 修复——修复「停止」误调 `docker compose down` 删除容器导致容器数归零与状态不可见的根因：`docker.rs` 新增 `start`/`stop` 动作并在 `DockerContainerInfo` 解析返回 `compose_project` / `compose_working_dir`；`DockerView.vue` 移除突兀的 `$ docker compose up -d` 大黑条，改用整行宽卡片展示实时状态徽章、关联容器表（镜像/状态/CPU 内存/去重合并 IPv4/IPv6 端口/快捷日志），并按状态联动切换操作按钮（「停止」保留容器，「移除容器」才执行 `down` 且二次确认）。

## 7. 踩过的坑与注意事项
- 本地 Windows 走 Vite 的 emptyOutDir 时，Node 的递归删除可能返回成功但留下旧文件。web/vite.config.ts 在写入后核对本次清单，仅清理默认输出目录内残留的带哈希 JS/CSS，其他陌生文件会阻止构建。发布前先构建前端，再构建 Rust，防止 rust-embed 把旧页面一起打包。
- 沙箱内 `git push` 读不到凭据（sh.exe NtCreateDirectoryObject 0xC0000022），推送需用 mcli `run_outside_sandbox`。GitHub 一次推送超过 3 个标签不触发 workflow。
- Windows 沙箱下 `wsl` 会返回 `Wsl/E_ACCESSDENIED`；Rust 工具链位于 `D:\Rust\rustup` 与 `D:\Rust\cargo\bin`（只读），`CARGO_HOME` 必须指向可写目录 `E:\multi-cli-data\home\cargo`；Cargo 拉取 crates.io 需设 `NO_PROXY="*"` 绕过失效的本地 `127.0.0.1` 代理；前端构建可用 `npm --prefix web run build`。
- `web/.npmrc` 配置了 `node-linker=hoisted`，避免 Windows 沙箱下 pnpm 符号链接导致 Vite 找不到嵌套依赖（如 `picomatch`）。
- 前端路由使用 `createWebHashHistory()`，与后端动态修改安全入口完全兼容，无需重启服务。
- 服务器安装布局中 `/usr/local/bin/zmpanel` 是 CLI 管理脚本（`zmpanel-cli.sh`），systemd 实际运行的守护进程二进制是 `/opt/zmpanel/bin/zmpaneld`；手动升级前务必先查 `systemctl cat zmpanel` 的 `ExecStart`。
