use chrono::{Datelike, Duration, Utc};
use rcgen::{CertificateParams, DnType, KeyPair, SanType};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use uuid::Uuid;
use x509_parser::extensions::GeneralName;
use x509_parser::prelude::*;
use zmpanel_core::{AppError, SslCertificate};

use crate::files;

pub struct ParsedCertMeta {
    pub domains: Vec<String>,
    pub issuer: String,
    pub not_before: i64,
    pub not_after: i64,
}

pub fn parse_pem_certificate(cert_pem: &str) -> Result<ParsedCertMeta, AppError> {
    let parsed_pem = ::pem::parse(cert_pem.trim())
        .map_err(|e| AppError::BadRequest(format!("无法解析 PEM 证书格式: {}", e)))?;
    let (_, cert) = X509Certificate::from_der(parsed_pem.contents())
        .map_err(|e| AppError::BadRequest(format!("无效的 X.509 证书数据: {}", e)))?;

    let mut domains = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for name in &san.value.general_names {
            match name {
                GeneralName::DNSName(dns) => {
                    let d = dns.to_string();
                    if !domains.contains(&d) {
                        domains.push(d);
                    }
                }
                GeneralName::IPAddress(octets) => {
                    let ip_opt = match octets.len() {
                        4 => {
                            let arr: [u8; 4] = [octets[0], octets[1], octets[2], octets[3]];
                            Some(IpAddr::V4(Ipv4Addr::from(arr)))
                        }
                        16 => {
                            let mut arr = [0u8; 16];
                            arr.copy_from_slice(octets);
                            Some(IpAddr::V6(Ipv6Addr::from(arr)))
                        }
                        _ => None,
                    };
                    if let Some(ip) = ip_opt {
                        let s = ip.to_string();
                        if !domains.contains(&s) {
                            domains.push(s);
                        }
                    }
                }
                _ => {}
            }
        }
    }
    if domains.is_empty() {
        for cn in cert.subject().iter_common_name() {
            if let Ok(s) = cn.as_str() {
                domains.push(s.to_string());
            }
        }
    }

    let issuer = cert
        .issuer()
        .iter_common_name()
        .next()
        .and_then(|c| c.as_str().ok())
        .unwrap_or("Unknown Issuer")
        .to_string();

    let not_before = cert.validity().not_before.timestamp();
    let not_after = cert.validity().not_after.timestamp();

    Ok(ParsedCertMeta {
        domains,
        issuer,
        not_before,
        not_after,
    })
}

pub fn import_manual_certificate(
    ssl_dir: &Path,
    name: &str,
    cert_pem: &str,
    key_pem: &str,
    renew_hook: &str,
) -> Result<SslCertificate, AppError> {
    if key_pem.trim().is_empty() || !key_pem.contains("PRIVATE KEY") {
        return Err(AppError::BadRequest(
            "请提供有效的 PEM 格式私钥".to_string(),
        ));
    }
    let meta = parse_pem_certificate(cert_pem)?;
    let id = Uuid::new_v4().to_string();
    let cert_folder = ssl_dir.join(&id);
    fs::create_dir_all(&cert_folder)
        .map_err(|e| AppError::Internal(format!("创建证书目录失败: {}", e)))?;

    let cert_path = cert_folder.join("fullchain.pem");
    let key_path = cert_folder.join("privkey.pem");
    write_cert_files_atomic(&cert_path, &key_path, cert_pem.trim(), key_pem.trim())?;

    let now = Utc::now().timestamp();
    Ok(SslCertificate {
        id,
        name: if name.trim().is_empty() {
            meta.domains
                .first()
                .cloned()
                .unwrap_or_else(|| "自定义证书".to_string())
        } else {
            name.trim().to_string()
        },
        domains: meta.domains,
        issuer: meta.issuer,
        provider: "manual".to_string(),
        challenge_type: "none".to_string(),
        dns_provider: None,
        auto_renew: false,
        renew_hook: renew_hook.trim().to_string(),
        not_before: meta.not_before,
        not_after: meta.not_after,
        cert_path: files::normalize_display_path(&cert_path),
        key_path: files::normalize_display_path(&key_path),
        last_renew_status: "手动导入成功".to_string(),
        created_at: now,
        updated_at: now,
        dns_account_id: None,
        acme_directory: String::new(),
        issuing: false,
        manual_records: Vec::new(),
    })
}

/// Generate a self-signed PEM certificate + private key supporting both DNS names and IPv4/IPv6 SANs.
pub fn generate_self_signed_pem(
    hosts: &[String],
    valid_days: u32,
) -> Result<(String, String, Vec<String>), AppError> {
    let mut clean_hosts: Vec<String> = Vec::new();
    for raw in hosts {
        let h = raw
            .trim()
            .trim_start_matches("https://")
            .trim_start_matches("http://")
            .split('/')
            .next()
            .unwrap_or("")
            .trim()
            .trim_matches(|c| c == '[' || c == ']')
            .to_string();
        if !h.is_empty() && !clean_hosts.contains(&h) {
            clean_hosts.push(h);
        }
    }
    if clean_hosts.is_empty() {
        return Err(AppError::BadRequest(
            "请至少填写一个域名或 IP 地址（如 example.com、*.example.com 或 1.2.3.4）".to_string(),
        ));
    }

    let mut params = CertificateParams::default();
    params
        .distinguished_name
        .push(DnType::CommonName, clean_hosts[0].clone());
    params
        .distinguished_name
        .push(DnType::OrganizationName, "zmpanel Self-Signed");

    let start_dt = Utc::now() - Duration::days(1);
    let days = valid_days.clamp(1, 3650) as i64;
    let end_dt = Utc::now() + Duration::days(days);
    params.not_before = rcgen::date_time_ymd(
        start_dt.year(),
        start_dt.month() as u8,
        start_dt.day() as u8,
    );
    params.not_after =
        rcgen::date_time_ymd(end_dt.year(), end_dt.month() as u8, end_dt.day() as u8);

    let mut valid_san_count = 0usize;
    for h in &clean_hosts {
        if let Ok(ip) = h.parse::<IpAddr>() {
            params.subject_alt_names.push(SanType::IpAddress(ip));
            valid_san_count += 1;
        } else if let Ok(ia5) = h.clone().try_into() {
            params.subject_alt_names.push(SanType::DnsName(ia5));
            valid_san_count += 1;
        }
    }
    if valid_san_count == 0 {
        return Err(AppError::BadRequest(
            "未包含有效的域名或 IP SAN，请检查输入格式".to_string(),
        ));
    }

    let key_pair =
        KeyPair::generate().map_err(|e| AppError::Internal(format!("生成密钥对失败: {}", e)))?;
    let cert = params
        .self_signed(&key_pair)
        .map_err(|e| AppError::Internal(format!("签发自签名证书失败: {}", e)))?;

    Ok((cert.pem(), key_pair.serialize_pem(), clean_hosts))
}

pub fn generate_self_signed_certificate(
    ssl_dir: &Path,
    name: &str,
    domains: &[String],
    valid_days: u32,
    renew_hook: &str,
) -> Result<SslCertificate, AppError> {
    let (cert_pem, key_pem, clean_domains) = generate_self_signed_pem(domains, valid_days)?;

    let id = Uuid::new_v4().to_string();
    let cert_folder = ssl_dir.join(&id);
    fs::create_dir_all(&cert_folder)
        .map_err(|e| AppError::Internal(format!("创建证书目录失败: {}", e)))?;
    let cert_path = cert_folder.join("fullchain.pem");
    let key_path = cert_folder.join("privkey.pem");

    write_cert_files_atomic(&cert_path, &key_path, &cert_pem, &key_pem)?;

    let now = Utc::now().timestamp();
    let days = valid_days.clamp(1, 3650) as i64;
    Ok(SslCertificate {
        id,
        name: if name.trim().is_empty() {
            clean_domains[0].clone()
        } else {
            name.trim().to_string()
        },
        domains: clean_domains,
        issuer: "zmpanel Self-Signed CA".to_string(),
        provider: "self_signed".to_string(),
        challenge_type: "none".to_string(),
        dns_provider: None,
        auto_renew: false,
        renew_hook: renew_hook.trim().to_string(),
        not_before: now,
        not_after: now + days * 86400,
        cert_path: files::normalize_display_path(&cert_path),
        key_path: files::normalize_display_path(&key_path),
        last_renew_status: "自签名证书已生成".to_string(),
        created_at: now,
        updated_at: now,
        dns_account_id: None,
        acme_directory: String::new(),
        issuing: false,
        manual_records: Vec::new(),
    })
}

/// 支持的 ACME CA（`custom` 需同时提供目录地址）。
pub const ACME_PROVIDERS: &[&str] = &[
    "letsencrypt",
    "letsencrypt_staging",
    "zerossl",
    "google",
    "custom",
];

pub fn acme_provider_label(provider: &str) -> &'static str {
    match provider {
        "letsencrypt" => "Let's Encrypt",
        "letsencrypt_staging" => "Let's Encrypt 测试环境",
        "zerossl" => "ZeroSSL",
        "google" => "Google Trust Services",
        "custom" => "自定义 ACME",
        _ => "ACME",
    }
}

/// 把用户输入的申请域名规范化：允许一行一个或用逗号/空格分隔，自动去掉 `https://`、路径、
/// 结尾的点并转小写；通配符只允许出现在最左侧（`*.example.com`）。
pub fn normalize_acme_domains(raw: &[String]) -> Result<Vec<String>, AppError> {
    let mut out: Vec<String> = Vec::new();
    for item in raw {
        for token in item.split(|c: char| c == ',' || c == '，' || c == ';' || c.is_whitespace()) {
            let mut d = token.trim().to_ascii_lowercase();
            if d.is_empty() {
                continue;
            }
            for scheme in ["https://", "http://"] {
                if let Some(rest) = d.strip_prefix(scheme) {
                    d = rest.to_string();
                }
            }
            let d = d
                .split('/')
                .next()
                .unwrap_or("")
                .trim_end_matches('.')
                .to_string();
            if d.is_empty() {
                continue;
            }
            validate_acme_domain(&d)?;
            if !out.contains(&d) {
                out.push(d);
            }
        }
    }
    if out.is_empty() {
        return Err(AppError::BadRequest("请至少填写一个申请域名".to_string()));
    }
    if out.len() > 100 {
        return Err(AppError::BadRequest(
            "单张证书最多包含 100 个域名".to_string(),
        ));
    }
    Ok(out)
}

fn validate_acme_domain(d: &str) -> Result<(), AppError> {
    if !d.is_ascii() {
        return Err(AppError::BadRequest(format!(
            "域名 {} 含中文等非 ASCII 字符，请填写 Punycode 形式（xn--...）",
            d
        )));
    }
    if d.parse::<IpAddr>().is_ok() {
        return Err(AppError::BadRequest(format!(
            "{} 是 IP 地址：ACME 证书只支持域名，IP 可改用自签名证书",
            d
        )));
    }
    let host = d.strip_prefix("*.").unwrap_or(d);
    let labels: Vec<&str> = host.split('.').collect();
    let bad = d.len() > 253
        || labels.len() < 2
        || labels.iter().any(|l| {
            l.is_empty()
                || l.len() > 63
                || l.starts_with('-')
                || l.ends_with('-')
                || !l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    if bad {
        return Err(AppError::BadRequest(format!(
            "域名格式不正确: {}（示例：example.com、www.example.com、*.example.com）",
            d
        )));
    }
    Ok(())
}

/// ACME 证书的申请参数。
#[derive(Debug, Clone)]
pub struct AcmeCertSpec {
    pub name: String,
    pub domains: Vec<String>,
    pub provider: String,
    pub acme_directory: String,
    pub challenge_type: String,
    /// `manual` 或 DNS 账号的服务商标识（仅 DNS-01）
    pub dns_provider: Option<String>,
    pub dns_account_id: Option<String>,
    pub auto_renew: bool,
    pub renew_hook: String,
}

impl AcmeCertSpec {
    /// 校验 CA、验证方式和 DNS 配置的组合；返回规范化后的参数。
    pub fn validated(mut self) -> Result<Self, AppError> {
        self.domains = normalize_acme_domains(&self.domains)?;
        if !ACME_PROVIDERS.contains(&self.provider.as_str()) {
            return Err(AppError::BadRequest(format!(
                "不支持的证书颁发机构: {}",
                self.provider
            )));
        }
        self.acme_directory = self.acme_directory.trim().to_string();
        if self.provider == "custom" {
            if !self.acme_directory.starts_with("https://")
                || self
                    .acme_directory
                    .chars()
                    .any(|c| c.is_whitespace() || c == '"')
            {
                return Err(AppError::BadRequest(
                    "自定义 ACME 目录地址必须是 https:// 开头的完整 URL".to_string(),
                ));
            }
        } else {
            self.acme_directory.clear();
        }
        match self.challenge_type.as_str() {
            "http01" => {
                if self.domains.iter().any(|d| d.starts_with("*.")) {
                    return Err(AppError::BadRequest(
                        "通配符域名（*.example.com）只能使用 DNS 验证".to_string(),
                    ));
                }
                self.dns_provider = None;
                self.dns_account_id = None;
            }
            "dns01" => {
                let manual = self.dns_provider.as_deref() == Some(crate::dns_providers::MANUAL);
                if manual {
                    self.dns_account_id = None;
                } else if self
                    .dns_account_id
                    .as_deref()
                    .is_none_or(|s| s.trim().is_empty())
                {
                    return Err(AppError::BadRequest(
                        "DNS 验证请选择一个 DNS API 账号，或选择「手动添加 TXT 记录」".to_string(),
                    ));
                }
            }
            other => {
                return Err(AppError::BadRequest(format!("不支持的验证方式: {}", other)));
            }
        }
        self.name = self.name.trim().to_string();
        if self.name.is_empty() {
            self.name = self.domains[0].clone();
        }
        self.renew_hook = self.renew_hook.trim().to_string();
        Ok(self)
    }

    /// 把参数写入证书记录（新建或修改 ACME 配置时复用）。
    pub fn apply_to(self, cert: &mut SslCertificate) {
        cert.name = self.name;
        cert.domains = self.domains;
        cert.provider = self.provider;
        cert.acme_directory = self.acme_directory;
        cert.challenge_type = self.challenge_type;
        cert.dns_provider = self.dns_provider;
        cert.dns_account_id = self.dns_account_id;
        cert.auto_renew = self.auto_renew;
        cert.renew_hook = self.renew_hook;
        cert.updated_at = Utc::now().timestamp();
    }
}

/// 新建一条待签发的 ACME 证书记录（证书文件在签发成功后才写入）。
pub fn new_acme_certificate(ssl_dir: &Path, spec: AcmeCertSpec) -> SslCertificate {
    let id = Uuid::new_v4().to_string();
    let cert_folder = ssl_dir.join(&id);
    let now = Utc::now().timestamp();
    let mut cert = SslCertificate {
        id,
        name: String::new(),
        domains: Vec::new(),
        issuer: format!("{}（待签发）", acme_provider_label(&spec.provider)),
        provider: String::new(),
        challenge_type: String::new(),
        dns_provider: None,
        auto_renew: false,
        renew_hook: String::new(),
        not_before: now,
        not_after: now,
        cert_path: files::normalize_display_path(&cert_folder.join("fullchain.pem")),
        key_path: files::normalize_display_path(&cert_folder.join("privkey.pem")),
        last_renew_status: "已保存申请配置，尚未签发".to_string(),
        created_at: now,
        updated_at: now,
        dns_account_id: None,
        acme_directory: String::new(),
        issuing: false,
        manual_records: Vec::new(),
    };
    spec.apply_to(&mut cert);
    cert
}

/// 原子写入证书与私钥：先写临时文件再 rename，续期中途失败不会留下半截文件。
pub fn write_cert_files_atomic(
    cert_path: &Path,
    key_path: &Path,
    cert_pem: &str,
    key_pem: &str,
) -> Result<(), AppError> {
    if let Some(dir) = cert_path.parent() {
        fs::create_dir_all(dir)
            .map_err(|e| AppError::Internal(format!("创建证书目录失败: {}", e)))?;
    }
    crate::panel_tls::build_rustls_server_config(cert_pem, key_pem)?;
    let io = |e: std::io::Error| AppError::Forbidden(format!("更新证书失败: {e}"));
    let stage = |path: &Path, content: &[u8]| -> std::io::Result<tempfile::NamedTempFile> {
        use std::io::Write;
        let mut f = tempfile::NamedTempFile::new_in(
            path.parent()
                .ok_or_else(|| std::io::Error::other("无证书目录"))?,
        )?;
        f.write_all(content)?;
        f.as_file().sync_all()?;
        Ok(f)
    };
    let tmp_cert = stage(cert_path, cert_pem.as_bytes()).map_err(io)?;
    let tmp_key = stage(key_path, key_pem.as_bytes()).map_err(io)?;
    let previous = if key_path.try_exists().map_err(io)? {
        Some(stage(key_path, &fs::read(key_path).map_err(io)?).map_err(io)?)
    } else {
        None
    };
    tmp_key.persist(key_path).map_err(|e| io(e.error))?;
    if let Err(e) = tmp_cert.persist(cert_path) {
        if let Some(old) = previous {
            old.persist(key_path).map_err(|e| io(e.error))?;
        } else {
            fs::remove_file(key_path).map_err(io)?;
        }
        return Err(io(e.error));
    }
    Ok(())
}

pub fn read_cert_files(cert: &SslCertificate) -> Result<(String, String), AppError> {
    let c = fs::read_to_string(&cert.cert_path).unwrap_or_default();
    let k = fs::read_to_string(&cert.key_path).unwrap_or_default();
    Ok((c, k))
}

pub fn restrict_key_permissions_pub(path: &Path) {
    restrict_key_permissions(path);
}

#[cfg(unix)]
fn restrict_key_permissions(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
}

#[cfg(not(unix))]
fn restrict_key_permissions(_path: &Path) {}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mismatched_renewal_preserves_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let cert = dir.path().join("fullchain.pem");
        let key = dir.path().join("privkey.pem");
        let domains = vec!["example.com".to_string()];
        let (pem, private, _) = generate_self_signed_pem(&domains, 30).unwrap();
        write_cert_files_atomic(&cert, &key, &pem, &private).unwrap();
        let (other, _, _) = generate_self_signed_pem(&domains, 30).unwrap();
        assert!(write_cert_files_atomic(&cert, &key, &other, &private).is_err());
        assert_eq!(fs::read_to_string(cert).unwrap(), pem);
        assert_eq!(fs::read_to_string(key).unwrap(), private);
    }
}
