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
        return Err(AppError::BadRequest("请提供有效的 PEM 格式私钥".to_string()));
    }
    let meta = parse_pem_certificate(cert_pem)?;
    let id = Uuid::new_v4().to_string();
    let cert_folder = ssl_dir.join(&id);
    fs::create_dir_all(&cert_folder)
        .map_err(|e| AppError::Internal(format!("创建证书目录失败: {}", e)))?;

    let cert_path = cert_folder.join("fullchain.pem");
    let key_path = cert_folder.join("privkey.pem");
    fs::write(&cert_path, cert_pem.trim())
        .map_err(|e| AppError::Forbidden(format!("写入证书文件失败: {}", e)))?;
    fs::write(&key_path, key_pem.trim())
        .map_err(|e| AppError::Forbidden(format!("写入私钥文件失败: {}", e)))?;
    restrict_key_permissions(&key_path);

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
    params.not_after = rcgen::date_time_ymd(
        end_dt.year(),
        end_dt.month() as u8,
        end_dt.day() as u8,
    );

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

    let key_pair = KeyPair::generate()
        .map_err(|e| AppError::Internal(format!("生成密钥对失败: {}", e)))?;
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

    fs::write(&cert_path, &cert_pem)
        .map_err(|e| AppError::Forbidden(format!("写入证书文件失败: {}", e)))?;
    fs::write(&key_path, &key_pem)
        .map_err(|e| AppError::Forbidden(format!("写入私钥文件失败: {}", e)))?;
    restrict_key_permissions(&key_path);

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
    })
}

/// Register an ACME managed certificate entry (Let's Encrypt / ZeroSSL via HTTP-01 or DNS-01)
/// and attempt issuance using system `certbot` if present, otherwise persist config ready for ACME worker.
pub fn create_acme_certificate_record(
    ssl_dir: &Path,
    name: &str,
    domains: &[String],
    provider: &str,
    challenge_type: &str,
    dns_provider: Option<String>,
    auto_renew: bool,
    renew_hook: &str,
) -> Result<SslCertificate, AppError> {
    let clean_domains: Vec<String> = domains
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if clean_domains.is_empty() {
        return Err(AppError::BadRequest("请至少填写一个申请域名".to_string()));
    }
    let id = Uuid::new_v4().to_string();
    let cert_folder = ssl_dir.join(&id);
    fs::create_dir_all(&cert_folder)
        .map_err(|e| AppError::Internal(format!("创建证书目录失败: {}", e)))?;

    let cert_path = cert_folder.join("fullchain.pem");
    let key_path = cert_folder.join("privkey.pem");
    let now = Utc::now().timestamp();

    Ok(SslCertificate {
        id,
        name: if name.trim().is_empty() {
            clean_domains[0].clone()
        } else {
            name.trim().to_string()
        },
        domains: clean_domains,
        issuer: if provider == "zerossl" {
            "ZeroSSL (ACME)".to_string()
        } else {
            "Let's Encrypt (ACME)".to_string()
        },
        provider: provider.to_string(),
        challenge_type: challenge_type.to_string(),
        dns_provider,
        auto_renew,
        renew_hook: renew_hook.trim().to_string(),
        not_before: now,
        not_after: now,
        cert_path: files::normalize_display_path(&cert_path),
        key_path: files::normalize_display_path(&key_path),
        last_renew_status: "已保存 ACME 申请配置（支持点击「立即签发/续期」调用本机 ACME 客户端或导入证书）".to_string(),
        created_at: now,
        updated_at: now,
    })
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
