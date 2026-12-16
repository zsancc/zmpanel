use chrono::Utc;
use flate2::{Compression, write::GzEncoder};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use sysinfo::System;
use tar::{Builder as TarBuilder, Header};
use uuid::Uuid;
use zmpanel_core::{
    AppError, BackupItem, BackupManifest, DockerProject, SslCertificate, WebsiteRecord,
};

use crate::db::Database;
use crate::files;

#[derive(Debug, Clone, Deserialize)]
pub struct CreateBackupRequest {
    pub name: Option<String>,
    pub website_ids: Vec<String>,
    pub docker_project_ids: Vec<String>,
    pub ssl_cert_ids: Vec<String>,
    pub custom_dirs: Vec<String>,
    pub include_panel_db: bool,
    pub target_repo: Option<String>, // local (stage 2) / master (stage 4)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct BackupBundleMeta {
    manifest: BackupManifest,
    websites: Vec<WebsiteRecord>,
    docker_projects: Vec<DockerProject>,
    ssl_certs: Vec<SslCertificate>,
}

fn backup_error(err: impl std::fmt::Display) -> AppError {
    AppError::Internal(format!("备份或恢复失败: {err}"))
}

pub fn create_backup_archive(
    data_dir: &Path,
    db: &Database,
    req: &CreateBackupRequest,
) -> Result<BackupItem, AppError> {
    create_archive(data_dir, db, req, None)
}

// Skip links and special files. Including the destination would recursively archive a growing file.
fn append_tree<W: std::io::Write>(
    tar: &mut TarBuilder<W>,
    prefix: &Path,
    root: &Path,
    excluded: &Path,
) -> std::io::Result<()> {
    if !fs::symlink_metadata(root)?.is_dir() || root.canonicalize()? == excluded {
        return Err(std::io::Error::other("备份源不能为链接或备份仓库"));
    }
    tar.append_dir(prefix, root)?;
    for entry in fs::read_dir(root)? {
        let entry = entry?;
        let kind = entry.file_type()?;
        let name = prefix.join(entry.file_name());
        if kind.is_dir() && entry.path().canonicalize()? != excluded {
            append_tree(tar, &name, &entry.path(), excluded)?;
        } else if kind.is_file() {
            tar.append_path_with_name(entry.path(), name)?;
        }
    }
    Ok(())
}

pub(crate) fn create_archive(
    data_dir: &Path,
    db: &Database,
    req: &CreateBackupRequest,
    job: Option<&str>,
) -> Result<BackupItem, AppError> {
    let backups_dir = data_dir.join("backups");
    fs::create_dir_all(&backups_dir)
        .map_err(|e| AppError::Internal(format!("创建备份目录失败: {}", e)))?;

    let mut websites = Vec::new();
    for id in &req.website_ids {
        let w = db
            .get_website(id)
            .map_err(backup_error)?
            .ok_or_else(|| AppError::NotFound(format!("备份所选网站不存在: {id}")))?;
        websites.push(w);
    }
    let mut docker_projects = Vec::new();
    for id in &req.docker_project_ids {
        let d = db
            .get_docker_project(id)
            .map_err(backup_error)?
            .ok_or_else(|| AppError::NotFound(format!("备份所选Docker 工作区不存在: {id}")))?;
        docker_projects.push(d);
    }
    let mut ssl_certs = Vec::new();
    for id in &req.ssl_cert_ids {
        let c = db
            .get_ssl_cert(id)
            .map_err(backup_error)?
            .ok_or_else(|| AppError::NotFound(format!("备份所选SSL 证书不存在: {id}")))?;
        ssl_certs.push(c);
    }

    let mut scopes = Vec::new();
    if !websites.is_empty() {
        scopes.push(format!("网站 ({})", websites.len()));
    }
    if !docker_projects.is_empty() {
        scopes.push(format!("Docker 工作区 ({})", docker_projects.len()));
    }
    if !ssl_certs.is_empty() {
        scopes.push(format!("SSL 证书 ({})", ssl_certs.len()));
    }
    if !req.custom_dirs.is_empty() {
        scopes.push(format!("自定义目录 ({})", req.custom_dirs.len()));
    }
    if req.include_panel_db {
        scopes.push("面板数据库".to_string());
    }
    if scopes.is_empty() {
        return Err(AppError::BadRequest(
            "请至少勾选一项要备份的内容（网站、Docker 工作区、SSL、目录或面板数据）".to_string(),
        ));
    }

    let now = Utc::now();
    let id = Uuid::new_v4().to_string();
    let label = req
        .name
        .as_deref()
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .map(|s| s.to_string())
        .unwrap_or_else(|| format!("backup-{}", now.format("%Y%m%d-%H%M%S")));

    let safe_filename: String = label
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.') {
                c
            } else {
                '_'
            }
        })
        .collect();
    let archive_path = backups_dir.join(format!("{}-{}.tar.gz", safe_filename, &id[..8]));

    let custom_paths = req
        .custom_dirs
        .iter()
        .map(|raw| {
            if raw.trim().is_empty() {
                return Err(AppError::BadRequest("自定义备份路径不能为空".into()));
            }
            let path = files::resolve_safe_path(raw)?;
            let meta = fs::symlink_metadata(&path).map_err(backup_error)?;
            if !meta.is_file() && !meta.is_dir() {
                return Err(AppError::BadRequest(format!("仅支持普通文件和目录: {raw}")));
            }
            Ok((path, meta.is_file()))
        })
        .collect::<Result<Vec<_>, AppError>>()?;
    let custom_is_file = custom_paths.iter().map(|(_, is_file)| *is_file).collect();

    let manifest = BackupManifest {
        format_version: 1,
        created_at: now.timestamp(),
        source_hostname: System::host_name().unwrap_or_else(|| "localhost".to_string()),
        panel_version: env!("CARGO_PKG_VERSION").to_string(),
        scopes: scopes.clone(),
        website_ids: websites.iter().map(|w| w.id.clone()).collect(),
        docker_project_ids: docker_projects.iter().map(|d| d.id.clone()).collect(),
        ssl_cert_ids: ssl_certs.iter().map(|c| c.id.clone()).collect(),
        custom_dirs: req.custom_dirs.clone(),
        custom_is_file,
        include_panel_db: req.include_panel_db,
    };

    let bundle_meta = BackupBundleMeta {
        manifest,
        websites: websites.clone(),
        docker_projects: docker_projects.clone(),
        ssl_certs: ssl_certs.clone(),
    };

    let meta_bytes = serde_json::to_vec_pretty(&bundle_meta)
        .map_err(|e| AppError::Internal(format!("序列化备份清单失败: {}", e)))?;

    let mut archive = tempfile::NamedTempFile::new_in(&backups_dir).map_err(backup_error)?;
    {
        let gz = GzEncoder::new(archive.as_file_mut(), Compression::default());
        let mut tar = TarBuilder::new(gz);
        tar.follow_symlinks(false);
        let excluded = backups_dir.canonicalize().map_err(backup_error)?;

        // 1. Write manifest.json
        append_bytes(&mut tar, "manifest.json", &meta_bytes)?;

        // 2. Websites root_dir & nginx site configs
        for w in &websites {
            let root = PathBuf::from(&w.root_dir);
            if root.is_dir() {
                let target_prefix = format!("websites/{}/files", w.id);
                append_tree(&mut tar, Path::new(&target_prefix), &root, &excluded)
                    .map_err(backup_error)?;
            }
            let conf = data_dir
                .join("nginx")
                .join("sites")
                .join(format!("{}.conf", w.id));
            if conf.is_file() {
                tar.append_path_with_name(&conf, format!("websites/{}/nginx.conf", w.id))
                    .map_err(backup_error)?;
            }
        }

        // 3. Docker project workspaces
        for d in &docker_projects {
            let work = PathBuf::from(&d.work_dir);
            if work.is_dir() {
                let target_prefix = format!("docker/{}", d.id);
                append_tree(&mut tar, Path::new(&target_prefix), &work, &excluded)
                    .map_err(backup_error)?;
            }
        }

        // 4. SSL certificates
        for c in &ssl_certs {
            let cp = PathBuf::from(&c.cert_path);
            let kp = PathBuf::from(&c.key_path);
            if cp.is_file() {
                tar.append_path_with_name(&cp, format!("ssl/{}/fullchain.pem", c.id))
                    .map_err(backup_error)?;
            }
            if kp.is_file() {
                tar.append_path_with_name(&kp, format!("ssl/{}/privkey.pem", c.id))
                    .map_err(backup_error)?;
            }
        }

        // 5. Custom directories
        for (idx, (p, is_file)) in custom_paths.iter().enumerate() {
            if !is_file {
                append_tree(&mut tar, Path::new(&format!("custom/{idx}")), p, &excluded)
                    .map_err(backup_error)?;
            } else {
                let name = p
                    .file_name()
                    .ok_or_else(|| backup_error("无效的自定义文件名"))?;
                tar.append_path_with_name(p, PathBuf::from(format!("custom/{idx}")).join(name))
                    .map_err(backup_error)?;
            }
        }

        if req.include_panel_db {
            let temp = tempfile::tempdir_in(&backups_dir).map_err(backup_error)?;
            let snap_file = temp.path().join("zmpanel.db");
            db.snapshot_to_file(&snap_file).map_err(backup_error)?;
            tar.append_path_with_name(&snap_file, "panel/zmpanel.db")
                .map_err(backup_error)?;
        }

        let gz = tar
            .into_inner()
            .map_err(|e| AppError::Internal(format!("完成归档写入失败: {}", e)))?;
        gz.finish()
            .map_err(|e| AppError::Internal(format!("完成 gzip 压缩失败: {}", e)))?;
    }

    let size_bytes = archive.as_file().metadata().map_err(backup_error)?.len();
    let sha256 = compute_file_sha256(archive.path())?;
    archive
        .persist_noclobber(&archive_path)
        .map_err(backup_error)?;

    let item = BackupItem {
        id,
        name: label,
        file_path: files::normalize_display_path(&archive_path),
        size_bytes,
        sha256,
        target_repo: req
            .target_repo
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| "local".to_string()),
        scopes: scopes.clone(),
        summary: scopes.join(" · "),
        created_at: now.timestamp(),
    };

    db.insert_backup(&item, job)
        .map_err(|e| AppError::Internal(format!("保存备份记录失败: {}", e)))?;
    Ok(item)
}

pub fn restore_backup_archive(
    backup: &BackupItem,
    data_dir: &Path,
    db: &Database,
    restore_dir_override: Option<&str>,
) -> Result<String, AppError> {
    let archive_path = PathBuf::from(&backup.file_path);
    if !archive_path.is_file() {
        return Err(AppError::NotFound("备份归档文件不存在".to_string()));
    }

    // Verify SHA256 integrity before extracting
    let actual_sha = compute_file_sha256(&archive_path)?;
    if !backup.sha256.is_empty() && actual_sha != backup.sha256 {
        return Err(AppError::Forbidden(
            "备份包 SHA256 校验不匹配，文件可能已损坏或被篡改，已中止恢复".to_string(),
        ));
    }

    let explicit_override = restore_dir_override
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let in_place_migration = explicit_override.is_none();

    let staging;
    let extract_root = match explicit_override {
        Some(dir) => files::resolve_safe_path(dir)?,
        None => {
            let restored = data_dir.join("restored");
            fs::create_dir_all(&restored).map_err(backup_error)?;
            staging = tempfile::tempdir_in(restored).map_err(backup_error)?;
            staging.path().to_path_buf()
        }
    };
    fs::create_dir_all(&extract_root).map_err(backup_error)?;
    let canon_root = fs::canonicalize(&extract_root).map_err(backup_error)?;
    files::safe_extract_tar_gz(&archive_path, &canon_root)?;

    // Re-import metadata records and relocate files in-place when migrating across servers
    let manifest_path = canon_root.join("manifest.json");
    let mut imported_sites = 0usize;
    let mut imported_docker = 0usize;
    let mut imported_ssl = 0usize;
    let mut imported_custom = 0usize;

    let raw = fs::read(&manifest_path).map_err(backup_error)?;
    let meta: BackupBundleMeta = serde_json::from_slice(&raw).map_err(backup_error)?;
    // 1. Restore SSL certificates first so websites referencing them find valid local cert paths
    for mut c in meta.ssl_certs {
        if in_place_migration {
            let src_ssl = canon_root.join("ssl").join(&c.id);
            let dst_ssl = data_dir.join("ssl").join(&c.id);
            if src_ssl.is_dir() {
                fs::create_dir_all(&dst_ssl).map_err(backup_error)?;
                let cp = dst_ssl.join("fullchain.pem");
                let kp = dst_ssl.join("privkey.pem");
                if src_ssl.join("fullchain.pem").is_file() {
                    fs::copy(src_ssl.join("fullchain.pem"), &cp).map_err(backup_error)?;
                    c.cert_path = files::normalize_display_path(&cp);
                }
                if src_ssl.join("privkey.pem").is_file() {
                    fs::copy(src_ssl.join("privkey.pem"), &kp).map_err(backup_error)?;
                    crate::ssl::restrict_key_permissions_pub(&kp);
                    c.key_path = files::normalize_display_path(&kp);
                }
            }
        }
        db.upsert_ssl_cert(&c).map_err(backup_error)?;
        imported_ssl += 1;
    }

    // 2. Restore websites source files and regenerate Nginx configs (with global security files initialized first)
    let nginx_dir = data_dir.join("nginx");
    let nginx_sites_dir = nginx_dir.join("sites");
    if in_place_migration {
        crate::store::ensure_nginx_security_files(&nginx_dir, db)?;
    }
    for mut w in meta.websites {
        if in_place_migration {
            let src_files = canon_root.join("websites").join(&w.id).join("files");
            if src_files.is_dir() {
                let preferred = PathBuf::from(&w.root_dir);
                let target_root = if fs::create_dir_all(&preferred).is_ok() {
                    preferred
                } else {
                    let fallback = data_dir.join("www").join(&w.id);
                    fs::create_dir_all(&fallback).map_err(backup_error)?;
                    w.root_dir = files::normalize_display_path(&fallback);
                    fallback
                };
                copy_dir_overwrite(&src_files, &target_root).map_err(backup_error)?;
            }
        }
        db.upsert_website(&w).map_err(backup_error)?;
        if in_place_migration {
            let cert = w
                .ssl_cert_id
                .as_deref()
                .map(|cid| db.get_ssl_cert(cid))
                .transpose()
                .map_err(backup_error)?
                .flatten()
                .filter(|c| Path::new(&c.cert_path).is_file() && Path::new(&c.key_path).is_file());
            crate::websites::write_site_nginx_conf(&nginx_sites_dir, &w, cert.as_ref())?;
        }
        imported_sites += 1;
    }

    // 3. Restore Docker workspaces
    for mut d in meta.docker_projects {
        if in_place_migration {
            let src_work = canon_root.join("docker").join(&d.id);
            if src_work.is_dir() {
                let preferred = PathBuf::from(&d.work_dir);
                let target_work = if fs::create_dir_all(&preferred).is_ok() {
                    preferred
                } else {
                    let fallback = data_dir.join("docker").join(&d.id);
                    fs::create_dir_all(&fallback).map_err(backup_error)?;
                    d.work_dir = files::normalize_display_path(&fallback);
                    fallback
                };
                copy_dir_overwrite(&src_work, &target_work).map_err(backup_error)?;
            }
        }
        db.upsert_docker_project(&d).map_err(backup_error)?;
        imported_docker += 1;
    }

    // 4. Restore custom directories and single custom files accurately when migrating in-place
    if in_place_migration {
        for (idx, raw_custom) in meta.manifest.custom_dirs.iter().enumerate() {
            let src_custom = canon_root.join("custom").join(idx.to_string());
            let dst_custom = files::resolve_safe_path(raw_custom)?;
            let file = match meta.manifest.custom_is_file.get(idx) {
                Some(false) => None,
                Some(true) => {
                    let name = dst_custom
                        .file_name()
                        .ok_or_else(|| backup_error("无效的文件名"))?;
                    Some(src_custom.join(name))
                }
                None => legacy_single_file(&src_custom, &dst_custom),
            };
            if let Some(src) = file {
                if let Some(parent) = dst_custom.parent() {
                    fs::create_dir_all(parent).map_err(backup_error)?;
                }
                fs::copy(src, &dst_custom).map_err(backup_error)?;
            } else {
                copy_dir_overwrite(&src_custom, &dst_custom).map_err(backup_error)?;
            }
            imported_custom += 1;
        }
    }

    if in_place_migration {
        let db_note = if meta.manifest.include_panel_db {
            let panel_snap = canon_root.join("panel").join("zmpanel.db");
            let panel_db_stats = db
                .import_panel_data_from_snapshot(&panel_snap)
                .map_err(backup_error)?;
            let keep_path = data_dir
                .join("restored")
                .join(format!("panel-snapshot-{}.sqlite", Uuid::new_v4()));
            if let Err(e) = fs::copy(&panel_snap, keep_path) {
                tracing::warn!("面板数据库已导入，保留审计副本失败: {e}");
            }
            format!(
                "、面板配置 {} 项（防火墙 {} / 计划任务 {} / 命令收藏 {} / 白名单 {} / 虚拟环境 {} / 设置 {}）",
                panel_db_stats.total(),
                panel_db_stats.firewall_rules,
                panel_db_stats.cron_jobs,
                panel_db_stats.snippets,
                panel_db_stats.whitelist,
                panel_db_stats.venvs,
                panel_db_stats.settings
            )
        } else {
            String::new()
        };
        let custom_note = if imported_custom > 0 {
            format!("、自定义路径 {}", imported_custom)
        } else {
            String::new()
        };
        Ok(format!(
            "原地恢复与路径归位完成（已还原：网站 {}、Docker 工作区 {}、SSL 证书 {}{}{}）",
            imported_sites, imported_docker, imported_ssl, custom_note, db_note
        ))
    } else {
        Ok(format!(
            "恢复完成：文件已解压至 {}（已还原记录：网站 {}、Docker {}、SSL {}）",
            files::normalize_display_path(&extract_root),
            imported_sites,
            imported_docker,
            imported_ssl
        ))
    }
}

/// Only archives without a recorded type require inference.
fn legacy_single_file(src_custom: &Path, dst_custom: &Path) -> Option<PathBuf> {
    if !src_custom.is_dir() {
        return if src_custom.is_file() {
            Some(src_custom.to_path_buf())
        } else {
            None
        };
    }
    let expected_name = dst_custom.file_name()?;
    let direct_match = src_custom.join(expected_name);
    // Legacy backup heuristic: `custom/{idx}` contains ONLY a single file matching `dst_custom`'s exact filename
    // and `dst_custom` is not already an existing directory.
    if !dst_custom.is_dir()
        && direct_match.is_file()
        && let Ok(mut rd) = fs::read_dir(src_custom)
        && let Some(Ok(first)) = rd.next()
        && first.file_name() == expected_name
        && rd.next().is_none()
    {
        return Some(direct_match);
    }
    None
}

fn copy_dir_overwrite(src: &Path, dst: &Path) -> std::io::Result<()> {
    let rd = fs::read_dir(src)?;
    fs::create_dir_all(dst)?;
    for entry in rd {
        let entry = entry?;
        let sp = entry.path();
        let dp = dst.join(entry.file_name());
        if entry.file_type()?.is_dir() {
            copy_dir_overwrite(&sp, &dp)?;
        } else {
            fs::copy(sp, dp)?;
        }
    }
    Ok(())
}

fn append_bytes<W: std::io::Write>(
    tar: &mut TarBuilder<W>,
    path: &str,
    data: &[u8],
) -> Result<(), AppError> {
    let mut header = Header::new_gnu();
    header.set_size(data.len() as u64);
    header.set_mode(0o644);
    header.set_cksum();
    tar.append_data(&mut header, path, data)
        .map_err(|e| AppError::Internal(format!("写入归档条目 {} 失败: {}", path, e)))
}

fn compute_file_sha256(path: &Path) -> Result<String, AppError> {
    let mut f =
        File::open(path).map_err(|e| AppError::Internal(format!("读取校验文件失败: {}", e)))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 32768];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| AppError::Internal(format!("计算校验和失败: {}", e)))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rotation_keeps_other_jobs_and_manual_archives() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(&dir.path().join("db")).unwrap();
        let input = dir.path().join("app");
        fs::create_dir(&input).unwrap();
        fs::write(input.join("data"), "data").unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&input, input.join("cycle")).unwrap();
        let req = CreateBackupRequest {
            name: Some("shared".into()),
            custom_dirs: vec![input.display().to_string()],
            website_ids: vec![],
            docker_project_ids: vec![],
            ssl_cert_ids: vec![],
            include_panel_db: false,
            target_repo: None,
        };
        let first = create_archive(dir.path(), &db, &req, Some("site")).unwrap();
        for job in [Some("site2"), None, Some("site")] {
            create_archive(dir.path(), &db, &req, job).unwrap();
        }
        let expired = db.expired_backup_paths("site", 1).unwrap();
        assert_eq!(expired, vec![(first.id, first.file_path.clone())]);
        let gz = flate2::read::GzDecoder::new(fs::File::open(first.file_path).unwrap());
        let mut archive = tar::Archive::new(gz);
        assert!(
            archive
                .entries()
                .unwrap()
                .all(|e| !e.unwrap().path().unwrap().ends_with("cycle"))
        );
    }

    #[test]
    fn wal_snapshot_and_in_place_restore_relocate_files_accurately() {
        let src_dir = tempfile::tempdir().expect("src dir");
        let src_db = Database::open(&src_dir.path().join("zmpanel.db")).expect("open src db");
        src_db
            .set_setting("nginx_security_config", r#"{"client_max_body_mb":128}"#)
            .unwrap();
        src_db.set_setting("security_entry", "/src_secret").unwrap();
        src_db
            .upsert_firewall_rule(&zmpanel_core::FirewallRule {
                id: "fw-1".into(),
                port: "11010".into(),
                protocol: "both".into(),
                action: "allow".into(),
                source: "any".into(),
                remark: "EasyTier".into(),
                enabled: true,
                created_at: 1,
            })
            .unwrap();

        let custom_single_file = src_dir.path().join("my_custom.conf");
        fs::write(&custom_single_file, "port=9999\n").unwrap();

        let site_root = src_dir.path().join("site_src");
        fs::create_dir_all(&site_root).unwrap();
        fs::write(site_root.join("app.py"), "print('hello')").unwrap();
        let site = WebsiteRecord {
            id: "s1".into(),
            name: "py-demo".into(),
            kind: zmpanel_core::WebsiteKind::Python,
            domains: vec!["py.test".into()],
            listen_port: 8001,
            root_dir: files::normalize_display_path(&site_root),
            start_cmd: "python app.py".into(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: None,
            websocket_enabled: false,
            spa_fallback: false,
            ssl_cert_id: None,
            force_https: false,
            auto_restart: true,
            desired_running: false,
            client_max_body_mb: None,
            custom_nginx: None,
            remark: String::new(),
            created_at: 1,
            updated_at: 1,
        };
        src_db.upsert_website(&site).unwrap();

        let cert = crate::ssl::generate_self_signed_certificate(
            &src_dir.path().join("ssl"),
            "cert1",
            &["py.test".to_string()],
            30,
            "",
        )
        .unwrap();
        src_db.upsert_ssl_cert(&cert).unwrap();

        let bk = create_backup_archive(
            src_dir.path(),
            &src_db,
            &CreateBackupRequest {
                name: Some("mig-test".into()),
                website_ids: vec!["s1".into()],
                docker_project_ids: vec![],
                ssl_cert_ids: vec![cert.id.clone()],
                custom_dirs: vec![files::normalize_display_path(&custom_single_file)],
                include_panel_db: true,
                target_repo: Some("local".into()),
            },
        )
        .expect("create archive");

        // Remove original site & custom single file and restore onto a brand-new destination node!
        fs::remove_dir_all(&site_root).unwrap();
        fs::remove_file(&custom_single_file).unwrap();
        let dst_dir = tempfile::tempdir().expect("dst dir");
        let dst_db = Database::open(&dst_dir.path().join("zmpanel.db")).expect("open dst db");
        dst_db.set_setting("security_entry", "/dst_keep").unwrap();

        let msg =
            restore_backup_archive(&bk, dst_dir.path(), &dst_db, None).expect("restore in-place");
        assert!(msg.contains("原地恢复"));
        assert!(msg.contains("面板配置"));
        assert_eq!(
            fs::read_to_string(site_root.join("app.py")).unwrap(),
            "print('hello')"
        );

        // Single custom file must be restored as a regular file, NEVER as a directory!
        assert!(
            custom_single_file.is_file(),
            "custom single file must restore as a file, not a dir"
        );
        assert_eq!(
            fs::read_to_string(&custom_single_file).unwrap(),
            "port=9999\n"
        );

        // Panel DB portable operational records must be restored without overwriting target's security_entry!
        let restored_fw = dst_db.list_firewall_rules().unwrap();
        assert!(
            restored_fw
                .iter()
                .any(|r| r.id == "fw-1" && r.port == "11010")
        );
        assert_eq!(
            dst_db
                .get_setting("nginx_security_config")
                .unwrap()
                .as_deref(),
            Some(r#"{"client_max_body_mb":128}"#)
        );
        assert_eq!(
            dst_db.get_setting("security_entry").unwrap().as_deref(),
            Some("/dst_keep"),
            "target node's own security_entry must never be overwritten"
        );

        let restored_cert = dst_db.get_ssl_cert(&cert.id).unwrap().unwrap();
        assert!(Path::new(&restored_cert.cert_path).is_file());
        assert!(
            restored_cert
                .cert_path
                .contains(&files::normalize_display_path(dst_dir.path()))
        );
    }

    #[test]
    fn restores_explicit_directory_and_service_settings() {
        let base = tempfile::tempdir().unwrap();
        let dir = base.path().join("app");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("app"), "content").unwrap();
        let src = Database::open(&base.path().join("source.sqlite")).unwrap();
        let dst = Database::open(&base.path().join("target.sqlite")).unwrap();
        let keys = [
            "store_redis_config",
            "store_postgres_config",
            "store_mongo_config",
        ];
        for key in keys {
            src.set_setting(key, "{}").unwrap();
        }
        let req = CreateBackupRequest {
            name: None,
            custom_dirs: vec![dir.display().to_string()],
            website_ids: vec![],
            docker_project_ids: vec![],
            ssl_cert_ids: vec![],
            include_panel_db: true,
            target_repo: None,
        };
        let item = create_backup_archive(base.path(), &src, &req).unwrap();
        fs::rename(&dir, base.path().join("original")).unwrap();
        restore_backup_archive(&item, base.path(), &dst, None).unwrap();
        assert!(dir.is_dir());
        assert_eq!(fs::read_to_string(dir.join("app")).unwrap(), "content");
        for key in keys {
            assert_eq!(dst.get_setting(key).unwrap().as_deref(), Some("{}"));
        }
    }
}
