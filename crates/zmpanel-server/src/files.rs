use chrono::Utc;
use flate2::{Compression, read::GzDecoder, write::GzEncoder};
use std::fs::{self, File};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use tar::{Archive as TarArchive, Builder as TarBuilder};
use uuid::Uuid;
use zip::{ZipArchive, ZipWriter, write::SimpleFileOptions};
use zmpanel_core::{AppError, FileEntry, TrashItem};

use crate::db::Database;

const MAX_EDIT_BYTES: u64 = 5 * 1024 * 1024; // 5 MiB

pub fn default_browse_path() -> String {
    #[cfg(windows)]
    {
        std::env::current_dir()
            .map(|p| normalize_display_path(&p))
            .unwrap_or_else(|_| "C:/".to_string())
    }
    #[cfg(not(windows))]
    {
        "/".to_string()
    }
}

pub fn normalize_display_path(p: &Path) -> String {
    let s = p.to_string_lossy().to_string();
    #[cfg(windows)]
    {
        s.strip_prefix(r"\\?\").unwrap_or(&s).replace('\\', "/")
    }
    #[cfg(not(windows))]
    {
        s
    }
}

pub fn resolve_safe_path(raw: &str) -> Result<PathBuf, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(PathBuf::from(default_browse_path()));
    }
    if trimmed.contains('\0') {
        return Err(AppError::BadRequest("路径包含非法空字节".to_string()));
    }
    let path = PathBuf::from(trimmed);
    // Reject explicit parent traversal segments after normalization check
    let mut normalized = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => normalized.push(p.as_os_str()),
            Component::RootDir => normalized.push(comp.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => {
                normalized.pop();
            }
            Component::Normal(seg) => normalized.push(seg),
        }
    }
    if normalized.as_os_str().is_empty() {
        return Ok(PathBuf::from(default_browse_path()));
    }
    Ok(normalized)
}

pub fn list_directory(raw_path: &str) -> Result<(String, Vec<FileEntry>), AppError> {
    let dir = resolve_safe_path(raw_path)?;
    if !dir.exists() {
        return Err(AppError::NotFound(format!(
            "目录不存在: {}",
            normalize_display_path(&dir)
        )));
    }
    if !dir.is_dir() {
        return Err(AppError::BadRequest("目标路径不是目录".to_string()));
    }

    let mut entries = Vec::new();
    let rd = fs::read_dir(&dir)
        .map_err(|e| AppError::Forbidden(format!("无法读取目录: {}", e)))?;

    for item in rd.flatten() {
        let path = item.path();
        let name = item.file_name().to_string_lossy().to_string();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        let is_symlink = meta.file_type().is_symlink();
        let target_meta = if is_symlink {
            fs::metadata(&path).unwrap_or(meta.clone())
        } else {
            meta.clone()
        };
        let modified = target_meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0);
        let (permissions, mode_octal) = format_permissions(&target_meta);

        entries.push(FileEntry {
            name,
            path: normalize_display_path(&path),
            is_dir: target_meta.is_dir(),
            is_symlink,
            size: if target_meta.is_dir() {
                0
            } else {
                target_meta.len()
            },
            modified,
            permissions,
            mode_octal,
        });
    }

    entries.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });

    Ok((normalize_display_path(&dir), entries))
}

#[cfg(unix)]
fn format_permissions(meta: &fs::Metadata) -> (String, String) {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    let mut s = String::with_capacity(9);
    for shift in [6, 3, 0] {
        let bits = (mode >> shift) & 0o7;
        s.push(if bits & 4 != 0 { 'r' } else { '-' });
        s.push(if bits & 2 != 0 { 'w' } else { '-' });
        s.push(if bits & 1 != 0 { 'x' } else { '-' });
    }
    (s, format!("{:03o}", mode))
}

#[cfg(not(unix))]
fn format_permissions(meta: &fs::Metadata) -> (String, String) {
    if meta.permissions().readonly() {
        ("r--r--r--".to_string(), "444".to_string())
    } else {
        ("rw-rw-rw-".to_string(), "666".to_string())
    }
}

pub fn read_text_file(raw_path: &str) -> Result<(String, u64), AppError> {
    let path = resolve_safe_path(raw_path)?;
    let meta = fs::metadata(&path)
        .map_err(|_| AppError::NotFound(format!("文件不存在: {}", raw_path)))?;
    if meta.is_dir() {
        return Err(AppError::BadRequest("不能直接以文本方式打开目录".to_string()));
    }
    if meta.len() > MAX_EDIT_BYTES {
        return Err(AppError::BadRequest(format!(
            "文件过大（{} MB），在线编辑限制 5 MB 以内，请下载查看",
            meta.len() / (1024 * 1024)
        )));
    }
    let bytes = fs::read(&path)
        .map_err(|e| AppError::Forbidden(format!("读取文件失败: {}", e)))?;
    // Heuristic binary check: presence of NUL bytes in first 8KB
    let probe_len = bytes.len().min(8192);
    if bytes[..probe_len].contains(&0) {
        return Err(AppError::BadRequest(
            "检测到二进制文件，不支持在线文本编辑".to_string(),
        ));
    }
    let content = String::from_utf8(bytes)
        .map_err(|_| AppError::BadRequest("文件不是有效的 UTF-8 文本编码".to_string()))?;
    Ok((content, meta.len()))
}

pub fn write_text_file(raw_path: &str, content: &str) -> Result<(), AppError> {
    let path = resolve_safe_path(raw_path)?;
    if let Some(parent) = path.parent()
        && !parent.exists()
    {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Forbidden(format!("创建父目录失败: {}", e)))?;
    }
    fs::write(&path, content.as_bytes())
        .map_err(|e| AppError::Forbidden(format!("保存文件失败: {}", e)))?;
    Ok(())
}

pub fn create_entry(raw_path: &str, is_dir: bool) -> Result<(), AppError> {
    let path = resolve_safe_path(raw_path)?;
    if path.exists() {
        return Err(AppError::Conflict("目标路径已存在".to_string()));
    }
    if is_dir {
        fs::create_dir_all(&path)
            .map_err(|e| AppError::Forbidden(format!("创建目录失败: {}", e)))?;
    } else {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::Forbidden(format!("创建父目录失败: {}", e)))?;
        }
        File::create(&path)
            .map_err(|e| AppError::Forbidden(format!("创建文件失败: {}", e)))?;
    }
    Ok(())
}

pub fn rename_entry(from_raw: &str, to_raw: &str) -> Result<(), AppError> {
    let from = resolve_safe_path(from_raw)?;
    let to = resolve_safe_path(to_raw)?;
    if !from.exists() {
        return Err(AppError::NotFound("源文件或目录不存在".to_string()));
    }
    if to.exists() {
        return Err(AppError::Conflict("目标路径已存在".to_string()));
    }
    if let Some(parent) = to.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Forbidden(format!("创建目标目录失败: {}", e)))?;
    }
    fs::rename(&from, &to).map_err(|e| AppError::Forbidden(format!("重命名/移动失败: {}", e)))
}

pub fn copy_entry(from_raw: &str, to_raw: &str) -> Result<(), AppError> {
    let from = resolve_safe_path(from_raw)?;
    let to = resolve_safe_path(to_raw)?;
    if !from.exists() {
        return Err(AppError::NotFound("源文件或目录不存在".to_string()));
    }
    if to.exists() {
        return Err(AppError::Conflict("目标路径已存在".to_string()));
    }
    copy_recursive(&from, &to)
}

fn copy_recursive(from: &Path, to: &Path) -> Result<(), AppError> {
    if from.is_dir() {
        fs::create_dir_all(to)
            .map_err(|e| AppError::Forbidden(format!("创建目录失败: {}", e)))?;
        for entry in fs::read_dir(from)
            .map_err(|e| AppError::Forbidden(format!("读取源目录失败: {}", e)))?
        {
            let entry = entry.map_err(|e| AppError::Internal(e.to_string()))?;
            copy_recursive(&entry.path(), &to.join(entry.file_name()))?;
        }
    } else {
        if let Some(parent) = to.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| AppError::Forbidden(format!("创建目标目录失败: {}", e)))?;
        }
        fs::copy(from, to).map_err(|e| AppError::Forbidden(format!("复制文件失败: {}", e)))?;
    }
    Ok(())
}

pub fn move_to_trash(raw_path: &str, trash_dir: &Path, db: &Database) -> Result<TrashItem, AppError> {
    let path = resolve_safe_path(raw_path)?;
    if !path.exists() {
        return Err(AppError::NotFound("目标不存在".to_string()));
    }
    let meta = fs::symlink_metadata(&path)
        .map_err(|e| AppError::Forbidden(format!("无法读取元信息: {}", e)))?;
    let name = path
        .file_name()
        .map(|s| s.to_string_lossy().to_string())
        .ok_or_else(|| AppError::BadRequest("禁止删除根目录".to_string()))?;

    fs::create_dir_all(trash_dir)
        .map_err(|e| AppError::Internal(format!("初始化回收站失败: {}", e)))?;

    let id = Uuid::new_v4().to_string();
    let dest = trash_dir.join(&id);
    if fs::rename(&path, &dest).is_err() {
        // Fallback across filesystems: copy then delete
        copy_recursive(&path, &dest)?;
        if meta.is_dir() {
            fs::remove_dir_all(&path)
                .map_err(|e| AppError::Forbidden(format!("移除原目录失败: {}", e)))?;
        } else {
            fs::remove_file(&path)
                .map_err(|e| AppError::Forbidden(format!("移除原文件失败: {}", e)))?;
        }
    }

    let item = TrashItem {
        id,
        original_path: normalize_display_path(&path),
        name,
        is_dir: meta.is_dir(),
        size: if meta.is_dir() { 0 } else { meta.len() },
        deleted_at: Utc::now().timestamp(),
    };
    db.insert_trash_item(&item)
        .map_err(|e| AppError::Internal(format!("记录回收站失败: {}", e)))?;
    Ok(item)
}

pub fn restore_trash_item(id: &str, trash_dir: &Path, db: &Database) -> Result<String, AppError> {
    let item = db
        .get_trash_item(id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound("回收站条目不存在".to_string()))?;
    let src = trash_dir.join(&item.id);
    if !src.exists() {
        let _ = db.delete_trash_item(id);
        return Err(AppError::NotFound("回收站文件已丢失".to_string()));
    }
    let dst = PathBuf::from(&item.original_path);
    if dst.exists() {
        return Err(AppError::Conflict(format!(
            "原路径 {} 已存在同名文件，请先处理后再还原",
            item.original_path
        )));
    }
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Forbidden(format!("创建原目录失败: {}", e)))?;
    }
    if fs::rename(&src, &dst).is_err() {
        copy_recursive(&src, &dst)?;
        if src.is_dir() {
            let _ = fs::remove_dir_all(&src);
        } else {
            let _ = fs::remove_file(&src);
        }
    }
    db.delete_trash_item(id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(item.original_path)
}

pub fn delete_trash_item(id: &str, trash_dir: &Path, db: &Database) -> Result<(), AppError> {
    let src = trash_dir.join(id);
    if src.exists() {
        if src.is_dir() {
            fs::remove_dir_all(&src)
                .map_err(|e| AppError::Internal(format!("删除回收站目录失败: {}", e)))?;
        } else {
            fs::remove_file(&src)
                .map_err(|e| AppError::Internal(format!("删除回收站文件失败: {}", e)))?;
        }
    }
    db.delete_trash_item(id)
        .map_err(|e| AppError::Internal(e.to_string()))
}

pub fn empty_trash(trash_dir: &Path, db: &Database) -> Result<(), AppError> {
    if trash_dir.exists() {
        fs::remove_dir_all(trash_dir)
            .map_err(|e| AppError::Internal(format!("清空回收站目录失败: {}", e)))?;
        fs::create_dir_all(trash_dir)
            .map_err(|e| AppError::Internal(format!("重建回收站目录失败: {}", e)))?;
    }
    db.clear_trash_items()
        .map_err(|e| AppError::Internal(e.to_string()))
}

pub fn delete_permanently(raw_path: &str) -> Result<(), AppError> {
    let path = resolve_safe_path(raw_path)?;
    if path.file_name().is_none() {
        return Err(AppError::BadRequest("禁止删除根目录".to_string()));
    }
    if !path.exists() {
        return Err(AppError::NotFound("路径不存在".to_string()));
    }
    if path.is_dir() {
        fs::remove_dir_all(&path)
            .map_err(|e| AppError::Forbidden(format!("彻底删除目录失败: {}", e)))
    } else {
        fs::remove_file(&path)
            .map_err(|e| AppError::Forbidden(format!("彻底删除文件失败: {}", e)))
    }
}

#[cfg(unix)]
pub fn chmod_entry(raw_path: &str, mode_octal: &str) -> Result<(), AppError> {
    use std::os::unix::fs::PermissionsExt;
    let path = resolve_safe_path(raw_path)?;
    let mode = u32::from_str_radix(mode_octal.trim(), 8)
        .map_err(|_| AppError::BadRequest("权限格式错误，应为 3~4 位八进制数（如 755）".to_string()))?;
    if mode > 0o7777 {
        return Err(AppError::BadRequest("权限超出有效范围".to_string()));
    }
    fs::set_permissions(&path, fs::Permissions::from_mode(mode))
        .map_err(|e| AppError::Forbidden(format!("修改权限失败: {}", e)))
}

#[cfg(not(unix))]
pub fn chmod_entry(_raw_path: &str, _mode_octal: &str) -> Result<(), AppError> {
    Err(AppError::BadRequest(
        "POSIX 权限修改仅支持 Linux 环境".to_string(),
    ))
}

pub fn compress_entries(sources: &[String], dest_raw: &str) -> Result<String, AppError> {
    if sources.is_empty() {
        return Err(AppError::BadRequest("请至少选择一个待压缩文件或目录".to_string()));
    }
    let dest = resolve_safe_path(dest_raw)?;
    if let Some(parent) = dest.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| AppError::Forbidden(format!("创建目标目录失败: {}", e)))?;
    }
    let lower = dest.to_string_lossy().to_lowercase();
    let src_paths: Vec<PathBuf> = sources
        .iter()
        .map(|s| resolve_safe_path(s))
        .collect::<Result<_, _>>()?;
    for p in &src_paths {
        if !p.exists() {
            return Err(AppError::NotFound(format!(
                "待压缩路径不存在: {}",
                normalize_display_path(p)
            )));
        }
    }

    if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        let tar_gz = File::create(&dest)
            .map_err(|e| AppError::Forbidden(format!("创建压缩包失败: {}", e)))?;
        let enc = GzEncoder::new(tar_gz, Compression::default());
        let mut tar = TarBuilder::new(enc);
        for src in &src_paths {
            let name = src
                .file_name()
                .ok_or_else(|| AppError::BadRequest("无效源路径".to_string()))?;
            if src.is_dir() {
                tar.append_dir_all(name, src)
                    .map_err(|e| AppError::Internal(format!("写入目录到 tar.gz 失败: {}", e)))?;
            } else {
                tar.append_path_with_name(src, name)
                    .map_err(|e| AppError::Internal(format!("写入文件到 tar.gz 失败: {}", e)))?;
            }
        }
        let enc = tar
            .into_inner()
            .map_err(|e| AppError::Internal(format!("完成 tar 归档失败: {}", e)))?;
        enc.finish()
            .map_err(|e| AppError::Internal(format!("完成 gzip 压缩失败: {}", e)))?;
    } else if lower.ends_with(".zip") {
        let file = File::create(&dest)
            .map_err(|e| AppError::Forbidden(format!("创建 zip 失败: {}", e)))?;
        let mut zip = ZipWriter::new(file);
        let options = SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
        for src in &src_paths {
            let base = src.parent().unwrap_or_else(|| Path::new(""));
            add_path_to_zip(&mut zip, src, base, options)?;
        }
        zip.finish()
            .map_err(|e| AppError::Internal(format!("完成 zip 压缩失败: {}", e)))?;
    } else {
        return Err(AppError::BadRequest(
            "仅支持 .zip 或 .tar.gz / .tgz 格式压缩".to_string(),
        ));
    }

    Ok(normalize_display_path(&dest))
}

fn add_path_to_zip(
    zip: &mut ZipWriter<File>,
    path: &Path,
    base: &Path,
    options: SimpleFileOptions,
) -> Result<(), AppError> {
    let rel = path.strip_prefix(base).unwrap_or(path);
    let rel_str = rel.to_string_lossy().replace('\\', "/");
    if path.is_dir() {
        let dir_name = format!("{}/", rel_str.trim_end_matches('/'));
        zip.add_directory(&dir_name, options)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        for entry in fs::read_dir(path)
            .map_err(|e| AppError::Forbidden(format!("读取目录失败: {}", e)))?
        {
            let entry = entry.map_err(|e| AppError::Internal(e.to_string()))?;
            add_path_to_zip(zip, &entry.path(), base, options)?;
        }
    } else {
        zip.start_file(&rel_str, options)
            .map_err(|e| AppError::Internal(e.to_string()))?;
        let mut f = File::open(path)
            .map_err(|e| AppError::Forbidden(format!("打开文件失败: {}", e)))?;
        let mut buf = [0u8; 32768];
        loop {
            let n = f.read(&mut buf).map_err(|e| AppError::Internal(e.to_string()))?;
            if n == 0 {
                break;
            }
            zip.write_all(&buf[..n])
                .map_err(|e| AppError::Internal(e.to_string()))?;
        }
    }
    Ok(())
}

/// Validate that a relative archive path stays strictly inside the extraction root.
fn validate_archive_rel_path(rel: &Path) -> Result<(), AppError> {
    if rel.is_absolute()
        || rel
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::Prefix(_)))
    {
        return Err(AppError::Forbidden(
            "检测到恶意压缩包路径穿越，已拦截".to_string(),
        ));
    }
    Ok(())
}

/// Validate that a symlink or hardlink target inside a tar archive cannot escape `canon_dest`.
fn validate_tar_link_target(
    entry_rel: &Path,
    link_target: &Path,
    is_symlink: bool,
) -> Result<(), AppError> {
    if link_target.is_absolute()
        || link_target
            .components()
            .any(|c| matches!(c, Component::Prefix(_)))
    {
        return Err(AppError::Forbidden(
            "检测到指向解压目录外部的绝对符号/硬链接，已拦截".to_string(),
        ));
    }
    // Resolve target path virtually relative to archive root (for hardlinks) or entry parent dir (for symlinks)
    let mut depth: isize = 0;
    if is_symlink && let Some(parent) = entry_rel.parent() {
        for comp in parent.components() {
            if matches!(comp, Component::Normal(_)) {
                depth += 1;
            }
        }
    }
    for comp in link_target.components() {
        match comp {
            Component::CurDir => {}
            Component::Normal(_) => depth += 1,
            Component::ParentDir => {
                depth -= 1;
                if depth < 0 {
                    return Err(AppError::Forbidden(
                        "检测到通过符号/硬链接逃逸解压目录的恶意归档，已拦截".to_string(),
                    ));
                }
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(AppError::Forbidden(
                    "检测到非法链接目标，已拦截".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Verify no existing path component between `canon_dest` and `rel` is a symlink.
fn ensure_no_symlink_components(canon_dest: &Path, rel: &Path) -> Result<(), AppError> {
    let mut cur = canon_dest.to_path_buf();
    for comp in rel.components() {
        if let Component::Normal(seg) = comp {
            cur.push(seg);
            if let Ok(meta) = fs::symlink_metadata(&cur)
                && meta.file_type().is_symlink()
            {
                return Err(AppError::Forbidden(
                    "检测到解压路径穿过符号链接，已拦截".to_string(),
                ));
            }
        }
    }
    Ok(())
}

/// Safely extract a `.tar.gz` / `.tgz` archive into `canon_dest` using `Entry::unpack_in`
/// while blocking path traversal, external symlinks/hardlinks, and device nodes.
pub fn safe_extract_tar_gz(archive_path: &Path, canon_dest: &Path) -> Result<(), AppError> {
    let file = File::open(archive_path)
        .map_err(|e| AppError::Forbidden(format!("打开压缩包失败: {}", e)))?;
    let gz = GzDecoder::new(file);
    let mut archive = TarArchive::new(gz);
    for entry_res in archive
        .entries()
        .map_err(|e| AppError::BadRequest(format!("无效的 tar.gz 文件: {}", e)))?
    {
        let mut entry = entry_res.map_err(|e| AppError::Internal(e.to_string()))?;
        let rel = entry
            .path()
            .map_err(|e| AppError::BadRequest(e.to_string()))?
            .into_owned();
        validate_archive_rel_path(&rel)?;

        let etype = entry.header().entry_type();
        if etype.is_block_special() || etype.is_character_special() || etype.is_fifo() {
            return Err(AppError::Forbidden(
                "压缩包包含非法设备/管道节点条目，已拦截".to_string(),
            ));
        }
        if etype.is_symlink() || etype.is_hard_link() {
            let link_target = entry
                .link_name()
                .map_err(|e| AppError::BadRequest(format!("读取归档链接目标失败: {}", e)))?
                .ok_or_else(|| AppError::Forbidden("归档链接缺少目标路径，已拦截".to_string()))?
                .into_owned();
            validate_tar_link_target(&rel, &link_target, etype.is_symlink())?;
        }
        // Reject writing through any previously extracted symlink in parent components
        if let Some(parent) = rel.parent() {
            ensure_no_symlink_components(canon_dest, parent)?;
        }

        // Rely strictly on `unpack_in` (never pre-creating parents via `canon_dest.join(&rel)`)
        let unpacked = entry
            .unpack_in(canon_dest)
            .map_err(|e| AppError::Forbidden(format!("安全解压 tar 条目失败（可能存在路径越界或非法链接）: {}", e)))?;
        if !unpacked {
            return Err(AppError::Forbidden(
                "检测到恶意 tar 越界条目（unpack_in 已拒绝），中止解压".to_string(),
            ));
        }
    }
    Ok(())
}

pub fn extract_archive(archive_raw: &str, dest_dir_raw: &str) -> Result<String, AppError> {
    let archive_path = resolve_safe_path(archive_raw)?;
    let dest_dir = resolve_safe_path(dest_dir_raw)?;
    if !archive_path.is_file() {
        return Err(AppError::NotFound("压缩包文件不存在".to_string()));
    }
    fs::create_dir_all(&dest_dir)
        .map_err(|e| AppError::Forbidden(format!("创建解压目录失败: {}", e)))?;
    let canon_dest = fs::canonicalize(&dest_dir)
        .map_err(|e| AppError::Internal(format!("解析解压目录失败: {}", e)))?;

    let lower = archive_path.to_string_lossy().to_lowercase();
    if lower.ends_with(".zip") {
        let file = File::open(&archive_path)
            .map_err(|e| AppError::Forbidden(format!("打开压缩包失败: {}", e)))?;
        let mut archive = ZipArchive::new(file)
            .map_err(|e| AppError::BadRequest(format!("无效的 zip 文件: {}", e)))?;
        for i in 0..archive.len() {
            let mut entry = archive
                .by_index(i)
                .map_err(|e| AppError::Internal(e.to_string()))?;
            let Some(enclosed) = entry.enclosed_name() else {
                return Err(AppError::Forbidden(
                    "检测到恶意压缩包路径穿越（Zip Slip），已拦截".to_string(),
                ));
            };
            // Block zip symlink entries or writing through an existing symlink
            if entry
                .unix_mode()
                .is_some_and(|m| (m & 0o170000) == 0o120000)
            {
                return Err(AppError::Forbidden(
                    "为防止符号链接越界攻击，已拦截 zip 中的符号链接条目".to_string(),
                ));
            }
            ensure_no_symlink_components(&canon_dest, &enclosed)?;
            let out_path = canon_dest.join(enclosed);
            if entry.is_dir() {
                fs::create_dir_all(&out_path)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            } else {
                if let Some(parent) = out_path.parent() {
                    fs::create_dir_all(parent)
                        .map_err(|e| AppError::Internal(e.to_string()))?;
                }
                let mut outfile = File::create(&out_path)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
                std::io::copy(&mut entry, &mut outfile)
                    .map_err(|e| AppError::Internal(e.to_string()))?;
            }
        }
    } else if lower.ends_with(".tar.gz") || lower.ends_with(".tgz") {
        safe_extract_tar_gz(&archive_path, &canon_dest)?;
    } else {
        return Err(AppError::BadRequest(
            "仅支持解压 .zip 或 .tar.gz / .tgz 格式".to_string(),
        ));
    }

    Ok(normalize_display_path(&dest_dir))
}

/// Read at most `max_bytes` from the end of `path` using `SeekFrom::End`, keeping RAM strictly bounded
/// even when log files grow to hundreds of megabytes on 256MB NAT VPS.
/// Automatically skips any truncated partial first line when seeking into the middle of the file.
pub fn read_file_tail_string(path: &Path, max_bytes: u64) -> std::io::Result<(String, u64)> {
    let mut f = File::open(path)?;
    let total_len = f.metadata()?.len();
    if total_len == 0 || max_bytes == 0 {
        return Ok((String::new(), total_len));
    }
    let seeked = if total_len > max_bytes {
        f.seek(SeekFrom::End(-(max_bytes as i64)))?;
        true
    } else {
        false
    };
    let cap = total_len.min(max_bytes) as usize;
    let mut buf = Vec::with_capacity(cap);
    f.read_to_end(&mut buf)?;

    let slice = if seeked {
        match buf.iter().position(|&b| b == b'\n') {
            Some(pos) if pos + 1 < buf.len() => &buf[pos + 1..],
            _ => &buf[..],
        }
    } else {
        &buf[..]
    };
    Ok((String::from_utf8_lossy(slice).into_owned(), total_len))
}

/// Read up to the last `max_lines` complete lines from the tail `max_bytes` window of `path`.
pub fn read_file_tail_lines(path: &Path, max_bytes: u64, max_lines: usize) -> Vec<String> {
    let Ok((text, _)) = read_file_tail_string(path, max_bytes) else {
        return vec![];
    };
    let all: Vec<&str> = text.lines().collect();
    let start = all.len().saturating_sub(max_lines);
    all[start..].iter().map(|s| (*s).to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tail_reader_seeks_without_loading_whole_file_or_breaking_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let log_path = dir.path().join("huge.log");
        let mut f = File::create(&log_path).expect("create");
        for i in 0..5000 {
            writeln!(f, "2026-12-05T12:00:00Z line-number-{:05} payload=abcdefghij", i).unwrap();
        }
        f.flush().unwrap();

        let lines = read_file_tail_lines(&log_path, 16 * 1024, 25);
        assert_eq!(lines.len(), 25);
        assert!(lines.first().unwrap().starts_with("2026-12-05T12:00:00Z line-number-04975"));
        assert!(lines.last().unwrap().starts_with("2026-12-05T12:00:00Z line-number-04999"));
    }

    #[test]
    fn tar_extract_blocks_symlink_escape_outside_target_dir() {
        let dir = tempfile::tempdir().expect("tempdir");
        let outside = dir.path().join("outside");
        let dest = dir.path().join("dest");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(&dest).unwrap();

        let malicious_tar = dir.path().join("evil.tar.gz");
        {
            let f = File::create(&malicious_tar).unwrap();
            let gz = GzEncoder::new(f, Compression::default());
            let mut tb = TarBuilder::new(gz);

            // Entry 1: symlink `escape -> ../outside`
            let mut link_hdr = tar::Header::new_gnu();
            link_hdr.set_entry_type(tar::EntryType::Symlink);
            link_hdr.set_size(0);
            link_hdr.set_mode(0o777);
            link_hdr.set_cksum();
            tb.append_link(&mut link_hdr, "escape", "../outside").unwrap();

            // Entry 2: file written via `escape/pwned.txt`
            let payload = b"hacked";
            let mut file_hdr = tar::Header::new_gnu();
            file_hdr.set_entry_type(tar::EntryType::Regular);
            file_hdr.set_size(payload.len() as u64);
            file_hdr.set_mode(0o644);
            file_hdr.set_cksum();
            tb.append_data(&mut file_hdr, "escape/pwned.txt", &payload[..]).unwrap();

            let gz = tb.into_inner().unwrap();
            gz.finish().unwrap();
        }

        let res = extract_archive(
            &normalize_display_path(&malicious_tar),
            &normalize_display_path(&dest),
        );
        assert!(res.is_err(), "tar symlink escape must be blocked");
        assert!(
            !outside.join("pwned.txt").exists(),
            "outside directory must remain completely untouched"
        );
    }
}
