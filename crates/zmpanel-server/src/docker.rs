use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use zmpanel_core::{
    AppError, DockerContainerInfo, DockerImageInfo, DockerProject, DockerStatusResponse,
};

use crate::files;
use crate::runtime_env;

pub fn check_docker_status() -> DockerStatusResponse {
    let ver = Command::new("docker")
        .args(["version", "--format", "{{.Server.Version}}"])
        .output();

    match ver {
        Ok(out) if out.status.success() => {
            let version = String::from_utf8_lossy(&out.stdout).trim().to_string();
            let compose_ok = Command::new("docker")
                .args(["compose", "version"])
                .output()
                .map(|o| o.status.success())
                .unwrap_or(false);
            let env = runtime_env::detect_runtime_env(true);
            let message = match env.docker_mode.as_str() {
                "dood" => "Docker 引擎可用（DooD 模式：通过宿主机 docker.sock 运行）".to_string(),
                "dind" => "Docker 引擎可用（容器内嵌套 DinD 模式）".to_string(),
                _ => "Docker 引擎运行正常".to_string(),
            };
            DockerStatusResponse {
                available: true,
                version: if version.is_empty() {
                    "已运行".to_string()
                } else {
                    version
                },
                compose_available: compose_ok,
                message,
                env,
            }
        }
        Ok(out) => {
            let stderr = String::from_utf8_lossy(&out.stderr).trim().to_string();
            let env = runtime_env::detect_runtime_env(false);
            let message = if !env.docker_nesting_supported {
                env.docker_nesting_reason.clone()
            } else if stderr.is_empty() {
                "Docker 守护进程未启动或无访问权限".to_string()
            } else {
                stderr
            };
            DockerStatusResponse {
                available: false,
                version: String::new(),
                compose_available: false,
                message,
                env,
            }
        }
        Err(_) => {
            let env = runtime_env::detect_runtime_env(false);
            let message = if !env.docker_nesting_supported {
                env.docker_nesting_reason.clone()
            } else {
                "当前服务器未安装 Docker（低内存 NAT 鸡可按需保持未安装）".to_string()
            };
            DockerStatusResponse {
                available: false,
                version: String::new(),
                compose_available: false,
                message,
                env,
            }
        }
    }
}

/// Install Docker Engine & Compose natively via distribution package manager (Debian/Ubuntu/Alpine).
/// Blocks installation on unprivileged Docker/OpenVZ/non-nesting LXC containers.
pub fn install_docker_engine() -> Result<String, AppError> {
    #[cfg(not(target_os = "linux"))]
    {
        return Err(AppError::BadRequest(
            "一键安装 Docker 引擎仅支持 Debian / Ubuntu / Alpine Linux 服务器".to_string(),
        ));
    }

    #[cfg(target_os = "linux")]
    {
        let env = runtime_env::detect_runtime_env(false);
        if !env.docker_nesting_supported {
            return Err(AppError::Forbidden(format!(
                "已拦截安装：{}（{}）",
                env.virt_label, env.docker_nesting_reason
            )));
        }

        let os = crate::store::detect_os_family();
        let mut logs = Vec::new();

        if os == "alpine" {
            let out = Command::new("apk")
                .args(["add", "--no-cache", "docker", "docker-cli-compose"])
                .output()
                .map_err(|e| AppError::Internal(format!("执行 apk 安装 Docker 失败: {}", e)))?;
            logs.push(format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
            if !out.status.success() {
                return Err(AppError::BadRequest(format!(
                    "Alpine 安装 Docker 失败:\n{}",
                    logs.join("\n").trim()
                )));
            }
            let _ = Command::new("rc-update")
                .args(["add", "docker", "default"])
                .output();
            let _ = Command::new("rc-service")
                .args(["docker", "start"])
                .output();
        } else {
            let _ = Command::new("apt-get")
                .args(["update", "-qq"])
                .env("DEBIAN_FRONTEND", "noninteractive")
                .output();
            let out = Command::new("apt-get")
                .args(["install", "-y", "docker.io"])
                .env("DEBIAN_FRONTEND", "noninteractive")
                .output()
                .map_err(|e| {
                    AppError::Internal(format!("执行 apt-get 安装 docker.io 失败: {}", e))
                })?;
            logs.push(format!(
                "{}\n{}",
                String::from_utf8_lossy(&out.stdout),
                String::from_utf8_lossy(&out.stderr)
            ));
            if !out.status.success() {
                return Err(AppError::BadRequest(format!(
                    "安装 docker.io 失败:\n{}",
                    logs.join("\n").trim()
                )));
            }

            // Best-effort install Compose plugin (Debian 12/13 & Ubuntu package names vary across releases)
            for compose_pkg in [
                "docker-compose-plugin",
                "docker-compose-v2",
                "docker-compose",
            ] {
                let c_out = Command::new("apt-get")
                    .args(["install", "-y", compose_pkg])
                    .env("DEBIAN_FRONTEND", "noninteractive")
                    .output();
                if let Ok(o) = c_out
                    && o.status.success()
                {
                    logs.push(format!("[zmpanel] 已附带安装 {}", compose_pkg));
                    break;
                }
            }

            let _ = Command::new("systemctl")
                .args(["enable", "--now", "docker"])
                .output();
        }

        let st = check_docker_status();
        logs.push(format!(
            "[zmpanel] 安装完成检测: available={}, version={}, compose={}",
            st.available, st.version, st.compose_available
        ));
        Ok(logs.join("\n").trim().to_string())
    }
}

pub fn list_containers(include_all: bool) -> Result<Vec<DockerContainerInfo>, AppError> {
    let mut args = vec!["ps", "--format", "{{json .}}"];
    if include_all {
        args.insert(1, "-a");
    }
    let out = run_docker(&args, None)?;

    // Fetch live resource stats if available (best effort for running containers)
    let mut stats_map: HashMap<String, (String, String)> = HashMap::new();
    if let Ok(stats_out) = Command::new("docker")
        .args(["stats", "--no-stream", "--format", "{{json .}}"])
        .output()
        && stats_out.status.success()
    {
        let txt = String::from_utf8_lossy(&stats_out.stdout);
        for line in txt.lines() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(line) {
                let id = v["ID"].as_str().unwrap_or("").to_string();
                let name = v["Name"].as_str().unwrap_or("").to_string();
                let cpu = v["CPUPerc"].as_str().unwrap_or("0.00%").to_string();
                let mem = v["MemUsage"].as_str().unwrap_or("-").to_string();
                if !id.is_empty() {
                    stats_map.insert(id, (cpu.clone(), mem.clone()));
                }
                if !name.is_empty() {
                    stats_map.insert(name, (cpu, mem));
                }
            }
        }
    }

    let mut list = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            let id = v["ID"].as_str().unwrap_or("").to_string();
            let name = v["Names"].as_str().unwrap_or("").to_string();
            let (cpu_pct, mem_usage) = stats_map
                .get(&id)
                .or_else(|| stats_map.get(&name))
                .cloned()
                .unwrap_or_else(|| ("-".to_string(), "-".to_string()));
            list.push(DockerContainerInfo {
                id,
                name,
                image: v["Image"].as_str().unwrap_or("").to_string(),
                state: v["State"].as_str().unwrap_or("").to_string(),
                status: v["Status"].as_str().unwrap_or("").to_string(),
                ports: v["Ports"].as_str().unwrap_or("").to_string(),
                created: v["CreatedAt"].as_str().unwrap_or("").to_string(),
                cpu_pct,
                mem_usage,
            });
        }
    }
    Ok(list)
}

pub fn container_action(container_id: &str, action: &str) -> Result<String, AppError> {
    validate_docker_id(container_id)?;
    let args: Vec<&str> = match action {
        "start" => vec!["start", container_id],
        "stop" => vec!["stop", container_id],
        "restart" => vec!["restart", container_id],
        "remove" => vec!["rm", "-f", container_id],
        _ => {
            return Err(AppError::BadRequest(format!(
                "不支持的容器动作: {}",
                action
            )));
        }
    };
    run_docker(&args, None)
}

pub fn container_logs(container_id: &str, tail: usize) -> Result<String, AppError> {
    validate_docker_id(container_id)?;
    let tail_str = tail.clamp(10, 2000).to_string();
    let out = Command::new("docker")
        .args(["logs", "--tail", &tail_str, "--timestamps", container_id])
        .output()
        .map_err(|e| AppError::Internal(format!("执行 docker logs 失败: {}", e)))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    Ok(merge_timestamped_docker_logs(&stdout, &stderr))
}

/// Normalize an RFC3339 UTC timestamp prefix (e.g. `2026-12-15T10:20:30.12Z`) into a fixed-width
/// comparable key (`YYYY-MM-DDTHH:MM:SS.nnnnnnnnn`) so stdout and stderr lines interleave in exact chronological order.
fn extract_docker_log_ts_key(line: &str) -> Option<String> {
    let tok = line.split_whitespace().next()?;
    if tok.len() < 20 || !tok.as_bytes()[4].eq(&b'-') || !tok.as_bytes()[10].eq(&b'T') {
        return None;
    }
    let trimmed = tok.trim_end_matches('Z');
    let (base, frac) = match trimmed.split_once('.') {
        Some((b, f)) => (b, f),
        None => (trimmed, ""),
    };
    if base.len() != 19 {
        return None;
    }
    let frac_digits: String = frac.chars().take_while(|c| c.is_ascii_digit()).collect();
    Some(format!("{}.{:0<9}", base, frac_digits))
}

/// Interleave `docker logs --timestamps` stdout and stderr streams in chronological order
/// while keeping multi-line continuations attached to their parent timestamped entry.
pub fn merge_timestamped_docker_logs(stdout: &str, stderr: &str) -> String {
    if stdout.is_empty() {
        return stderr.to_string();
    }
    if stderr.is_empty() {
        return stdout.to_string();
    }

    struct LogEntry {
        ts_key: String,
        stream_idx: u8,
        seq: usize,
        lines: Vec<String>,
    }

    let collect_stream = |raw: &str, stream_idx: u8| -> Vec<LogEntry> {
        let mut entries: Vec<LogEntry> = Vec::new();
        for (seq, line) in raw.lines().enumerate() {
            if let Some(ts_key) = extract_docker_log_ts_key(line) {
                entries.push(LogEntry {
                    ts_key,
                    stream_idx,
                    seq,
                    lines: vec![line.to_string()],
                });
            } else if let Some(last) = entries.last_mut() {
                last.lines.push(line.to_string());
            } else {
                entries.push(LogEntry {
                    ts_key: String::new(),
                    stream_idx,
                    seq,
                    lines: vec![line.to_string()],
                });
            }
        }
        entries
    };

    let mut all = collect_stream(stdout, 0);
    all.extend(collect_stream(stderr, 1));
    all.sort_by(|a, b| {
        a.ts_key
            .cmp(&b.ts_key)
            .then_with(|| a.stream_idx.cmp(&b.stream_idx))
            .then_with(|| a.seq.cmp(&b.seq))
    });

    all.into_iter()
        .flat_map(|e| e.lines)
        .collect::<Vec<_>>()
        .join("\n")
}

pub fn list_images() -> Result<Vec<DockerImageInfo>, AppError> {
    let out = run_docker(&["images", "--format", "{{json .}}"], None)?;
    let mut list = Vec::new();
    for line in out.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(trimmed) {
            list.push(DockerImageInfo {
                id: v["ID"].as_str().unwrap_or("").to_string(),
                repository: v["Repository"].as_str().unwrap_or("").to_string(),
                tag: v["Tag"].as_str().unwrap_or("").to_string(),
                size: v["Size"].as_str().unwrap_or("").to_string(),
                created: v["CreatedSince"].as_str().unwrap_or("").to_string(),
            });
        }
    }
    Ok(list)
}

pub fn remove_image(image_id: &str) -> Result<String, AppError> {
    validate_docker_id(image_id)?;
    run_docker(&["rmi", "-f", image_id], None)
}

pub fn prune_system() -> Result<String, AppError> {
    run_docker(&["system", "prune", "-f"], None)
}

pub fn init_project_workspace(
    default_base: &Path,
    name: &str,
    custom_dir: Option<&str>,
    compose_content: Option<&str>,
    env_content: Option<&str>,
) -> Result<PathBuf, AppError> {
    let dir = match custom_dir {
        Some(d) if !d.trim().is_empty() => files::resolve_safe_path(d)?,
        _ => {
            let safe_name: String = name
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                        c
                    } else {
                        '-'
                    }
                })
                .collect();
            let slug = safe_name.trim_matches('-');
            let folder = if slug.is_empty() { "project" } else { slug };
            default_base.join(folder)
        }
    };

    fs::create_dir_all(&dir)
        .map_err(|e| AppError::Forbidden(format!("创建 Docker 项目目录失败: {}", e)))?;

    let compose_path = dir.join("docker-compose.yml");
    if let Some(content) = compose_content {
        fs::write(&compose_path, content)
            .map_err(|e| AppError::Forbidden(format!("写入 docker-compose.yml 失败: {}", e)))?;
    } else if !compose_path.exists() {
        let template = format!(
            "services:\n  {name}:\n    image: alpine:latest\n    container_name: {name}\n    restart: unless-stopped\n    command: [\"sleep\", \"infinity\"]\n",
            name = name.to_lowercase().replace(' ', "-")
        );
        fs::write(&compose_path, template)
            .map_err(|e| AppError::Forbidden(format!("写入默认 compose 模板失败: {}", e)))?;
    }

    if let Some(env_txt) = env_content {
        fs::write(dir.join(".env"), env_txt)
            .map_err(|e| AppError::Forbidden(format!("写入 .env 失败: {}", e)))?;
    }

    Ok(dir)
}

pub fn run_compose_action(project: &DockerProject, action: &str) -> Result<String, AppError> {
    let work_dir = files::resolve_safe_path(&project.work_dir)?;
    if !work_dir.is_dir() {
        return Err(AppError::NotFound(format!(
            "项目目录不存在: {}",
            project.work_dir
        )));
    }
    let compose_file = if project.compose_file.trim().is_empty() {
        "docker-compose.yml"
    } else {
        project.compose_file.trim()
    };

    let args: Vec<&str> = match action {
        "up" => vec!["compose", "-f", compose_file, "up", "-d"],
        "up_build" => vec!["compose", "-f", compose_file, "up", "-d", "--build"],
        "pull" => vec!["compose", "-f", compose_file, "pull"],
        "down" => vec!["compose", "-f", compose_file, "down"],
        "restart" => vec!["compose", "-f", compose_file, "restart"],
        "ps" => vec!["compose", "-f", compose_file, "ps"],
        "logs" => vec!["compose", "-f", compose_file, "logs", "--tail", "200"],
        _ => {
            return Err(AppError::BadRequest(format!(
                "不支持的 Compose 动作: {}",
                action
            )));
        }
    };
    run_docker(&args, Some(&work_dir))
}

/// Safely execute a saved `docker ...` deployment command without invoking a shell.
/// Supports multiline `\` continuations and deterministic expansion of `$(pwd)` / `` `pwd` `` / `$PWD` / `${PWD}`.
pub fn run_project_deploy_cmd(project: &DockerProject) -> Result<String, AppError> {
    let work_dir = files::resolve_safe_path(&project.work_dir)?;
    if !work_dir.is_dir() {
        return Err(AppError::NotFound(format!(
            "项目目录不存在: {}",
            project.work_dir
        )));
    }
    let tokens = parse_args(
        &project.deploy_cmd,
        Some(&files::normalize_display_path(&work_dir)),
    )?;
    if tokens.is_empty() {
        return Err(AppError::BadRequest("部署命令不能为空".to_string()));
    }
    let bin = tokens[0].to_lowercase();
    if bin != "docker" && bin != "docker-compose" {
        return Err(AppError::Forbidden(
            "一键部署仅允许以 docker 或 docker-compose 开头的命令（复杂脚本请直接点击「终端」执行）"
                .to_string(),
        ));
    }
    let args: Vec<&str> = tokens[1..].iter().map(|s| s.as_str()).collect();
    let out = Command::new(&tokens[0])
        .args(&args)
        .current_dir(&work_dir)
        .output()
        .map_err(|e| AppError::Internal(format!("执行命令失败: {}", e)))?;

    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    let combined = format!(
        "{}{}",
        stdout,
        if stderr.is_empty() {
            String::new()
        } else {
            format!("\n{}", stderr)
        }
    )
    .trim()
    .to_string();

    if out.status.success() {
        Ok(if combined.is_empty() {
            "命令执行成功".to_string()
        } else {
            combined
        })
    } else {
        Err(AppError::BadRequest(format!(
            "命令返回错误 (exit {}):\n{}",
            out.status.code().unwrap_or(-1),
            combined
        )))
    }
}

fn run_docker(args: &[&str], cwd: Option<&Path>) -> Result<String, AppError> {
    let mut cmd = Command::new("docker");
    cmd.args(args);
    if let Some(dir) = cwd {
        cmd.current_dir(dir);
    }
    let out = cmd.output().map_err(|e| {
        AppError::BadRequest(format!(
            "无法调用 docker 命令（请确认已安装 Docker）: {}",
            e
        ))
    })?;
    let stdout = String::from_utf8_lossy(&out.stdout).to_string();
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    if out.status.success() {
        Ok(if stdout.trim().is_empty() && !stderr.trim().is_empty() {
            stderr
        } else {
            stdout
        })
    } else {
        Err(AppError::BadRequest(format!(
            "Docker 执行失败: {}",
            if stderr.trim().is_empty() {
                stdout.trim()
            } else {
                stderr.trim()
            }
        )))
    }
}

fn validate_docker_id(id: &str) -> Result<(), AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty()
        || trimmed.len() > 128
        || !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.' | ':' | '/'))
    {
        return Err(AppError::BadRequest("无效的容器或镜像标识符".to_string()));
    }
    Ok(())
}

/// Deterministically expand `$(pwd)`, `` `pwd` ``, `${PWD}`, and `$PWD` to the project working directory
/// without invoking a shell. Rejects arbitrary unsupported `$(...)` command substitutions explicitly.
pub fn expand_deploy_cmd_vars(
    tokens: Vec<String>,
    work_dir: &Path,
) -> Result<Vec<String>, AppError> {
    let cwd = files::normalize_display_path(work_dir);
    tokens
        .into_iter()
        .map(|tok| expand_fragment(&tok, &cwd))
        .collect()
}

fn expand_fragment(mut input: &str, cwd: &str) -> Result<String, AppError> {
    let mut out = String::with_capacity(input.len());
    while !input.is_empty() {
        if let Some(rest) = input
            .strip_prefix("$(pwd)")
            .or_else(|| input.strip_prefix("`pwd`"))
            .or_else(|| input.strip_prefix("${PWD}"))
            .or_else(|| {
                input
                    .strip_prefix("$PWD")
                    .filter(|s| !s.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '_'))
            })
        {
            out.push_str(cwd);
            input = rest;
        } else if input.starts_with("$(") || input.starts_with('`') {
            return Err(AppError::BadRequest(
                "仅支持工作目录变量，其他子命令请在终端执行".into(),
            ));
        } else {
            let c = input.chars().next().unwrap();
            out.push(c);
            input = &input[c.len_utf8()..];
        }
    }
    Ok(out)
}

/// Parse a command line string into argv tokens without invoking a shell.
/// Properly handles:
/// - Single & double quotes
/// - Multiline `\` continuations (`\<newline>`, `\<CRLF>`, and trailing spaces after `\` before newline)
/// - Escaped quotes/spaces without breaking Windows drive paths (`C:\app\server.exe`)
pub fn split_command_args(input: &str) -> Result<Vec<String>, AppError> {
    parse_args(input, None)
}

fn parse_args(input: &str, cwd: Option<&str>) -> Result<Vec<String>, AppError> {
    let mut args = Vec::new();
    let mut started = false;
    let mut token = String::new();
    let flush = |fragment: &mut String, out: &mut String, literal: bool| -> Result<(), AppError> {
        if let Some(dir) = cwd.filter(|_| !literal) {
            out.push_str(&expand_fragment(fragment, dir)?);
        } else {
            out.push_str(fragment);
        }
        fragment.clear();
        Ok(())
    };
    let mut current = String::new();
    let mut in_single = false;
    let mut in_double = false;
    let chars: Vec<char> = input.chars().collect();
    let mut i = 0usize;

    while i < chars.len() {
        let c = chars[i];
        match c {
            '\'' if !in_double => {
                flush(&mut current, &mut token, in_single)?;
                started = true;
                in_single = !in_single;
                i += 1;
            }
            '"' if !in_single => {
                flush(&mut current, &mut token, in_single)?;
                started = true;
                in_double = !in_double;
                i += 1;
            }
            '\\' if !in_single => {
                // Check for shell line continuation: `\` followed by optional horizontal spaces and `\r?\n`
                let mut j = i + 1;
                while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                    j += 1;
                }
                if j < chars.len() && matches!(chars[j], '\n' | '\r') {
                    if chars[j] == '\r' && j + 1 < chars.len() && chars[j + 1] == '\n' {
                        i = j + 2;
                    } else {
                        i = j + 1;
                    }
                    continue;
                }
                started = true;
                if let Some(&next) = chars.get(i + 1)
                    && (next == '"'
                        || (!in_double && matches!(next, ' ' | '\t' | '\''))
                        || (cwd.is_some() && matches!(next, '$' | '`')))
                {
                    flush(&mut current, &mut token, false)?;
                    token.push(next);
                    i += 2;
                } else {
                    current.push('\\');
                    i += 1;
                }
            }
            c if c.is_whitespace() && !in_single && !in_double => {
                if started {
                    flush(&mut current, &mut token, false)?;
                    args.push(std::mem::take(&mut token));
                    started = false;
                }
                i += 1;
            }
            _ => {
                started = true;
                current.push(c);
                i += 1;
            }
        }
    }
    if in_single || in_double {
        return Err(AppError::BadRequest("命令行引号未闭合".to_string()));
    }
    if started {
        flush(&mut current, &mut token, false)?;
        args.push(token);
    }
    Ok(args)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn split_command_args_handles_multiline_continuations_and_windows_paths() {
        let cmd = "docker run -d \\\n  --name \"my app\" \\\r\n  -v $(pwd)/data:/data \\   \n  -e KEY=\"val ue\" \\\n  nginx:alpine";
        let tokens = split_command_args(cmd).expect("split multiline docker run");
        assert_eq!(
            tokens,
            vec![
                "docker",
                "run",
                "-d",
                "--name",
                "my app",
                "-v",
                "$(pwd)/data:/data",
                "-e",
                "KEY=val ue",
                "nginx:alpine",
            ]
        );

        let expanded = expand_deploy_cmd_vars(tokens, Path::new("/opt/docker/demo")).unwrap();
        assert_eq!(expanded[6], "/opt/docker/demo/data:/data");

        // `$PWD` must expand cleanly while preserving `$PWD_OTHER`, and arbitrary `$(...)` is rejected
        let pwd_tokens = expand_deploy_cmd_vars(
            vec![
                "$PWD/a".into(),
                "${PWD}/b".into(),
                "`pwd`/c".into(),
                "$PWD_OTHER".into(),
            ],
            Path::new("/srv/app"),
        )
        .unwrap();
        assert_eq!(
            pwd_tokens,
            vec!["/srv/app/a", "/srv/app/b", "/srv/app/c", "$PWD_OTHER"]
        );
        assert!(expand_deploy_cmd_vars(vec!["$(whoami)".into()], Path::new("/srv")).is_err());

        // Must preserve Windows paths used by websites.rs
        let win_tokens = split_command_args(r"C:\app\server.exe --port 8080").unwrap();
        assert_eq!(win_tokens, vec![r"C:\app\server.exe", "--port", "8080"]);
    }

    #[test]
    fn merges_docker_stdout_and_stderr_chronologically_with_multiline_continuations() {
        let stdout = "2026-12-15T10:00:01.1Z info start\n2026-12-15T10:00:03.000000001Z info ready";
        let stderr = "2026-12-15T10:00:01.500000000Z warn retrying\n  at line 42\n2026-12-15T10:00:02.0Z error timeout";
        let merged = merge_timestamped_docker_logs(stdout, stderr);
        let lines: Vec<&str> = merged.lines().collect();
        assert_eq!(
            lines,
            vec![
                "2026-12-15T10:00:01.1Z info start",
                "2026-12-15T10:00:01.500000000Z warn retrying",
                "  at line 42",
                "2026-12-15T10:00:02.0Z error timeout",
                "2026-12-15T10:00:03.000000001Z info ready",
            ]
        );
    }

    #[test]
    fn preserves_quoted_paths_empty_arguments_and_literal_variables() {
        assert_eq!(
            parse_args(r#"'$PWD' "$PWD/log" \$PWD"#, Some("/my dir")).unwrap(),
            ["$PWD", "/my dir/log", "$PWD"]
        );
        assert_eq!(
            split_command_args(r#""C:\Program Files\app.exe" --name "" ''"#).unwrap(),
            [r"C:\Program Files\app.exe", "--name", "", ""]
        );
    }
}
