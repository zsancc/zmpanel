use axum::{
    body::Body,
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use tempfile::tempdir;
use tower::ServiceExt;
use zmpanel_core::{PanelConfig, RunMode};
use zmpanel_server::{auth, db::Database, routes, state::AppState};

fn make_test_state() -> (AppState, tempfile::TempDir) {
    let dir = tempdir().expect("create tempdir");
    let db = Database::open(&dir.path().join("zmpanel.db")).expect("open db");
    let hash = auth::hash_password("TestPass123!").expect("hash");
    db.create_user("admin", &hash).expect("create admin");
    let cfg = PanelConfig {
        mode: RunMode::Standalone,
        bind_host: "127.0.0.1".to_string(),
        port: 18080,
        data_dir: dir.path().to_path_buf(),
        security_entry: "/zm_secret".to_string(),
        master_url: None,
        node_token: None,
        session_ttl_hours: 24,
        max_login_attempts: 5,
        lock_minutes: 10,
    };
    (AppState::new(cfg, db), dir)
}

async fn read_json(resp: axum::response::Response) -> Value {
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("read body");
    serde_json::from_slice(&bytes).expect("parse json")
}

#[tokio::test]
async fn test_security_entry_stealth_404_and_dynamic_update() {
    let (state, _dir) = make_test_state();
    let app = routes::build_app(state);

    // 1. Root & wrong entry must return stealth 404
    let r1 = app
        .clone()
        .oneshot(Request::builder().uri("/").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(r1.status(), StatusCode::NOT_FOUND);

    let r2 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r2.status(), StatusCode::NOT_FOUND);

    // 2. Correct entry works
    let r3 = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r3.status(), StatusCode::OK);

    // 3. Login with valid password
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let login_json = read_json(login_resp).await;
    let token = login_json["data"]["token"].as_str().unwrap().to_string();

    // 4. Update security entry dynamically
    let upd_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/settings/security")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"security_entry":"new_gate_99"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd_resp.status(), StatusCode::OK);

    // 5. Old entry immediately returns 404; new entry returns 200
    let old_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/auth/status")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(old_resp.status(), StatusCode::NOT_FOUND);

    let new_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/new_gate_99/api/auth/me")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(new_resp.status(), StatusCode::OK);
    let me_json = read_json(new_resp).await;
    assert_eq!(me_json["data"]["security_entry"], "/new_gate_99");
}

#[tokio::test]
async fn test_files_crud_archive_and_trash() {
    let (state, dir) = make_test_state();
    let app = routes::build_app(state);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();

    let work = dir.path().join("workspace");
    let work_str = work.to_string_lossy().replace('\\', "/");
    let sample_file = format!("{}/hello.txt", work_str);
    let archive_zip = format!("{}/bundle.zip", work_str);
    let extract_dir = format!("{}/extracted", work_str);

    // Create directory
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/files/create")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"path": work_str, "is_dir": true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Write file content
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/files/content")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"path": sample_file, "content": "line1\nline2\nline3"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Compress to zip
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/files/compress")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"paths": [sample_file], "dest": archive_zip}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);

    // Extract zip
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/files/extract")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"archive": archive_zip, "dest_dir": extract_dir}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    let extracted_txt = std::fs::read_to_string(work.join("extracted/hello.txt")).unwrap();
    assert_eq!(extracted_txt, "line1\nline2\nline3");

    // Move to trash & restore
    let r = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/files/delete")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({"paths": [sample_file], "permanent": false}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(r.status(), StatusCode::OK);
    assert!(!work.join("hello.txt").exists());

    let trash_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/files/trash")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let trash_json = read_json(trash_resp).await;
    let trash_id = trash_json["data"][0]["id"].as_str().unwrap().to_string();

    let restore_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/files/trash/restore")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(json!({"id": trash_id}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(restore_resp.status(), StatusCode::OK);
    assert!(work.join("hello.txt").exists());
}

#[tokio::test]
async fn test_embedded_spa_snippets_and_audit() {
    let (state, _dir) = make_test_state();
    let app = routes::build_app(state);

    // 1. Embedded SPA HTML serves at security entry and injects base path
    let html_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(html_resp.status(), StatusCode::OK);
    let html_bytes = axum::body::to_bytes(html_resp.into_body(), 2 * 1024 * 1024)
        .await
        .unwrap();
    let html = String::from_utf8_lossy(&html_bytes);
    assert!(html.contains("window.__ZMPANEL_BASE__=\"/zm_secret\""));
    assert!(html.contains("<div id=\"app\"></div>"));

    // 2. Login and verify snippets CRUD + audit trail
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();

    let snips_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/terminal/snippets")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(snips_resp.status(), StatusCode::OK);
    let snips_json = read_json(snips_resp).await;
    assert!(snips_json["data"].as_array().unwrap().len() >= 5);

    let save_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/terminal/snippets")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({
                        "name": "Nginx 漏洞更新",
                        "category": "安全",
                        "command": "apt update && apt upgrade -y nginx"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_resp.status(), StatusCode::OK);

    let audit_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/system/audit?limit=20")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(audit_resp.status(), StatusCode::OK);
    let audit_json = read_json(audit_resp).await;
    assert!(audit_json["data"].as_array().unwrap().len() >= 2);
}

#[tokio::test]
async fn test_stage2_ssl_websites_docker_store_and_backup_roundtrip() {
    let (state, dir) = make_test_state();
    let app = routes::build_app(state);

    // Login
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. SSL: Generate self-signed cert & export & re-import with X.509 parser
    let cert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/ssl/certs/self-signed")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "test-wildcard",
                        "domains": ["example.test", "*.example.test"],
                        "valid_days": 365
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(cert_resp.status(), StatusCode::OK);
    let cert_json = read_json(cert_resp).await;
    let cert_id = cert_json["data"]["id"].as_str().unwrap().to_string();

    let export_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/zm_secret/api/ssl/certs/{}/export", cert_id))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_resp.status(), StatusCode::OK);
    let exported = read_json(export_resp).await;
    let cert_pem = exported["data"]["cert_pem"].as_str().unwrap().to_string();
    let key_pem = exported["data"]["key_pem"].as_str().unwrap().to_string();
    assert!(cert_pem.contains("BEGIN CERTIFICATE"));

    let import_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/ssl/certs/import")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "reimported-cert",
                        "cert_pem": cert_pem,
                        "key_pem": key_pem
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(import_resp.status(), StatusCode::OK);
    let imported = read_json(import_resp).await;
    assert_eq!(imported["data"]["domains"][0], "example.test");

    // 2. Websites: Create Rust website bound to SSL cert & check generated Nginx config
    let site_root = dir.path().join("rust-site");
    let site_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "my-rust-api",
                        "kind": "rust",
                        "domains": ["api.example.test"],
                        "listen_port": 9090,
                        "root_dir": site_root.to_string_lossy().replace('\\', "/"),
                        "start_cmd": "./my-api",
                        "ssl_cert_id": cert_id,
                        "force_https": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(site_resp.status(), StatusCode::OK);
    let site_json = read_json(site_resp).await;
    let site_id = site_json["data"]["id"].as_str().unwrap().to_string();
    std::fs::write(site_root.join("README.md"), "rust site payload").unwrap();

    let nginx_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/zm_secret/api/websites/{}/nginx", site_id))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nginx_resp.status(), StatusCode::OK);
    let nginx_txt = read_json(nginx_resp).await["data"]
        .as_str()
        .unwrap()
        .to_string();
    assert!(nginx_txt.contains("proxy_pass http://127.0.0.1:9090;"));
    assert!(nginx_txt.contains("listen 443 ssl http2;"));
    assert!(nginx_txt.contains("return 301 https://"));

    // 3. Docker Workspace: Verify host virtualization/nesting env detection + create project + block non-docker command injection
    let docker_st_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/docker/status")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docker_st_resp.status(), StatusCode::OK);
    let docker_st_json = read_json(docker_st_resp).await;
    assert!(
        !docker_st_json["data"]["env"]["virt_type"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    assert!(
        !docker_st_json["data"]["env"]["docker_mode"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );
    assert!(
        !docker_st_json["data"]["env"]["docker_nesting_reason"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    let docker_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/docker/projects")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "memos-demo",
                        "deploy_cmd": "rm -rf /",
                        "compose_content": "services:\n  memos:\n    image: neosmemo/memos:stable\n"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(docker_resp.status(), StatusCode::OK);
    let docker_json = read_json(docker_resp).await;
    let docker_id = docker_json["data"]["id"].as_str().unwrap().to_string();

    // Verify unsafe non-docker command is blocked with 403 Forbidden
    let bad_cmd_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/zm_secret/api/docker/projects/{}/action", docker_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"action": "deploy_cmd"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cmd_resp.status(), StatusCode::FORBIDDEN);

    // 4. Software Store: Catalog + Nginx Security Config
    let apps_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/store/apps")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(apps_resp.status(), StatusCode::OK);
    let apps_json = read_json(apps_resp).await;
    assert!(apps_json["data"].as_array().unwrap().len() >= 6);
    assert!(
        apps_json["data"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a["id"] == "docker")
    );

    let sec_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/store/nginx/security")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "hide_version": true,
                        "gzip_enabled": true,
                        "client_max_body_mb": 100,
                        "rate_limit_enabled": true,
                        "rate_limit_rps": 15,
                        "rate_limit_burst": 30,
                        "block_sensitive_paths": true,
                        "block_bad_ua": true,
                        "blocked_ips": ["203.0.113.9"],
                        "custom_rules": ""
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(sec_resp.status(), StatusCode::OK);
    let sec_json = read_json(sec_resp).await;
    let rendered_sec = sec_json["data"]["rendered_conf"].as_str().unwrap();
    assert!(rendered_sec.contains("deny 203.0.113.9;"));
    assert!(rendered_sec.contains("rate=15r/s"));

    // 5. Backup & Migration: Create archive of website + docker + ssl + panel db, then restore & verify
    let bk_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/backups")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "vps-migrate-pack",
                        "website_ids": [site_id],
                        "docker_project_ids": [docker_id],
                        "ssl_cert_ids": [cert_id],
                        "custom_dirs": [],
                        "include_panel_db": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bk_resp.status(), StatusCode::OK);
    let bk_json = read_json(bk_resp).await;
    let bk_id = bk_json["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(bk_json["data"]["sha256"].as_str().unwrap().len(), 64);

    let restore_target = dir.path().join("restored-check");
    let res_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/zm_secret/api/backups/{}/restore", bk_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "restore_dir": restore_target.to_string_lossy().replace('\\', "/")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_resp.status(), StatusCode::OK);
    assert!(restore_target.join("manifest.json").is_file());
    assert!(restore_target.join("panel/zmpanel.db").is_file());
    assert!(restore_target.join(format!("websites/{}/files/README.md", site_id)).is_file());
    assert!(restore_target.join(format!("docker/{}/docker-compose.yml", docker_id)).is_file());
    assert!(restore_target.join(format!("ssl/{}/fullchain.pem", cert_id)).is_file());
}

#[tokio::test]
async fn test_stage3_firewall_security_ips_logs_cron_and_db_store() {
    let (state, dir) = make_test_state();
    let app = routes::build_app(state);

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. Firewall anti-lockout: denying panel port (18080) or SSH port (22) MUST fail with 403
    let lockout_panel = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/firewall/rules")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"port":"18080","protocol":"tcp","action":"deny","source":"any"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lockout_panel.status(), StatusCode::FORBIDDEN);

    let lockout_ssh = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/firewall/rules")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"port":"20-25","protocol":"tcp","action":"deny","source":"any"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(lockout_ssh.status(), StatusCode::FORBIDDEN);

    // Allowing port 443 succeeds
    let allow_443 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/firewall/rules")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"port":"443","protocol":"tcp","action":"allow","source":"any","remark":"HTTPS"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(allow_443.status(), StatusCode::OK);

    // Switching default inbound policy to strict whitelist (`drop`) persists and reflects in overview
    let set_drop = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/firewall/policy")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"default_policy": "drop"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(set_drop.status(), StatusCode::OK);

    let fw_ov = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/firewall/overview")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(fw_ov.status(), StatusCode::OK);
    let fw_ov_json = read_json(fw_ov).await;
    assert_eq!(fw_ov_json["data"]["status"]["default_policy"], "drop");

    let bad_policy = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/firewall/policy")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"default_policy": "invalid"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_policy.status(), StatusCode::BAD_REQUEST);

    // 2. Security Center: Whitelist + SSH brute force + Port scan + Web scan detection
    let wl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/security/whitelist")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"ip":"198.51.100.7","remark":"home-ip"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wl_resp.status(), StatusCode::OK);

    // SSH brute-force sample (6 failures from attacker + 6 from whitelisted IP)
    let ssh_log = (0..6)
        .map(|_| {
            "Nov 22 01:10:01 vps sshd[123]: Failed password for root from 203.0.113.88 port 51234 ssh2\n\
             Nov 22 01:10:02 vps sshd[124]: Failed password for root from 198.51.100.7 port 51235 ssh2"
        })
        .collect::<Vec<_>>()
        .join("\n");
    let ssh_det = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/security/analyze")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"kind":"ssh","log_text": ssh_log}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ssh_det.status(), StatusCode::OK);
    // Only 203.0.113.88 should be banned; whitelisted 198.51.100.7 must NOT be banned
    assert_eq!(read_json(ssh_det).await["data"], 1);

    // Port scan sample (10 distinct ports from 203.0.113.99)
    let scan_log = (1000..1010)
        .map(|p| format!("kernel: [DROP] IN=eth0 SRC=203.0.113.99 DST=10.0.0.2 PROTO=TCP DPT={}", p))
        .collect::<Vec<_>>()
        .join("\n");
    let scan_det = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/security/analyze")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"kind":"port_scan","log_text": scan_log}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_json(scan_det).await["data"], 1);

    // Abnormal web scan sample (5 hits on /.env -> 15 risk score >= 12)
    let web_log = (0..5)
        .map(|_| "192.0.2.44 - - [22/Nov/2026:01:20:00 +0800] \"GET /.env HTTP/1.1\" 404 153 \"-\" \"scanner\"")
        .collect::<Vec<_>>()
        .join("\n");
    let web_det = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/security/analyze")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"kind":"web","log_text": web_log}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(read_json(web_det).await["data"], 1);

    let sec_overview = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/security/overview")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let sec_json = read_json(sec_overview).await;

    // Vulnerability & security baseline scan endpoint
    let vuln_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/security/vuln/scan")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"refresh_index": false}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vuln_resp.status(), StatusCode::OK);
    let vuln_json = read_json(vuln_resp).await;
    assert!(vuln_json["data"]["security_score"].as_u64().unwrap() <= 100);
    assert!(!vuln_json["data"]["baselines"].as_array().unwrap().is_empty());

    // Save & read scheduled CVE watch config (defaults to alerting only on high/critical)
    let vw_save = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/security/vuln/config")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "enabled": true,
                        "interval_hours": 6,
                        "alert_min_severity": "high",
                        "auto_fix_non_kernel": false
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(vw_save.status(), StatusCode::OK);
    let vw_get = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/security/vuln/config")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let vw_json = read_json(vw_get).await;
    assert_eq!(vw_json["data"]["enabled"], true);
    assert_eq!(vw_json["data"]["alert_min_severity"], "high");

    // Power action endpoint validates target strictly (rejects unknown target without rebooting)
    let bad_power = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/system/power")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"target": "invalid"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_power.status(), StatusCode::BAD_REQUEST);
    assert_eq!(sec_json["data"]["bans"].as_array().unwrap().len(), 3);

    // 3. Log Center: tail with keyword filter + truncate in-place
    let sample_log = dir.path().join("app.log");
    std::fs::write(&sample_log, "INFO boot ok\nERROR db timeout\nINFO healthy\n").unwrap();
    let sample_log_str = sample_log.to_string_lossy().replace('\\', "/");
    let tail_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!(
                    "/zm_secret/api/logs/tail?path={}&q=ERROR",
                    sample_log_str
                ))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(tail_resp.status(), StatusCode::OK);
    let tail_json = read_json(tail_resp).await;
    assert_eq!(tail_json["data"]["matched_lines"], 1);
    assert!(tail_json["data"]["content"].as_str().unwrap().contains("db timeout"));

    let trunc_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/logs/truncate")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"path": sample_log_str}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(trunc_resp.status(), StatusCode::OK);
    assert_eq!(std::fs::metadata(&sample_log).unwrap().len(), 0);

    // 4. Cron Jobs: reject invalid cron expr, create valid backup cron & execute immediately
    let bad_cron = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cron/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name":"bad","kind":"cleanup","schedule":"invalid expr","target":""}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_cron.status(), StatusCode::BAD_REQUEST);

    let ok_cron = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cron/jobs")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name":"nightly-bk","kind":"backup","schedule":"0 3 * * *","target":"","keep_count":3}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ok_cron.status(), StatusCode::OK);
    let job_id = read_json(ok_cron).await["data"]["id"].as_str().unwrap().to_string();

    let run_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/zm_secret/api/cron/jobs/{}/run", job_id))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(run_resp.status(), StatusCode::OK);
    assert_eq!(read_json(run_resp).await["data"]["success"], true);

    // 5. Store Redis/Postgres/MongoDB config & one-click Docker Workspace creation
    let redis_save = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/store/services/redis")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"bind":"127.0.0.1","port":6380,"password":"secret","maxmemory_mb":48,"maxmemory_policy":"allkeys-lru","appendonly":true}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(redis_save.status(), StatusCode::OK);
    assert!(
        read_json(redis_save).await["data"]["rendered_compose"]
            .as_str()
            .unwrap()
            .contains("--maxmemory 48mb")
    );

    let to_docker = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/store/services/to-docker")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"service":"mongodb"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(to_docker.status(), StatusCode::OK);
    assert_eq!(read_json(to_docker).await["data"]["name"], "store-mongodb");
}

#[tokio::test]
async fn test_stage4_master_agent_reverse_ws_batch_and_cross_backup() {
    let (master_state, _master_dir) = make_test_state();
    let app = routes::build_app(master_state.clone());

    // Start real ephemeral TCP listener for Master so Agent can connect via outbound WebSocket
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        axum::serve(
            listener,
            app.into_make_service_with_connect_info::<std::net::SocketAddr>(),
        )
        .await
        .unwrap();
    });

    // Login on Master via in-process router
    let app_rpc = routes::build_app(master_state.clone());
    let login_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. Register a NAT Agent node on Master
    let create_node_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/nodes")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name": "nat-vps-tokyo", "group_name": "NAT小鸡"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_node_resp.status(), StatusCode::OK);
    let node_json = read_json(create_node_resp).await;
    let node_id = node_json["data"]["node"]["id"].as_str().unwrap().to_string();
    let node_token = node_json["data"]["node_token"].as_str().unwrap().to_string();

    // 2. Spin up a real Agent with its own isolated data dir & sample site, connecting outbound to Master
    let agent_dir = tempdir().unwrap();
    let agent_db = std::sync::Arc::new(
        Database::open(&agent_dir.path().join("zmpanel.db")).unwrap(),
    );
    let agent_site_dir = agent_dir.path().join("agent-web");
    std::fs::create_dir_all(&agent_site_dir).unwrap();
    std::fs::write(agent_site_dir.join("index.html"), "<h1>NAT VPS DATA</h1>").unwrap();
    let now = chrono::Utc::now().timestamp();
    agent_db
        .upsert_website(&zmpanel_core::WebsiteRecord {
            id: "site-nat-1".to_string(),
            name: "nat-demo".to_string(),
            kind: zmpanel_core::WebsiteKind::Static,
            domains: vec!["nat.example.test".to_string()],
            listen_port: 80,
            root_dir: agent_site_dir.to_string_lossy().replace('\\', "/"),
            start_cmd: String::new(),
            env_vars: String::new(),
            python_venv: None,
            proxy_target: None,
            websocket_enabled: false,
            spa_fallback: false,
            ssl_cert_id: None,
            force_https: false,
            auto_restart: false,
            desired_running: true,
            client_max_body_mb: None,
            custom_nginx: None,
            remark: String::new(),
            created_at: now,
            updated_at: now,
        })
        .unwrap();

    let agent_cfg = PanelConfig {
        mode: RunMode::Agent,
        bind_host: "127.0.0.1".to_string(),
        port: 0,
        data_dir: agent_dir.path().to_path_buf(),
        security_entry: String::new(),
        master_url: None,
        node_token: None,
        session_ttl_hours: 24,
        max_login_attempts: 5,
        lock_minutes: 10,
    };
    // Verify unauthenticated access to `/api/agent/ws` returns stealth 404 (no fingerprinting)
    let bad_agent_probe = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/api/agent/ws")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_agent_probe.status(), StatusCode::NOT_FOUND);

    // Connect Agent via entry-independent `/api/agent/ws` so rotating Web UI security_entry never drops Agents!
    let ws_url = format!(
        "ws://{}/api/agent/ws?node_id={}&token={}",
        addr, node_id, node_token
    );
    let nid_c = node_id.clone();
    let agent_handle = tokio::spawn(async move {
        let _ = zmpanel_server::cluster::run_agent_once(agent_cfg, agent_db, nid_c, ws_url).await;
    });

    // Wait for Agent to connect and send Hello
    for _ in 0..30 {
        if master_state.cluster.is_online(&node_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(master_state.cluster.is_online(&node_id));

    // 3. Batch command execution over reverse WS
    let batch_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/batch/exec")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "node_ids": [node_id],
                        "command": "echo reverse_ws_batch_ok"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(batch_resp.status(), StatusCode::OK);
    let batch_json = read_json(batch_resp).await;
    assert_eq!(batch_json["data"]["results"][0]["success"], true);
    assert!(
        batch_json["data"]["results"][0]["output"]
            .as_str()
            .unwrap()
            .contains("reverse_ws_batch_ok")
    );

    // 4. Pull backup directly from NAT Agent to Master central repository over reverse WS
    let pull_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/zm_secret/api/cluster/nodes/{}/pull-backup", node_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "nat-vps-snapshot",
                        "include_websites": true,
                        "include_docker": false,
                        "include_ssl": false,
                        "include_panel_db": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pull_resp.status(), StatusCode::OK);
    let pull_json = read_json(pull_resp).await;
    let master_bk_id = pull_json["data"]["id"].as_str().unwrap().to_string();
    assert_eq!(pull_json["data"]["sha256"].as_str().unwrap().len(), 64);

    // 5. Push restore from Master central repository back to target node & verify extracted payload
    let cross_restore_dir = agent_dir.path().join("migrated-target");
    let push_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!(
                    "/zm_secret/api/cluster/backups/{}/push-restore",
                    master_bk_id
                ))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "target_node_id": node_id,
                        "restore_dir": cross_restore_dir.to_string_lossy().replace('\\', "/")
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(push_resp.status(), StatusCode::OK);
    let restored_html =
        std::fs::read_to_string(cross_restore_dir.join("websites/site-nat-1/files/index.html"))
            .unwrap();
    assert_eq!(restored_html, "<h1>NAT VPS DATA</h1>");

    // 6. Verify listening ports endpoint works
    let ports_resp = app_rpc
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/system/ports")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ports_resp.status(), StatusCode::OK);
    assert!(ports_resp.headers().get(header::CONTENT_TYPE).is_some());

    agent_handle.abort();
    server_handle.abort();
}

#[tokio::test]
async fn test_spoofed_xff_cannot_bypass_login_rate_limit_and_ssh_firewall_guard() {
    let (state, _dir) = make_test_state();
    let app = routes::build_app(state.clone());

    let public_attacker: std::net::SocketAddr = "198.51.100.250:51234".parse().unwrap();
    // make_test_state sets max_login_attempts = 5; send 5 failed attempts with 5 different spoofed XFF headers
    for i in 0..5 {
        let mut req = Request::builder()
            .method(Method::POST)
            .uri("/zm_secret/api/auth/login")
            .header(header::CONTENT_TYPE, "application/json")
            .header("x-forwarded-for", format!("10.20.30.{}", i + 1))
            .body(Body::from(
                json!({"username": "admin", "password": "wrong-password"}).to_string(),
            ))
            .unwrap();
        req.extensions_mut()
            .insert(axum::extract::ConnectInfo(public_attacker));
        let resp = app.clone().oneshot(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);
    }

    // 6th attempt with yet another spoofed X-Forwarded-For MUST still be blocked with 429!
    let mut blocked_req = Request::builder()
        .method(Method::POST)
        .uri("/zm_secret/api/auth/login")
        .header(header::CONTENT_TYPE, "application/json")
        .header("x-forwarded-for", "8.8.4.4")
        .body(Body::from(
            json!({"username": "admin", "password": "TestPass123!"}).to_string(),
        ))
        .unwrap();
    blocked_req
        .extensions_mut()
        .insert(axum::extract::ConnectInfo(public_attacker));
    let blocked_resp = app.clone().oneshot(blocked_req).await.unwrap();
    assert_eq!(blocked_resp.status(), StatusCode::TOO_MANY_REQUESTS);

    // Audit log must record the real peer IP (198.51.100.250), never the spoofed 10.20.30.x
    let audits = state.db.list_audit_logs(10).unwrap();
    assert!(audits.iter().all(|a| a.ip == "198.51.100.250"));

    // Login from clean local IP and verify SSH port change pre-allows target port in firewall DB
    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();

    let _ = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/security/ssh")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token))
                .body(Body::from(
                    json!({
                        "port": 22022,
                        "password_auth": true,
                        "permit_root_login": "prohibit-password",
                        "pubkey_auth": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();

    let fw_rules = state.db.list_firewall_rules().unwrap();
    assert!(fw_rules.iter().any(|r| r.port == "22022" && r.action == "allow" && r.enabled));
}

#[tokio::test]
async fn test_nginx_auto_materialization_custom_preserve_ssl_guard_and_per_site_web_ips() {
    let (state, dir) = make_test_state();
    let app = routes::build_app(state.clone());

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. Issue a self-signed SSL cert
    let ssl_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/ssl/certs/self-signed")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name": "zsp-cert", "domains": ["zsp.example.test"], "valid_days": 90})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(ssl_resp.status(), StatusCode::OK);
    let cert_id = read_json(ssl_resp).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    // 2. Create website BEFORE ever saving Nginx security config:
    //    http_security.conf (50m) & server_waf.conf MUST automatically materialize on disk!
    let site_root = dir.path().join("zsp-site");
    let create_site_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "zsp-release",
                        "kind": "proxy",
                        "domains": ["zsp.example.test"],
                        "root_dir": site_root.to_string_lossy(),
                        "proxy_target": "http://127.0.0.1:8968",
                        "ssl_cert_id": cert_id,
                        "force_https": true,
                        "client_max_body_mb": 256
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_site_resp.status(), StatusCode::OK);
    let site_json = read_json(create_site_resp).await;
    let site_id = site_json["data"]["id"].as_str().unwrap().to_string();

    let http_sec_path = dir.path().join("nginx").join("http_security.conf");
    let waf_sec_path = dir.path().join("nginx").join("server_waf.conf");
    let site_conf_path = dir
        .path()
        .join("nginx")
        .join("sites")
        .join(format!("{}.conf", site_id));
    assert!(http_sec_path.is_file(), "http_security.conf must be auto-created");
    assert!(waf_sec_path.is_file(), "server_waf.conf must be auto-created");
    let http_sec_txt = std::fs::read_to_string(&http_sec_path).unwrap();
    assert!(http_sec_txt.contains("client_max_body_size 50m;"));

    let site_conf_txt = std::fs::read_to_string(&site_conf_path).unwrap();
    assert!(site_conf_txt.contains("client_max_body_size 256m;"));
    assert!(site_conf_txt.contains("server_waf.conf"));
    assert!(site_conf_txt.contains("ssl_certificate "));

    // 3. Deleting an SSL certificate currently bound to a website MUST be rejected
    let del_cert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/zm_secret/api/ssl/certs/{}", cert_id))
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_cert_resp.status(), StatusCode::BAD_REQUEST);

    // 4. Save custom Nginx config, then edit site remark via POST /websites -> custom_nginx MUST be preserved!
    let custom_snippet = "# Custom handcrafted site config\nserver { listen 8088; }\n";
    let put_ng_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/zm_secret/api/websites/{}/nginx", site_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"content": custom_snippet}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(put_ng_resp.status(), StatusCode::OK);

    let edit_meta_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "id": site_id,
                        "name": "zsp-release",
                        "kind": "proxy",
                        "domains": ["zsp.example.test"],
                        "root_dir": site_root.to_string_lossy(),
                        "proxy_target": "http://127.0.0.1:8968",
                        "ssl_cert_id": cert_id,
                        "force_https": true,
                        "client_max_body_mb": 256,
                        "remark": "updated remark without wiping custom_nginx"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(edit_meta_resp.status(), StatusCode::OK);
    assert_eq!(
        std::fs::read_to_string(&site_conf_path).unwrap(),
        custom_snippet
    );

    // 5. Reset custom Nginx config via empty PUT -> must restore auto-generated config WITH SSL cert intact!
    let reset_ng_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/zm_secret/api/websites/{}/nginx", site_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"content": ""}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(reset_ng_resp.status(), StatusCode::OK);
    let restored_conf = std::fs::read_to_string(&site_conf_path).unwrap();
    assert!(restored_conf.contains("ssl_certificate "));
    assert!(restored_conf.contains("client_max_body_size 256m;"));

    // 6. Security Center web_guard MUST detect scanner attacks written to per-site logs/nginx/{site_id}.access.log!
    let per_site_acc = dir
        .path()
        .join("logs")
        .join("nginx")
        .join(format!("{}.access.log", site_id));
    std::fs::create_dir_all(per_site_acc.parent().unwrap()).unwrap();
    let mut attack_lines = String::new();
    for _ in 0..6 {
        attack_lines.push_str(
            "203.0.113.77 - - [09/Dec/2026:18:00:01 +0800] \"GET /.env HTTP/1.1\" 444 0 \"-\" \"sqlmap\"\n",
        );
    }
    std::fs::write(&per_site_acc, attack_lines).unwrap();

    let banned = zmpanel_server::security::run_security_cycle(&state);
    assert_eq!(banned, 1);
    let bans = state.db.list_security_bans().unwrap();
    assert!(bans.iter().any(|b| b.ip == "203.0.113.77" && b.category == "web"));

    // 7. Download acceleration proxy settings persist and propagate to cluster node onboarding
    let save_proxy_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/settings/proxy")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "github_proxy_prefix": "https://gh-proxy.com",
                        "http_proxy": "",
                        "fallback_direct": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_proxy_resp.status(), StatusCode::OK);
    let saved_proxy_json = read_json(save_proxy_resp).await;
    assert_eq!(
        saved_proxy_json["data"]["github_proxy_prefix"],
        "https://gh-proxy.com/"
    );

    let node_onboard_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/nodes")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"name": "cn-nat-node"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(node_onboard_resp.status(), StatusCode::OK);
    let onboard_json = read_json(node_onboard_resp).await;
    assert_eq!(
        onboard_json["data"]["github_proxy_prefix"],
        "https://gh-proxy.com/"
    );
}

#[tokio::test]
async fn test_panel_native_https_modes_bind_domain_and_cert_delete_guard() {
    let (state, _tmp) = make_test_state();
    let app = routes::build_app(state.clone());

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(login_resp.status(), StatusCode::OK);
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. Default TLS status is inactive
    let st_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/settings/tls")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(st_resp.status(), StatusCode::OK);
    let st_json = read_json(st_resp).await;
    assert_eq!(st_json["data"]["active"], false);
    assert!(st_json["data"]["detected_ips"].as_array().unwrap().len() >= 1);

    // 2. Enable pure-IP self-signed HTTPS (HSTS must be forcibly disabled for self_signed)
    let enable_ss = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/settings/tls")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "enabled": true,
                        "mode": "self_signed",
                        "self_signed_hosts": ["203.0.113.10", "127.0.0.1"],
                        "force_https": true,
                        "bind_domain": "",
                        "hsts": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_ss.status(), StatusCode::OK);
    let ss_json = read_json(enable_ss).await;
    assert_eq!(ss_json["data"]["active"], true);
    assert_eq!(ss_json["data"]["config"]["hsts"], false);
    let sans: Vec<String> = ss_json["data"]["subject_names"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap().to_string())
        .collect();
    assert!(sans.contains(&"203.0.113.10".to_string()));
    assert!(sans.contains(&"127.0.0.1".to_string()));

    // 3. Create an SSL Center cert and bind panel HTTPS + bind_domain + HSTS to it
    let create_cert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/ssl/certs/self-signed")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "panel-domain-cert",
                        "domains": ["p1.example.com"],
                        "valid_days": 365
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_cert_resp.status(), StatusCode::OK);
    let cert_id = read_json(create_cert_resp).await["data"]["id"]
        .as_str()
        .unwrap()
        .to_string();

    let bind_cert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/settings/tls")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "enabled": true,
                        "mode": "ssl_cert",
                        "ssl_cert_id": cert_id,
                        "force_https": true,
                        "bind_domain": "p1.example.com",
                        "hsts": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bind_cert_resp.status(), StatusCode::OK);
    let bind_json = read_json(bind_cert_resp).await;
    assert_eq!(bind_json["data"]["active"], true);
    assert_eq!(bind_json["data"]["config"]["bind_domain"], "p1.example.com");
    assert_eq!(bind_json["data"]["config"]["hsts"], true);

    // 4. Non-matching Host (raw IP scan) must get stealth 404
    let wrong_host_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/auth/status")
                .header(header::HOST, "203.0.113.10:8443")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(wrong_host_resp.status(), StatusCode::NOT_FOUND);

    // 5. Matching Host over HTTPS gets 200 + HSTS header + Secure login cookie
    let mut good_status_req = Request::builder()
        .method(Method::GET)
        .uri("/zm_secret/api/auth/status")
        .header(header::HOST, "p1.example.com:8443")
        .body(Body::empty())
        .unwrap();
    good_status_req
        .extensions_mut()
        .insert(zmpanel_server::panel_tls::RequestIsHttps(true));
    let good_status_resp = app.clone().oneshot(good_status_req).await.unwrap();
    assert_eq!(good_status_resp.status(), StatusCode::OK);
    assert!(good_status_resp
        .headers()
        .contains_key(header::STRICT_TRANSPORT_SECURITY));
    let good_status_json = read_json(good_status_resp).await;
    assert_eq!(good_status_json["data"]["https_active"], true);

    let mut https_login_req = Request::builder()
        .method(Method::POST)
        .uri("/zm_secret/api/auth/login")
        .header(header::HOST, "p1.example.com:8443")
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(
            json!({"username": "admin", "password": "TestPass123!"}).to_string(),
        ))
        .unwrap();
    https_login_req
        .extensions_mut()
        .insert(zmpanel_server::panel_tls::RequestIsHttps(true));
    let https_login_resp = app.clone().oneshot(https_login_req).await.unwrap();
    assert_eq!(https_login_resp.status(), StatusCode::OK);
    let set_cookie = https_login_resp
        .headers()
        .get(header::SET_COOKIE)
        .unwrap()
        .to_str()
        .unwrap();
    assert!(set_cookie.contains("; Secure"));

    // 6. Deleting an SSL certificate currently bound to Panel HTTPS must be rejected
    let del_cert_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::DELETE)
                .uri(format!("/zm_secret/api/ssl/certs/{}", cert_id))
                .header(header::HOST, "p1.example.com:8443")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(del_cert_resp.status(), StatusCode::BAD_REQUEST);

    // 7. Invalid manual PEM must be rejected without breaking current active TLS
    let bad_manual_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/settings/tls")
                .header(header::HOST, "p1.example.com:8443")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "enabled": true,
                        "mode": "manual",
                        "manual_cert_pem": "not-a-cert",
                        "manual_key_pem": "not-a-key"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_manual_resp.status(), StatusCode::BAD_REQUEST);
    assert!(state.tls.is_active());

    // 8. Emergency CLI disable_tls_in_db clears enabled + bind_domain
    let disabled = zmpanel_server::panel_tls::disable_tls_in_db(&state.db).unwrap();
    assert!(!disabled.enabled);
    assert!(disabled.bind_domain.is_empty());
    state
        .tls
        .bootstrap_from_db(&state.db, &state.config_snapshot().data_dir);
    assert!(!state.tls.is_active());
}

#[tokio::test]
async fn test_dual_role_cluster_tunnel_proxy_monitor_only_and_remote_terminal() {
    use futures_util::{SinkExt, StreamExt};

    // 1. Start Master with native self-signed HTTPS on an ephemeral local port
    let (master_state, _m_dir) = make_test_state();
    master_state
        .tls
        .apply_config(
            &master_state.db,
            &master_state.config_snapshot().data_dir,
            zmpanel_core::PanelTlsConfig {
                enabled: true,
                mode: "self_signed".to_string(),
                ssl_cert_id: None,
                self_signed_hosts: vec!["127.0.0.1".to_string()],
                force_https: true,
                bind_domain: String::new(),
                hsts: false,
            },
            None,
            None,
            true,
        )
        .expect("enable master self-signed tls");

    let master_app = routes::build_app(master_state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let master_addr = listener.local_addr().unwrap();
    let srv_handle = tokio::spawn(zmpanel_server::panel_tls::serve_with_dynamic_tls(
        listener,
        master_app.clone(),
        master_state.clone(),
    ));

    // Login to Master
    let login_resp = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let master_token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", master_token);

    // 2. Register Node A (dual-role full panel) and Node B (monitor_only) on Master
    let create_a = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/nodes")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name": "hk-prod-01", "group_name": "香港生产"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_a.status(), StatusCode::OK);
    let create_a_json = read_json(create_a).await;
    let node_a_id = create_a_json["data"]["node"]["id"].as_str().unwrap().to_string();
    let node_a_token = create_a_json["data"]["node_token"].as_str().unwrap().to_string();

    let create_b = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/nodes")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"name": "core-db-readonly", "group_name": "核心机房"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_b.status(), StatusCode::OK);
    let create_b_json = read_json(create_b).await;
    let node_b_id = create_b_json["data"]["node"]["id"].as_str().unwrap().to_string();
    let node_b_token = create_b_json["data"]["node_token"].as_str().unwrap().to_string();

    let master_ws_base = format!("wss://127.0.0.1:{}/api/agent/ws", master_addr.port());

    // 3. Node A is a full standalone panel that hot-links to self-signed HTTPS Master via PUT /api/cluster/link
    let (node_a_state, _a_dir) = make_test_state();
    let node_a_app = routes::build_app(node_a_state.clone());
    let login_a = node_a_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username": "admin", "password": "TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token_a = read_json(login_a).await["data"]["token"].as_str().unwrap().to_string();

    let save_link = node_a_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/cluster/link")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token_a))
                .body(Body::from(
                    json!({
                        "enabled": true,
                        "master_url": master_ws_base,
                        "backup_master_url": "",
                        "node_id": node_a_id,
                        "node_token": node_a_token,
                        "public_panel_url": "https://p2.example.com:8443/entry_a",
                        "access_scope": "full",
                        "allow_insecure_tls": true
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(save_link.status(), StatusCode::OK);

    // 4. Node B connects in `monitor_only` permission mode
    let (node_b_state, _b_dir) = make_test_state();
    let node_b_ws_url = format!("{}?node_id={}&token={}", master_ws_base, node_b_id, node_b_token);
    let node_b_task = tokio::spawn(zmpanel_server::cluster::run_agent_once_with_state(
        node_b_state.clone(),
        node_b_id.clone(),
        node_b_ws_url,
        "https://db.example.com:8443/entry_b".to_string(),
        "monitor_only".to_string(),
        true,
    ));

    // Wait for both nodes to appear online on Master
    for _ in 0..40 {
        if master_state.cluster.is_online(&node_a_id) && master_state.cluster.is_online(&node_b_id) {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    assert!(master_state.cluster.is_online(&node_a_id), "Node A should connect to self-signed wss Master");
    assert!(master_state.cluster.is_online(&node_b_id), "Node B should connect to self-signed wss Master");

    // Allow Hello message to update DB metadata
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    // 5. Verify /api/nodes includes panel_url, group_name & access_scope
    let nodes_resp = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/nodes")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(nodes_resp.status(), StatusCode::OK);
    let nodes_json = read_json(nodes_resp).await;
    let arr = nodes_json["data"].as_array().unwrap();
    let na = arr.iter().find(|n| n["id"] == node_a_id).unwrap();
    assert_eq!(na["panel_url"], "https://p2.example.com:8443/entry_a");
    assert_eq!(na["group_name"], "香港生产");
    assert_eq!(na["access_scope"], "full");
    let nb = arr.iter().find(|n| n["id"] == node_b_id).unwrap();
    assert_eq!(nb["access_scope"], "monitor_only");

    // 6. Master -> Node A transparent HTTP API tunneling (create & read a website strictly on Node A)
    let create_site_remote = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_a_id)
                .body(Body::from(
                    json!({
                        "name": "remote-static-site",
                        "kind": "static",
                        "domains": ["remote.example.com"],
                        "root_dir": _a_dir.path().to_string_lossy()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(create_site_remote.status(), StatusCode::OK);

    // Master local DB must still have 0 websites, while Node A has 1!
    assert_eq!(master_state.db.list_websites().unwrap().len(), 0);
    assert_eq!(node_a_state.db.list_websites().unwrap().len(), 1);

    let list_site_remote = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/websites")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_a_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_site_remote.status(), StatusCode::OK);
    let list_remote_json = read_json(list_site_remote).await;
    assert_eq!(list_remote_json["data"].as_array().unwrap().len(), 1);
    assert_eq!(list_remote_json["data"][0]["name"], "remote-static-site");

    // Unauthenticated request with X-Target-Node must be rejected with 401
    let unauth_remote = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/websites")
                .header("x-target-node", &node_a_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(unauth_remote.status(), StatusCode::UNAUTHORIZED);

    // 7. Node B `monitor_only` local enforcement: allows read-only GET, rejects writes & sensitive file reads
    let mut sample = node_a_state.db.list_websites().unwrap().remove(0);
    sample.env_vars = "PRIVATE_SETTING=private-marker".into();
    sample.start_cmd = "private-marker".into();
    sample.custom_nginx = Some("private-marker".into());
    node_b_state.db.upsert_website(&sample).unwrap();
    let b_get_ok = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/websites")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_b_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_get_ok.status(), StatusCode::OK);
    let summary = read_json(b_get_ok).await;
    assert_eq!(summary["data"][0]["runtime_status"], "nginx");
    assert!(!summary.to_string().contains("private-marker"));
    assert!(summary["data"][0].get("env_vars").is_none());
    node_b_state.db.delete_website(&sample.id).unwrap();

    let b_write_denied = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_b_id)
                .body(Body::from(
                    json!({
                        "name": "blocked-site",
                        "kind": "static",
                        "domains": ["blocked.example.com"],
                        "root_dir": _b_dir.path().to_string_lossy()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_write_denied.status(), StatusCode::FORBIDDEN);
    assert_eq!(node_b_state.db.list_websites().unwrap().len(), 0);

    let b_file_read_denied = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/files/content?path=/etc/passwd")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_b_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_file_read_denied.status(), StatusCode::FORBIDDEN);

    // /api/logs/tail arbitrary file read bypass & PullBackup bypass on monitor_only Node B MUST both be blocked!
    let b_logs_tail_denied = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri("/zm_secret/api/logs/tail?path=/etc/shadow")
                .header(header::AUTHORIZATION, &auth_hdr)
                .header("x-target-node", &node_b_id)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_logs_tail_denied.status(), StatusCode::FORBIDDEN);

    let b_pull_backup_denied = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(format!("/zm_secret/api/cluster/nodes/{}/pull-backup", node_b_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "include_websites": false,
                        "include_docker": false,
                        "include_ssl": false,
                        "include_panel_db": true,
                        "custom_dirs": ["/root"]
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_pull_backup_denied.status(), StatusCode::BAD_REQUEST);

    // Batch exec on monitor_only Node B must also be rejected locally
    let b_exec = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cluster/batch/exec")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({"node_ids": [node_b_id], "command": "echo hi"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(b_exec.status(), StatusCode::OK);
    let b_exec_json = read_json(b_exec).await;
    assert_eq!(b_exec_json["data"]["results"][0]["success"], false);

    // 8. Remote PTY WebSocket terminal over Master -> Node A reverse tunnel
    let term_url = format!(
        "wss://127.0.0.1:{}/zm_secret/api/terminal/ws?token={}&node_id={}&cols=80&rows=24",
        master_addr.port(),
        master_token,
        node_a_id
    );
    #[derive(Debug)]
    struct TestAcceptAnyCert;
    impl rustls::client::danger::ServerCertVerifier for TestAcceptAnyCert {
        fn verify_server_cert(
            &self,
            _: &rustls_pki_types::CertificateDer<'_>,
            _: &[rustls_pki_types::CertificateDer<'_>],
            _: &rustls_pki_types::ServerName<'_>,
            _: &[u8],
            _: rustls_pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(
                m,
                c,
                d,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }
        fn verify_tls13_signature(
            &self,
            m: &[u8],
            c: &rustls_pki_types::CertificateDer<'_>,
            d: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(
                m,
                c,
                d,
                &rustls::crypto::ring::default_provider().signature_verification_algorithms,
            )
        }
        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            rustls::crypto::ring::default_provider()
                .signature_verification_algorithms
                .supported_schemes()
        }
    }
    let client_cfg = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(std::sync::Arc::new(TestAcceptAnyCert))
        .with_no_client_auth();
    let connector = tokio_tungstenite::Connector::Rustls(std::sync::Arc::new(client_cfg));
    let (mut term_ws, _) = tokio_tungstenite::connect_async_tls_with_config(
        &term_url,
        None,
        false,
        Some(connector),
    )
    .await
    .expect("connect remote terminal ws");

    let mut collected = String::new();
    let mut frames_log: Vec<String> = Vec::new();
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(10);
    let mut sent_cmd = false;
    while tokio::time::Instant::now() < deadline {
        if !sent_cmd && (!collected.is_empty() || frames_log.len() >= 1) {
            let _ = term_ws
                .send(tokio_tungstenite::tungstenite::Message::Text(
                    json!({"type": "input", "data": "echo ZMPANEL_TUNNEL_TERM_OK\r\n"})
                        .to_string()
                        .into(),
                ))
                .await;
            sent_cmd = true;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(4), term_ws.next()).await {
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Text(txt)))) => {
                frames_log.push(txt.to_string());
                if let Ok(v) = serde_json::from_str::<Value>(&txt) {
                    if let Some(d) = v["data"].as_str() {
                        collected.push_str(d);
                    }
                    if let Some(m) = v["message"].as_str() {
                        collected.push_str(m);
                    }
                }
                if collected.contains("ZMPANEL_TUNNEL_TERM_OK") {
                    break;
                }
            }
            Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Ping(_))))
            | Ok(Some(Ok(tokio_tungstenite::tungstenite::Message::Pong(_)))) => continue,
            Ok(other) => {
                frames_log.push(format!("NON_TEXT:{:?}", other));
                break;
            }
            Err(_) => {
                if !sent_cmd {
                    let _ = term_ws
                        .send(tokio_tungstenite::tungstenite::Message::Text(
                            json!({"type": "input", "data": "echo ZMPANEL_TUNNEL_TERM_OK\r\n"})
                                .to_string()
                                .into(),
                        ))
                        .await;
                    sent_cmd = true;
                    continue;
                }
                frames_log.push("TIMEOUT".to_string());
                break;
            }
        }
    }
    assert!(
        collected.contains("ZMPANEL_TUNNEL_TERM_OK"),
        "Remote PTY terminal did not echo expected marker. collected={:?}, frames={:?}",
        collected,
        frames_log
    );
    let _ = term_ws.close(None).await;

    // 9. Update Node A metadata via PUT /api/cluster/nodes/{id}
    let upd_resp = master_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri(format!("/zm_secret/api/cluster/nodes/{}", node_a_id))
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "hk-prod-renamed",
                        "group_name": "亚太主力",
                        "panel_url": "https://hk1.example.com:8443/entry_a"
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(upd_resp.status(), StatusCode::OK);
    let upd_json = read_json(upd_resp).await;
    assert_eq!(upd_json["data"]["name"], "hk-prod-renamed");
    assert_eq!(upd_json["data"]["group_name"], "亚太主力");
    assert_eq!(upd_json["data"]["panel_url"], "https://hk1.example.com:8443/entry_a");

    // Clean up background tasks
    let _ = node_a_app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::PUT)
                .uri("/zm_secret/api/cluster/link")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, format!("Bearer {}", token_a))
                .body(Body::from(json!({"enabled": false}).to_string()))
                .unwrap(),
        )
        .await;
    node_b_task.abort();
    srv_handle.abort();
}

#[tokio::test]
async fn test_security_hardening_totp_guard_origin_check_and_nginx_validation() {
    let (state, dir) = make_test_state();
    let app = routes::build_app(state.clone());

    let login_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/login")
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"username":"admin","password":"TestPass123!"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let token = read_json(login_resp).await["data"]["token"]
        .as_str()
        .unwrap()
        .to_string();
    let auth_hdr = format!("Bearer {}", token);

    // 1. Setup & enable 2FA; calling /totp/setup again while enabled MUST be rejected and NEVER overwrite active secret
    let setup1 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/totp/setup")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(setup1.status(), StatusCode::OK);
    let secret1 = read_json(setup1).await["data"]["secret"]
        .as_str()
        .unwrap()
        .to_string();
    // Pending secret must NOT be written into users.totp_secret yet
    let user_before = state.db.find_user_by_username("admin").unwrap().unwrap();
    assert!(!user_before.totp_enabled);
    assert!(user_before.totp_secret.is_none());

    let valid_code = auth::build_totp(&secret1, "admin")
        .unwrap()
        .generate_current()
        .unwrap();
    let enable_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/totp/enable")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(json!({"code": valid_code}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(enable_resp.status(), StatusCode::OK);

    // Calling /totp/setup again while 2FA is active must fail with 400 and keep secret1 intact
    let setup2 = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/auth/totp/setup")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(setup2.status(), StatusCode::BAD_REQUEST);
    let user_after = state.db.find_user_by_username("admin").unwrap().unwrap();
    assert!(user_after.totp_enabled);
    assert_eq!(user_after.totp_secret.as_deref(), Some(secret1.as_str()));

    // 2. Nginx domain / proxy_target injection must be rejected with 400 Bad Request
    let bad_site_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/websites")
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::AUTHORIZATION, &auth_hdr)
                .body(Body::from(
                    json!({
                        "name": "inject-test",
                        "kind": "static",
                        "domains": ["good.test; root /etc;"],
                        "root_dir": dir.path().join("ok").to_string_lossy()
                    })
                    .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_site_resp.status(), StatusCode::BAD_REQUEST);

    // 3. Cross-origin WebSocket request to /api/terminal/ws must be blocked with 403 Forbidden
    let bad_ws_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::GET)
                .uri(format!("/zm_secret/api/terminal/ws?token={}", token))
                .header(header::HOST, "panel.example.com:8443")
                .header("origin", "https://evil-sub.example.com")
                .header(header::CONNECTION, "upgrade")
                .header(header::UPGRADE, "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ==")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ws_resp.status(), StatusCode::FORBIDDEN);
}

fn local_session(state: &AppState) -> String {
    let token = auth::generate_random_token(32);
    let owner = state.db.find_primary_admin().unwrap().unwrap();
    state
        .db
        .create_session(
            &auth::sha256_hex(&token),
            owner.id,
            "127.0.0.1",
            "integration",
            chrono::Utc::now().timestamp() + 3600,
        )
        .unwrap();
    format!("Bearer {token}")
}

#[tokio::test]
async fn manual_wildcard_and_separate_dns_credentials() {
    let (state, _dir) = make_test_state();
    let auth = local_session(&state);
    let app = routes::build_app(state);
    let request = |url: &str, data: Value| {
        Request::builder()
            .method(Method::POST)
            .uri(format!("/zm_secret/api/ssl/{url}"))
            .header(header::AUTHORIZATION, &auth)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(data.to_string()))
            .unwrap()
    };
    let mut spec = json!({"provider":"zerossl","domains":["example.com","*.example.com"],"challenge_type":"http01","issue_now":false});
    let bad = app
        .clone()
        .oneshot(request("certs/acme", spec.clone()))
        .await
        .unwrap();
    assert_eq!(bad.status(), StatusCode::BAD_REQUEST);
    spec["challenge_type"] = json!("dns01");
    spec["dns_provider"] = json!("manual");
    let saved = read_json(
        app.clone()
            .oneshot(request("certs/acme", spec))
            .await
            .unwrap(),
    )
    .await;
    let data = &saved["data"];
    assert_eq!(data["domains"].as_array().unwrap().len(), 2);
    assert_eq!(data["dns_provider"], "manual");
    assert!(data["dns_account_id"].is_null());
    assert_eq!(data["issuing"], false);
    let secret = auth::generate_random_token(32);
    let payload = json!({"name":"demo","provider":"tencentcloud","fields":{"secret_id":"example","secret_key":secret}});
    let response = read_json(
        app.clone()
            .oneshot(request("dns-accounts", payload))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(response["data"]["fields"]["secret_id"], "example");
    assert!(!response.to_string().contains(&secret));
    let list = read_json(
        app.oneshot(
            Request::builder()
                .uri("/zm_secret/api/ssl/dns-accounts")
                .header(header::AUTHORIZATION, auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap(),
    )
    .await;
    assert_eq!(list["data"][0]["fields"]["secret_key"], "");
    assert!(!list.to_string().contains(&secret));
}

#[tokio::test]
async fn interrupted_and_unconfirmed_uploads_preserve_original() {
    let (state, dir) = make_test_state();
    let auth = local_session(&state);
    let app = routes::build_app(state);
    let input = dir.path().join("input");
    std::fs::create_dir(&input).unwrap();
    let file = input.join("sample.txt");
    std::fs::write(&file, "before").unwrap();
    let path = zmpanel_server::httpc::url_encode(&input.to_string_lossy());
    let upload = |overwrite: bool, suffix: &str| {
        Request::builder().method(Method::POST)
        .uri(format!("/zm_secret/api/files/upload?path={path}&overwrite={overwrite}"))
        .header(header::AUTHORIZATION,&auth).header(header::CONTENT_TYPE,"multipart/form-data; boundary=demo")
        .body(Body::from(format!("--demo\r\nContent-Disposition: form-data; name=\"file\"; filename=\"sample.txt\"\r\n\r\nafter{suffix}"))).unwrap()
    };
    let end = "\r\n--demo--\r\n";
    assert_eq!(
        app.clone()
            .oneshot(upload(false, end))
            .await
            .unwrap()
            .status(),
        StatusCode::CONFLICT
    );
    assert_eq!(
        app.clone()
            .oneshot(upload(true, ""))
            .await
            .unwrap()
            .status(),
        StatusCode::BAD_REQUEST
    );
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "before");
    assert_eq!(std::fs::read_dir(&input).unwrap().count(), 1);
    assert_eq!(
        app.oneshot(upload(true, end)).await.unwrap().status(),
        StatusCode::OK
    );
    assert_eq!(std::fs::read_to_string(file).unwrap(), "after");
}

#[tokio::test]
async fn async_operation_requires_auth_and_returns_original_status() {
    let (state, _dir) = make_test_state();
    let auth = local_session(&state);
    let app = routes::build_app(state);
    let started = app
        .clone()
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri("/zm_secret/api/cron/jobs/missing/run")
                .header("prefer", "respond-async")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(started.status(), StatusCode::ACCEPTED);
    let id = read_json(started).await["data"]["operation"]
        .as_str()
        .unwrap()
        .to_string();
    let path = format!("/zm_secret/api/operations/{id}");
    let anon = app
        .clone()
        .oneshot(Request::builder().uri(&path).body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(anon.status(), StatusCode::UNAUTHORIZED);
    tokio::time::timeout(std::time::Duration::from_secs(3), async {
        loop {
            let response = app
                .clone()
                .oneshot(
                    Request::builder()
                        .uri(&path)
                        .header(header::AUTHORIZATION, &auth)
                        .body(Body::empty())
                        .unwrap(),
                )
                .await
                .unwrap();
            if response.status() != StatusCode::ACCEPTED {
                assert_eq!(response.status(), StatusCode::NOT_FOUND);
                assert_eq!(read_json(response).await["ok"], false);
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();

    // Task center endpoints expose history summary, live/final logs, and error message
    let list_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/zm_secret/api/operations")
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(list_resp.status(), StatusCode::OK);
    let list_json = read_json(list_resp).await;
    let items = list_json["data"].as_array().unwrap();
    assert!(items.iter().any(|it| it["id"] == id && it["status"] == "failed"));

    let detail_resp = app
        .oneshot(
            Request::builder()
                .uri(format!("/zm_secret/api/operations/{id}/detail"))
                .header(header::AUTHORIZATION, &auth)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(detail_resp.status(), StatusCode::OK);
    let detail_json = read_json(detail_resp).await;
    assert_eq!(detail_json["data"]["label"], "手动执行计划任务");
    assert_eq!(detail_json["data"]["status"], "failed");
    assert!(detail_json["data"]["logs"].as_str().unwrap().contains("[错误]"));
}
