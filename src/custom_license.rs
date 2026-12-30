use hbb_common::{
    base64::{engine::general_purpose::STANDARD, Engine as _},
    config::Config,
    get_uuid,
    sodiumoxide::{crypto::sign::ed25519, randombytes},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::{Path, PathBuf},
    sync::RwLock,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const APP_ID: &str = "rustdesk";
const PUBLIC_KEY_HEX: &str = "213de4fd2d1c7bb1191482a9d66dfbc33a21b16c67cb3d218864dfb3bdcf170c";
const ACTIVATE_ENDPOINTS: [&str; 2] = [
    "https://auth.567898.xyz/api/rustdesk/activate",
    "http://authbackup.567898.xyz/api/rustdesk/activate",
];
const VERIFY_ENDPOINTS: [&str; 2] = [
    "https://auth.567898.xyz/api/rustdesk/verify",
    "http://authbackup.567898.xyz/api/rustdesk/verify",
];
const DEFAULT_UPDATE_REPO: &str = "aland685/rustdesk-friends";
const RELAY_RELEASE_BASE: &str = "https://updaterelay.567898.xyz";

static ACTIVATED_CACHE: RwLock<Option<(Option<SystemTime>, bool, i64)>> = RwLock::new(None);
static REMOTE_CFG_CACHE: RwLock<Option<(Option<SystemTime>, Option<RemoteConfigPayload>)>> =
    RwLock::new(None);

fn file_mtime(path: &Path) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

pub fn sync_prod_rendezvous_server() -> bool {
    let target = crate::common::custom_server::active_id_server();
    if let Ok(mut guard) = hbb_common::config::PROD_RENDEZVOUS_SERVER.write() {
        if *guard != target {
            *guard = target;
            return true;
        }
    }
    false
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RemoteConfigPayload {
    pub config_version: i64,
    #[serde(default)]
    pub id_server: String,
    #[serde(default)]
    pub relay_server: String,
    #[serde(default)]
    pub api_server: String,
    #[serde(default)]
    pub pub_key: String,
    #[serde(default)]
    pub update_repo: String,
    #[serde(default)]
    pub update_relays: Vec<String>,
    pub issued_at: i64,
    pub signature: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LicensePayload {
    pub version: u32,
    pub app_id: String,
    pub code: String,
    pub machine_id: String,
    pub tier: String,
    pub issued_at: i64,
    pub expires_at: i64,
    pub verify_until: i64,
    pub signature: String,
    #[serde(default)]
    pub activation_mode: String,
}

#[derive(Debug, Deserialize)]
struct ActivateResponse {
    ok: bool,
    error: Option<String>,
    license: Option<LicensePayload>,
    remote_config: Option<RemoteConfigPayload>,
    ephemeral_stored: Option<bool>,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn get_machine_id() -> String {
    let raw = get_uuid();
    let mut hasher = Sha256::new();
    hasher.update(raw.as_slice());
    let digest = hex::encode(hasher.finalize());
    digest.chars().take(32).collect()
}

#[cfg(windows)]
fn legacy_license_dir() -> Option<PathBuf> {
    std::env::var("LOCALAPPDATA")
        .ok()
        .filter(|s| !s.is_empty())
        .map(|s| PathBuf::from(s).join("RustDeskCustom"))
}

fn license_file_path() -> PathBuf {
    #[cfg(windows)]
    {
        let prog_data = std::env::var("ProgramData")
            .or_else(|_| std::env::var("ALLUSERSPROFILE"))
            .ok()
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| r"C:\ProgramData".to_owned());
        return PathBuf::from(prog_data)
            .join("RustDeskCustom")
            .join("license.json");
    }
    #[cfg(not(windows))]
    Config::path("")
        .parent()
        .map(|p| p.join("custom_license.json"))
        .unwrap_or_else(|| PathBuf::from("custom_license.json"))
}

fn remote_config_file_path() -> PathBuf {
    license_file_path()
        .parent()
        .map(|p| p.join("remote_config.dat"))
        .unwrap_or_else(|| PathBuf::from("remote_config.dat"))
}

fn remote_config_xor_transform(data: &[u8]) -> Vec<u8> {
    let mut key_hasher = Sha256::new();
    key_hasher.update(get_machine_id().as_bytes());
    key_hasher.update(b"|rustdesk-remote-cfg-v1");
    let key = key_hasher.finalize();
    let mut out = Vec::with_capacity(data.len());
    for (idx, chunk) in data.chunks(32).enumerate() {
        let mut block_hasher = Sha256::new();
        block_hasher.update(key);
        block_hasher.update((idx as u64).to_le_bytes());
        let stream = block_hasher.finalize();
        for (i, b) in chunk.iter().enumerate() {
            out.push(b ^ stream[i]);
        }
    }
    out
}

fn verify_remote_config(rc: &RemoteConfigPayload) -> Result<(), String> {
    let pk_bytes = hex::decode(PUBLIC_KEY_HEX).map_err(|_| "内置公钥格式错误".to_owned())?;
    let pk = ed25519::PublicKey::from_slice(&pk_bytes).ok_or("内置公钥长度无效")?;
    let sig_bytes = STANDARD
        .decode(rc.signature.trim())
        .map_err(|_| "配置签名 Base64 解码失败".to_owned())?;
    let sig = ed25519::Signature::from_bytes(&sig_bytes).map_err(|_| "配置签名长度无效")?;
    let relays_json =
        serde_json::to_string(&rc.update_relays).unwrap_or_else(|_| "[]".to_owned());
    let msg = format!(
        "cfg|v1|{}|{}|{}|{}|{}|{}|{}|{}|{}",
        APP_ID,
        rc.config_version,
        rc.id_server,
        rc.relay_server,
        rc.api_server,
        rc.pub_key,
        rc.update_repo,
        relays_json,
        rc.issued_at
    );
    if !ed25519::verify_detached(&sig, msg.as_bytes(), &pk) {
        return Err("动态配置签名校验失败".to_owned());
    }
    Ok(())
}

fn save_remote_config_if_valid(rc: &RemoteConfigPayload) {
    if verify_remote_config(rc).is_err() {
        return;
    }
    let Ok(json_bytes) = serde_json::to_vec(rc) else {
        return;
    };
    let mut enc = b"RDCF1".to_vec();
    enc.extend_from_slice(&remote_config_xor_transform(&json_bytes));
    let path = remote_config_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    if std::fs::write(&path, enc).is_ok() {
        let mtime = file_mtime(&path);
        if let Ok(mut guard) = REMOTE_CFG_CACHE.write() {
            *guard = Some((mtime, Some(rc.clone())));
        }
        sync_prod_rendezvous_server();
    }
}

pub fn get_remote_config() -> Option<RemoteConfigPayload> {
    if !is_activated() {
        return None;
    }
    let path = remote_config_file_path();
    let mtime = file_mtime(&path);
    if let Ok(guard) = REMOTE_CFG_CACHE.read() {
        if let Some((cached_mtime, ref cached)) = *guard {
            if cached_mtime == mtime {
                return cached.clone();
            }
        }
    }
    let loaded = (|| {
        let raw = std::fs::read(&path).ok()?;
        let body = raw.strip_prefix(b"RDCF1")?;
        let plain = remote_config_xor_transform(body);
        let rc: RemoteConfigPayload = serde_json::from_slice(&plain).ok()?;
        if verify_remote_config(&rc).is_ok() {
            Some(rc)
        } else {
            None
        }
    })();
    if let Ok(mut guard) = REMOTE_CFG_CACHE.write() {
        *guard = Some((mtime, loaded.clone()));
    }
    loaded
}

fn clear_local_activation_files() {
    let _ = std::fs::remove_file(license_file_path());
    let _ = std::fs::remove_file(remote_config_file_path());
    #[cfg(windows)]
    if let Some(dir) = legacy_license_dir() {
        let _ = std::fs::remove_file(dir.join("license.json"));
        let _ = std::fs::remove_file(dir.join("remote_config.dat"));
    }
    if let Ok(mut guard) = ACTIVATED_CACHE.write() {
        *guard = Some((None, false, 0));
    }
    if let Ok(mut guard) = REMOTE_CFG_CACHE.write() {
        *guard = Some((None, None));
    }
    sync_prod_rendezvous_server();
}

fn verify_license(lic: &LicensePayload) -> Result<(), String> {
    if lic.app_id != APP_ID {
        return Err("授权凭证 app_id 不匹配".to_owned());
    }
    let local_mid = get_machine_id();
    if lic.machine_id != local_mid {
        return Err("授权凭证设备指纹不匹配".to_owned());
    }
    let now = now_unix();
    if lic.expires_at != 0 && now > lic.expires_at {
        return Err("授权凭证已过期".to_owned());
    }
    let pk_bytes = hex::decode(PUBLIC_KEY_HEX).map_err(|_| "内置公钥格式错误".to_owned())?;
    let pk = ed25519::PublicKey::from_slice(&pk_bytes).ok_or("内置公钥长度无效")?;
    let sig_bytes = STANDARD
        .decode(lic.signature.trim())
        .map_err(|_| "签名 Base64 解码失败".to_owned())?;
    let sig = ed25519::Signature::from_bytes(&sig_bytes).map_err(|_| "签名长度无效")?;

    let msg = format!(
        "v1|{}|{}|{}|{}|{}|{}|{}",
        lic.app_id,
        lic.code,
        lic.machine_id,
        lic.tier,
        lic.issued_at,
        lic.expires_at,
        lic.verify_until
    );
    if !ed25519::verify_detached(&sig, msg.as_bytes(), &pk) {
        return Err("授权凭证签名校验失败".to_owned());
    }
    Ok(())
}

fn migrate_legacy_license_if_needed() {
    #[cfg(windows)]
    {
        let target_lic = license_file_path();
        if target_lic.exists() {
            return;
        }
        let Some(legacy_dir) = legacy_license_dir() else {
            return;
        };
        let legacy_lic = legacy_dir.join("license.json");
        if !legacy_lic.exists() {
            return;
        }
        if let Some(parent) = target_lic.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        if let Ok(bytes) = std::fs::read(&legacy_lic) {
            if std::fs::write(&target_lic, bytes).is_ok() {
                let legacy_rc = legacy_dir.join("remote_config.dat");
                if let Ok(rc_bytes) = std::fs::read(&legacy_rc) {
                    let _ = std::fs::write(remote_config_file_path(), rc_bytes);
                }
            }
        }
    }
}

fn load_valid_license() -> Option<LicensePayload> {
    migrate_legacy_license_if_needed();
    let path = license_file_path();
    let content = std::fs::read_to_string(path).ok()?;
    let lic: LicensePayload = serde_json::from_str(&content).ok()?;
    if verify_license(&lic).is_ok() {
        Some(lic)
    } else {
        None
    }
}

pub fn is_activated() -> bool {
    migrate_legacy_license_if_needed();
    let path = license_file_path();
    let mtime = file_mtime(&path);
    if let Ok(guard) = ACTIVATED_CACHE.read() {
        if let Some((cached_mtime, cached, expires_at)) = *guard {
            if cached_mtime == mtime {
                if !cached || expires_at == 0 || now_unix() <= expires_at {
                    return cached;
                }
            }
        }
    }
    let lic = load_valid_license();
    let valid = lic.is_some();
    let expires_at = lic.map(|l| l.expires_at).unwrap_or(0);
    let mtime = file_mtime(&path);
    if let Ok(mut guard) = ACTIVATED_CACHE.write() {
        *guard = Some((mtime, valid, expires_at));
    }
    valid
}

pub fn get_status_json() -> String {
    let activated = is_activated();
    let lic = if activated { load_valid_license() } else { None };
    let code_masked = lic
        .as_ref()
        .map(|l| {
            let chars: Vec<char> = l.code.chars().collect();
            if chars.len() > 8 {
                let prefix: String = chars[..4].iter().collect();
                let suffix: String = chars[chars.len() - 4..].iter().collect();
                format!("{prefix}****{suffix}")
            } else {
                "****".to_owned()
            }
        })
        .unwrap_or_default();
    serde_json::json!({
        "activated": activated,
        "machine_id": get_machine_id(),
        "code_masked": code_masked,
        "version": crate::VERSION,
    })
    .to_string()
}

fn generate_random_password(len: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!@#$%";
    let rnd = randombytes::randombytes(len);
    rnd.into_iter()
        .map(|b| CHARSET[(b as usize) % CHARSET.len()] as char)
        .collect()
}

fn device_name() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| "Windows-PC".to_owned())
}

fn save_and_init_password(lic: &LicensePayload) -> Result<String, String> {
    let path = license_file_path();
    if let Some(parent) = path.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let json_str = serde_json::to_string_pretty(lic).map_err(|_| "凭证序列化失败".to_owned())?;
    std::fs::write(&path, json_str).map_err(|e| format!("保存激活凭证失败: {e}"))?;
    let mtime = file_mtime(&path);
    if let Ok(mut guard) = ACTIVATED_CACHE.write() {
        *guard = Some((mtime, true, lic.expires_at));
    }
    sync_prod_rendezvous_server();
    let init_password = generate_random_password(12);
    let pw_ok = crate::ui_interface::set_permanent_password_with_result(init_password.clone());
    Ok(if pw_ok { init_password } else { String::new() })
}

pub fn activate_offline(raw_input: String) -> String {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return serde_json::json!({"ok": false, "error": "请粘贴离线授权凭证"}).to_string();
    }
    let lic: LicensePayload = if let Ok(parsed) = serde_json::from_str::<LicensePayload>(trimmed) {
        parsed
    } else {
        let decoded = STANDARD
            .decode(trimmed)
            .or_else(|_| hbb_common::base64::engine::general_purpose::URL_SAFE.decode(trimmed))
            .or_else(|_| hbb_common::base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(trimmed));
        let Ok(bytes) = decoded else {
            return serde_json::json!({"ok": false, "error": "离线凭证格式无效（需为完整 JSON 或 Base64 编码）"})
                .to_string();
        };
        let Ok(json_str) = String::from_utf8(bytes) else {
            return serde_json::json!({"ok": false, "error": "离线凭证不是有效的 UTF-8 文本"})
                .to_string();
        };
        match serde_json::from_str::<LicensePayload>(&json_str) {
            Ok(parsed) => parsed,
            Err(e) => {
                return serde_json::json!({"ok": false, "error": format!("离线凭证 JSON 解析失败: {e}")})
                    .to_string();
            }
        }
    };

    if let Err(e) = verify_license(&lic) {
        return serde_json::json!({"ok": false, "error": e}).to_string();
    }
    match save_and_init_password(&lic) {
        Ok(init_password) => serde_json::json!({
            "ok": true,
            "init_password": init_password,
            "ephemeral_stored": false,
        })
        .to_string(),
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

pub fn activate_with_code(code: String) -> String {
    let clean_code = code.trim().to_uppercase();
    if clean_code.is_empty() {
        return serde_json::json!({"ok": false, "error": "请输入激活码"}).to_string();
    }
    let machine_id = get_machine_id();
    let init_password = generate_random_password(12);
    let current_cfg_ver = get_remote_config().map(|c| c.config_version).unwrap_or(0);
    let payload = serde_json::json!({
        "app_id": APP_ID,
        "code": clean_code,
        "machine_id": machine_id,
        "device_name": device_name(),
        "app_version": crate::VERSION,
        "config_version": current_cfg_ver,
        "init_password": init_password,
    });

    let client = match reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(c) => c,
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("网络初始化失败: {e}")})
                .to_string()
        }
    };

    let mut last_err = String::from("无法连接激活服务器");
    for url in ACTIVATE_ENDPOINTS {
        match client.post(url).json(&payload).send() {
            Ok(resp) => {
                let status = resp.status();
                match resp.json::<ActivateResponse>() {
                    Ok(data) => {
                        if !status.is_success() || !data.ok {
                            last_err = data
                                .error
                                .unwrap_or_else(|| format!("激活失败 (HTTP {})", status));
                            continue;
                        }
                        let Some(lic) = data.license else {
                            last_err = "服务端未返回授权凭证".to_owned();
                            continue;
                        };
                        if let Err(e) = verify_license(&lic) {
                            return serde_json::json!({"ok": false, "error": e}).to_string();
                        }
                        let path = license_file_path();
                        if let Some(parent) = path.parent() {
                            let _ = std::fs::create_dir_all(parent);
                        }
                        let Ok(json_str) = serde_json::to_string_pretty(&lic) else {
                            return serde_json::json!({"ok": false, "error": "凭证序列化失败"})
                                .to_string();
                        };
                        if let Err(e) = std::fs::write(&path, json_str) {
                            return serde_json::json!({
                                "ok": false,
                                "error": format!("保存激活凭证失败: {e}")
                            })
                            .to_string();
                        }
                        let mtime = file_mtime(&path);
                        if let Ok(mut guard) = ACTIVATED_CACHE.write() {
                            *guard = Some((mtime, true, lic.expires_at));
                        }
                        if let Some(rc) = data.remote_config.as_ref() {
                            save_remote_config_if_valid(rc);
                        }
                        sync_prod_rendezvous_server();
                        let pw_ok =
                            crate::ui_interface::set_permanent_password_with_result(init_password.clone());
                        return serde_json::json!({
                            "ok": true,
                            "init_password": if pw_ok { init_password } else { String::new() },
                            "ephemeral_stored": data.ephemeral_stored.unwrap_or(false),
                        })
                        .to_string();
                    }
                    Err(e) => {
                        last_err = format!("响应解析失败: {e}");
                    }
                }
            }
            Err(e) => {
                last_err = format!("连接失败: {e}");
            }
        }
    }

    serde_json::json!({"ok": false, "error": last_err}).to_string()
}

pub fn startup_silent_verify() -> String {
    let Some(lic) = load_valid_license() else {
        return serde_json::json!({"checked": false, "valid": false, "revoked": false})
            .to_string();
    };
    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(6))
        .build()
    else {
        return serde_json::json!({"checked": false, "valid": true, "revoked": false})
            .to_string();
    };
    let current_cfg_ver = get_remote_config().map(|c| c.config_version).unwrap_or(0);
    let payload = serde_json::json!({
        "app_id": APP_ID,
        "code": lic.code,
        "machine_id": get_machine_id(),
        "device_name": device_name(),
        "app_version": crate::VERSION,
        "config_version": current_cfg_ver,
    });
    for url in VERIFY_ENDPOINTS {
        if let Ok(resp) = client.post(url).json(&payload).send() {
            let status = resp.status();
            if let Ok(data) = resp.json::<ActivateResponse>() {
                if status.is_success() && data.ok {
                    if let Some(new_lic) = data.license {
                        if verify_license(&new_lic).is_ok() {
                            if let Ok(s) = serde_json::to_string_pretty(&new_lic) {
                                let _ = std::fs::write(license_file_path(), s);
                            }
                        }
                    }
                    let mut config_updated = false;
                    if let Some(rc) = data.remote_config.as_ref() {
                        if rc.config_version != current_cfg_ver {
                            config_updated = true;
                        }
                        save_remote_config_if_valid(rc);
                    }
                    if sync_prod_rendezvous_server() {
                        config_updated = true;
                    }
                    return serde_json::json!({
                        "checked": true,
                        "valid": true,
                        "revoked": false,
                        "config_updated": config_updated
                    })
                    .to_string();
                } else if !data.ok {
                    clear_local_activation_files();
                    return serde_json::json!({"checked": true, "valid": false, "revoked": true})
                        .to_string();
                }
            } else if status.as_u16() == 401 || status.as_u16() == 403 {
                clear_local_activation_files();
                return serde_json::json!({"checked": true, "valid": false, "revoked": true})
                    .to_string();
            }
        }
    }
    serde_json::json!({"checked": false, "valid": true, "revoked": false}).to_string()
}

#[derive(Debug, Deserialize)]
struct GithubAsset {
    name: String,
    browser_download_url: String,
}

#[derive(Debug, Deserialize)]
struct GithubRelease {
    tag_name: String,
    #[serde(default)]
    assets: Vec<GithubAsset>,
}

fn update_repo() -> &'static str {
    option_env!("RUSTDESK_UPDATE_REPO").unwrap_or(DEFAULT_UPDATE_REPO)
}

fn parse_ver(v: &str) -> Vec<u32> {
    v.trim()
        .trim_start_matches(['v', 'V'])
        .split(['.', '-', '+'])
        .take(4)
        .map(|s| s.parse::<u32>().unwrap_or(0))
        .collect()
}

fn is_newer_version(remote_tag: &str, local_ver: &str) -> bool {
    let r = parse_ver(remote_tag);
    let l = parse_ver(local_ver);
    for i in 0..4 {
        let rv = r.get(i).copied().unwrap_or(0);
        let lv = l.get(i).copied().unwrap_or(0);
        if rv > lv {
            return true;
        }
        if rv < lv {
            return false;
        }
    }
    false
}

pub fn check_update() -> String {
    let remote_cfg = get_remote_config();
    let repo = remote_cfg
        .as_ref()
        .map(|c| c.update_repo.trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| update_repo().to_owned());

    let mut urls = vec![format!("https://api.github.com/repos/{repo}/releases/latest")];
    if let Some(cfg) = &remote_cfg {
        for relay in &cfg.update_relays {
            let base = relay.trim().trim_end_matches('/');
            if !base.is_empty() {
                let u = format!("{base}/repos/{repo}/releases/latest");
                if !urls.contains(&u) {
                    urls.push(u);
                }
            }
        }
    }
    let default_relay_url = format!("{RELAY_RELEASE_BASE}/repos/{repo}/releases/latest");
    if !urls.contains(&default_relay_url) {
        urls.push(default_relay_url);
    }

    let Ok(client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("rustdesk-friends-updater/1.0")
        .build()
    else {
        return serde_json::json!({"has_update": false, "error": "网络客户端初始化失败"})
            .to_string();
    };

    let mut last_err = String::from("检查更新失败");
    for url in urls {
        match client.get(&url).send() {
            Ok(resp) if resp.status().is_success() => match resp.json::<GithubRelease>() {
                Ok(rel) => {
                    let has_update = is_newer_version(&rel.tag_name, crate::VERSION);
                    let exe_asset = rel
                        .assets
                        .iter()
                        .find(|a| a.name.to_lowercase().ends_with(".exe"));
                    let sha_asset = exe_asset.and_then(|exe| {
                        let expected = format!("{}.sha256", exe.name).to_lowercase();
                        rel.assets
                            .iter()
                            .find(|a| a.name.to_lowercase() == expected)
                            .or_else(|| {
                                rel.assets
                                    .iter()
                                    .find(|a| a.name.to_lowercase().ends_with(".sha256"))
                            })
                    });
                    return serde_json::json!({
                        "has_update": has_update && exe_asset.is_some(),
                        "tag_name": rel.tag_name,
                        "current_version": crate::VERSION,
                        "download_url": exe_asset.map(|a| a.browser_download_url.clone()).unwrap_or_default(),
                        "sha256_url": sha_asset.map(|a| a.browser_download_url.clone()).unwrap_or_default(),
                        "error": ""
                    })
                    .to_string();
                }
                Err(e) => last_err = format!("解析更新信息失败: {e}"),
            },
            Ok(resp) if resp.status() == reqwest::StatusCode::NOT_FOUND => {
                return serde_json::json!({
                    "has_update": false,
                    "tag_name": "",
                    "current_version": crate::VERSION,
                    "download_url": "",
                    "sha256_url": "",
                    "error": ""
                })
                .to_string();
            }
            Ok(resp) => last_err = format!("更新接口返回 HTTP {}", resp.status()),
            Err(e) => last_err = format!("请求更新失败: {e}"),
        }
    }

    serde_json::json!({"has_update": false, "error": last_err}).to_string()
}

fn write_update_progress(stage: &str, downloaded: u64, total: u64, message: &str) {
    let percent = if total > 0 {
        ((downloaded.saturating_mul(100)) / total).min(100)
    } else {
        0
    };
    let payload = serde_json::json!({
        "stage": stage,
        "downloaded": downloaded,
        "total": total,
        "percent": percent,
        "message": message,
    })
    .to_string();
    let progress_path = std::env::temp_dir().join("rustdesk_friends_update_progress.json");
    let _ = std::fs::write(&progress_path, payload);
}

fn build_download_candidates(url: &str) -> Vec<String> {
    let mut urls = Vec::new();
    let primary = url.trim();
    if !primary.is_empty() {
        urls.push(primary.to_owned());
    }
    if let Some(rest) = primary.strip_prefix("https://github.com/") {
        if let Some((repo, tail)) = rest.split_once("/releases/download/") {
            let mut relay_bases = Vec::new();
            if let Some(cfg) = get_remote_config() {
                for relay in cfg.update_relays {
                    let base = relay.trim().trim_end_matches('/').to_owned();
                    if !base.is_empty() && !relay_bases.contains(&base) {
                        relay_bases.push(base);
                    }
                }
            }
            let default_base = RELAY_RELEASE_BASE.trim_end_matches('/').to_owned();
            if !relay_bases.contains(&default_base) {
                relay_bases.push(default_base);
            }
            for base in relay_bases {
                let candidate = format!("{base}/dl/{repo}/{tail}");
                if !urls.contains(&candidate) {
                    urls.push(candidate);
                }
            }
        }
    }
    urls
}

pub fn download_and_install_update(download_url: String, sha256_url: String) -> String {
    use std::{
        io::{Read, Write},
        time::Instant,
    };

    if download_url.is_empty() || sha256_url.is_empty() {
        write_update_progress("error", 0, 0, "缺少安装包或 .sha256 校验地址");
        return serde_json::json!({"ok": false, "error": "缺少安装包或 .sha256 校验地址"})
            .to_string();
    }
    write_update_progress("sha256", 0, 0, "正在获取校验文件...");
    let Ok(sha_client) = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(15))
        .user_agent("rustdesk-friends-updater/1.0")
        .build()
    else {
        write_update_progress("error", 0, 0, "下载客户端初始化失败");
        return serde_json::json!({"ok": false, "error": "下载客户端初始化失败"}).to_string();
    };
    let Ok(client) = reqwest::blocking::Client::builder()
        .connect_timeout(Duration::from_secs(15))
        .timeout(Duration::from_secs(300))
        .user_agent("rustdesk-friends-updater/1.0")
        .build()
    else {
        write_update_progress("error", 0, 0, "下载客户端初始化失败");
        return serde_json::json!({"ok": false, "error": "下载客户端初始化失败"}).to_string();
    };

    let sha_candidates = build_download_candidates(&sha256_url);
    let mut sha_text = String::new();
    let mut last_sha_err = String::from("下载校验文件失败");
    for (idx, u) in sha_candidates.iter().enumerate() {
        if idx > 0 {
            write_update_progress("sha256", 0, 0, "主节点不可用，正在切换中转获取校验文件...");
        }
        match sha_client.get(u).send() {
            Ok(r) if r.status().is_success() => {
                sha_text = r.text().unwrap_or_default();
                last_sha_err.clear();
                break;
            }
            Ok(r) => last_sha_err = format!("获取校验文件失败 HTTP {}", r.status()),
            Err(e) => last_sha_err = format!("下载校验文件失败: {e}"),
        }
    }
    if !last_sha_err.is_empty() {
        write_update_progress("error", 0, 0, &last_sha_err);
        return serde_json::json!({"ok": false, "error": last_sha_err}).to_string();
    }
    let expected_sha = sha_text
        .split_whitespace()
        .next()
        .unwrap_or_default()
        .trim()
        .to_lowercase();
    if expected_sha.len() != 64 {
        write_update_progress("error", 0, 0, "无效的 .sha256 校验文件内容");
        return serde_json::json!({"ok": false, "error": "无效的 .sha256 校验文件内容"})
            .to_string();
    }

    let dl_candidates = build_download_candidates(&download_url);
    let temp_exe = std::env::temp_dir().join("rustdesk_friends_update.exe");
    let mut downloaded: u64 = 0;
    let mut total_size: u64 = 0;
    let mut actual_sha = String::new();
    let mut last_dl_err = String::from("下载安装包失败");

    for (idx, u) in dl_candidates.iter().enumerate() {
        let stage_msg = if idx == 0 {
            "正在连接下载服务器..."
        } else {
            "主节点不可用，正在切换中转下载安装包..."
        };
        write_update_progress("downloading", 0, 0, stage_msg);
        let mut resp = match client.get(u).send() {
            Ok(r) if r.status().is_success() => r,
            Ok(r) => {
                last_dl_err = format!("下载安装包失败 HTTP {}", r.status());
                continue;
            }
            Err(e) => {
                last_dl_err = format!("下载安装包失败: {e}");
                continue;
            }
        };

        total_size = resp.content_length().unwrap_or(0);
        let mut out_file = match std::fs::File::create(&temp_exe) {
            Ok(f) => f,
            Err(e) => {
                let msg = format!("创建临时文件失败: {e}");
                write_update_progress("error", 0, 0, &msg);
                return serde_json::json!({"ok": false, "error": msg}).to_string();
            }
        };

        let mut hasher = Sha256::new();
        downloaded = 0;
        let mut buf = [0u8; 64 * 1024];
        let mut last_report = Instant::now();
        let dl_msg = if idx == 0 {
            "正在下载安装包..."
        } else {
            "正在通过中转下载安装包..."
        };
        write_update_progress("downloading", 0, total_size, dl_msg);

        let mut stream_ok = true;
        loop {
            match resp.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    if let Err(e) = out_file.write_all(&buf[..n]) {
                        let _ = std::fs::remove_file(&temp_exe);
                        let msg = format!("写入临时文件失败: {e}");
                        write_update_progress("error", downloaded, total_size, &msg);
                        return serde_json::json!({"ok": false, "error": msg}).to_string();
                    }
                    hasher.update(&buf[..n]);
                    downloaded = downloaded.saturating_add(n as u64);
                    if last_report.elapsed() >= Duration::from_millis(120) {
                        write_update_progress("downloading", downloaded, total_size, dl_msg);
                        last_report = Instant::now();
                    }
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&temp_exe);
                    last_dl_err = format!("读取安装包失败: {e}");
                    stream_ok = false;
                    break;
                }
            }
        }
        if !stream_ok {
            continue;
        }
        if let Err(e) = out_file.flush() {
            let _ = std::fs::remove_file(&temp_exe);
            let msg = format!("刷新临时文件失败: {e}");
            write_update_progress("error", downloaded, total_size, &msg);
            return serde_json::json!({"ok": false, "error": msg}).to_string();
        }
        drop(out_file);
        actual_sha = hex::encode(hasher.finalize()).to_lowercase();
        last_dl_err.clear();
        break;
    }

    if !last_dl_err.is_empty() {
        write_update_progress("error", downloaded, total_size, &last_dl_err);
        return serde_json::json!({"ok": false, "error": last_dl_err}).to_string();
    }

    write_update_progress("verifying", downloaded, total_size.max(downloaded), "正在校验 SHA-256...");
    if actual_sha != expected_sha {
        let _ = std::fs::remove_file(&temp_exe);
        write_update_progress("error", downloaded, total_size.max(downloaded), "安装包 SHA-256 校验不匹配，已中止更新");
        return serde_json::json!({
            "ok": false,
            "error": "安装包 SHA-256 校验不匹配，已中止更新"
        })
        .to_string();
    }

    write_update_progress("installing", downloaded, total_size.max(downloaded), "校验通过，正在安装更新并重启服务...");

    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x08000000;
        if crate::platform::is_installed() {
            let Some(temp_str) = temp_exe.to_str() else {
                write_update_progress("error", downloaded, total_size.max(downloaded), "临时路径编码无效");
                return serde_json::json!({"ok": false, "error": "临时路径编码无效"}).to_string();
            };
            match crate::platform::update_to_verified(temp_str, &expected_sha, downloaded) {
                Ok(()) => {
                    write_update_progress("done", downloaded, total_size.max(downloaded), "更新已启动，正在重启...");
                    let _ = std::fs::remove_file(&temp_exe);
                    return serde_json::json!({"ok": true, "installed": true, "error": ""})
                        .to_string();
                }
                Err(e) => {
                    let _ = std::fs::remove_file(&temp_exe);
                    let msg = format!("启动升级程序失败: {e}");
                    write_update_progress("error", downloaded, total_size.max(downloaded), &msg);
                    return serde_json::json!({
                        "ok": false,
                        "error": msg
                    })
                    .to_string();
                }
            }
        } else {
            let target_exe = std::env::var("RUSTDESK_PORTABLE_EXE")
                .ok()
                .filter(|s| !s.is_empty())
                .map(PathBuf::from)
                .or_else(|| std::env::current_exe().ok());
            if let Some(cur_exe) = target_exe {
                let pid = std::process::id();
                let script = format!(
                    "Start-Sleep -Milliseconds 600; \
                     while (Get-Process -Id {pid} -ErrorAction SilentlyContinue) {{ Start-Sleep -Milliseconds 300 }}; \
                     Move-Item -Force '{}' '{}'; \
                     Start-Process '{}'",
                    temp_exe.display(),
                    cur_exe.display(),
                    cur_exe.display()
                );
                let _ = std::process::Command::new("powershell")
                    .args(["-NoProfile", "-WindowStyle", "Hidden", "-Command", &script])
                    .creation_flags(CREATE_NO_WINDOW)
                    .spawn();
            }
        }
    }

    write_update_progress("done", downloaded, total_size.max(downloaded), "更新已完成，正在重启...");
    serde_json::json!({"ok": true, "installed": false, "error": ""}).to_string()
}
