//! 远程 Linux 服务端部署：Windows 自带 OpenSSH + 远端 Docker Compose。
//!
//! 定位：现有「完整部署服务端」对话框新增的第二种模式（本机 Windows 保持原样）。
//! 启动器只通过 `ssh.exe` / `ssh-keyscan` / `ssh-keygen` 在远端执行白名单脚本，
//! 不引入 SSH 库，也不在 Linux 上跑 GUI。
//!
//! 安全边界：
//!   - 主机指纹必须由用户在首次连接时确认后写入独立 known_hosts，禁止
//!     `StrictHostKeyChecking=no`；
//!   - 只支持公钥 / ssh-agent（`BatchMode=yes`），不接受明文密码；
//!   - 所有远端命令由本模块构造，参数统一走 POSIX 单引号转义；
//!   - 远端端口沿用发布包默认的 127.0.0.1 绑定，不主动暴露公网。
use crate::runtime::RuntimePaths;
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use tauri::{AppHandle, Emitter};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

#[cfg(windows)]
use crate::win32::CREATE_NO_WINDOW;

const REMOTE_PROGRESS_EVENT: &str = "server:deployProgress";
/// 进度帧里带这个字段，渲染层据此把它与本机部署区分开。
const EVENT_TARGET: &str = "remote-linux";
/// 发布包下载源，与首页 / 在线升级共用同一个 R2 桶。
const DOWNLOAD_BASE: &str = "https://evejs.5318.cm/down/";
/// 服务端会占用这些端口（全部默认绑定 127.0.0.1）。
const EXPECTED_PORTS: [u16; 8] = [443, 5222, 26000, 26001, 26002, 26400, 40110, 40111];

static BUSY: AtomicBool = AtomicBool::new(false);
static CANCEL_REQUESTED: AtomicBool = AtomicBool::new(false);
static ACTIVE_PID: AtomicU32 = AtomicU32::new(0);
static ASKPASS_SEQ: AtomicU32 = AtomicU32::new(0);

fn default_port() -> u16 {
    22
}
fn default_auth() -> String {
    "key".to_string()
}
fn default_remote_dir() -> String {
    "/srv/evejs".to_string()
}
fn default_seed() -> String {
    "v1".to_string()
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RemoteOptions {
    #[serde(default)]
    host: String,
    #[serde(default = "default_port")]
    port: u16,
    #[serde(default)]
    user: String,
    /// 可选跳板机：`[user@]host[:port]`，为空表示直连。
    #[serde(default)]
    jump: String,
    /// `key` = 私钥文件；`agent` = 使用 ssh-agent。
    #[serde(default = "default_auth")]
    auth: String,
    #[serde(default)]
    key_path: String,
    /// 密码认证时用户输入的 SSH 密码（只在内存里用；勾选记住时用 DPAPI 加密落盘）。
    #[serde(default, rename = "sshPassword")]
    ssh_secret: String,
    /// 是否用 DPAPI 加密保存密码，下次留空自动复用。
    #[serde(default, rename = "rememberPassword")]
    remember_secret: bool,
    #[serde(default = "default_remote_dir")]
    remote_dir: String,
    #[serde(default = "default_seed")]
    market_seed: String,
    #[serde(default)]
    auto_start: bool,
    /// 发布包文件名（例如 `EveJS-261130.2.zip`）。
    #[serde(default)]
    file: String,
    /// 版本号（例如 `261130.2`）。
    #[serde(default)]
    version: String,
    /// 首次连接时用户是否已确认主机指纹。
    #[serde(default)]
    trust: bool,
    /// 用户确认过的指纹（二次调用时校验，防止两次读取之间被替换）。
    #[serde(default)]
    fingerprint: String,
}

impl RemoteOptions {
    fn parse(value: &Value) -> Result<Self, String> {
        let mut options: Self = serde_json::from_value(value.clone())
            .map_err(|err| format!("远程部署选项不完整：{err}"))?;
        options.host = normalize_host(&options.host)?;
        options.validate()?;
        Ok(options)
    }

    fn validate(&self) -> Result<(), String> {
        let host = self.host.trim();
        if host.is_empty() {
            return Err("请填写远程主机地址".to_string());
        }
        if !host
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | ':' | '[' | ']'))
        {
            return Err("主机地址包含非法字符".to_string());
        }
        if self.user.trim().is_empty() {
            return Err("请填写 SSH 用户名".to_string());
        }
        if !self
            .user
            .trim()
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
        {
            return Err("SSH 用户名包含非法字符".to_string());
        }
        if self.port == 0 {
            return Err("SSH 端口无效".to_string());
        }
        let jump = self.jump.trim();
        if !jump.is_empty() {
            if jump.chars().any(char::is_whitespace) {
                return Err("跳板机地址不能包含空格".to_string());
            }
            if jump.starts_with('-') {
                return Err("跳板机地址不能以 - 开头".to_string());
            }
            if !jump.chars().all(|ch| {
                ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_' | '@' | ':' | '[' | ']')
            }) {
                return Err("跳板机地址包含非法字符".to_string());
            }
        }
        if !matches!(self.auth.as_str(), "key" | "agent" | "pass") {
            return Err("认证方式无效".to_string());
        }
        if self.auth == "key" {
            if self.key_path.trim().is_empty() {
                return Err("请选择 SSH 私钥文件".to_string());
            }
            check_private_key(&self.key_path)?;
        }
        let dir = self.remote_dir.trim();
        if !dir.starts_with('/') {
            return Err("远程目录必须是绝对路径（以 / 开头）".to_string());
        }
        if dir.contains("..") || dir.chars().any(char::is_whitespace) {
            return Err("远程目录不能包含空格或 ..".to_string());
        }
        if !matches!(
            self.market_seed.as_str(),
            "none" | "v1" | "v2" | "v3" | "v4"
        ) {
            return Err("市场种子选项无效".to_string());
        }
        Ok(())
    }

    /// 部署相关动作必须同时校验发布包文件名与版本号。
    fn validate_release(&self) -> Result<(), String> {
        if !safe_file_name(self.file.trim()) {
            return Err("服务端包文件名无效".to_string());
        }
        if !safe_version(self.version.trim()) {
            return Err("服务端版本号无效".to_string());
        }
        Ok(())
    }
}

fn safe_version(version: &str) -> bool {
    !version.is_empty()
        && !version.contains("..")
        && version
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn safe_file_name(file: &str) -> bool {
    !file.is_empty()
        && file.ends_with(".zip")
        && !file.contains('/')
        && !file.contains('\\')
        && !file.contains("..")
        && file
            .chars()
            .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-'))
}

fn err_json(reason: impl Into<String>) -> Value {
    json!({ "ok": false, "reason": reason.into() })
}

/// 带诊断信息的失败返回：`hint` 给做法、`command` 给可复制命令、`detail` 给原始输出。
fn err_json_hint(
    reason: impl Into<String>,
    hint: impl Into<String>,
    command: impl Into<String>,
    detail: impl Into<String>,
) -> Value {
    let mut value = json!({ "ok": false, "reason": reason.into() });
    let hint = hint.into();
    if !hint.is_empty() {
        value["hint"] = json!(hint);
    }
    let command = command.into();
    if !command.is_empty() {
        value["command"] = json!(command);
    }
    let detail = detail.into();
    if !detail.trim().is_empty() {
        value["detail"] = json!(detail);
    }
    value
}

/// POSIX 单引号转义：`'` 闭合并转义为 `'\''`。
fn shq(value: &str) -> String {
    format!("'{}'", value.replace('\'', "'\\''"))
}

fn os(value: &str) -> OsString {
    OsString::from(value)
}

/// 主机密钥扫描结果：保留全部可用密钥行（ed25519 排最前），并标记「只有 ssh-rsa」。
struct HostKeys {
    lines: Vec<String>,
    legacy_rsa: bool,
}

impl HostKeys {
    fn preferred(&self) -> &str {
        self.lines.first().map(String::as_str).unwrap_or_default()
    }
}

/// 一次 `ssh-keyscan` 的原始结果。`stderr` 必须保留：以前丢掉它以后，
/// 任何失败都只能显示「请检查主机地址、SSH 端口与网络连通性」。
struct ScanRaw {
    lines: Vec<String>,
    stderr: String,
}

/// 统一主机写法：去掉 `ssh://`、`user@` 与结尾 `/`；IPv6 补方括号。
/// `host:port` 直接拒绝——端口有独立输入框，混写会让 keyscan 去扫一个不存在的主机名。
fn normalize_host(raw: &str) -> Result<String, String> {
    let mut host = raw.trim();
    if let Some(rest) = host.strip_prefix("ssh://") {
        host = rest;
    }
    if let Some((_, rest)) = host.rsplit_once('@') {
        host = rest;
    }
    let host = host.trim_end_matches('/').trim();
    if host.is_empty() {
        return Err("请填写远程主机地址".to_string());
    }
    if let Some(rest) = host.strip_prefix('[') {
        if let Some((addr, _)) = rest.split_once("]:") {
            return Err(format!(
                "IPv6 地址不要带端口，端口请填右侧端口框（地址写作 [{addr}]）"
            ));
        }
        if !rest.ends_with(']') {
            return Err("IPv6 地址缺少右方括号".to_string());
        }
        return Ok(host.to_string());
    }
    if host.matches(':').count() > 1 {
        return Ok(format!("[{host}]"));
    }
    if host.contains(':') {
        return Err("主机栏只填 IP 或域名，端口请填右侧的端口输入框".to_string());
    }
    Ok(host.to_string())
}

/// 去掉 IPv6 的方括号，交给 `ssh-keyscan`。
fn bare_host(host: &str) -> &str {
    let host = host.trim();
    host.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(host)
}

fn scan_timeout() -> u64 {
    std::env::var("EVEJS_SSH_SCAN_TIMEOUT")
        .ok()
        .and_then(|value| value.trim().parse::<u64>().ok())
        .map(|value| value.clamp(5, 120))
        .unwrap_or(20)
}

fn key_type(line: &str) -> Option<&str> {
    line.split_whitespace().nth(1)
}

fn parse_scan_lines(stdout: &str) -> Vec<String> {
    stdout
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| line.split_whitespace().count() >= 3)
        .map(str::to_string)
        .collect()
}

/// ed25519 优先、其次 ecdsa、最后 rsa；只有 rsa 时标记为老服务器。
fn classify(lines: Vec<String>) -> HostKeys {
    let mut lines = lines;
    lines.sort_by_key(|line| match key_type(line) {
        Some(kind) if kind.contains("ed25519") => 0,
        Some(kind) if kind.contains("ecdsa") => 1,
        _ => 2,
    });
    let legacy_rsa = !lines.is_empty()
        && lines.iter().all(|line| {
            key_type(line)
                .map(|kind| kind == "ssh-rsa")
                .unwrap_or(false)
        });
    HostKeys { lines, legacy_rsa }
}

/// 私钥预检：把「认证阶段才炸」的问题提前成一句人话。
fn check_private_key(raw_path: &str) -> Result<(), String> {
    let path = raw_path.trim().trim_matches('"').trim_matches('\'');
    let file = Path::new(path);
    if !file.is_file() {
        return Err(format!("SSH 私钥文件不存在：{path}"));
    }
    let mut head = Vec::new();
    {
        use std::io::Read;
        let handle = std::fs::File::open(file).map_err(|err| format!("读取私钥失败：{err}"))?;
        handle
            .take(4096)
            .read_to_end(&mut head)
            .map_err(|err| format!("读取私钥失败：{err}"))?;
    }
    let text = String::from_utf8_lossy(&head);
    if text.starts_with("PuTTY-User-Key-File") || path.to_ascii_lowercase().ends_with(".ppk") {
        return Err("这是 PuTTY 的 .ppk 私钥；请用 PuTTYgen 转成 OpenSSH 私钥后再试".to_string());
    }
    if text.contains("Proc-Type: 4,ENCRYPTED") || text.contains("BEGIN ENCRYPTED PRIVATE KEY") {
        return Err(
            "私钥有口令保护，启动器没有输入口令的入口；请改用「ssh-agent」认证，或导出一把无口令的专用密钥"
                .to_string(),
        );
    }
    if !text.contains("PRIVATE KEY") {
        return Err("这不是 OpenSSH/PEM 私钥（可能选成了 .pub 公钥或别的文件）".to_string());
    }
    Ok(())
}

fn host_entry_matches(entry: &str, host: &str, port: u16) -> bool {
    let plain = bare_host(host);
    let bracketed = format!("[{plain}]:{port}");
    entry == bracketed || entry == plain || (port == 22 && entry == format!("[{plain}]:22"))
}

/// 优先使用 Windows 自带 OpenSSH（避免用户装过别的 ssh 导致参数不兼容）。
fn ssh_tool(name: &str) -> OsString {
    #[cfg(windows)]
    {
        let candidate = PathBuf::from(r"C:\Windows\System32\OpenSSH").join(format!("{name}.exe"));
        if candidate.is_file() {
            return candidate.into_os_string();
        }
    }
    os(name)
}

fn ssh_dir(runtime: &RuntimePaths) -> PathBuf {
    runtime.root.join("ssh")
}

fn ensure_known_hosts(runtime: &RuntimePaths) -> Result<PathBuf, String> {
    let dir = ssh_dir(runtime);
    std::fs::create_dir_all(&dir).map_err(|err| format!("创建 SSH 目录失败：{err}"))?;
    Ok(dir.join("known_hosts"))
}

/// 跳板机自己的指纹单独存一份，避免把两段主机的记录混在一起。
fn jump_known_hosts(runtime: &RuntimePaths) -> PathBuf {
    ssh_dir(runtime).join("known_hosts_jump")
}

fn ssh_target(options: &RemoteOptions) -> String {
    format!("{}@{}", options.user.trim(), options.host.trim())
}

fn base_ssh_args(options: &RemoteOptions, known_hosts: &Path) -> Result<Vec<OsString>, String> {
    let mut args: Vec<OsString> = Vec::new();
    args.push(os("-p"));
    args.push(os(&options.port.to_string()));
    for (key, value) in [
        ("StrictHostKeyChecking", "yes"),
        ("ConnectTimeout", "20"),
        ("ServerAliveInterval", "15"),
        ("ServerAliveCountMax", "3"),
    ] {
        args.push(os("-o"));
        args.push(os(&format!("{key}={value}")));
    }
    args.push(os("-o"));
    args.push(os(&format!("UserKnownHostsFile={}", known_hosts.display())));
    // 跳板机交给 -J，由 ssh 自己完成第二段握手。
    if !options.jump.trim().is_empty() {
        args.push(os("-J"));
        args.push(os(options.jump.trim()));
    }
    // 只有 ssh-rsa 主机密钥的老服务器：known_hosts 里只有 rsa 记录时才追加该算法。
    // 指纹仍然由用户确认，这里只解决「算法协商不出来」。
    if known_hosts_only_rsa(known_hosts, &options.host, options.port) {
        args.push(os("-o"));
        args.push(os("HostKeyAlgorithms=+ssh-rsa"));
    }
    args.extend(auth_args(options)?);
    Ok(args)
}

/// 认证相关参数，跳板机那一跳复用同一套身份。
fn auth_args(options: &RemoteOptions) -> Result<Vec<OsString>, String> {
    let mut args: Vec<OsString> = Vec::new();
    match options.auth.as_str() {
        "key" => {
            args.push(os("-o"));
            args.push(os("BatchMode=yes"));
            args.push(os("-o"));
            args.push(os("PreferredAuthentications=publickey"));
            args.push(os("-i"));
            args.push(os(options.key_path.trim()));
            args.push(os("-o"));
            args.push(os("IdentitiesOnly=yes"));
        }
        "agent" => {
            args.push(os("-o"));
            args.push(os("BatchMode=yes"));
            args.push(os("-o"));
            args.push(os("PreferredAuthentications=publickey"));
        }
        "pass" => {
            // 密码认证不能开 BatchMode（它会把 askpass 也一起关掉），限制只尝试一次。
            args.push(os("-o"));
            args.push(os("PreferredAuthentications=password,keyboard-interactive"));
            args.push(os("-o"));
            args.push(os("PubkeyAuthentication=no"));
            args.push(os("-o"));
            args.push(os("NumberOfPasswordPrompts=1"));
        }
        _ => return Err("不支持的认证方式".to_string()),
    }
    Ok(args)
}

/// askpass 临时文件：ssh 通过 `SSH_ASKPASS` 调回本 exe 读取它，用完即删。
struct Askpass {
    file: PathBuf,
}

impl Drop for Askpass {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.file);
    }
}

fn creds_file(runtime: &RuntimePaths) -> PathBuf {
    ssh_dir(runtime).join("remote-credentials.bin")
}

fn cred_key(options: &RemoteOptions) -> String {
    format!(
        "{}@{}:{}",
        options.user.trim(),
        options.host.trim(),
        options.port
    )
}

fn read_creds(runtime: &RuntimePaths) -> BTreeMap<String, String> {
    let Ok(raw) = std::fs::read(creds_file(runtime)) else {
        return BTreeMap::new();
    };
    let Some(plain) = crate::oscrypt::decrypt(&raw) else {
        return BTreeMap::new();
    };
    serde_json::from_slice::<BTreeMap<String, String>>(&plain).unwrap_or_default()
}

fn write_creds(runtime: &RuntimePaths, map: &BTreeMap<String, String>) -> Result<(), String> {
    let plain = serde_json::to_vec(map).map_err(|err| format!("序列化凭据失败：{err}"))?;
    let encrypted = crate::oscrypt::encrypt(&plain)
        .ok_or_else(|| "无法加密保存密码（DPAPI 不可用）".to_string())?;
    std::fs::create_dir_all(ssh_dir(runtime)).map_err(|err| format!("创建 SSH 目录失败：{err}"))?;
    std::fs::write(creds_file(runtime), encrypted).map_err(|err| format!("保存密码失败：{err}"))
}

fn prepare_askpass(runtime: &RuntimePaths, secret: &str) -> Result<Askpass, String> {
    let dir = runtime.temp.join("ssh");
    std::fs::create_dir_all(&dir).map_err(|err| format!("创建 askpass 目录失败：{err}"))?;
    let seq = ASKPASS_SEQ.fetch_add(1, Ordering::SeqCst);
    let file = dir.join(format!("askpass-{}-{}.txt", std::process::id(), seq));
    std::fs::write(&file, secret.as_bytes()).map_err(|err| format!("写入 askpass 失败：{err}"))?;
    Ok(Askpass { file })
}

/// 为一次 SSH 调用准备认证上下文：`pass` 模式解析（或复用已保存的）密码并落成 askpass 文件。
fn auth_context(
    runtime: &RuntimePaths,
    options: &RemoteOptions,
) -> Result<Option<Askpass>, String> {
    if options.auth != "pass" {
        return Ok(None);
    }
    let secret = if !options.ssh_secret.is_empty() {
        options.ssh_secret.clone()
    } else {
        read_creds(runtime)
            .get(&cred_key(options))
            .cloned()
            .ok_or_else(|| "请输入 SSH 密码（或勾选「记住密码」先保存一次）".to_string())?
    };
    if options.remember_secret && !options.ssh_secret.is_empty() {
        let mut map = read_creds(runtime);
        map.insert(cred_key(options), options.ssh_secret.clone());
        // 保存失败不拦本次连接，但下次会提示重新输入。
        let _ = write_creds(runtime, &map);
    }
    prepare_askpass(runtime, &secret).map(Some)
}

fn configure_command(
    command: &mut tokio::process::Command,
    options: &RemoteOptions,
    known_hosts: &Path,
    askpass: &Option<Askpass>,
) -> Result<(), String> {
    command.args(base_ssh_args(options, known_hosts)?);
    if options.auth == "pass" {
        let Some(askpass) = askpass.as_ref() else {
            return Err("缺少密码上下文".to_string());
        };
        let exe = std::env::current_exe().map_err(|err| format!("定位启动器失败：{err}"))?;
        command.env("SSH_ASKPASS", exe);
        command.env("SSH_ASKPASS_REQUIRE", "force");
        command.env("DISPLAY", ":0");
        command.env("EVEJS_SSH_ASKPASS_FILE", &askpass.file);
    }
    Ok(())
}

/// 以 `bash -s` + stdin 方式执行远端脚本：脚本内容不经过本地命令行解析，
/// 免去多层引号地狱，也让所有命令固定在 POSIX shell 语义下。
async fn run_capture(
    options: &RemoteOptions,
    known_hosts: &Path,
    askpass: &Option<Askpass>,
    script: &str,
) -> Result<(i32, String, String), String> {
    let mut command = tokio::process::Command::new(ssh_tool("ssh"));
    configure_command(&mut command, options, known_hosts, askpass)?;
    command.arg(ssh_target(options));
    command.arg("bash");
    command.arg("-s");
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let mut child = command
        .spawn()
        .map_err(|err| format!("启动 ssh 失败：{err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|err| format!("写入远程脚本失败：{err}"))?;
        let _ = stdin.shutdown().await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|err| format!("等待 ssh 结束失败：{err}"))?;
    Ok((
        output.status.code().unwrap_or(1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    ))
}

async fn scan_direct(options: &RemoteOptions, types: Option<&str>) -> Result<ScanRaw, String> {
    let mut command = tokio::process::Command::new(ssh_tool("ssh-keyscan"));
    command
        .arg("-p")
        .arg(options.port.to_string())
        .arg("-T")
        .arg(scan_timeout().to_string());
    if let Some(types) = types {
        command.arg("-t").arg(types);
    }
    command.arg(bare_host(&options.host));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let output = command
        .output()
        .await
        .map_err(|err| format!("执行 ssh-keyscan 失败：{err}"))?;
    Ok(ScanRaw {
        lines: parse_scan_lines(&String::from_utf8_lossy(&output.stdout)),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// 目标只能经跳板机访问时，在跳板机上执行 `ssh-keyscan` 读目标主机密钥。
/// 跳板机自身第一次连接用 `accept-new`（TOFU）记到独立的 known_hosts_jump。
async fn scan_via_jump(
    options: &RemoteOptions,
    jump_known: &Path,
    types: Option<&str>,
) -> Result<ScanRaw, String> {
    let (jump_user, jump_host, jump_port) = jump_parts(&options.jump)?;
    let login = if jump_user.is_empty() {
        options.user.trim().to_string()
    } else {
        jump_user
    };
    let mut command = tokio::process::Command::new(ssh_tool("ssh"));
    command.arg("-p").arg(jump_port.to_string());
    command.arg("-o").arg("StrictHostKeyChecking=accept-new");
    command
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", jump_known.display()));
    command.arg("-o").arg("ConnectTimeout=20");
    command.args(auth_args(options)?);
    command.arg(format!("{login}@{jump_host}"));
    command.arg("ssh-keyscan");
    command.arg("-p").arg(options.port.to_string());
    command.arg("-T").arg(scan_timeout().to_string());
    if let Some(types) = types {
        command.arg("-t").arg(types);
    }
    command.arg(bare_host(&options.host));
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let output = command
        .output()
        .await
        .map_err(|err| format!("经跳板机执行 ssh-keyscan 失败：{err}"))?;
    Ok(ScanRaw {
        lines: parse_scan_lines(&String::from_utf8_lossy(&output.stdout)),
        stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
    })
}

/// 从一份 known_hosts 文本里挑出属于目标主机的密钥行。
fn probe_lines(text: &str, host: &str, port: u16) -> Vec<String> {
    parse_scan_lines(text)
        .into_iter()
        .filter(|line| {
            key_parts(line)
                .map(|(entry, _, _)| host_entry_matches(&entry, host, port))
                .unwrap_or(false)
        })
        .collect()
}

/// Windows 自带 OpenSSH 的 `ssh-keyscan` 内置算法表会选中客户端实现不了的
/// `sntrup761x25519-sha512@openssh.com`（OpenSSH 10.x 服务端首选它），而 Windows 版
/// `ssh-keyscan` 既不认 `-o` 也不认 `-O KexAlgorithms`，于是只回 banner 行、拿不到密钥。
/// 兜底改走完整 `ssh` 客户端：KEX 成功后主机密钥会被写进临时 known_hosts，读出来即可。
/// 认证用 `none` 直接失败，不打扰服务器、不消耗密码尝试次数。
async fn probe_host_key(
    runtime: &RuntimePaths,
    options: &RemoteOptions,
) -> Result<ScanRaw, String> {
    let dir = runtime.temp.join("scan");
    std::fs::create_dir_all(&dir).map_err(|err| format!("创建扫描临时目录失败：{err}"))?;
    let seq = ASKPASS_SEQ.fetch_add(1, Ordering::SeqCst);
    let probe = dir.join(format!("probe-{}-{}.kh", std::process::id(), seq));
    let _ = std::fs::remove_file(&probe);

    let mut command = tokio::process::Command::new(ssh_tool("ssh"));
    command
        .arg("-p")
        .arg(options.port.to_string())
        .arg("-o")
        .arg("BatchMode=yes")
        .arg("-o")
        .arg("StrictHostKeyChecking=accept-new")
        .arg("-o")
        .arg("PreferredAuthentications=none")
        .arg("-o")
        .arg("PubkeyAuthentication=no")
        .arg("-o")
        .arg(format!("ConnectTimeout={}", scan_timeout()))
        .arg("-o")
        .arg(format!("UserKnownHostsFile={}", probe.display()))
        .arg(ssh_target(options))
        .arg("exit");
    command
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let output = command
        .output()
        .await
        .map_err(|err| format!("执行 ssh 主机密钥探测失败：{err}"))?;
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let text = std::fs::read_to_string(&probe).unwrap_or_default();
    let _ = std::fs::remove_file(&probe);
    Ok(ScanRaw {
        lines: probe_lines(&text, &options.host, options.port),
        stderr,
    })
}

/// 三次尝试：默认算法 → 明确要 ed25519/ecdsa/rsa → 只要 rsa（老服务器）。
/// 三次都只拿到 banner 行时，若为直连再补一次 ssh 探测（Windows 版 keyscan 的算法表不可靠）。
async fn host_keys(
    runtime: &RuntimePaths,
    options: &RemoteOptions,
    jump_known: &Path,
) -> Result<HostKeys, String> {
    let via_jump = !options.jump.trim().is_empty();
    let mut last_stderr = String::new();
    for types in [None, Some("ed25519,ecdsa,rsa"), Some("rsa")] {
        let raw = if via_jump {
            scan_via_jump(options, jump_known, types).await?
        } else {
            scan_direct(options, types).await?
        };
        if !raw.lines.is_empty() {
            return Ok(classify(raw.lines));
        }
        if !raw.stderr.trim().is_empty() {
            last_stderr = raw.stderr;
        }
    }
    if !via_jump {
        // 端口不通 / 超时的时候再探一次只是白等一个超时，直接交给诊断。
        let text = last_stderr.to_ascii_lowercase();
        let hopeless = [
            "connection refused",
            "timed out",
            "timeout",
            "no route to host",
            "network is unreachable",
        ]
        .iter()
        .any(|needle| text.contains(needle));
        if !hopeless {
            let raw = probe_host_key(runtime, options).await?;
            if !raw.lines.is_empty() {
                return Ok(classify(raw.lines));
            }
            if !raw.stderr.trim().is_empty() {
                last_stderr = raw.stderr;
            }
        }
    }
    Err(diagnose_scan(&last_stderr, options))
}

/// 把 keyscan 的失败翻成用户能直接照做的一句话。
fn diagnose_scan(stderr: &str, options: &RemoteOptions) -> String {
    let text = stderr.to_ascii_lowercase();
    let host = bare_host(&options.host).to_string();
    let port = options.port;
    let prefix = if options.jump.trim().is_empty() {
        String::new()
    } else {
        format!("经跳板机 {} ", options.jump.trim())
    };
    if text.contains("no matching host key") || text.contains("their offer: ssh-rsa") {
        format!(
            "{prefix}读取主机密钥失败：{host}:{port} 只提供 SHA-1 的 ssh-rsa 主机密钥。请在服务器上执行 sudo ssh-keygen -A && sudo systemctl restart sshd 补一把 ed25519 主机密钥"
        )
    } else if text.contains("unsupported kex")
        || text.contains("no matching key exchange")
        || text.contains("sntrup761")
    {
        format!(
            "{prefix}读取主机密钥失败：本机 OpenSSH 与服务端 {host}:{port} 没有共同的密钥交换算法（服务端多为 OpenSSH 10.x，首选 sntrup761x25519-sha512@openssh.com）。启动器已自动改用 ssh 直连探测；仍失败时请升级 Windows 版 OpenSSH（winget install Microsoft.OpenSSH.Beta）或改走跳板机"
        )
    } else if text.contains("connection refused") {
        format!(
            "{prefix}读取主机密钥失败：{host}:{port} 拒绝连接（端口填错、sshd 未启动，或被安全组/防火墙拦住）"
        )
    } else if text.contains("timed out") || text.contains("timeout") {
        format!("{prefix}读取主机密钥失败：连接 {host}:{port} 超时（安全组未放行、IP 白名单或链路问题）")
    } else if text.contains("kex_exchange") || text.contains("connection closed") {
        format!("{prefix}读取主机密钥失败：握手被中断（可能是 fail2ban 封禁，或中间设备拦截）")
    } else if text.trim().is_empty() {
        format!(
            "{prefix}读取主机密钥失败：{host}:{port} 没有返回任何主机密钥，也没有错误输出。常见原因是服务器只提供 SHA-1 的 ssh-rsa 密钥、端口被静默丢弃，或本机安全软件拦截了 ssh-keyscan。展开「详情」可复制诊断命令"
        )
    } else {
        format!("{prefix}读取主机密钥失败：{}", first_line(stderr))
    }
}

/// 拆解 `[user@]host[:port]`，IPv6 只接受 `[addr]:port` 形式。
fn jump_parts(raw: &str) -> Result<(String, String, u16), String> {
    let jump = raw.trim();
    let jump = jump.strip_prefix("ssh://").unwrap_or(jump);
    if jump.is_empty() {
        return Err("跳板机地址为空".to_string());
    }
    let (user, rest) = match jump.rsplit_once('@') {
        Some((user, rest)) if !user.is_empty() => (user.to_string(), rest),
        _ => (String::new(), jump),
    };
    let (host, port) = if let Some(stripped) = rest.strip_prefix('[') {
        match stripped.split_once("]:") {
            Some((host, port)) => (
                format!("[{host}]"),
                port.parse::<u16>()
                    .map_err(|_| "跳板机端口无效".to_string())?,
            ),
            None => (rest.to_string(), 22),
        }
    } else if let Some((host, port)) = rest.rsplit_once(':') {
        (
            host.to_string(),
            port.parse::<u16>()
                .map_err(|_| "跳板机端口无效".to_string())?,
        )
    } else {
        (rest.to_string(), 22)
    };
    if host.is_empty() {
        return Err("跳板机地址缺少主机名".to_string());
    }
    Ok((user, host, port))
}

async fn key_fingerprint(key_line: &str) -> Result<String, String> {
    let mut command = tokio::process::Command::new(ssh_tool("ssh-keygen"));
    command.arg("-lf").arg("-");
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let mut child = command
        .spawn()
        .map_err(|err| format!("执行 ssh-keygen 失败：{err}"))?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(key_line.as_bytes()).await;
        let _ = stdin.shutdown().await;
    }
    let output = child
        .wait_with_output()
        .await
        .map_err(|err| format!("等待 ssh-keygen 失败：{err}"))?;
    let text = String::from_utf8_lossy(&output.stdout);
    for token in text.split_whitespace() {
        if token.starts_with("SHA256:") {
            return Ok(token.to_string());
        }
    }
    Err("无法计算主机指纹".to_string())
}

fn key_parts(line: &str) -> Option<(String, String, String)> {
    let mut parts = line.split_whitespace();
    let host = parts.next()?;
    let kind = parts.next()?;
    let blob = parts.next()?;
    Some((host.to_string(), kind.to_string(), blob.to_string()))
}

/// 按密钥内容（类型 + base64 blob）比对，而不是整行字符串：
/// 同一把主机密钥可能以 `host`、`[host]:22`、带注释等不同写法出现。
fn known_hosts_contains(path: &Path, key_line: &str) -> bool {
    let Some((_, kind, blob)) = key_parts(key_line.trim()) else {
        return false;
    };
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    raw.lines().any(|line| {
        key_parts(line.trim())
            .map(|(_, other_kind, other_blob)| other_kind == kind && other_blob == blob)
            .unwrap_or(false)
    })
}

/// 只知道主机 / 端口时，判断是否已有一条匹配的 known_hosts 记录。
fn known_hosts_has_host(path: &Path, host: &str, port: u16) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    raw.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter_map(|line| line.split_whitespace().next())
        .any(|entry| host_entry_matches(entry, host, port))
}

/// 该主机在 known_hosts 里是否只有 ssh-rsa 记录（老服务器 → 需要 +ssh-rsa）。
fn known_hosts_only_rsa(path: &Path, host: &str, port: u16) -> bool {
    let Ok(raw) = std::fs::read_to_string(path) else {
        return false;
    };
    let mut seen = false;
    let mut only_rsa = true;
    for line in raw.lines() {
        let mut parts = line.split_whitespace();
        let Some(entry) = parts.next() else {
            continue;
        };
        let Some(kind) = parts.next() else {
            continue;
        };
        if !host_entry_matches(entry, host, port) {
            continue;
        }
        seen = true;
        if kind != "ssh-rsa" {
            only_rsa = false;
        }
    }
    seen && only_rsa
}

/// 一次写入全部主机密钥（ed25519 / ecdsa / rsa 都留），后续 ssh 协商到哪种都能对上。
fn append_known_hosts(path: &Path, lines: &[String]) -> Result<(), String> {
    use std::io::Write;
    let mut pending = String::new();
    let mut seen: Vec<String> = Vec::new();
    for line in lines {
        let line = line.trim();
        if line.is_empty() || seen.iter().any(|item| item == line) {
            continue;
        }
        seen.push(line.to_string());
        if known_hosts_contains(path, line) {
            continue;
        }
        pending.push_str(line);
        pending.push('\n');
    }
    if pending.is_empty() {
        return Ok(());
    }
    let needs_newline = std::fs::read_to_string(path)
        .map(|text| !text.is_empty() && !text.ends_with('\n'))
        .unwrap_or(false);
    let mut file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|err| format!("写入 known_hosts 失败：{err}"))?;
    if needs_newline {
        let _ = writeln!(file);
    }
    write!(file, "{pending}").map_err(|err| format!("写入 known_hosts 失败：{err}"))
}

fn first_line(text: &str) -> String {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .unwrap_or("")
        .to_string()
}

fn ssh_failure(stderr: &str, fallback: &str) -> String {
    let line = first_line(stderr);
    if line.contains("Host key verification failed") {
        "主机指纹未信任：请先在「远程 Linux」中测试连接并确认指纹".to_string()
    } else if line.contains("Permission denied") {
        "SSH 认证失败：请检查用户名 / 密码 / 密钥".to_string()
    } else if line.is_empty() {
        fallback.to_string()
    } else {
        format!("{fallback}：{line}")
    }
}

/// 把 ssh 的 stderr 翻成「原因 + 做法 + 可复制命令」，覆盖登录阶段最常见的几类失败。
fn ssh_failure_detail(
    stderr: &str,
    fallback: &str,
    options: &RemoteOptions,
) -> (String, String, String) {
    let text = stderr.to_ascii_lowercase();
    let target = format!("{}@{}", options.user.trim(), options.host.trim());
    let diagnostic = format!(
        "ssh -vvv -p {} -o StrictHostKeyChecking=accept-new -o UserKnownHostsFile=NUL {} exit",
        options.port, target
    );
    if text.contains("unprotected private key file") || text.contains("are too open") {
        let key = options.key_path.trim();
        (
            "私钥文件权限过宽，Windows OpenSSH 拒绝使用".to_string(),
            format!(
                "在 PowerShell 里收紧权限后重试：\nicacls \"{key}\" /inheritance:r /grant:r \"$env:USERNAME:R\""
            ),
            String::new(),
        )
    } else if text.contains("load key")
        || text.contains("invalid format")
        || text.contains("error in libcrypto")
        || text.contains("incorrect passphrase")
    {
        (
            "私钥格式或口令不被 OpenSSH 接受".to_string(),
            "确认是 OpenSSH/PEM 私钥（不是 .ppk、不是 .pub）；有口令的密钥请改用 ssh-agent 认证"
                .to_string(),
            String::new(),
        )
    } else if text.contains("permission denied") {
        (
            "SSH 认证失败：服务器拒绝了这把密钥".to_string(),
            format!(
                "把公钥追加到服务器的 ~/.ssh/authorized_keys：\ntype \"{}.pub\" | ssh -p {} {} \"mkdir -p ~/.ssh && cat >> ~/.ssh/authorized_keys\"",
                options.key_path.trim(),
                options.port,
                target
            ),
            String::new(),
        )
    } else if text.contains("host key verification failed") {
        (
            "主机指纹校验失败：known_hosts 里的记录与服务器当前密钥不一致".to_string(),
            "如果服务器重装过或换过主机密钥，先删掉启动器 ssh/known_hosts 里该主机的记录，再重新测试连接".to_string(),
            String::new(),
        )
    } else if text.contains("no matching host key") {
        (
            "服务器与客户端没有共同的主机密钥算法（通常是只有 SHA-1 的 ssh-rsa）".to_string(),
            "在服务器执行 sudo ssh-keygen -A && sudo systemctl restart sshd 补一把 ed25519 主机密钥".to_string(),
            String::new(),
        )
    } else if text.contains("unsupported kex") || text.contains("no matching key exchange method") {
        (
            "本机 OpenSSH 与服务端的密钥交换算法没有交集（服务端 OpenSSH 10.x 首选 sntrup761）"
                .to_string(),
            "升级 Windows 版 OpenSSH 后重试（winget install Microsoft.OpenSSH.Beta），或在服务端 sshd_config 的 KexAlgorithms 里保留 curve25519-sha256 后重启 sshd".to_string(),
            String::new(),
        )
    } else if text.contains("connection refused") {
        (
            "连接被拒绝".to_string(),
            "确认 sshd 在监听、端口填对了、安全组放行了本机 IP".to_string(),
            diagnostic,
        )
    } else if text.contains("timed out") || text.contains("timeout") {
        (
            "连接超时".to_string(),
            "安全组 / IP 白名单 / 链路问题；先在本机确认端口可达".to_string(),
            diagnostic,
        )
    } else {
        let line = first_line(stderr);
        if line.is_empty() {
            (
                fallback.to_string(),
                "没有拿到 ssh 的输出：多半是本机安全软件拦截，或端口被静默丢弃".to_string(),
                diagnostic,
            )
        } else {
            (format!("{fallback}：{line}"), String::new(), diagnostic)
        }
    }
}

/// 解析 `###marker` 分段输出。
fn section(text: &str, marker: &str) -> String {
    let mut out = String::new();
    let mut active = false;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix(marker) {
            active = true;
            let rest = rest.trim();
            if !rest.is_empty() {
                out.push_str(rest);
            }
            continue;
        }
        if line.starts_with("###") {
            active = false;
            continue;
        }
        if active {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(line.trim_end());
        }
    }
    out
}

fn parse_kv(text: &str) -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    for line in text.lines() {
        if let Some((key, value)) = line.split_once('\t') {
            map.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    map
}

fn format_gb(kib: u64) -> String {
    format!("{:.1} GB", kib as f64 / (1024.0 * 1024.0))
}

fn check_item(id: &str, label: &str, status: &str, detail: &str) -> Value {
    json!({ "id": id, "label": label, "status": status, "detail": detail })
}

fn build_checks(map: &BTreeMap<String, String>) -> Value {
    let mut checks: Vec<Value> = Vec::new();
    let mut ok = true;

    let os_text = map.get("OS").cloned().unwrap_or_default();
    let arch_ok = os_text.contains("x86_64");
    if !arch_ok {
        ok = false;
    }
    checks.push(check_item(
        "arch",
        "系统架构",
        if arch_ok { "ok" } else { "fail" },
        if os_text.is_empty() {
            "无法读取 uname"
        } else {
            &os_text
        },
    ));

    let docker = map.get("DOCKER").cloned().unwrap_or_default();
    if docker.is_empty() {
        ok = false;
    }
    checks.push(check_item(
        "docker",
        "Docker Engine",
        if docker.is_empty() { "fail" } else { "ok" },
        if docker.is_empty() {
            "未安装 Docker 或不在 PATH"
        } else {
            &docker
        },
    ));

    let compose = map.get("COMPOSE").cloned().unwrap_or_default();
    if compose.is_empty() {
        ok = false;
    }
    checks.push(check_item(
        "compose",
        "Docker Compose v2",
        if compose.is_empty() { "fail" } else { "ok" },
        if compose.is_empty() {
            "未安装 Docker Compose v2（docker compose）"
        } else {
            &compose
        },
    ));

    let daemon = map.get("DAEMON").cloned().unwrap_or_default();
    let daemon_ok = daemon == "ok";
    if !daemon_ok {
        ok = false;
    }
    checks.push(check_item(
        "daemon",
        "Docker 服务",
        if daemon_ok { "ok" } else { "fail" },
        if daemon_ok {
            "docker info 正常"
        } else {
            &daemon
        },
    ));

    let mem_mb: u64 = map
        .get("MEM")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let (mem_status, mem_detail) = if mem_mb >= 8 * 1024 {
        ("ok", format!("{mem_mb} MB"))
    } else if mem_mb >= 4 * 1024 {
        ("warn", format!("{mem_mb} MB，建议 8 GB 以上"))
    } else {
        ok = false;
        ("fail", format!("{mem_mb} MB，低于最低 4 GB"))
    };
    checks.push(check_item("mem", "内存", mem_status, &mem_detail));

    let disk_kb: u64 = map
        .get("DISK")
        .and_then(|value| value.parse().ok())
        .unwrap_or(0);
    let (disk_status, disk_detail) = if disk_kb >= 20 * 1024 * 1024 {
        ("ok", format_gb(disk_kb))
    } else if disk_kb >= 10 * 1024 * 1024 {
        ("warn", format!("{}，建议 20 GB 以上", format_gb(disk_kb)))
    } else {
        ok = false;
        ("fail", format!("{}，低于最低 10 GB", format_gb(disk_kb)))
    };
    checks.push(check_item(
        "disk",
        "磁盘可用空间",
        disk_status,
        &disk_detail,
    ));

    let ports = map.get("PORTS").cloned().unwrap_or_default();
    let busy: Vec<String> = ports
        .split(',')
        .filter_map(|item| item.trim().parse::<u16>().ok())
        .filter(|port| EXPECTED_PORTS.contains(port))
        .map(|port| port.to_string())
        .collect();
    if busy.is_empty() {
        checks.push(check_item("ports", "端口占用", "ok", "目标端口未占用"));
    } else {
        checks.push(check_item(
            "ports",
            "端口占用",
            "warn",
            &format!("以下端口已被占用（可能是已有实例）：{}", busy.join(", ")),
        ));
    }

    let reason = if ok {
        String::new()
    } else {
        "存在未通过的环境检查".to_string()
    };
    json!({ "ok": ok, "checks": checks, "reason": reason })
}

fn check_script(remote_dir: &str) -> String {
    let dir = shq(remote_dir.trim());
    format!(
        r#"set -u
DIR={dir}
emit() {{ printf '%s\t%s\n' "$1" "$2"; }}
emit OS "$(uname -s 2>/dev/null) $(uname -m 2>/dev/null)"
if command -v docker >/dev/null 2>&1; then emit DOCKER "$(docker --version 2>&1 | head -n1)"; else emit DOCKER ""; fi
if docker compose version >/dev/null 2>&1; then emit COMPOSE "$(docker compose version 2>&1 | head -n1)"; else emit COMPOSE ""; fi
if docker info >/dev/null 2>&1; then emit DAEMON "ok"; else emit DAEMON "$(docker info 2>&1 | head -n1)"; fi
MEM=$(awk '/MemTotal/{{printf "%d", $2/1024}}' /proc/meminfo 2>/dev/null || echo 0)
emit MEM "$MEM"
if [ -d "$DIR" ]; then DF=$(df -Pk "$DIR" 2>/dev/null | awk 'NR==2{{print $4}}'); else DF=$(df -Pk / 2>/dev/null | awk 'NR==2{{print $4}}'); fi
emit DISK "${{DF:-0}}"
PORTS=$( (ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null) | awk 'NR>1{{print $4}}' | sed 's/.*[:.]//' | sort -u | tr '\n' ',' )
emit PORTS "$PORTS"
printf '###end\n'
"#
    )
}

fn deploy_script(options: &RemoteOptions) -> String {
    let dir = shq(options.remote_dir.trim());
    let version = shq(options.version.trim());
    let file = shq(options.file.trim());
    let seed = shq(options.market_seed.as_str());
    let autostart = if options.auto_start { "1" } else { "0" };
    format!(
        r#"set -eu
DIR={dir}
VER={version}
FILE={file}
SEED={seed}
AUTOSTART={autostart}
RELEASE="$DIR/releases/$VER"
ZIP="$DIR/downloads/$FILE"
URL="{download_base}$FILE"
printf '##stage\t5\t准备远程目录\n'
mkdir -p "$DIR/releases" "$DIR/downloads" "$DIR/backups" "$DIR/shared/config" "$DIR/shared/certs"
PREV=$(readlink -f "$DIR/current" 2>/dev/null || true)
printf '##stage\t6\t检查 Docker 权限\n'
if ! docker info >/dev/null 2>&1; then
  echo "当前用户无法访问 Docker：把该用户加入 docker 组（sudo usermod -aG docker 用户名，重新登录），或改用有权限的账号" >&2
  exit 22
fi
if ! docker compose version >/dev/null 2>&1; then
  echo "远程主机缺少 Docker Compose v2（docker compose）" >&2
  exit 23
fi
if [ ! -s "$ZIP" ]; then
  printf '##stage\t12\t下载服务端包\n'
  TMP="$ZIP.part"
  rm -f "$TMP"
  if command -v curl >/dev/null 2>&1; then
    curl -fL --retry 5 --retry-delay 3 -o "$TMP" "$URL"
  elif command -v wget >/dev/null 2>&1; then
    wget -O "$TMP" "$URL"
  else
    echo "远程主机缺少 curl/wget，无法下载服务端包" >&2
    exit 20
  fi
  mv -f "$TMP" "$ZIP"
fi
printf '##stage\t45\t校验服务端包\n'
if command -v sha256sum >/dev/null 2>&1; then
  GOT=$(sha256sum "$ZIP" | awk '{{print $1}}')
  EXPECT=$(curl -fsSL "$URL.sha256" 2>/dev/null | awk '{{print $1}}' || true)
  if [ -n "$EXPECT" ]; then
    if [ "$GOT" != "$EXPECT" ]; then
      echo "服务端包 sha256 不匹配：期望 $EXPECT，实际 $GOT" >&2
      exit 21
    fi
  else
    echo "警告：发布源没有该版本的 .sha256，已跳过哈希比对" >&2
  fi
fi
if command -v unzip >/dev/null 2>&1; then
  unzip -tq "$ZIP" >/dev/null
else
  python3 -c "import zipfile,sys; zipfile.ZipFile(sys.argv[1]).testzip()" "$ZIP"
fi
if [ ! -f "$RELEASE/compose.yaml" ]; then
  printf '##stage\t52\t解压服务端包\n'
  mkdir -p "$RELEASE"
  if command -v unzip >/dev/null 2>&1; then
    unzip -q -o "$ZIP" -d "$RELEASE"
  else
    python3 -m zipfile -e "$ZIP" "$RELEASE"
  fi
fi
printf '##stage\t60\t准备配置与证书目录\n'
if [ -d "$RELEASE/config" ] && [ ! -L "$RELEASE/config" ]; then
  cp -an "$RELEASE/config/." "$DIR/shared/config/" 2>/dev/null || true
fi
rm -rf "$RELEASE/config"
ln -sfn "$DIR/shared/config" "$RELEASE/config"
mkdir -p "$RELEASE/_local/client-records"
if [ -d "$RELEASE/_local/certs" ] && [ ! -L "$RELEASE/_local/certs" ]; then
  cp -an "$RELEASE/_local/certs/." "$DIR/shared/certs/" 2>/dev/null || true
fi
rm -rf "$RELEASE/_local/certs"
ln -sfn "$DIR/shared/certs" "$RELEASE/_local/certs"
ln -sfn "$RELEASE" "$DIR/current"
cd "$DIR/current"
printf '##stage\t66\t校验 Docker Compose 配置\n'
docker compose config --quiet
printf '##stage\t70\t构建容器镜像（首次较慢）\n'
docker compose build init
if [ "$SEED" != "none" ]; then
  printf '##stage\t82\t初始化市场种子 %s\n' "$SEED"
  case "$SEED" in
    v1) docker compose run --rm --no-deps market-tools rebuild v1 --preset jita_new_caldari ;;
    v2) docker compose run --rm --no-deps market-tools rebuild v2 ;;
    v3) docker compose run --rm --no-deps market-tools rebuild v3 ;;
    v4) docker compose run --rm --no-deps market-tools rebuild v4 ;;
  esac
fi
if [ "$AUTOSTART" = "1" ]; then
  printf '##stage\t90\t启动服务\n'
  docker compose up --detach
  printf '##stage\t93\t等待服务健康检查\n'
  OK=0
  I=0
  while [ $I -lt 300 ]; do
    HEALTH=$(docker compose ps --format '{{{{.Service}}}} {{{{.Health}}}}' 2>/dev/null || true)
    if echo "$HEALTH" | grep -q '^server healthy' && echo "$HEALTH" | grep -q '^market healthy'; then OK=1; break; fi
    I=$((I+1))
    sleep 2
  done
  docker compose ps --all || true
  if [ "$OK" = "1" ]; then
    printf '##stage\t98\t服务已健康\n'
    printf '{{"version":"%s","at":"%s","result":"ok"}}\n' "$VER" "$(date -u +%FT%TZ)" > "$DIR/shared/deploy-state.json"
  else
    printf '##stage\t98\t服务未在健康检查窗口内就绪\n'
    docker compose logs --tail 80 server market 2>&1 || true
    if [ -n "$PREV" ] && [ -d "$PREV" ] && [ "$PREV" != "$(readlink -f "$DIR/current" 2>/dev/null || true)" ]; then
      ln -sfn "$PREV" "$DIR/current"
      ( cd "$DIR/current" && docker compose up -d >/dev/null 2>&1 ) || true
      echo "服务未就绪，已回滚到上一版本（$PREV）" >&2
    fi
    exit 30
  fi
else
  printf '##stage\t90\t已跳过自动启动\n'
fi
printf '##done\t100\t远程部署完成\n'
"#,
        download_base = DOWNLOAD_BASE
    )
}

fn action_script(remote_dir: &str, action: &str) -> String {
    let dir = shq(remote_dir.trim());
    let body = match action {
        "start" => "docker compose up --detach",
        "stop" => "docker compose stop server market",
        "restart" => "docker compose restart server",
        "down" => "docker compose down",
        _ => "docker compose ps --all",
    };
    format!("set -eu\ncd {dir}/current\n{body}\n")
}

fn logs_script(remote_dir: &str) -> String {
    let dir = shq(remote_dir.trim());
    format!(
        "cd {dir}/current\ndocker compose logs --tail 200 init market server 2>&1 | tail -n 400\n"
    )
}

fn parse_stage(line: &str) -> Option<(bool, u8, String)> {
    let (done, rest) = if let Some(rest) = line.strip_prefix("##stage\t") {
        (false, rest)
    } else {
        (true, line.strip_prefix("##done\t")?)
    };
    let mut parts = rest.splitn(2, '\t');
    let percent = parts.next()?.trim().parse::<u8>().ok()?;
    let message = parts.next().unwrap_or("").trim().to_string();
    Some((done, percent, message))
}

fn emit(app: &AppHandle, kind: &str, percent: u8, message: &str) {
    let _ = app.emit(
        REMOTE_PROGRESS_EVENT,
        json!([{
            "kind": kind,
            "phase": "remote",
            "percent": percent,
            "message": message,
            "record": Value::Null,
            "target": EVENT_TARGET,
        }]),
    );
}

async fn read_line_lossy<R: tokio::io::AsyncBufRead + Unpin>(
    reader: &mut R,
    buffer: &mut Vec<u8>,
) -> std::io::Result<Option<String>> {
    buffer.clear();
    let read = reader.read_until(b'\n', buffer).await?;
    if read == 0 {
        return Ok(None);
    }
    if buffer.ends_with(b"\n") {
        buffer.pop();
        if buffer.ends_with(b"\r") {
            buffer.pop();
        }
    }
    Ok(Some(String::from_utf8_lossy(buffer).into_owned()))
}

async fn run_stream(
    app: &AppHandle,
    options: &RemoteOptions,
    known_hosts: &Path,
    askpass: &Option<Askpass>,
    script: &str,
) -> Result<(i32, String), String> {
    let mut command = tokio::process::Command::new(ssh_tool("ssh"));
    configure_command(&mut command, options, known_hosts, askpass)?;
    command.arg(ssh_target(options));
    command.arg("bash");
    command.arg("-s");
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    #[cfg(windows)]
    command.creation_flags(CREATE_NO_WINDOW);

    let mut child = command
        .spawn()
        .map_err(|err| format!("启动 ssh 失败：{err}"))?;
    if let Some(id) = child.id() {
        ACTIVE_PID.store(id, Ordering::SeqCst);
    }
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(script.as_bytes())
            .await
            .map_err(|err| format!("写入远程脚本失败：{err}"))?;
        let _ = stdin.shutdown().await;
    }

    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| "无法读取 ssh 错误输出".to_string())?;
    let app_for_stderr = app.clone();
    let stderr_task = tokio::spawn(async move {
        let mut reader = BufReader::new(stderr);
        let mut buffer = Vec::new();
        let mut last = String::new();
        while let Ok(Some(line)) = read_line_lossy(&mut reader, &mut buffer).await {
            if !line.trim().is_empty() {
                last = line.clone();
                emit(&app_for_stderr, "log", 0, &format!("[stderr] {line}"));
            }
        }
        last
    });

    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| "无法读取 ssh 输出".to_string())?;
    let mut reader = BufReader::new(stdout);
    let mut buffer = Vec::new();
    let mut last = String::new();
    while let Ok(Some(line)) = read_line_lossy(&mut reader, &mut buffer).await {
        if line.trim().is_empty() {
            continue;
        }
        if let Some((done, percent, message)) = parse_stage(&line) {
            emit(app, if done { "done" } else { "phase" }, percent, &message);
            last = message;
            continue;
        }
        last = line.clone();
        emit(app, "log", 0, &line);
    }

    let status = child
        .wait()
        .await
        .map_err(|err| format!("等待 ssh 结束失败：{err}"))?;
    ACTIVE_PID.store(0, Ordering::SeqCst);
    let stderr_last = stderr_task.await.unwrap_or_default();
    let tail = if status.success() || stderr_last.trim().is_empty() {
        last
    } else {
        stderr_last
    };
    Ok((status.code().unwrap_or(1), tail))
}

/// 测试连接：首次需要用户确认主机指纹，二次调用带 `trust=true` 落盘。
pub async fn test(runtime: &RuntimePaths, value: &Value) -> Value {
    let options = match RemoteOptions::parse(value) {
        Ok(options) => options,
        Err(reason) => return err_json(reason),
    };
    let known_hosts = match ensure_known_hosts(runtime) {
        Ok(path) => path,
        Err(reason) => return err_json(reason),
    };
    let jump_known = jump_known_hosts(runtime);
    let keys = match host_keys(runtime, &options, &jump_known).await {
        Ok(keys) => keys,
        Err(reason) => return err_json(reason),
    };
    let preferred = keys.preferred().to_string();
    let fingerprint = match key_fingerprint(&preferred).await {
        Ok(fingerprint) => fingerprint,
        Err(reason) => return err_json(reason),
    };

    if !known_hosts_contains(&known_hosts, &preferred) {
        if !options.trust {
            return json!({
                "ok": false,
                "needsTrust": true,
                "fingerprint": fingerprint,
                "hostKey": preferred,
                "legacyRsa": keys.legacy_rsa,
                "host": options.host.trim(),
                "port": options.port,
                "reason": "首次连接需要确认主机指纹",
            });
        }
        if !options.fingerprint.trim().is_empty() && options.fingerprint.trim() != fingerprint {
            return err_json("主机指纹与第一次读取不一致，可能被中间人替换，已中止");
        }
        if let Err(reason) = append_known_hosts(&known_hosts, &keys.lines) {
            return err_json(reason);
        }
    }

    let askpass = match auth_context(runtime, &options) {
        Ok(askpass) => askpass,
        Err(reason) => return err_json(reason),
    };
    let script = "printf '###whoami\\n'; id -un 2>/dev/null || whoami 2>/dev/null; \
printf '###system\\n'; uname -srm 2>/dev/null; printf '###end\\n'\n";
    match run_capture(&options, &known_hosts, &askpass, script).await {
        Ok((0, output, _)) => {
            let user = section(&output, "###whoami");
            let system = section(&output, "###system");
            json!({
                "ok": true,
                "connected": true,
                "user": user.trim(),
                "system": system.trim(),
                "fingerprint": fingerprint,
                "legacyRsa": keys.legacy_rsa,
                "host": options.host.trim(),
                "port": options.port,
            })
        }
        Ok((_, _, stderr)) => {
            let (reason, hint, command) = ssh_failure_detail(&stderr, "SSH 连接失败", &options);
            err_json_hint(reason, hint, command, stderr)
        }
        Err(reason) => err_json(reason),
    }
}

/// 环境检查：Docker / Compose / 内存 / 磁盘 / 端口。
pub async fn check(runtime: &RuntimePaths, value: &Value) -> Value {
    let options = match RemoteOptions::parse(value) {
        Ok(options) => options,
        Err(reason) => return err_json(reason),
    };
    let known_hosts = match ensure_known_hosts(runtime) {
        Ok(path) => path,
        Err(reason) => return err_json(reason),
    };
    let script = check_script(&options.remote_dir);
    let askpass = match auth_context(runtime, &options) {
        Ok(askpass) => askpass,
        Err(reason) => return err_json(reason),
    };
    match run_capture(&options, &known_hosts, &askpass, &script).await {
        Ok((0, output, _)) => build_checks(&parse_kv(&output)),
        Ok((_, _, stderr)) => {
            let (reason, hint, command) = ssh_failure_detail(&stderr, "检查远程环境失败", &options);
            err_json_hint(reason, hint, command, stderr)
        }
        Err(reason) => err_json(reason),
    }
}

/// 完整远程部署。
pub async fn deploy(app: &AppHandle, runtime: &RuntimePaths, value: &Value) -> Value {
    if BUSY.swap(true, Ordering::SeqCst) {
        return err_json("已有远程部署在进行");
    }
    CANCEL_REQUESTED.store(false, Ordering::SeqCst);
    let result = deploy_inner(app, runtime, value).await;
    BUSY.store(false, Ordering::SeqCst);
    ACTIVE_PID.store(0, Ordering::SeqCst);
    result
}

async fn deploy_inner(app: &AppHandle, runtime: &RuntimePaths, value: &Value) -> Value {
    let options = match RemoteOptions::parse(value) {
        Ok(options) => options,
        Err(reason) => return err_json(reason),
    };
    if let Err(reason) = options.validate_release() {
        return err_json(reason);
    }
    let known_hosts = match ensure_known_hosts(runtime) {
        Ok(path) => path,
        Err(reason) => return err_json(reason),
    };
    if !known_hosts_has_host(&known_hosts, options.host.trim(), options.port) {
        return err_json("请先在「远程 Linux」模式里测试连接并信任主机指纹");
    }

    emit(app, "phase", 2, "正在准备远程部署…");
    let askpass = match auth_context(runtime, &options) {
        Ok(askpass) => askpass,
        Err(reason) => return err_json(reason),
    };
    let script = deploy_script(&options);
    match run_stream(app, &options, &known_hosts, &askpass, &script).await {
        Ok((0, _)) => {
            emit(app, "done", 100, "远程部署完成");
            json!({
                "ok": true,
                "deployed": true,
                "version": options.version.trim(),
                "root": format!("{}@{}:{}", options.user.trim(), options.host.trim(), options.remote_dir.trim()),
                "remoteDir": options.remote_dir.trim(),
            })
        }
        Ok((_code, tail)) => {
            if CANCEL_REQUESTED.load(Ordering::SeqCst) {
                emit(app, "error", 0, "远程部署已停止");
                json!({ "ok": false, "canceled": true, "reason": "远程部署已停止（远端可能仍在收尾）" })
            } else {
                let reason = if tail.trim().is_empty() {
                    "远程部署失败，请查看日志".to_string()
                } else {
                    format!("远程部署失败：{tail}")
                };
                emit(app, "error", 0, &reason);
                err_json(reason)
            }
        }
        Err(reason) => {
            emit(app, "error", 0, &reason);
            err_json(reason)
        }
    }
}

/// 启停动作：start / stop / restart / down / status。
pub async fn action(runtime: &RuntimePaths, value: &Value, action: &str) -> Value {
    let options = match RemoteOptions::parse(value) {
        Ok(options) => options,
        Err(reason) => return err_json(reason),
    };
    if !matches!(action, "start" | "stop" | "restart" | "down" | "status") {
        return err_json("不支持的远程动作");
    }
    let known_hosts = match ensure_known_hosts(runtime) {
        Ok(path) => path,
        Err(reason) => return err_json(reason),
    };
    let script = action_script(&options.remote_dir, action);
    let askpass = match auth_context(runtime, &options) {
        Ok(askpass) => askpass,
        Err(reason) => return err_json(reason),
    };
    match run_capture(&options, &known_hosts, &askpass, &script).await {
        Ok((0, output, _)) => json!({ "ok": true, "action": action, "output": output }),
        Ok((_, _, stderr)) => err_json(ssh_failure(&stderr, "远程动作失败")),
        Err(reason) => err_json(reason),
    }
}

/// 读取最近日志（非跟随）。
pub async fn logs(runtime: &RuntimePaths, value: &Value) -> Value {
    let options = match RemoteOptions::parse(value) {
        Ok(options) => options,
        Err(reason) => return err_json(reason),
    };
    let known_hosts = match ensure_known_hosts(runtime) {
        Ok(path) => path,
        Err(reason) => return err_json(reason),
    };
    let script = logs_script(&options.remote_dir);
    let askpass = match auth_context(runtime, &options) {
        Ok(askpass) => askpass,
        Err(reason) => return err_json(reason),
    };
    match run_capture(&options, &known_hosts, &askpass, &script).await {
        Ok((_, output, _)) => {
            let lines: Vec<String> = output.lines().map(|line| line.to_string()).collect();
            json!({ "ok": true, "lines": lines })
        }
        Err(reason) => err_json(reason),
    }
}

/// 取消：置标志并杀掉本地 ssh 进程（远端命令可能仍在收尾）。
pub fn cancel() -> Value {
    if !BUSY.load(Ordering::SeqCst) {
        return json!({ "ok": false, "reason": "没有正在进行的远程部署" });
    }
    CANCEL_REQUESTED.store(true, Ordering::SeqCst);
    let pid = ACTIVE_PID.load(Ordering::SeqCst);
    if pid != 0 {
        let mut command = std::process::Command::new("taskkill");
        command.args(["/F", "/PID", &pid.to_string()]);
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        let _ = command.spawn();
    }
    json!({ "ok": true })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shq_escapes_single_quotes() {
        assert_eq!(shq("/srv/evejs"), "'/srv/evejs'");
        assert_eq!(shq("a'b"), "'a'\\''b'");
    }

    #[test]
    fn stage_markers_parse() {
        assert_eq!(
            parse_stage("##stage\t70\t构建镜像"),
            Some((false, 70, "构建镜像".to_string()))
        );
        assert_eq!(
            parse_stage("##done\t100\t完成"),
            Some((true, 100, "完成".to_string()))
        );
        assert!(parse_stage("plain output").is_none());
    }

    #[test]
    fn release_names_are_validated() {
        assert!(safe_file_name("EveJS-261130.2.zip"));
        assert!(!safe_file_name("../evil.zip"));
        assert!(!safe_file_name("EveJS-261130.2.tar"));
        assert!(safe_version("261130.2"));
        assert!(!safe_version("../261130.2"));
    }

    #[test]
    fn kv_and_checks_parse() {
        let map = parse_kv("OS\tLinux x86_64\nMEM\t16384\nDISK\t52428800\nPORTS\t443,26000,\nDOCKER\tDocker version 27\nCOMPOSE\tDocker Compose version v2\nDAEMON\tok\n");
        let value = build_checks(&map);
        assert_eq!(value["ok"], json!(true));
        assert!(value["checks"].as_array().unwrap().len() >= 7);
    }

    #[test]
    fn section_extracts_marked_blocks() {
        let text = "###whoami\nalice\n###system\nLinux 6.8 x86_64\n###end\n";
        assert_eq!(section(text, "###whoami"), "alice");
        assert_eq!(section(text, "###system"), "Linux 6.8 x86_64");
    }

    #[test]
    fn host_is_normalized_before_use() {
        assert_eq!(normalize_host("  Example.com  ").unwrap(), "Example.com");
        assert_eq!(normalize_host("ssh://root@10.0.0.5/").unwrap(), "10.0.0.5");
        assert_eq!(normalize_host("::1").unwrap(), "[::1]");
        assert_eq!(normalize_host("[2001:db8::1]").unwrap(), "[2001:db8::1]");
        assert!(normalize_host("10.0.0.5:2222").is_err());
        assert!(normalize_host("[::1]:2222").is_err());
        assert!(normalize_host("   ").is_err());
    }

    #[test]
    fn scan_lines_prefer_ed25519() {
        let raw = "# host: 10.0.0.5:22\n10.0.0.5 ssh-rsa AAA\n10.0.0.5 ssh-ed25519 BBB\n";
        let keys = classify(parse_scan_lines(raw));
        assert!(keys.preferred().ends_with("BBB"));
        assert!(keys.lines[0].contains("ssh-ed25519"));
        assert!(!keys.legacy_rsa);
        assert_eq!(keys.lines.len(), 2);
    }

    #[test]
    fn scan_marks_rsa_only_hosts() {
        let keys = classify(parse_scan_lines("10.0.0.5 ssh-rsa AAA\n"));
        assert!(keys.legacy_rsa);
        assert_eq!(keys.lines.len(), 1);
        assert!(!classify(Vec::new()).legacy_rsa);
    }

    #[test]
    fn probe_lines_keep_only_target_host() {
        // ssh 探测会把跳板机 / 其它主机的记录也写进同一份临时 known_hosts，必须按主机+端口筛。
        let text = "\
10.0.0.189 ssh-ed25519 AAAA_ed
10.0.0.190 ssh-rsa AAAA_other
# 注释行
";
        let plain = probe_lines(text, "10.0.0.189", 22);
        assert_eq!(plain.len(), 1);
        assert!(plain[0].contains("AAAA_ed"));
        assert!(probe_lines(text, "10.0.0.191", 22).is_empty());
        // 非 22 端口：ssh 写成 `[host]:port`，不能被当成默认端口那台主机。
        let custom = "[10.0.0.189]:2222 ssh-ed25519 AAAA_ed2\n";
        assert_eq!(probe_lines(custom, "10.0.0.189", 2222).len(), 1);
        assert!(probe_lines(custom, "10.0.0.189", 22).is_empty());
        // 只拿到 banner 注释行时不能当密钥用。
        assert!(
            probe_lines("# 10.0.0.189:22 SSH-2.0-OpenSSH_10.2p1\n", "10.0.0.189", 22).is_empty()
        );
    }

    #[test]
    fn known_hosts_matches_by_key_blob() {
        let dir = std::env::temp_dir().join(format!("evejs-kh-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("known_hosts");
        let _ = std::fs::remove_file(&path);
        append_known_hosts(
            &path,
            &[
                "example.com ssh-ed25519 BBB".to_string(),
                "[example.com]:22 ssh-rsa AAA".to_string(),
            ],
        )
        .unwrap();
        // 主机写法变了、注释变了，只要密钥内容一致就算同一个指纹。
        assert!(known_hosts_contains(
            &path,
            "[example.com]:22 ssh-ed25519 BBB"
        ));
        assert!(!known_hosts_contains(&path, "example.com ssh-ed25519 CCC"));
        assert!(known_hosts_has_host(&path, "example.com", 22));
        assert!(!known_hosts_only_rsa(&path, "example.com", 22));
    }

    #[test]
    fn private_key_preflight_rejects_ppk_and_encrypted() {
        let dir = std::env::temp_dir().join(format!("evejs-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let ppk = dir.join("id.ppk");
        std::fs::write(&ppk, "PuTTY-User-Key-File-3: ssh-rsa\n").unwrap();
        assert!(check_private_key(ppk.to_str().unwrap()).is_err());
        let enc = dir.join("id_rsa_enc");
        std::fs::write(
            &enc,
            "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n-----END RSA PRIVATE KEY-----\n",
        )
        .unwrap();
        assert!(check_private_key(enc.to_str().unwrap()).is_err());
        let ok = dir.join("id_ed25519");
        std::fs::write(&ok, "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n").unwrap();
        assert!(check_private_key(ok.to_str().unwrap()).is_ok());
        assert!(check_private_key("C:/definitely/missing/id_ed25519").is_err());
    }

    #[test]
    fn ssh_args_follow_jump_and_legacy_hosts() {
        let options = RemoteOptions::parse(&json!({
            "host": "10.0.0.5",
            "user": "root",
            "auth": "agent",
            "jump": "ops@10.0.0.1:2222"
        }))
        .unwrap();
        let dir = std::env::temp_dir().join(format!("evejs-args-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let known = dir.join("known_hosts");
        std::fs::write(&known, "[10.0.0.5]:22 ssh-rsa AAA\n").unwrap();
        let args = base_ssh_args(&options, &known).unwrap();
        let text = args
            .iter()
            .map(|arg| arg.to_string_lossy().into_owned())
            .collect::<Vec<_>>()
            .join(" ");
        assert!(text.contains("-J ops@10.0.0.1:2222"));
        assert!(text.contains("HostKeyAlgorithms=+ssh-rsa"));
        assert!(text.contains("UserKnownHostsFile="));
    }

    #[test]
    fn jump_spec_is_parsed() {
        assert_eq!(
            jump_parts("ops@10.0.0.1:2222").unwrap(),
            ("ops".to_string(), "10.0.0.1".to_string(), 2222)
        );
        assert_eq!(
            jump_parts("10.0.0.1").unwrap(),
            (String::new(), "10.0.0.1".to_string(), 22)
        );
        assert_eq!(
            jump_parts("[::1]:22").unwrap(),
            (String::new(), "[::1]".to_string(), 22)
        );
        assert!(jump_parts("").is_err());
    }

    #[test]
    fn deploy_script_verifies_checksum_and_health() {
        let options = RemoteOptions::parse(&json!({
            "host": "10.0.0.5",
            "user": "root",
            "auth": "agent",
            "file": "EveJS-261130.2.zip",
            "version": "261130.2"
        }))
        .unwrap();
        let script = deploy_script(&options);
        assert!(script.contains(".sha256"));
        assert!(script.contains("exit 21"));
        assert!(script.contains("docker info"));
        assert!(script.contains("docker compose logs --tail 80 server market"));
        assert!(script.contains("deploy-state.json"));
        assert!(script.contains("exit 30"));
    }
}
