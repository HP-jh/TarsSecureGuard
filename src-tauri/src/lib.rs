//! TarsSecureGuard v4.11.0 桌面客户端壳（Tauri 2）

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tauri::image::Image;
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, RunEvent};
use tauri_plugin_shell::process::CommandChild;
use tauri_plugin_shell::ShellExt;

const GATEWAY_PORT: u16 = 18889;
const HEALTH_PATH: &str = "/health";
// 显式 UA：本机 WAF 对空 UA / Go 默认 UA 可能按扫描器规则拦截（v5.8.1 真机踩过）。
const DESKTOP_UA: &str = concat!("TarsSecureGuard-Desktop/", env!("CARGO_PKG_VERSION"));

static SIDECAR_CHILD: std::sync::LazyLock<Arc<Mutex<Option<CommandChild>>>> =
    std::sync::LazyLock::new(|| Arc::new(Mutex::new(None)));

struct TrayState {
    alert_until: Mutex<Option<std::time::Instant>>,
}

fn gateway_health_with_first_run() -> (bool, bool) {
    let Ok(mut s) = TcpStream::connect(("127.0.0.1", GATEWAY_PORT)) else {
        return (false, false);
    };
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let req = format!(
        "GET {HEALTH_PATH} HTTP/1.1\r\nHost: 127.0.0.1:{GATEWAY_PORT}\r\nUser-Agent: {DESKTOP_UA}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    if s.write_all(req.as_bytes()).is_err() {
        return (false, false);
    }
    // 单次 read 可能只拿到响应头或半截 JSON；循环读到 EOF 或上限，避免漏掉 first_run。
    let mut buf: Vec<u8> = Vec::with_capacity(2048);
    let mut chunk = [0u8; 2048];
    loop {
        match s.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() >= 8192 {
                    break;
                }
            }
            Err(_) => break,
        }
    }
    let text = String::from_utf8_lossy(&buf);
    let ok = text.starts_with("HTTP/1.1 200") || text.starts_with("HTTP/1.0 200");
    let first_run = ok && text.contains("\"first_run\":true");
    (ok, first_run)
}

fn show_window(app: &tauri::AppHandle, label: &str) {
    if let Some(win) = app.get_webview_window(label) {
        let _ = win.unminimize();
        let _ = win.show();
        let _ = win.set_focus();
    }
}
fn hide_window(app: &tauri::AppHandle, label: &str) {
    if let Some(win) = app.get_webview_window(label) {
        let _ = win.hide();
    }
}
fn close_window(app: &tauri::AppHandle, label: &str) {
    if let Some(win) = app.get_webview_window(label) {
        let _ = win.close();
    }
}

fn focus_main_window(app: &tauri::AppHandle) {
    show_window(app, "main");
}

fn refresh_tray_icon(app: &tauri::AppHandle) {
    let Some(tray) = app.tray_by_id("main") else { return };
    let state = app.state::<TrayState>();
    let alert_active = state.alert_until.lock().unwrap().map_or(false, |t| t > std::time::Instant::now());

    let bytes: &[u8] = if alert_active {
        include_bytes!("../icons/tray-yellow.png")
    } else {
        include_bytes!("../icons/tray-green.png")
    };

    if let Ok(icon) = Image::from_bytes(bytes) {
        let _ = tray.set_icon(Some(icon));
    }
}

fn start_tray_alert_timer(app: tauri::AppHandle) {
    let state = app.state::<TrayState>();
    *state.alert_until.lock().unwrap() = Some(std::time::Instant::now() + Duration::from_secs(3));
    refresh_tray_icon(&app);

    let handle = app.clone();
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_secs(3));
        refresh_tray_icon(&handle);
    });
}

#[tauri::command]
fn set_tray_alert(app: tauri::AppHandle) {
    start_tray_alert_timer(app);
}

#[tauri::command]
fn set_tray_error(app: tauri::AppHandle, error: bool) {
    let Some(tray) = app.tray_by_id("main") else { return };
    let bytes: &[u8] = if error {
        include_bytes!("../icons/tray-red.png")
    } else {
        include_bytes!("../icons/tray-green.png")
    };
    if let Ok(icon) = Image::from_bytes(bytes) {
        let _ = tray.set_icon(Some(icon));
    }
}

// 读取 sidecar 自动落盘的密钥（gateway-key.txt 中的 KEY= 行）；
// 若文件尚未写出则回退解析 config.json 的 security.apiKey。v5.8.0 起不再回退公开默认密钥。
fn read_gateway_key(dir: &std::path::Path) -> Option<String> {
    if let Ok(text) = std::fs::read_to_string(dir.join("gateway-key.txt")) {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("KEY=") {
                let t = v.trim();
                if !t.is_empty() {
                    return Some(t.to_string());
                }
            }
        }
    }
    let raw = std::fs::read_to_string(dir.join("config.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&raw).ok()?;
    v.get("security")?.get("apiKey")?.as_str().map(|s| s.to_string())
}

// 端口上实际在跑的网关可能不是本壳拉起的 sidecar（例如用户先双击了独立版 EXE，
// 数据目录在 D:\...\ui-v5.5.98-live），此时 app_data_dir 里的密钥与它对不上。
// /api/client/bootstrap 只认回环来源，原生壳请求不带 Origin/Sec-Fetch-Site，可直接取到当前网关的真实密钥。
fn fetch_loopback_gateway_key() -> Option<String> {
    let resp = ureq::get(&format!("http://127.0.0.1:{GATEWAY_PORT}/api/client/bootstrap"))
        .set("User-Agent", DESKTOP_UA)
        .set("Accept", "application/json")
        .timeout(Duration::from_secs(3))
        .call()
        .ok()?;
    let v: serde_json::Value = resp.into_json().ok()?;
    let key = v.get("api_key")?.as_str()?.trim().to_string();
    if key.is_empty() {
        None
    } else {
        Some(key)
    }
}

// 桌面 UI 启动引导：WebView 里的页面由 tauri://localhost 提供，
// 必须拿到网关真实基址与密钥，否则相对 /api/* 会打空。
#[tauri::command]
fn desktop_bootstrap(app: tauri::AppHandle) -> serde_json::Value {
    let dir = app.path().app_data_dir().unwrap_or_default();
    // 优先向正在监听的网关取真实密钥（兼容独立版先启动的场景），
    // 网关尚未就绪时再回退本地应用目录的 gateway-key.txt / config.json。
    let key = fetch_loopback_gateway_key()
        .or_else(|| read_gateway_key(&dir))
        .unwrap_or_default();
    serde_json::json!({
        "api_base": format!("http://127.0.0.1:{GATEWAY_PORT}"),
        "api_key": key,
        "data_dir": dir.to_string_lossy(),
        "version": env!("CARGO_PKG_VERSION"),
    })
}

// 托盘“暂停/恢复防护”走管理 API：必须带鉴权头，否则会被 401 拒绝。
fn post_admin_config(app: &tauri::AppHandle, path: &str, value: &str) {
    let dir = app.path().app_data_dir().unwrap_or_default();
    let Some(token) = fetch_loopback_gateway_key().or_else(|| read_gateway_key(&dir)) else { return };
    let body = serde_json::json!({ path: value }).to_string();
    let url = format!("http://127.0.0.1:{GATEWAY_PORT}/api/admin/config");
    let _ = ureq::post(&url)
        .set("Content-Type", "application/json")
        .set("Authorization", &format!("Bearer {token}"))
        .timeout(Duration::from_secs(5))
        .send_string(&body);
}

#[tauri::command]
async fn check_update(_app: tauri::AppHandle) -> Result<Option<serde_json::Value>, String> {
    let result = tauri::async_runtime::spawn_blocking(move || {
        let resp = ureq::get("https://api.github.com/repos/HP-jh/TarsSecureGuard/releases/latest")
            .set("Accept", "application/vnd.github+json")
            .set("User-Agent", DESKTOP_UA)
            .call()
            .map_err(|e| e.to_string())?;
        let json: serde_json::Value = resp.into_json().map_err(|e| e.to_string())?;
        let latest_tag = json["tag_name"].as_str().unwrap_or("").trim_start_matches('v');
        let current = env!("CARGO_PKG_VERSION");

        if latest_tag.is_empty() {
            return Ok(None);
        }

        let parse = |s: &str| -> Vec<u32> {
            s.split('.').filter_map(|p| p.parse().ok()).collect()
        };
        let latest_v = parse(latest_tag);
        let current_v = parse(current);

        if latest_v > current_v {
            let mut download_url = None;
            if let Some(assets) = json["assets"].as_array() {
                for asset in assets {
                    let name = asset["name"].as_str().unwrap_or("");
                    if (name.ends_with("-setup.exe") || name.ends_with(".exe")) && name.contains("windows") {
                        download_url = asset["browser_download_url"].as_str().map(String::from);
                        break;
                    }
                }
            }
            Ok(Some(serde_json::json!({
                "version": latest_tag,
                "current": current,
                "url": download_url,
                "body": json["body"].as_str().unwrap_or("")
            })))
        } else {
            Ok(None)
        }
    }).await.map_err(|e| e.to_string())?;

    result
}

pub fn run() {
    // 启动期 panic 只会让 GUI 进程静默退出（panic=abort），先把现场落到临时目录便于定位。
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        let path = std::env::temp_dir().join("tsg-desktop-panic.log");
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(path) {
            let _ = writeln!(f, "=== panic ===\n{info}\n{}", std::backtrace::Backtrace::force_capture());
        }
    }));

    let mut builder = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .manage(TrayState { alert_until: Mutex::new(None) })
        .invoke_handler(tauri::generate_handler![
            set_tray_alert,
            set_tray_error,
            check_update,
            desktop_bootstrap
        ])
        .setup(|app| {
            #[cfg(desktop)]
            {
                let app_h = app.handle().clone();
                let show_i = MenuItem::with_id(&app_h, "show", "打开面板", true, None::<&str>)
                    .unwrap_or_else(|_| panic!("menu item show"));
                let pause_i = MenuItem::with_id(&app_h, "pause", "提高防护", true, None::<&str>)
                    .unwrap_or_else(|_| panic!("menu item pause"));
                let resume_i = MenuItem::with_id(&app_h, "resume", "恢复常规", true, None::<&str>)
                    .unwrap_or_else(|_| panic!("menu item resume"));
                let quit_i = MenuItem::with_id(&app_h, "quit", "退出", true, None::<&str>)
                    .unwrap_or_else(|_| panic!("menu item quit"));

                let menu = Menu::with_items(&app_h, &[&show_i, &pause_i, &resume_i, &quit_i])
                    .unwrap_or_else(|_| panic!("menu build"));

                let tray = TrayIconBuilder::with_id("main")
                    .tooltip("TarsSecureGuard 桌面客户端")
                    .menu(&menu)
                    .show_menu_on_left_click(false)
                    .on_menu_event({
                        let app_h2 = app_h.clone();
                        move |app, event| match event.id.as_ref() {
                            "show" => focus_main_window(app),
                            "pause" => {
                                let h = app_h2.clone();
                                std::thread::spawn(move || post_admin_config(&h, "security.mode", "strict"));
                                let _ = app_h2.tray_by_id("main")
                                    .and_then(|t| t.set_tooltip(Some("TarsSecureGuard — 已提高防护")).ok());
                            }
                            "resume" => {
                                let h = app_h2.clone();
                                std::thread::spawn(move || post_admin_config(&h, "security.mode", "normal"));
                                let _ = app_h2.tray_by_id("main")
                                    .and_then(|t| t.set_tooltip(Some("TarsSecureGuard 桌面客户端")).ok());
                            }
                            "quit" => app.exit(0),
                            _ => {}
                        }
                    })
                    .on_tray_icon_event(|tray, event| {
                        if let TrayIconEvent::Click {
                            button: MouseButton::Left,
                            button_state: MouseButtonState::Up,
                            ..
                        } = event
                        {
                            focus_main_window(tray.app_handle());
                        }
                    })
                    .build(app)
                    .expect("tray icon build failed");

                if let Ok(icon) = Image::from_bytes(include_bytes!("../icons/tray-green.png")) {
                    let _ = tray.set_icon(Some(icon));
                }
            }

            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let (healthy, first_run) = gateway_health_with_first_run();
                if healthy {
                    close_window(&handle, "loading");
                    show_window(&handle, "main");
                    if first_run {
                        let _ = handle.emit("first-run", true);
                    }
                    return;
                }

                let data_dir = handle
                    .path()
                    .app_data_dir()
                    .unwrap_or_else(|_| std::path::PathBuf::from("."));
                let _ = std::fs::create_dir_all(&data_dir);
                let _ = std::env::set_current_dir(&data_dir);

                let mut spawn_ok = false;
                match handle.shell().sidecar("tsg") {
                    Ok(cmd) => match cmd.env("TSG_APP_DIR", &data_dir).args(["--no-browser"]).spawn() {
                        Ok((mut rx, child)) => {
                            spawn_ok = true;
                            *SIDECAR_CHILD.lock().unwrap() = Some(child);
                            let monitor = handle.clone();
                            std::thread::spawn(move || {
                                while let Some(_ev) = rx.blocking_recv() {}
                                // sidecar 意外退出时把托盘变红并通知前端，避免“窗口开着但引擎已死”的假在线。
                                set_tray_error(monitor.clone(), true);
                                let _ = monitor.emit("sidecar-exited", ());
                            });
                        }
                        Err(e) => {
                            eprintln!("[tsg-desktop] sidecar 启动失败: {e}");
                            set_tray_error(handle.clone(), true);
                        }
                    },
                    Err(e) => {
                        eprintln!("[tsg-desktop] 未找到 sidecar 二进制: {e}");
                        set_tray_error(handle.clone(), true);
                    }
                }

                let mut first_run_detected = false;
                let mut ready = false;
                if spawn_ok {
                    // 与前端 desktopBootstrap 的 180 秒等待保持一致：Windows 冷启动可能被安全软件
                    // 扫描拖到 2 分钟以上才监听，过早关掉加载窗会让控制台以空密钥打开并弹旧式密钥框。
                    for _ in 0..600 {
                        let (ok, fr) = gateway_health_with_first_run();
                        if ok {
                            ready = true;
                            first_run_detected = fr;
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(300));
                    }
                } else {
                    // 启动 sidecar 失败时仍给已在运行的外部网关一个机会。
                    let (ok, fr) = gateway_health_with_first_run();
                    ready = ok;
                    first_run_detected = fr;
                }
                if !ready {
                    // 180 秒内引擎未就绪：托盘标红，但主窗口照常打开显示离线态，不让加载窗卡死。
                    set_tray_error(handle.clone(), true);
                }

                close_window(&handle, "loading");
                show_window(&handle, "main");
                if first_run_detected {
                    let _ = handle.emit("first-run", true);
                }
            });

            #[cfg(desktop)]
            {
                let h = app.handle().clone();
                tauri::async_runtime::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                    match check_update(h.clone()).await {
                        Ok(Some(info)) => { let _ = h.emit("update-available", info); }
                        _ => {}
                    }
                });
            }

            Ok(())
        });

    #[cfg(desktop)]
    {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            focus_main_window(app);
        }));
        builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    }

    let app = builder
        .build(tauri::generate_context!())
        .expect("error while building tauri application");

    app.run(|_app, event| {
        match event {
            RunEvent::Exit => {
                if let Some(child) = SIDECAR_CHILD.lock().unwrap().take() {
                    let _ = child.kill();
                }
            }
            RunEvent::WindowEvent { label, event: win_ev, .. } => {
                if label == "main" {
                    if let tauri::WindowEvent::CloseRequested { api, .. } = win_ev {
                        api.prevent_close();
                        hide_window(_app, "main");
                    }
                }
            }
            _ => {}
        }
    });
}
