// macOS integration test. The real bundled frontend runs with a synthetic bridge.
// No vault, OS permission request, device capture or network listener.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{Manager, RunEvent, WebviewUrl, WebviewWindow, WebviewWindowBuilder};

static PAGE_READY: AtomicBool = AtomicBool::new(false);
static BOOTED: AtomicBool = AtomicBool::new(false);
static RETURNING: AtomicBool = AtomicBool::new(false);
static REFRESHED: AtomicBool = AtomicBool::new(false);

#[tauri::command]
fn sealed_invoke(command: String, profile_token: String) -> String {
    let permissions = json!({
        "camera": {"code": "denied", "label": "Denied", "has_hardware": false},
        "microphone": {"code": "denied", "label": "Denied", "has_hardware": false},
        "can_fallback_audio_only": false, "bundle_identity": "test"
    });
    let data = match command.as_str() {
        "bootstrap_state" => {
            assert!(!RETURNING.load(Ordering::SeqCst), "full bootstrap on focus");
            BOOTED.store(true, Ordering::SeqCst);
            json!({
                "unlocked": true, "profile_token": "fixture", "preview_mode": false,
                "connectivity": {"state": "offline", "summary": "Fixture"},
                "outbox": {"total_entries": 0, "max_entries": 1},
                "active_call": {"active": false}, "contacts": [], "call_history": [],
                "permissions": permissions
            })
        }
        "media_permissions_status" if profile_token == "fixture" => {
            if RETURNING.load(Ordering::SeqCst) {
                REFRESHED.store(true, Ordering::SeqCst);
            }
            permissions
        }
        _ => panic!("unexpected command {command}"),
    };
    json!({"ok": true, "data": data}).to_string()
}

// Tao can ignore a focus request before the NSWindow is visible. Request
// foreground status only from the test host, after the event loop starts.
// A request is never evidence of focus. Observe both real windows and IPC.
fn focus(stage: &str, target: &WebviewWindow, previous: &WebviewWindow, startup: bool) {
    let start = Instant::now();
    let mut next_request = start;
    let mut requests = 0;
    loop {
        let visible = target.is_visible().unwrap();
        let minimized = target.is_minimized().unwrap();
        let key = target.is_focused().unwrap();
        let other_key = previous.is_focused().unwrap();
        let booted = BOOTED.load(Ordering::SeqCst);
        if visible && !minimized && key && !other_key && (!startup || booted) {
            return;
        }
        if start.elapsed() > Duration::from_secs(15) {
            eprintln!(
                "Timed out waiting for {stage}: visible={visible} minimized={minimized} \
                 focused={key} other_focused={other_key} page_ready={} bootstrap={booted} \
                 requests={requests}",
                PAGE_READY.load(Ordering::SeqCst)
            );
            std::process::exit(1);
        }
        if Instant::now() >= next_request && (!visible || minimized || !key || other_key) {
            #[cfg(target_os = "macos")]
            target.app_handle().show().unwrap();
            if minimized {
                target.unminimize().unwrap();
            }
            if !visible {
                target.show().unwrap();
            }
            target.set_focus().unwrap();
            let web: &tauri::Webview<_> = target.as_ref();
            web.set_focus().unwrap();
            requests += 1;
            next_request = Instant::now() + Duration::from_millis(250);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn main() {
    let acl: Value =
        serde_json::from_str(include_str!("../gen/schemas/capabilities.json")).unwrap();
    assert_eq!(acl.as_object().unwrap().len(), 1);
    assert_eq!(acl["main-capability"]["permissions"], json!([]));
    assert_eq!(acl["main-capability"]["windows"], json!(["main"]));
    assert_eq!(acl["main-capability"]["local"], true);

    std::thread::spawn(|| {
        std::thread::sleep(Duration::from_secs(60));
        eprintln!("WebView test did not finish");
        std::process::exit(1);
    });
    let mut started = false;
    let code = tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![sealed_invoke])
        .on_page_load(|webview, payload| {
            if webview.label() == "main" {
                PAGE_READY.store(
                    matches!(payload.event(), tauri::webview::PageLoadEvent::Finished),
                    Ordering::SeqCst,
                );
            }
        })
        .setup(|app| {
            WebviewWindowBuilder::new(
                app,
                "focus-helper",
                WebviewUrl::External("about:blank".parse()?),
            )
            .visible(false)
            .focused(false)
            .title("Focus test")
            .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("Tauri test host")
        .run_return(move |app, event| {
            if started || !matches!(event, RunEvent::MainEventsCleared) {
                return;
            }
            started = true;
            let reader = app.get_webview_window("main").unwrap();
            let other = app.get_webview_window("focus-helper").unwrap();
            std::thread::spawn(move || {
                focus("initial focus and bootstrap", &reader, &other, true);
                // React can still be mounting when the first IPC reply leaves Rust.
                // Repeat actual native focus transfers until the listener responds.
                for _ in 0..5 {
                    focus("loss of focus", &other, &reader, false);
                    RETURNING.store(true, Ordering::SeqCst);
                    focus("return to main", &reader, &other, false);
                    let start = Instant::now();
                    while !REFRESHED.load(Ordering::SeqCst)
                        && start.elapsed() < Duration::from_secs(1)
                    {
                        std::thread::sleep(Duration::from_millis(50));
                    }
                    if REFRESHED.load(Ordering::SeqCst) {
                        break;
                    }
                }
                if !REFRESHED.load(Ordering::SeqCst) {
                    eprintln!("No media status IPC after native refocus");
                    std::process::exit(1);
                }
                println!("sealed-focus-webview-ok");
                reader.app_handle().exit(0);
            });
        });
    assert_eq!(code, 0, "Tauri test host did not exit cleanly");
    assert!(
        REFRESHED.load(Ordering::SeqCst),
        "window closed before refocus"
    );
}
