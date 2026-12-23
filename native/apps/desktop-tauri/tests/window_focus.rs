// macOS integration test. The real bundled frontend runs with a synthetic bridge.
// No vault, OS permission request, device capture or network listener.
use serde_json::{json, Value};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use tauri::{Manager, WebviewUrl, WebviewWindowBuilder};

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

fn wait_for(stage: &str, ready: impl Fn() -> bool) {
    let start = Instant::now();
    while !ready() {
        if start.elapsed() > Duration::from_secs(15) {
            eprintln!("Timed out waiting for {stage}");
            std::process::exit(1);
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
    tauri::Builder::default()
        .invoke_handler(tauri::generate_handler![sealed_invoke])
        .setup(|app| {
            let reader = app.get_webview_window("main").unwrap();
            let other = WebviewWindowBuilder::new(
                app,
                "focus-helper",
                WebviewUrl::External("about:blank".parse()?),
            )
            .visible(false)
            .title("Focus test")
            .build()?;
            std::thread::spawn(move || {
                reader.set_focus().unwrap();
                wait_for("initial focus and bootstrap", || {
                    reader.is_focused().unwrap() && BOOTED.load(Ordering::SeqCst)
                });
                other.show().unwrap();
                // React can still be mounting when the first IPC reply leaves Rust.
                // Repeat actual native focus transfers until the listener responds.
                for _ in 0..5 {
                    other.set_focus().unwrap();
                    wait_for("loss of focus", || {
                        other.is_focused().unwrap() && !reader.is_focused().unwrap()
                    });
                    RETURNING.store(true, Ordering::SeqCst);
                    reader.set_focus().unwrap();
                    wait_for("return to main", || reader.is_focused().unwrap());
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
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("Tauri test host");
    assert!(
        REFRESHED.load(Ordering::SeqCst),
        "window closed before refocus"
    );
}
