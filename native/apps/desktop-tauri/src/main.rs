#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::ffi::{CStr, CString};
use std::os::raw::{c_char, c_int};
use std::sync::Mutex;
use tauri::Manager;

#[repr(C)]
struct SealedDesktopBridge {
    _private: [u8; 0],
}

extern "C" {
    fn sealed_bridge_create(
        vault_root: *const c_char,
        passphrase_file: *const c_char,
        preview_home: *const c_char,
    ) -> *mut SealedDesktopBridge;
    fn sealed_bridge_destroy(bridge: *mut SealedDesktopBridge);
    fn sealed_bridge_invoke(
        bridge: *mut SealedDesktopBridge,
        command: *const c_char,
        profile_token: *const c_char,
        correlation_id: *const c_char,
        args_json: *const c_char,
        out_json: *mut *mut c_char,
    ) -> c_int;
    fn sealed_bridge_free_string(s: *mut c_char);
    fn sealed_bridge_poll_video_frame(
        bridge: *mut SealedDesktopBridge,
        profile_token: *const c_char,
        last_remote_seq: u32,
        last_local_seq: u32,
        out_buf: *mut *mut u8,
        out_len: *mut usize,
    ) -> c_int;
    fn sealed_bridge_free_bytes(buf: *mut u8);
    #[cfg(target_os = "macos")]
    fn sealed_bridge_set_video_surface(
        bridge: *mut SealedDesktopBridge,
        profile_token: *const c_char,
        call_id: *const c_char,
        view: *mut std::ffi::c_void,
        remote: *const f64,
        local: *const f64,
    ) -> c_int;
}

struct BridgeHolder(*mut SealedDesktopBridge);
unsafe impl Send for BridgeHolder {}

impl Drop for BridgeHolder {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe { sealed_bridge_destroy(self.0) };
            self.0 = std::ptr::null_mut();
        }
    }
}

struct AppState {
    bridge: Mutex<BridgeHolder>,
    bridge_raw: usize,
}

// Only geometry crosses IPC. The application supplies the WebView and keeps
// its bridge alive inside the main-thread closure, including during shutdown.
#[tauri::command]
async fn set_video_surface(
    window: tauri::WebviewWindow,
    profile_token: String,
    call_id: String,
    remote: [f64; 4],
    local: [f64; 4],
) -> bool {
    if window.label() != "main" || profile_token.len() > 128 || call_id.len() != 32 {
        return false;
    }
    #[cfg(target_os = "macos")]
    {
        let (Ok(token), Ok(call)) = (CString::new(profile_token), CString::new(call_id)) else {
            return false;
        };
        let app = window.app_handle().clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let scheduled = window.with_webview(move |webview| {
            let state = app.state::<AppState>();
            let ok = unsafe {
                sealed_bridge_set_video_surface(
                    state.bridge_raw as *mut SealedDesktopBridge,
                    token.as_ptr(),
                    call.as_ptr(),
                    webview.inner(),
                    remote.as_ptr(),
                    local.as_ptr(),
                ) == 1
            };
            let _ = tx.send(ok);
        });
        if scheduled.is_err() {
            return false;
        }
        tauri::async_runtime::spawn_blocking(move || rx.recv().unwrap_or(false))
            .await
            .unwrap_or(false)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (remote, local);
        false
    }
}

#[tauri::command]
fn sealed_poll_video_frame(
    state: tauri::State<'_, AppState>,
    profile_token: String,
    last_remote_seq: u32,
    last_local_seq: u32,
) -> Result<tauri::ipc::Response, String> {
    let c_tok = CString::new(profile_token).map_err(|_| "Invalid token string".to_string())?;
    let mut out_ptr: *mut u8 = std::ptr::null_mut();
    let mut out_len: usize = 0;
    let rc = unsafe {
        sealed_bridge_poll_video_frame(
            state.bridge_raw as *mut SealedDesktopBridge,
            c_tok.as_ptr(),
            last_remote_seq,
            last_local_seq,
            &mut out_ptr,
            &mut out_len,
        )
    };
    if rc != 0 {
        return Err("Binary video poll failed".to_string());
    }
    if out_ptr.is_null() || out_len == 0 {
        return Ok(tauri::ipc::Response::new(Vec::new()));
    }
    let bytes = unsafe {
        let v = std::slice::from_raw_parts(out_ptr, out_len).to_vec();
        sealed_bridge_free_bytes(out_ptr);
        v
    };
    Ok(tauri::ipc::Response::new(bytes))
}

#[tauri::command]
fn sealed_invoke(
    state: tauri::State<'_, AppState>,
    command: String,
    profile_token: String,
    correlation_id: String,
    args_json: String,
) -> Result<String, String> {
    if args_json.len() > 65536 {
        return Err("IPC payload exceeds 64 KiB limit".to_string());
    }
    let c_cmd = CString::new(command).map_err(|_| "Invalid command string".to_string())?;
    let c_tok = CString::new(profile_token).map_err(|_| "Invalid token string".to_string())?;
    let c_cid = CString::new(correlation_id).map_err(|_| "Invalid correlation ID".to_string())?;
    let c_args = CString::new(args_json).map_err(|_| "Invalid JSON arguments".to_string())?;

    let guard = state
        .bridge
        .lock()
        .map_err(|_| "Bridge lock poisoned".to_string())?;
    let mut out_ptr: *mut c_char = std::ptr::null_mut();
    let rc = unsafe {
        sealed_bridge_invoke(
            guard.0,
            c_cmd.as_ptr(),
            c_tok.as_ptr(),
            c_cid.as_ptr(),
            c_args.as_ptr(),
            &mut out_ptr,
        )
    };
    if rc != 0 || out_ptr.is_null() {
        return Err("Native C++23 bridge invocation failed".to_string());
    }
    let out_str = unsafe {
        let s = CStr::from_ptr(out_ptr).to_string_lossy().into_owned();
        sealed_bridge_free_string(out_ptr);
        s
    };
    Ok(out_str)
}

fn parse_cli_args() -> (Option<String>, Option<String>, Option<String>, bool) {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut vault_root: Option<String> = None;
    let mut passphrase_file: Option<String> = None;
    let mut preview_home: Option<String> = std::env::var("SEALED_PREVIEW_HOME").ok();
    let mut smoke = false;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--passphrase-file" if i + 1 < args.len() => {
                passphrase_file = Some(args[i + 1].clone());
                i += 2;
            }
            "--preview-home" if i + 1 < args.len() => {
                preview_home = Some(args[i + 1].clone());
                i += 2;
            }
            "--smoke" => {
                smoke = true;
                i += 1;
            }
            s if s.starts_with('-') => {
                i += 1;
            }
            pos => {
                vault_root = Some(pos.to_string());
                i += 1;
            }
        }
    }
    (vault_root, passphrase_file, preview_home, smoke)
}

fn main() {
    let (vault_root, passphrase_file, preview_home, smoke) = parse_cli_args();
    let c_root = vault_root.as_deref().and_then(|s| CString::new(s).ok());
    let c_pass = passphrase_file
        .as_deref()
        .and_then(|s| CString::new(s).ok());
    let c_prev = preview_home.as_deref().and_then(|s| CString::new(s).ok());

    let bridge_ptr = unsafe {
        sealed_bridge_create(
            c_root.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            c_pass.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
            c_prev.as_ref().map_or(std::ptr::null(), |s| s.as_ptr()),
        )
    };
    if bridge_ptr.is_null() {
        eprintln!("FATAL: failed to initialize C++23 SealedDesktopBridge");
        std::process::exit(1);
    }

    if smoke {
        let cmd = CString::new("bootstrap_state").unwrap();
        let empty = CString::new("").unwrap();
        let args = CString::new("{}").unwrap();
        let mut out_ptr: *mut c_char = std::ptr::null_mut();
        let rc = unsafe {
            sealed_bridge_invoke(
                bridge_ptr,
                cmd.as_ptr(),
                empty.as_ptr(),
                empty.as_ptr(),
                args.as_ptr(),
                &mut out_ptr,
            )
        };
        let ok = if rc == 0 && !out_ptr.is_null() {
            let s = unsafe { CStr::from_ptr(out_ptr).to_string_lossy().into_owned() };
            unsafe { sealed_bridge_free_string(out_ptr) };
            s.contains("\"ok\":true")
        } else {
            false
        };
        unsafe { sealed_bridge_destroy(bridge_ptr) };
        if ok {
            println!("sealed-desktop-tauri-smoke-ok");
            std::process::exit(0);
        } else {
            eprintln!("FAIL: sealed-desktop-tauri smoke failed");
            std::process::exit(1);
        }
    }

    let state = AppState {
        bridge_raw: bridge_ptr as usize,
        bridge: Mutex::new(BridgeHolder(bridge_ptr)),
    };

    tauri::Builder::default()
        .manage(state)
        .invoke_handler(tauri::generate_handler![
            sealed_invoke,
            sealed_poll_video_frame,
            set_video_surface
        ])
        .setup(move |app| {
            if let Some(win) = app.get_webview_window("main") {
                if let Some(ref vr) = vault_root {
                    if vr.ends_with("/alice") {
                        let _ = win.set_title("Sealed — Alice (Preview)");
                    } else if vr.ends_with("/bob") {
                        let _ = win.set_title("Sealed — Bob (Preview)");
                    }
                }
            }
            Ok(())
        })
        .run(tauri::generate_context!())
        .expect("error while running Sealed Tauri 2 host");
}
