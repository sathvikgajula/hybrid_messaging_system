use std::env;
use std::path::PathBuf;

fn main() {
    tauri_build::build();

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let lib_dir = env::var("SEALED_NATIVE_LIB_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|_| manifest_dir.join("../../../build/v3-work"));

    println!("cargo:rerun-if-env-changed=SEALED_OPUS_LIB_DIR");
    println!("cargo:rerun-if-env-changed=SEALED_NATIVE_LIB_DIR");
    println!("cargo:rerun-if-env-changed=SEALED_OPENSSL_LIB_DIR");
    println!("cargo:rerun-if-env-changed=SEALED_NGHTTP2_LIB_DIR");
    println!("cargo:rerun-if-env-changed=SEALED_NGHTTP3_LIB_DIR");
    println!("cargo:rustc-link-search=native={}", lib_dir.display());

    // Link our authoritative C++23 static libraries in dependency order.
    for lib in [
        "sealed-desktop-bridge",
        "sealed-media-call",
        "sealed-media",
        "sealed-services",
        "sealed-client",
        "sealed-mailbox",
        "sealed-network",
        "sealed-http2",
        "sealed-http3",
        "sealed-transport",
        "sealed-quic",
        "sealed-framing",
        "sealed-direct-session",
        "sealed-streaming-files",
        "sealed-recovery",
        "sealed-update-manifest",
        "sealed-vault",
        "sealed-platform",
        "sealed-crypto",
        "sealed-sqlcipher",
    ] {
        let candidate = lib_dir.join(format!("lib{lib}.a"));
        // Re-link when CMake changes the bridge or codecs without a Rust edit.
        println!("cargo:rerun-if-changed={}", candidate.display());
        if candidate.exists() {
            println!("cargo:rustc-link-lib=static={lib}");
        }
    }

    #[cfg(target_os = "macos")]
    {
        let openssl_dir = env::var("SEALED_OPENSSL_LIB_DIR")
            .unwrap_or_else(|_| "/opt/homebrew/opt/openssl@3/lib".to_string());
        println!("cargo:rustc-link-search=native={openssl_dir}");
        if PathBuf::from("/opt/homebrew/lib").exists() {
            println!("cargo:rustc-link-search=native=/opt/homebrew/lib");
        }
        if PathBuf::from(&openssl_dir).join("libcrypto.a").exists() {
            println!("cargo:rustc-link-lib=static=crypto");
            println!("cargo:rustc-link-lib=static=ssl");
        } else {
            println!("cargo:rustc-link-lib=dylib=crypto");
            println!("cargo:rustc-link-lib=dylib=ssl");
        }
        if PathBuf::from("/opt/homebrew/lib/libnghttp2.dylib").exists()
            || PathBuf::from("/opt/homebrew/opt/nghttp2/lib/libnghttp2.dylib").exists()
        {
            if PathBuf::from("/opt/homebrew/opt/nghttp2/lib").exists() {
                println!("cargo:rustc-link-search=native=/opt/homebrew/opt/nghttp2/lib");
            }
            println!("cargo:rustc-link-lib=dylib=nghttp2");
        }
        if PathBuf::from("/opt/homebrew/opt/libnghttp3/lib").exists() {
            println!("cargo:rustc-link-search=native=/opt/homebrew/opt/libnghttp3/lib");
            println!("cargo:rustc-link-lib=dylib=nghttp3");
        }
        if let Some(dir) = env::var_os("SEALED_OPUS_LIB_DIR") {
            let archive = PathBuf::from(dir).join("libopus.a");
            assert!(archive.is_absolute() && archive.is_file(), "missing static Opus");
            let archive = archive.to_str().expect("invalid Opus archive path");
            assert!(!archive.contains(['\r', '\n']), "invalid Opus archive path");
            println!("cargo:rerun-if-changed={archive}");
            // A search by soname can pick up a second libopus.a from a
            // Homebrew dependency. Pass exactly the configured file.
            println!("cargo:rustc-link-arg={archive}");
        } else if PathBuf::from("/opt/homebrew/opt/opus/lib").exists() {
            println!("cargo:rustc-link-search=native=/opt/homebrew/opt/opus/lib");
            println!("cargo:rustc-link-lib=dylib=opus");
        } else if PathBuf::from("/opt/homebrew/lib/libopus.dylib").exists() {
            println!("cargo:rustc-link-lib=dylib=opus");
        }
        println!("cargo:rustc-link-lib=c++");
        for fw in [
            "Accelerate",
            "AVFoundation",
            "AppKit",
            "CoreAudio",
            "CoreFoundation",
            "CoreImage",
            "CoreMedia",
            "CoreVideo",
            "Foundation",
            "Security",
            "VideoToolbox",
            "CoreGraphics",
            "QuartzCore",
            "Metal",
        ] {
            println!("cargo:rustc-link-lib=framework={fw}");
        }
    }

    #[cfg(target_os = "linux")]
    {
        if let Ok(odir) = env::var("SEALED_OPENSSL_LIB_DIR") {
            println!("cargo:rustc-link-search=native={odir}");
            println!("cargo:rustc-link-lib=static=ssl");
            println!("cargo:rustc-link-lib=static=crypto");
        } else {
            println!("cargo:rustc-link-lib=dylib=ssl");
            println!("cargo:rustc-link-lib=dylib=crypto");
        }
        println!("cargo:rustc-link-lib=dylib=nghttp2");
        println!("cargo:rustc-link-lib=dylib=nghttp3");
        println!("cargo:rustc-link-lib=dylib=stdc++");
    }
}
