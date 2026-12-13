#[cfg(windows)]
fn build_windows() {
    let file = "src/platform/windows.cc";
    let file2 = "src/platform/windows_delete_test_cert.cc";
    let mut build = cc::Build::new();
    if !cfg!(feature = "flutter") {
        build.cpp(true).std("c++17").define("RUSTDESK_SCITER", None);
        println!("cargo:rerun-if-changed=flutter/windows/runner/service_control.h");
    }
    build.file(file).file(file2).compile("windows");
    println!("cargo:rustc-link-lib=WtsApi32");
    println!("cargo:rerun-if-changed={}", file);
    println!("cargo:rerun-if-changed={}", file2);
}

#[cfg(target_os = "macos")]
fn build_mac() {
    let file = "src/platform/macos.mm";
    let mut b = cc::Build::new();
    if let Ok(os_version::OsVersion::MacOS(v)) = os_version::detect() {
        let v = v.version;
        if v.contains("10.14") {
            b.flag("-DNO_InputMonitoringAuthStatus=1");
        }
    }
    b.flag("-std=c++17").file(file).compile("macos");
    println!("cargo:rerun-if-changed={}", file);
}

#[cfg(all(windows, feature = "inline"))]
fn build_manifest() {
    use std::io::Write;
    if std::env::var("PROFILE").unwrap() == "release" {
        let mut res = winres::WindowsResource::new();
        res.set_icon("res/icon.ico")
            .set_language(winapi::um::winnt::MAKELANGID(
                winapi::um::winnt::LANG_ENGLISH,
                winapi::um::winnt::SUBLANG_ENGLISH_US,
            ))
            .set_manifest_file("res/manifest.xml");
        match res.compile() {
            Err(e) => {
                write!(std::io::stderr(), "{}", e).unwrap();
                std::process::exit(1);
            }
            Ok(_) => {}
        }
    }
}

// bionic only exports getifaddrs()/freeifaddrs() from API 24, while the jniLibs
// are built against the API 21 sysroot (flutter/ndk_*.sh). webrtc-util calls
// them, so without this the android link fails on undefined symbols.
fn build_android_ifaddrs() {
    let file = "src/platform/android_ifaddrs.c";
    cc::Build::new().file(file).compile("android_ifaddrs");
    println!("cargo:rerun-if-changed={}", file);
}

fn install_android_deps() {
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if target_os != "android" {
        return;
    }
    let mut target_arch = std::env::var("CARGO_CFG_TARGET_ARCH").unwrap();
    if target_arch == "x86_64" {
        target_arch = "x64".to_owned();
    } else if target_arch == "x86" {
        target_arch = "x86".to_owned();
    } else if target_arch == "aarch64" {
        target_arch = "arm64".to_owned();
    } else {
        target_arch = "arm".to_owned();
    }
    let target = format!("{}-android", target_arch);
    let vcpkg_root = std::env::var("VCPKG_ROOT").unwrap();
    let mut path: std::path::PathBuf = vcpkg_root.into();
    if let Ok(vcpkg_root) = std::env::var("VCPKG_INSTALLED_ROOT") {
        path = vcpkg_root.into();
    } else {
        path.push("installed");
    }
    path.push(target);
    println!(
        "cargo:rustc-link-search={}",
        path.join("lib").to_str().unwrap()
    );
    println!("cargo:rustc-link-lib=ndk_compat");
    println!("cargo:rustc-link-lib=c++");
    println!("cargo:rustc-link-lib=OpenSLES");
}

fn generate_custom_server_obf() {
    use std::io::Write;
    let out_dir = std::env::var("OUT_DIR").unwrap();
    let dest = std::path::Path::new(&out_dir).join("custom_server_obf.rs");

    let mut id_server = std::env::var("RUSTDESK_CUSTOM_ID_SERVER").unwrap_or_default();
    let mut relay_server = std::env::var("RUSTDESK_CUSTOM_RELAY_SERVER").unwrap_or_default();
    let mut api_server = std::env::var("RUSTDESK_CUSTOM_API_SERVER").unwrap_or_default();
    let mut pub_key = std::env::var("RUSTDESK_CUSTOM_KEY").unwrap_or_default();

    println!("cargo:rerun-if-env-changed=RUSTDESK_CUSTOM_ID_SERVER");
    println!("cargo:rerun-if-env-changed=RUSTDESK_CUSTOM_RELAY_SERVER");
    println!("cargo:rerun-if-env-changed=RUSTDESK_CUSTOM_API_SERVER");
    println!("cargo:rerun-if-env-changed=RUSTDESK_CUSTOM_KEY");
    println!("cargo:rerun-if-changed=custom_server.env");

    if let Ok(content) = std::fs::read_to_string("custom_server.env") {
        for line in content.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            if let Some((k, v)) = line.split_once('=') {
                let k = k.trim();
                let v = v.trim().trim_matches('"');
                match k {
                    "RUSTDESK_CUSTOM_ID_SERVER" if id_server.is_empty() => id_server = v.to_owned(),
                    "RUSTDESK_CUSTOM_RELAY_SERVER" if relay_server.is_empty() => {
                        relay_server = v.to_owned()
                    }
                    "RUSTDESK_CUSTOM_API_SERVER" if api_server.is_empty() => {
                        api_server = v.to_owned()
                    }
                    "RUSTDESK_CUSTOM_KEY" if pub_key.is_empty() => pub_key = v.to_owned(),
                    _ => {}
                }
            }
        }
    }

    const MASK: [u8; 16] = [
        0x5a, 0xa3, 0x3c, 0x91, 0x7e, 0x24, 0xd8, 0x6f, 0x19, 0xe2, 0x4b, 0x87, 0xc5, 0x10, 0xf3,
        0x68,
    ];
    let encode = |s: &str| -> String {
        let bytes: Vec<String> = s
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, b)| format!("0x{:02x}", b ^ MASK[i % MASK.len()]))
            .collect();
        format!("&[{}]", bytes.join(", "))
    };

    let code = format!(
        "const MASK: [u8; 16] = {:?};\n\
         fn decode(data: &[u8]) -> String {{\n\
             let bytes: Vec<u8> = data.iter().enumerate().map(|(i, b)| b ^ MASK[i % MASK.len()]).collect();\n\
             String::from_utf8(bytes).unwrap_or_default()\n\
         }}\n\
         pub fn id_server() -> String {{ decode({}) }}\n\
         pub fn relay_server() -> String {{ decode({}) }}\n\
         pub fn api_server() -> String {{ decode({}) }}\n\
         pub fn pub_key() -> String {{ decode({}) }}\n",
        MASK,
        encode(&id_server),
        encode(&relay_server),
        encode(&api_server),
        encode(&pub_key),
    );
    let mut f = std::fs::File::create(dest).unwrap();
    f.write_all(code.as_bytes()).unwrap();
}

fn main() {
    generate_custom_server_obf();
    hbb_common::gen_version();
    install_android_deps();
    #[cfg(all(windows, feature = "inline"))]
    build_manifest();
    #[cfg(windows)]
    build_windows();
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap();
    if target_os == "macos" {
        #[cfg(target_os = "macos")]
        build_mac();
        println!("cargo:rustc-link-lib=framework=ApplicationServices");
    }
    if target_os == "android" {
        build_android_ifaddrs();
    }
    println!("cargo:rerun-if-changed=build.rs");
}
