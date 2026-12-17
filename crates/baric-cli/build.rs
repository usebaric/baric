use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../VERSION");
    println!("cargo:rerun-if-env-changed=BARIC_GIT_SHA");

    let target = std::env::var("TARGET").unwrap_or_else(|_| "unknown-target".to_string());
    let profile = std::env::var("PROFILE").unwrap_or_else(|_| "unknown".to_string());

    let git_sha = std::env::var("BARIC_GIT_SHA")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .or_else(|| {
            Command::new("git")
                .args(["rev-parse", "--short=9", "HEAD"])
                .output()
                .ok()
                .filter(|o| o.status.success())
                .and_then(|o| String::from_utf8(o.stdout).ok())
                .map(|s| s.trim().to_string())
                .filter(|s| s.len() >= 7 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        })
        .unwrap_or_else(|| "release".to_string());

    println!("cargo:rustc-env=BARIC_BUILD_TARGET={target}");
    println!("cargo:rustc-env=BARIC_BUILD_PROFILE={profile}");
    println!("cargo:rustc-env=BARIC_GIT_SHA={git_sha}");
}
