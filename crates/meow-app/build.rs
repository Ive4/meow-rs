//! Sets the explicit version suffix used by rolling alpha builds.

fn main() {
    println!("cargo:rerun-if-env-changed=MEOW_VERSION_SUFFIX");

    let suffix = std::env::var("MEOW_VERSION_SUFFIX").unwrap_or_default();
    let suffix = suffix.trim();
    if !suffix.is_empty() {
        let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
        println!("cargo:rustc-env=MEOW_VERSION_OVERRIDE={base}{suffix}");
    }
}
