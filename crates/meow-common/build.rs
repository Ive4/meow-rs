fn main() {
    println!("cargo:rerun-if-changed=fork-revision.txt");

    let revision = include_str!("fork-revision.txt").trim();
    assert!(
        revision == "0"
            || (!revision.is_empty()
                && !revision.starts_with('0')
                && revision.bytes().all(|byte| byte.is_ascii_digit())),
        "fork-revision.txt must contain a non-negative decimal revision without leading zeros"
    );

    let base = std::env::var("CARGO_PKG_VERSION").expect("cargo sets CARGO_PKG_VERSION");
    println!("cargo:rustc-env=MEOW_FORK_VERSION={base}-f{revision}");
}
