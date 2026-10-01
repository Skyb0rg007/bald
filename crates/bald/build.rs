//! Link the linker itself as a fixed-address executable on GNU/Linux.
//!
//! A position-independent bald carried ~42,000 relative relocations. The
//! loader applied them before `main`, copying every page of
//! `.data.rel.ro` and `.got` on first write. A non-PIE executable has all of
//! those values settled at link time, and its loader has almost nothing to
//! do. Measured on 8–16-thread links: 0.3–0.7 ms faster on every workload,
//! up to a fifth of a small link.

fn main() {
    let os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    let env = std::env::var("CARGO_CFG_TARGET_ENV").unwrap_or_default();
    if os == "linux" && env == "gnu" {
        println!("cargo:rustc-link-arg-bins=-no-pie");
    }
}
