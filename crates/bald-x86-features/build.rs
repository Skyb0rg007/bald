fn main() {
    println!("cargo:rustc-check-cfg=cfg(bald_glibc_cpu_features)");
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/glibc-cpu.c");
    if std::env::var("TARGET").as_deref() != Ok("x86_64-unknown-linux-gnu") {
        return;
    }
    // Optional public SDK API. Missing headers/toolchains retain the fallback;
    // no private libc layout is reproduced here.
    if cc::Build::new()
        .file("src/glibc-cpu.c")
        .try_compile("bald_cached_cpu_features")
        .is_ok()
    {
        println!("cargo:rustc-cfg=bald_glibc_cpu_features");
    }
}
