// Export the C allocator only from the plugin host, so SDK allocations share
// its allocator. The ordinary frontend and embedding libraries remain unchanged.
pub fn allocator_exports(binary: &str) {
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("linux")
        || std::env::var("CARGO_CFG_TARGET_ENV").as_deref() != Ok("gnu")
        || std::env::var("CARGO_CFG_TARGET_FEATURE")
            .unwrap_or_default()
            .split(',')
            .any(|f| f == "crt-static")
    {
        return;
    }
    for symbol in [
        "malloc",
        "free",
        "calloc",
        "realloc",
        "reallocarray",
        "reallocf",
        "aligned_alloc",
        "memalign",
        "posix_memalign",
        "valloc",
        "pvalloc",
        "cfree",
        "malloc_usable_size",
        "malloc_size",
        "malloc_good_size",
        "mallopt",
        "mallinfo",
        "mallinfo2",
        "malloc_stats",
        "malloc_trim",
    ] {
        println!("cargo:rustc-link-arg-bin={binary}=-Wl,--export-dynamic-symbol={symbol}");
    }
}
