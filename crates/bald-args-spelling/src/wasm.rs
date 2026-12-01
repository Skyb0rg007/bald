//! Separate operands accepted by the WebAssembly driver's early control scans.
pub fn separate_value(arg: &str) -> bool {
    let name = arg.strip_prefix('-').map(|name| name.strip_prefix('-').unwrap_or(name));
    matches!(
        name,
        Some(
            "Map"
                | "entry"
                | "mllvm"
                | "rpath"
                | "rsp-quoting"
                | "threads"
                | "trace-symbol"
                | "undefined"
                | "unresolved-symbols"
                | "wrap"
                | "allow-undefined-file"
                | "export"
                | "export-if-defined"
                | "keep-section"
                | "soname"
                | "features"
                | "library"
                | "library-path"
        )
    ) || matches!(
        arg,
        "-o" | "-O"
            | "-e"
            | "-u"
            | "-m"
            | "-L"
            | "-l"
            | "-z"
            | "-y"
            | "--output"
            | "--reproduce"
            | "--dependency-file"
            | "-dependency-file"
            | "--lto-O"
            | "--lto-CGO"
            | "--lto-adapter"
            | "--cache"
            | "--lto-partitions"
            | "--thinlto-cache-policy"
            | "--thinlto-prefix-replace"
            | "--thinlto-object-suffix-replace"
            | "--lto-obj-path"
            | "--lto-library"
            | "--lto-backend"
            | "--thinlto-cache-dir"
            | "--global-base"
            | "--error-limit"
    )
}
