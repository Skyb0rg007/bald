//! Package-local runtime policy, including ordinary `cargo install` builds.
use std::env;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

fn main() {
    allocator_exports("bald-dynamic");
    println!("cargo:rustc-check-cfg=cfg(bald_static_pie)");
    println!("cargo:rerun-if-changed=build.rs");
    for name in ["BALD_DYNAMIC_RUNTIME", "RUSTC_LINKER", "RUSTC", "PATH"] {
        println!("cargo:rerun-if-env-changed={name}");
    }
    let target = env::var("TARGET").unwrap_or_default();
    if target != "x86_64-unknown-linux-gnu"
        || env::var("HOST").unwrap_or_default() != target
        || env::var("PROFILE").unwrap_or_default() != "release"
    {
        return;
    }
    let driver = env::var("RUSTC_LINKER").unwrap_or_else(|_| "cc".into());
    let output = PathBuf::from(env::var_os("OUT_DIR").expect("Cargo supplies OUT_DIR"));
    let source = output.join("runtime-probe.rs");
    fs::write(
        &source,
        "fn main() { std::panic::set_hook(Box::new(|_| {})); assert!(std::thread::spawn(|| std::panic::catch_unwind(|| panic!(\"probe\")).is_err()).join().unwrap()); }",
    )
    .expect("write runtime probe");
    let compact = "-Wl,-z,pack-relative-relocs";
    let relr = probe(&source, &output, &driver, &[compact], false);
    if relr {
        for binary in ["bald", "bald-dynamic"] {
            println!("cargo:rustc-link-arg-bin={binary}={compact}");
        }
    }
    if env::var_os("BALD_DYNAMIC_RUNTIME").is_some() {
        return;
    }
    let native = output.join("static-runtime");
    if !static_libraries(&native, &driver) {
        println!("cargo:warning=static glibc SDK unavailable; building dynamically linked bald");
        return;
    }
    let search = format!("-L{}", native.display());
    let mut flags = vec!["-static-pie", search.as_str()];
    if relr {
        flags.push(compact);
    }
    if !probe(&source, &output, &driver, &flags, true) {
        println!("cargo:warning=static PIE runtime probe failed; building dynamically linked bald");
        return;
    }
    // Cargo cannot set crt-static for one bin. GNU INPUT scripts redirect
    // rustc's native runtime library names to SDK archives, only for bald.
    // The compiler driver selects rcrt1.o through -static-pie. Rust libraries,
    // proc macros, tests and the dynamic companion keep their normal flags.
    println!("cargo:rustc-link-arg-bin=bald=-static-pie");
    println!("cargo:rustc-link-arg-bin=bald={search}");
    println!("cargo:rustc-cfg=bald_static_pie");
}

fn static_libraries(directory: &Path, driver: &str) -> bool {
    if fs::create_dir_all(directory).is_err() {
        return false;
    }
    for (name, archive) in [
        ("gcc_s", "gcc_eh"),
        ("util", "util"),
        ("rt", "rt"),
        ("pthread", "pthread"),
        ("m", "m"),
        ("dl", "dl"),
        ("c", "c"),
    ] {
        let Ok(result) = Command::new(driver)
            .arg(format!("-print-file-name=lib{archive}.a"))
            .output()
        else {
            return false;
        };
        let Ok(path) = std::str::from_utf8(&result.stdout) else {
            return false;
        };
        let path = path.trim();
        if !result.status.success()
            || !Path::new(path).is_absolute()
            || !Path::new(path).is_file()
            || path.contains(['"', '\\', '\n', '\r'])
        {
            return false;
        }
        println!("cargo:rerun-if-changed={path}");
        if fs::write(
            directory.join(format!("lib{name}.so")),
            format!("INPUT ( \"{path}\" )\n"),
        )
        .is_err()
        {
            return false;
        }
    }
    true
}

fn probe(source: &Path, directory: &Path, driver: &str, flags: &[&str], static_pie: bool) -> bool {
    let binary = directory.join("runtime-probe");
    let mut command = Command::new(env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    command
        .arg(source)
        .args(["--crate-name", "bald_runtime_probe", "-C", "opt-level=1"])
        .arg("-C")
        .arg(format!("linker={driver}"))
        .arg("-o")
        .arg(&binary);
    for flag in flags {
        command.arg("-C").arg(format!("link-arg={flag}"));
    }
    command.output().is_ok_and(|result| result.status.success())
        && (!static_pie || is_static_pie(&binary))
        && Command::new(binary)
            .output()
            .is_ok_and(|result| result.status.success())
}

// Check ELF identity without requiring readelf on an installer's machine.
fn is_static_pie(path: &Path) -> bool {
    let Ok(data) = fs::read(path) else {
        return false;
    };
    let number = |offset: usize, size: usize| -> Option<usize> {
        let mut bytes = [0; 8];
        bytes[..size].copy_from_slice(data.get(offset..offset.checked_add(size)?)?);
        usize::try_from(u64::from_le_bytes(bytes)).ok()
    };
    if data.get(..6) != Some(b"\x7fELF\x02\x01") || number(16, 2) != Some(3) {
        return false;
    }
    let (Some(offset), Some(size), Some(count)) = (number(32, 8), number(54, 2), number(56, 2))
    else {
        return false;
    };
    if size < 56 {
        return false;
    }
    for index in 0..count {
        let Some(header) = index.checked_mul(size).and_then(|n| offset.checked_add(n)) else {
            return false;
        };
        match number(header, 4) {
            Some(3) => return false, // PT_INTERP
            Some(2) => {
                let (Some(start), Some(length)) = (number(header + 8, 8), number(header + 32, 8))
                else {
                    return false;
                };
                let Some(entries) = start
                    .checked_add(length)
                    .and_then(|end| data.get(start..end))
                else {
                    return false;
                };
                let (entries, remainder) = entries.as_chunks::<16>();
                if !remainder.is_empty()
                    || entries
                        .iter()
                        .any(|entry| entry[..8] == 1_u64.to_le_bytes())
                {
                    return false; // DT_NEEDED
                }
            }
            Some(_) => {}
            None => return false,
        }
    }
    true
}

// Export the C allocator only from the plugin host, so SDK allocations share
// its allocator. The ordinary frontend and embedding libraries remain unchanged.
fn allocator_exports(binary: &str) {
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
