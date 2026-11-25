#![cfg(target_os = "linux")]
//! Round-9 audit findings for AArch64 and ARM32 ELF links, compared with
//! LLD 23 (ld.lld personality) and GNU ld (GNU personality).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) {
    run_ok(Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args), personality);
}

fn lld_ok(dir: &Path, args: &[&str]) {
    run_ok(Command::new(reference_lld_path(Flavor::LdLld)).current_dir(dir).args(args), "reference ld.lld");
}

fn readelf(args: &[&str], file: &Path) -> String {
    let out = run_ok(Command::new("readelf").args(args).arg(file), "readelf");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The value of dynamic tag `tag` (as readelf prints it, e.g.
/// `0x000000007000000d`), if present.
fn dynamic_tag(file: &Path, tag: &str) -> Option<String> {
    readelf(&["-dW"], file)
        .lines()
        .find(|line| line.trim_start().starts_with(tag))
        .and_then(|line| line.split_whitespace().last().map(str::to_owned))
}

/// `(symbol, size)` of each MTE global descriptor `llvm-readelf --memtag`
/// decodes, naming each tagged address by the `.symtab` symbol there.
fn memtag_globals(file: &Path) -> Vec<(String, String)> {
    let out = run_ok(Command::new("llvm-readelf").arg("--memtag").arg(file), "llvm-readelf --memtag");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let symbols = readelf(&["-sW"], file);
    let name_at = |address: u64| {
        symbols
            .lines()
            .filter_map(|line| {
                let parts: Vec<&str> = line.split_whitespace().collect();
                (parts.len() >= 8 && parts[3] == "OBJECT" && u64::from_str_radix(parts[1], 16).ok() == Some(address))
                    .then(|| parts[7].to_owned())
            })
            .next()
            .unwrap_or_else(|| format!("{address:#x}"))
    };
    let mut found: Vec<(String, String)> = text
        .lines()
        .skip_while(|line| !line.contains("Memtag Global Descriptors"))
        .skip(1)
        .filter_map(|line| {
            let (address, size) = line.trim().split_once(": ")?;
            let address = u64::from_str_radix(address.strip_prefix("0x")?, 16).ok()?;
            Some((name_at(address), size.trim().to_owned()))
        })
        .collect();
    found.sort();
    found
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Android's MTE global tagging (`clang -fsanitize=memtag-globals`, as the
/// NDK enables for `memtag_globals` builds) leaves an SHT_AARCH64_MEMTAG_GLOBALS_STATIC
/// `.memtag.globals.static` section whose R_AARCH64_NONE relocations name
/// every global to tag. LLD 23 turns it into an allocated
/// `.memtag.globals.dynamic` (SHT_AARCH64_MEMTAG_GLOBALS_DYNAMIC) holding the
/// ULEB128 descriptors bionic reads, points DT_AARCH64_MEMTAG_GLOBALS /
/// DT_AARCH64_MEMTAG_GLOBALSSZ at it and keeps the tagged globals' GOT
/// loads (an untagged `adrp+add` address would fault once tagged). bald
/// copies `.memtag.globals.static` through as a non-alloc section, writes no
/// descriptors and no DT_AARCH64_MEMTAG_GLOBALS, and relaxes the GOT loads, so
/// the loader never tags the library's globals: the memory-safety feature the
/// build asked for is silently dropped.
#[test]
fn lld_aarch64_memtag_globals_get_dynamic_descriptors() {
    if !tools(&["clang", "readelf", "llvm-readelf"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let src = write(
        dir,
        "g.c",
        "int arr[16] = {1, 2, 3};\n\
         static char buf[100];\n\
         const char *strs[] = {\"a\", \"b\"};\n\
         int *pa = &arr[3];\n\
         char *get(void) { return buf; }\n\
         int *ga(void) { return arr; }\n",
    );
    let compiled = Command::new("clang")
        .args([
            "--target=aarch64-linux-android34",
            "-march=armv8.5a+memtag",
            "-fsanitize=memtag-globals",
            "-fPIC",
            "-O2",
            "-c",
        ])
        .arg(&src)
        .arg("-o")
        .arg(dir.join("g.o"))
        .output()
        .expect("run clang");
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot build memtag-globals objects");
        return;
    }
    // An untagged NOBITS input crosses the genuine 64 MiB planning threshold
    // without a large object or output payload. The planning layout must still
    // value the tagged symbols whose dynamic descriptors finalization reads.
    let padding = write(dir, "padding.s", ".section .bss.lazy_planning,\"aw\",@nobits\n.space 67108864\n");
    run_ok(
        Command::new("clang")
            .args(["--target=aarch64-linux-android34", "-c"])
            .arg(&padding)
            .arg("-o")
            .arg(dir.join("padding.o")),
        "assemble untagged NOBITS padding",
    );
    for (case, padding) in [("small", &[][..]), ("long-planning", &["padding.o"][..])] {
        let args: Vec<&str> = ["-shared", "-z", "memtag-mode=sync", "-z", "memtag-heap", "g.o"]
            .into_iter()
            .chain(padding.iter().copied())
            .collect();
        let reference_name = format!("ref-{case}.so");
        lld_ok(dir, &[&args[..], &["-o", reference_name.as_str()]].concat());

        let globals = "0x000000007000000d";
        let reference = dir.join(&reference_name);
        assert!(dynamic_tag(&reference, globals).is_some(), "{case}: LLD writes DT_AARCH64_MEMTAG_GLOBALS");
        let descriptors = memtag_globals(&reference);
        assert!(descriptors.len() >= 4, "{case}: LLD describes every tagged global: {descriptors:?}");

        let bald_name = format!("bald-{case}.so");
        bald_ok(dir, "ld.lld", &[&args[..], &["-o", bald_name.as_str()]].concat());
        let bald = dir.join(bald_name);
        assert!(
            dynamic_tag(&bald, globals).is_some(),
            "{case}: bald writes no DT_AARCH64_MEMTAG_GLOBALS:\n{}",
            readelf(&["-dW"], &bald)
        );
        assert_eq!(memtag_globals(&bald), descriptors, "{case}: the descriptors must describe the same tagged globals");
    }
}
