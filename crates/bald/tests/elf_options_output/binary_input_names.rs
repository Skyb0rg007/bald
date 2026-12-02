#![cfg(unix)]

use bald_test_support_base::bald_bfd_executable;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::process::{Command, Output};

fn ok(t: &AsmLinks, linker: &Path, args: &[&str], cache: &str) -> Output {
    let cache = if cache == "0" { "0".into() } else { t.path(cache).into_os_string() };
    let output = t.run_cached(linker, args, cache);
    assert!(output.status.success(), "{} {args:?}:\n{}", linker.display(), String::from_utf8_lossy(&output.stderr));
    output
}

/// The `_binary_` stem of `spelling`: each byte that is not ASCII
/// alphanumeric becomes `_`.
fn stem(spelling: &str) -> String {
    spelling.bytes().map(|byte| if byte.is_ascii_alphanumeric() { char::from(byte) } else { '_' }).collect()
}

/// `_start` exits with the first payload byte (0 when empty) after checking
/// `_binary_*_size`, the start/end distance and every payload byte.
fn main_source(names: &[String; 3], payload: &[u8]) -> String {
    let [start, end, size] = names;
    let mut source = format!(
        ".globl _start\n_start:\n mov ${size}, %edi\n lea {end}(%rip), %rax\n lea {start}(%rip), %rcx\n sub %rcx, %rax\n cmp %rax, %rdi\n jne 1f\n"
    );
    for (i, byte) in payload.iter().enumerate() {
        source += &format!(" cmpb ${byte}, {i}(%rcx)\n jne 1f\n");
    }
    if !payload.is_empty() {
        source += " movzbl (%rcx), %edi\n";
    }
    source + " mov $60, %eax\n syscall\n1: mov $99, %edi\n mov $60, %eax\n syscall\n"
}

/// `bald --no-fork @response.txt` in `dir/<archive stem>` after unpacking
/// `archive` into `dir`: it rebuilds `output` with the original bytes.
fn replays(t: &AsmLinks, archive: &str, dir: &str, output: &str) {
    std::fs::create_dir_all(t.path(dir)).unwrap();
    t.tool("tar", &["-xf", archive, "-C", dir]);
    let replay = t.path(dir).join(archive.trim_end_matches(".tar"));
    let result = Command::new(bald_bfd_executable())
        .current_dir(&replay)
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "@response.txt"])
        .output()
        .unwrap();
    assert!(result.status.success(), "{archive}: {}", String::from_utf8_lossy(&result.stderr));
    assert!(std::fs::read(t.path(output)).unwrap() == std::fs::read(replay.join(output)).unwrap(), "{archive}");
}

/// Binary-input symbol names keep the input's byte spelling, values and
/// payload through `-r`, archive, script and direct routes with GNU ld, LLD
/// and bald under both personalities; warm links match cold ones. LLD types
/// the symbols OBJECT, GNU NOTYPE.
#[test]
fn binary_input_names_values_and_payloads_survive_every_route() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf", "ar"], true) else { return };
    let lld = reference_lld_path(Flavor::LdLld);
    let drivers = [t.bald("ld.bfd"), t.bald("ld.lld"), bald_test_support_host_tools::gnu_ld(), lld.clone()];
    let absolute = t.path("absolute.bin");
    for spelling in ["blob", "./blob", "a-b.bin", "é😀", absolute.to_str().unwrap()] {
        for payload in [&b""[..], &[23, 41, 59], b"\xcf\xfa\xed\xfe"] {
            std::fs::write(t.path(spelling), payload).unwrap();
            let names = ["start", "end", "size"].map(|suffix| format!("_binary_{}_{suffix}", stem(spelling)));
            t.obj("main", &main_source(&names, payload));
            for driver in &drivers {
                let what = format!("{} {spelling:?} {payload:?}", driver.display());
                let bald = driver.starts_with(t.path(""));
                let threads = if bald { &["--threads=1"][..] } else { &[] };
                let run = |args: &[&str], cache: &str| ok(&t, driver, &[threads, args].concat(), cache);
                run(&["-m", "elf_x86_64", "-r", "-b", "binary", spelling, "-o", "blob.o"], "0");
                let table = t.tool("readelf", &["-sW", "blob.o"]);
                for name in &names {
                    let line = table.lines().find(|line| line.ends_with(&format!(" {name}"))).unwrap();
                    let fields: Vec<&str> = line.split_whitespace().collect();
                    let kind = if *driver == lld { "OBJECT" } else { "NOTYPE" };
                    assert_eq!(fields[3..6], [kind, "GLOBAL", "DEFAULT"], "{what}: {line}");
                    let value = if *name == names[0] { 0 } else { payload.len() as u64 };
                    assert_eq!(u64::from_str_radix(fields[1], 16).unwrap(), value, "{what}: {line}");
                    assert_eq!(fields[6] == "ABS", *name == names[2], "{what}: {line}");
                }
                t.archive("blob", &["blob.o"]);
                t.write("input.ld", "INPUT(blob.a)");
                for route in [&["blob.o"][..], &["blob.a"], &["input.ld"], &["-b", "binary", spelling]] {
                    let args = [&["-m", "elf_x86_64", "main.o"], route].concat();
                    let code = Some(i32::from(payload.first().copied().unwrap_or(0)));
                    if !bald {
                        run(&[&args[..], &["-o", "out"]].concat(), "0");
                        assert_eq!(t.exit_code("out"), code, "{what}");
                        continue;
                    }
                    run(&[&args[..], &["-o", "fresh"]].concat(), "0");
                    let fresh = std::fs::read(t.path("fresh")).unwrap();
                    for _ in 0..2 {
                        run(&[&args[..], &["-o", "out"]].concat(), "cache");
                        assert_eq!(t.exit_code("out"), code, "{what}");
                        let same = std::fs::read(t.path("out")).unwrap() == fresh;
                        assert!(same, "{what} {route:?}: warm output differs from cold");
                    }
                }
                std::fs::remove_file(t.path("blob.a")).unwrap();
            }
        }
    }
}

/// Rename and payload edits rebind the user-visible names, even when the
/// new spelling has the same length or the same mangled stem; two inputs
/// with one mangled stem are a duplicate definition for every driver.
#[test]
fn binary_input_renames_rebind_and_stem_collisions_are_refused() {
    let Some(t) = AsmLinks::ready(&[], true) else { return };
    let bald = t.bald("ld.bfd");
    let mut previous: Option<&str> = None;
    for (name, payload) in [("rename-a", "abc"), ("rename-b", "def"), ("rename_b", "ghi"), ("rename_b", "longer")] {
        if let Some(previous) = previous.filter(|previous| *previous != name) {
            std::fs::remove_file(t.path(previous)).unwrap();
        }
        t.write(name, payload);
        let args = ["--stats", "-m", "elf_x86_64", "-r", "-b", "binary", name];
        ok(&t, &bald, &[&args[..], &["-o", "out"]].concat(), "renames");
        ok(&t, &bald, &[&args[..], &["-o", "fresh"]].concat(), "0");
        assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(t.path("fresh")).unwrap(), "{name}");
        previous = Some(name);
    }
    t.write("a-b", "x");
    t.write("a_b", "x");
    for driver in [bald, t.bald("ld.lld"), bald_test_support_host_tools::gnu_ld(), reference_lld_path(Flavor::LdLld)] {
        let threads = if driver.starts_with(t.path("")) { &["--threads=1"][..] } else { &[] };
        let args = [threads, &["-m", "elf_x86_64", "-r", "-b", "binary", "a-b", "a_b", "-o", "collision"]].concat();
        let output = t.run(&driver, &args);
        assert!(!output.status.success(), "{}", driver.display());
        assert!(String::from_utf8_lossy(&output.stderr).contains("_binary_a_b_start"), "{}", driver.display());
    }
}

/// `--reproduce` relocates binary-input lookup paths but keeps their symbol
/// spelling; a pre-existing remap archives the selected bytes; a logical
/// absolute input may already occupy the generated alias namespace.
#[test]
fn reproduced_binary_inputs_replay_to_the_same_object() {
    let Some(t) = AsmLinks::ready(&["tar"], false) else { return };
    let bald = t.bald("ld.bfd");
    std::fs::create_dir(t.path("sub")).unwrap();
    let absolute = t.path("é.bin");
    for spelling in
        [absolute.to_str().unwrap(), "./relative.bin", "sub/../parent.bin", "glob[*?]=é.bin", "space name.bin"]
    {
        t.write(spelling, "payload");
        let args = ["-m", "elf_x86_64", "-r", "-b", "binary", spelling, "--reproduce=repro.tar", "-o", "original.o"];
        ok(&t, &bald, &args, "0");
        replays(&t, "repro.tar", "replay", "original.o");
    }
    t.write("mapped-source", "remapped payload");
    let remap = "--remap-inputs=missing-original=mapped-source";
    let args = ["-m", "elf_x86_64", "-r", "-b", "binary", remap, "missing-original", "--reproduce=mapped.tar"];
    ok(&t, &bald, &[&args[..], &["-o", "mapped.o"]].concat(), "0");
    replays(&t, "mapped.tar", "mapped-replay", "mapped.o");
    std::fs::create_dir_all(t.path("chroot/.bald-binary-inputs")).unwrap();
    std::fs::copy(t.path("entry.o"), t.path("chroot/.bald-binary-inputs/0")).unwrap();
    std::fs::create_dir(t.path("chroot/inputs")).unwrap();
    t.write("chroot/inputs/payload", "namespace collision");
    let chroot = t.path("chroot");
    let args = ["--chroot", chroot.to_str().unwrap(), "-m", "elf_x86_64", "-r", "/.bald-binary-inputs/0", "-b"];
    ok(
        &t,
        &bald,
        &[&args[..], &["binary", "/inputs/payload", "--reproduce=reserved.tar", "-o", "reserved.o"]].concat(),
        "0",
    );
    replays(&t, "reserved.tar", "reserved-replay", "reserved.o");
}

/// Native path bytes are kept, including a non-UTF-8 file name.
#[test]
fn non_utf8_binary_input_names_link() {
    let Some(t) = AsmLinks::ready(&[], false) else { return };
    let name = std::ffi::OsStr::from_bytes(b"\xff");
    std::fs::write(t.path("").join(name), "raw filename payload").unwrap();
    let output = Command::new(t.bald("ld.bfd"))
        .current_dir(t.path(""))
        .env("BALD_CACHE", "0")
        .args(["--no-fork", "-m", "elf_x86_64", "-r", "-b", "binary"])
        .arg(name)
        .args(["-o", "raw.o"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    assert!(std::fs::read(t.path("raw.o")).unwrap().starts_with(b"\x7fELF"));
}
