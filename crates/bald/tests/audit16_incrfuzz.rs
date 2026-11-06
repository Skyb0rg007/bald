#![cfg(target_os = "linux")]
//! Round-16 audit: differential fuzzing of ELF relink-cache and
//! `--incremental` relinks against fresh (`BALD_CACHE=0`) links of the same
//! inputs, after random edit sequences of generated multi-file C/C++
//! programs.
use bald_test_support_base::bald_executable;
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory holding an `ld` symlink to bald for `gcc -B`.
fn gnu_dir(lld: bool) -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let linker = temp.path().join(if lld { "ld.lld" } else { "bald-gnu" });
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    std::fs::write(temp.path().join("ld"), format!("#!/bin/sh\nexec \"{}\" \"$@\"\n", linker.display())).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(temp.path().join("ld"), std::fs::Permissions::from_mode(0o755)).unwrap();
    temp
}

/// Runs `gcc` in `dir` with `args`, linking through bald's GNU personality
/// with relink cache `cache`; returns stderr.
fn gcc(dir: &Path, cache: &str, args: &[&str]) -> String {
    let output = Command::new("gcc")
        .current_dir(dir)
        .env("BALD_CACHE", cache)
        .arg(format!("-B{}", dir.display()))
        .args(args)
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

fn write(dir: &Path, name: &str, text: &str) {
    std::fs::write(dir.join(name), text).unwrap();
}

/// The lines of the link map `map` that describe `a.o`.
fn map_lines(dir: &Path, map: &str) -> Vec<String> {
    std::fs::read_to_string(dir.join(map))
        .unwrap()
        .lines()
        .filter(|line| line.contains("a.o"))
        .map(str::to_owned)
        .collect()
}

fn map_text_size(lines: &[String], lld: bool) -> u64 {
    let line =
        lines
            .iter()
            .find(|line| {
                if lld { line.ends_with("a.o:(.text)") } else { line.split_ascii_whitespace().next() == Some(".text") }
            })
            .unwrap();
    u64::from_str_radix(line.split_ascii_whitespace().nth(2).unwrap().trim_start_matches("0x"), 16).unwrap()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// `docs/compatibility.md`: under `--incremental` "a function that grows or
/// shrinks within its slot ... is patched in place ... output stays
/// byte-identical to a scratch incremental link", and `-Map` is not among
/// the options that force a full link, so the patch writes the map too. The
/// in-place patch writes the executable correctly (`work` shrinks from 0x14
/// to 0xc bytes, `st_size` 0xc, byte-identical to a fresh link), but the
/// map it writes still gives `a.o`'s `.text` the size the previous full
/// link recorded (`.text 0x12d0 0x14 a.o`); a fresh link (bald with
/// `BALD_CACHE=0`, as GNU ld) says `0xc`. The ld.lld personality's map is
/// stale the same way (`12d0 12d0 14 1 a.o:(.text)` and `work`). Map
/// consumers (size/bloat reports, embedded memory budgets) see the previous
/// build's sizes. Found by the round-16 incremental fuzzer (`-Map` with a
/// one-statement edit under `-Wl,--incremental`). The patch reuses the
/// cached map through `bald-elf-relink`'s `map::rewrite`, which looks for
/// drifted sections as `"    {name:<20} ... {path}"` rows; neither the GNU
/// (` .text          0x...`) nor the LLD row format matches, so no row is
/// rewritten and the stale map is accepted.
#[test]
fn in_slot_patch_writes_the_current_section_sizes_to_the_map() {
    if !tool_available("gcc") {
        eprintln!("skipping: gcc not available");
        return;
    }
    check_map(false);
    check_map(true);
}

fn check_map(lld: bool) {
    let temp = gnu_dir(lld);
    let dir = temp.path();
    write(dir, "m.c", "#include <stdio.h>\nint work(int);\nint main(void) { printf(\"%d\\n\", work(3)); return 0; }\n");
    write(
        dir,
        "a.c",
        "int work(int x) { __asm__ volatile(\"nop;nop;nop;nop\"); x = x * 21 + 31; x = x * 42 + 554; return x; }\n",
    );
    gcc(dir, "0", &["-O1", "-c", "m.c", "a.c"]);
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    let link = ["-Wl,--stats,--no-fork,--incremental", "m.o", "a.o"];
    gcc(dir, cache, &[&link[..], &["-Wl,-Map=app.map", "-o", "app"]].concat());
    let previous = map_lines(dir, "app.map");
    write(dir, "a.c", "int work(int x) { __asm__ volatile(\"nop;nop;nop;nop\"); x = x * 21 + 31; return x; }\n");
    gcc(dir, "0", &["-O1", "-c", "a.c"]);
    let stats = gcc(dir, cache, &[&link[..], &["-Wl,-Map=app.map", "-o", "app"]].concat());
    assert!(stats.contains("patch-link:"), "the in-slot edit must retain the patch path\n{stats}");
    gcc(dir, "0", &[&link[..], &["-Wl,-Map=fresh.map", "-o", "fresh"]].concat());
    assert!(
        std::fs::read(dir.join("app")).unwrap() == std::fs::read(dir.join("fresh")).unwrap(),
        "the patched executable should match the fresh link\n{stats}"
    );
    let fresh = map_lines(dir, "fresh.map");
    assert!(!fresh.is_empty(), "fresh map: {fresh:?}");
    assert_ne!(previous, fresh, "edit must change section size");
    assert!(map_text_size(&fresh, lld) < map_text_size(&previous, lld), "previous: {previous:?}, fresh: {fresh:?}");
    assert!(stats.contains("patch-link"), "edit must patch in place: {stats}");
    let patched = map_lines(dir, "app.map");
    assert_eq!(patched, fresh, "the patched link's map keeps the old section sizes\n{stats}");
    assert_eq!(std::fs::read(dir.join("app.map")).unwrap(), std::fs::read(dir.join("fresh.map")).unwrap());
}

#[cfg(target_arch = "x86_64")]
#[test]
fn lld_map_refreshes_resized_contributions_and_symbols() {
    if !tool_available("gcc") {
        eprintln!("skipping: gcc not available");
        return;
    }
    let temp = gnu_dir(true);
    let dir = temp.path();
    write(dir, "m.c", "int work(int);\nint main(void) { return work(3); }\n");
    write(dir, "a.c", "int work(int x) { x = x * 21 + 31; x = x * 42 + 554; return x; }\n");
    gcc(dir, "0", &["-O1", "-fcf-protection=branch", "-c", "m.c", "a.c"]);
    let cache = dir.join("app.cache");
    let cache = cache.to_str().unwrap();
    let link = ["-fuse-ld=lld", "-Wl,--stats,--no-fork,--incremental", "m.o", "a.o"];
    gcc(dir, cache, &[&link[..], &["-Wl,-Map=app.map", "-o", "app"]].concat());
    let before = map_lines(dir, "app.map");
    write(dir, "a.c", "int work(int x) { x = x * 21 + 31; return x; }\n");
    gcc(dir, "0", &["-O1", "-fcf-protection=branch", "-c", "a.c"]);
    let stats = gcc(dir, cache, &[&link[..], &["-Wl,-Map=app.map", "-o", "app"]].concat());
    assert!(stats.contains("patch-link:"), "the in-slot edit must retain the patch path\n{stats}");
    gcc(dir, "0", &[&link[..], &["-Wl,-Map=fresh.map", "-o", "fresh"]].concat());
    assert_eq!(std::fs::read(dir.join("app")).unwrap(), std::fs::read(dir.join("fresh")).unwrap(), "{stats}");
    let size = |lines: &[String]| {
        let row = lines.iter().find(|line| line.ends_with("a.o:(.text)")).unwrap();
        u64::from_str_radix(row.split_ascii_whitespace().nth(2).unwrap(), 16).unwrap()
    };
    let fresh = map_lines(dir, "fresh.map");
    assert!(size(&fresh) < size(&before), "before: {before:?}, fresh: {fresh:?}");
    assert_eq!(map_lines(dir, "app.map"), fresh, "the input contribution must have its current size\n{stats}");
    let symbol = |map: &str| {
        std::fs::read_to_string(dir.join(map)).unwrap().lines().find(|line| line.ends_with(" work")).unwrap().to_owned()
    };
    assert_eq!(symbol("app.map"), symbol("fresh.map"), "the symbol must have its current size\n{stats}");
}
