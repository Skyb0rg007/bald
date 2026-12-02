#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_pe::pe::{P, has};
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !has(tool) {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn bald_as(t: &P, name: &str) -> Command {
    let link = t.path(name);
    if !link.exists() {
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0");
    command
}

fn ok(command: &mut Command, what: &str) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{what} failed:\n{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn write(t: &P, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// `DW_AT_location` lines of the variables named in `names`, in DIE order.
fn variable_locations(image: &Path, names: &[&str]) -> Vec<String> {
    let dump = ok(Command::new("llvm-dwarfdump").arg("--debug-info").arg(image), "llvm-dwarfdump");
    let mut out = Vec::new();
    let mut current: Option<String> = None;
    for line in dump.lines() {
        let line = line.trim();
        if line.contains("DW_TAG_") {
            current = None;
        }
        if let Some(name) = line.strip_prefix("DW_AT_name\t(\"").and_then(|rest| rest.strip_suffix("\")")) {
            current = names.contains(&name).then(|| name.to_string());
        }
        if let (Some(name), Some(location)) = (&current, line.strip_prefix("DW_AT_location\t")) {
            out.push(format!("{name} {location}"));
        }
    }
    out.sort();
    out
}

/// GCC's PE DWARF names both variables through the `.data` section symbol with
/// in-place addends (`ADDR64 .data` holding 0 and 4). When `--gc-sections`
/// collects that `.data`, GNU ld clears every debug field relocated against it
/// (`RELOC_AGAINST_DISCARDED_SECTION`), so both `DW_AT_location`s read
/// `DW_OP_addr 0x0`, which gdb treats as an optimised-out variable. The same
/// happens for i686 MinGW.
#[test]
fn gnu_mingw_dwarf_against_collected_data_is_zeroed() {
    if !have(&["x86_64-w64-mingw32-gcc", "llvm-dwarfdump"]) {
        return;
    }
    let t = P::new();
    let start = write(&t, "s.c", "int keep(int);\nint start(void) { return keep(0); }\n");
    let unit = write(&t, "u.c", "int config_a = 1;\nint config_b = 2;\nint keep(int x) { return x + 1; }\n");
    let mut objects = Vec::new();
    for source in [&start, &unit] {
        let object = source.with_extension("o");
        ok(
            Command::new("x86_64-w64-mingw32-gcc")
                .args(["-g", "-O1", "-ffunction-sections", "-c"])
                .arg(source)
                .arg("-o")
                .arg(&object),
            "x86_64-w64-mingw32-gcc",
        );
        objects.push(object);
    }
    let image = t.path("y.exe");
    ok(
        bald_as(&t, "x86_64-w64-mingw32-ld")
            .args(["--gc-sections", "-e", "start"])
            .args(&objects)
            .arg("-o")
            .arg(&image),
        "bald",
    );
    let locations = variable_locations(&image, &["config_a", "config_b"]);
    assert_eq!(
        locations,
        ["config_a (DW_OP_addr 0x0)", "config_b (DW_OP_addr 0x0)"],
        "GNU ld 2.44 clears DWARF fields relocated against the collected .data"
    );
}

/// A thin archive stores its members' paths relative to the archive
/// (`lib/libt.a` holds `d1/l1.o`). LLD 23 names such a member
/// `lib/libt.a(d1/l1.o)` (the stored name) in `--why-extract` and `-Map`; GNU
/// ld 2.44 names it by the resolved file alone, `lib/d1/l1.o`, in the map's
/// "Archive member included" section.
#[test]
fn thin_archive_members_are_named_as_each_reference_names_them() {
    if !have(&["cc", "ar"]) {
        return;
    }
    let t = P::new();
    std::fs::create_dir_all(t.path("lib/d1")).unwrap();
    write(&t, "lib/d1/l1.c", "int lib1(void) { return 1; }\n");
    write(&t, "m.c", "int lib1(void);\nint main(void) { return lib1(); }\n");
    ok(Command::new("cc").current_dir(t.dir.path()).args(["-c", "m.c", "-o", "m.o"]), "cc");
    ok(Command::new("cc").current_dir(t.dir.path()).args(["-c", "lib/d1/l1.c", "-o", "lib/d1/l1.o"]), "cc");
    ok(Command::new("ar").current_dir(t.path("lib")).args(["rcsT", "libt.a", "d1/l1.o"]), "ar");

    ok(
        bald_as(&t, "ld.lld").current_dir(t.dir.path()).args([
            "-e",
            "main",
            "m.o",
            "lib/libt.a",
            "-o",
            "lld.out",
            "--why-extract=why.txt",
            "-Map=lld.map",
        ]),
        "bald ld.lld",
    );
    let why = std::fs::read_to_string(t.path("why.txt")).unwrap();
    assert!(
        why.lines().any(|line| line == "m.o\tlib/libt.a(d1/l1.o)\tlib1"),
        "LLD 23 names the thin member by its stored name in --why-extract:\n{why}"
    );
    let map = std::fs::read_to_string(t.path("lld.map")).unwrap();
    assert!(
        map.contains("lib/libt.a(d1/l1.o):(.text)"),
        "LLD 23 names the thin member by its stored name in -Map:\n{map}"
    );

    ok(
        bald_as(&t, "ld").current_dir(t.dir.path()).args([
            "-e",
            "main",
            "m.o",
            "lib/libt.a",
            "-o",
            "gnu.out",
            "-Map=gnu.map",
        ]),
        "bald ld",
    );
    let map = std::fs::read_to_string(t.path("gnu.map")).unwrap();
    assert!(
        map.lines().any(|line| line.split_whitespace().collect::<Vec<_>>() == ["lib/d1/l1.o", "m.o", "(lib1)"]),
        "GNU ld 2.44 names the thin member by its file path in the map:\n{map}"
    );
}

/// gdb's `start` must stop in the program's main, which for Rust is the
/// namespaced `s::main`. With LLD 23's `.gdb_index` (built from the absent
/// `.debug_gnu_pubnames`, so it names nothing), with `gdb-add-index`'s (version
/// 9, whose shortcut table names `s::main`) and with no index at all, gdb 15
/// stops at `s::main () at s.rs:2`.
#[test]
fn lld_gdb_index_keeps_gdb_start_on_the_rust_main() {
    if !have(&["rustc", "clang", "gdb"]) {
        return;
    }
    let t = P::new();
    let source = write(&t, "s.rs", "fn main() {\n    println!(\"hi\");\n}\n");
    bald_as(&t, "ld.lld");
    let image = t.path("s");
    ok(
        Command::new("rustc")
            .env("BALD_CACHE", "0")
            .args(["-g", "-C", "linker=clang", "-C", "link-arg=-fuse-ld=lld"])
            .arg("-C")
            .arg(format!("link-arg=--ld-path={}", t.path("ld.lld").display()))
            .args(["-C", "link-arg=-Wl,--gdb-index"])
            .arg(&source)
            .arg("-o")
            .arg(&image),
        "rustc",
    );
    let session = ok(Command::new("gdb").args(["-batch", "-nx", "-ex", "start"]).arg(&image), "gdb");
    assert!(
        session.lines().any(|line| line.starts_with("Temporary breakpoint 1, s::main () at")),
        "gdb with LLD 23's (or gdb-add-index's) .gdb_index stops at s::main:\n{session}"
    );
}
