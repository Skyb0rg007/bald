#![cfg(target_os = "linux")]
//! Round-8 audit: archive and library search semantics (`-l` search,
//! incompatible-library skipping, MinGW library name order) where bald
//! differs from GNU ld 2.44 or the pinned LLD 23.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        // Spawning is the probe: llvm-dlltool has no `--version`.
        if Command::new(tool).arg("--help").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

/// bald run as `name` (a symlink in `dir`), with the cache off.
fn bald_as(dir: &Path, name: &str) -> Command {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    let mut command = Command::new(link);
    command.env("BALD_CACHE", "0").current_dir(dir);
    command
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(&path, text).unwrap();
    path
}

/// Compile `source` (C) with `cc flags -c` into `dir/<stem>.o`.
fn cc(dir: &Path, cc: &str, flags: &[&str], stem: &str, source: &str) -> PathBuf {
    let src = write(dir, &format!("{stem}.c"), source);
    let obj = dir.join(format!("{stem}.o"));
    ok(Command::new(cc).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), cc);
    obj
}

fn ar(dir: &Path, flags: &str, archive: &str, members: &[&str]) {
    let archive = dir.join(archive);
    std::fs::create_dir_all(archive.parent().unwrap()).unwrap();
    ok(Command::new("ar").arg(flags).arg(&archive).args(members).current_dir(dir), "ar");
}

/// i386 `_start` calling `foo`, and `foo` in an i386 `x32/libfoo.a`.
fn i386_program(dir: &Path) -> Option<PathBuf> {
    if !have(&["gcc", "ar"]) {
        return None;
    }
    let probe = Command::new("gcc").args(["-m32", "-x", "c", "-c", "-o", "/dev/null", "-"]).output();
    if !probe.is_ok_and(|output| output.status.success()) {
        eprintln!("skipping: gcc -m32 cannot compile");
        return None;
    }
    let main = cc(dir, "gcc", &["-m32", "-O1"], "m", "int foo(void);\nint _start(void) { return foo(); }\n");
    cc(dir, "gcc", &["-m32", "-O1"], "foo", "int foo(void) { return 3; }\n");
    ar(dir, "rcs", "x32/libfoo.a", &["foo.o"]);
    Some(main)
}

/// Severity: rejection. Input: real-script:glibc libm.so/libc.so.
/// GNU ld (ldfile.c `ldfile_try_open_bfd`) reads the `OUTPUT_FORMAT` of a
/// linker script it finds while searching for `-l<name>` and, when the
/// format is not the output's, says "skipping incompatible ... when
/// searching for -l<name>" and keeps searching, exactly as for an
/// incompatible object or archive. Every x86-64 glibc ships `libm.so`,
/// `libc.so` and `libm.a` as such scripts (`OUTPUT_FORMAT(elf64-x86-64)
/// GROUP(...)`), so `gcc -m32 ... -L/usr/lib/x86_64-linux-gnu -lm` (a stray
/// host `-L` from pkg-config in a 32-bit or cross build) links with GNU ld,
/// which skips the 64-bit scripts and finds the 32-bit libraries later.
/// bald takes the first script it finds and fails the link: "incompatible
/// input script: OUTPUT_FORMAT "elf64-x86-64" is incompatible with input
/// target "elf32-i386"".
#[test]
fn gnu_library_search_skips_a_linker_script_for_another_target() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let Some(main) = i386_program(dir) else { return };
    write(
        dir,
        "x64/libfoo.so",
        "/* GNU ld script\n*/\nOUTPUT_FORMAT(elf64-x86-64)\nGROUP ( /lib/x86_64-linux-gnu/libfoo.so.6 )\n",
    );
    let output = bald_as(dir, "ld")
        .args(["-m", "elf_i386", "-o", "out"])
        .arg(&main)
        .args(["-Lx64", "-Lx32", "-lfoo"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "GNU ld skips x64/libfoo.so (an elf64-x86-64 script) and links x32/libfoo.a: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Severity: rejection. Input: real-project:thin-archive multilib build.
/// GNU ld checks the first member of an archive it finds for `-l<name>`
/// and skips the archive when that member is for another target; for a
/// thin archive (`ar T`, the default of GN/Chromium and kernel builds) it
/// opens the first member file the archive names. bald's search reads only
/// a regular archive's first member and takes any thin archive as
/// compatible, so a 32-bit link with the 64-bit build's thin `libfoo.a`
/// earlier on the `-L` path fails ("object machine 62 (ELFCLASS64) does not
/// match the link's architecture X86") where GNU ld skips it and links the
/// 32-bit archive found later.
#[test]
fn gnu_library_search_skips_a_thin_archive_for_another_target() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let Some(main) = i386_program(dir) else { return };
    cc(dir, "gcc", &["-O1"], "foo64", "int foo(void) { return 3; }\n");
    std::fs::create_dir_all(dir.join("t64")).unwrap();
    ok(Command::new("ar").args(["rcsT", "libfoo.a", "../foo64.o"]).current_dir(dir.join("t64")), "ar");
    let output = bald_as(dir, "ld")
        .args(["-m", "elf_i386", "-o", "out"])
        .arg(&main)
        .args(["-Lt64", "-Lx32", "-lfoo"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "GNU ld skips the x86-64 thin t64/libfoo.a and links x32/libfoo.a: {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

/// An x86-64 import library `path` for `dll`, exporting `foo`.
fn implib(dir: &Path, path: &str, dll: &str) {
    let def = write(dir, &format!("{dll}.def"), &format!("LIBRARY {dll}\nEXPORTS\nfoo\n"));
    let path = dir.join(path);
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    ok(Command::new("llvm-dlltool").args(["-m", "i386:x86-64", "-d"]).arg(&def).arg("-l").arg(&path), "llvm-dlltool");
}

/// Severity: wrong-output. Input: real-project:MinGW `-static` build with
/// an MSVC library directory on the `-L` path.
/// Under `-Bstatic` (what `x86_64-w64-mingw32-gcc -static` passes), GNU
/// ld's PE emulation searches every `-L` directory for `lib<name>.a` first
/// and only then, through `find_potential_libraries`, every directory for
/// `<name>.lib` (ldfile.c `ldfile_open_file`: one full directory walk per
/// spelling). bald tries both spellings in each directory in turn, so an
/// MSVC-style `foo.lib` in an earlier directory (an SDK's `lib/x64`) beats
/// the MinGW `libfoo.a` in a later one, and the image imports from the
/// wrong DLL (here `MSVC.dll` instead of `MINGW.dll`).
#[test]
fn gnu_mingw_static_search_tries_lib_a_in_every_directory_before_dot_lib() {
    if !have(&["x86_64-w64-mingw32-gcc", "llvm-dlltool", "llvm-readobj"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let main = cc(
        dir,
        "x86_64-w64-mingw32-gcc",
        &["-O1"],
        "m",
        "int foo(void);\nint mainCRTStartup(void) { return foo(); }\n",
    );
    implib(dir, "msvc/foo.lib", "MSVC.dll");
    implib(dir, "mingw/libfoo.a", "MINGW.dll");
    ok(
        bald_as(dir, "x86_64-w64-mingw32-ld")
            .args(["-e", "mainCRTStartup", "-o", "out.exe"])
            .arg(&main)
            .args(["-Lmsvc", "-Lmingw", "-Bstatic", "-lfoo"]),
        "bald",
    );
    let imports = ok(Command::new("llvm-readobj").arg("--coff-imports").arg(dir.join("out.exe")), "llvm-readobj");
    let imports = String::from_utf8_lossy(&imports.stdout);
    assert!(
        imports.contains("Name: MINGW.dll") && !imports.contains("MSVC.dll"),
        "GNU ld finds mingw/libfoo.a before msvc/foo.lib under -Bstatic: {imports}"
    );
}

const CTOR_A: &str = "int puts(const char *);\n__attribute__((constructor)) static void ca(void) { puts(\"ctor a\"); }\n\
                      int fa(void) { return 1; }\n";
const CTOR_B: &str = "int puts(const char *);\nint fa(void);\n\
                      __attribute__((constructor)) static void cb(void) { puts(\"ctor b\"); }\n\
                      int fb(void) { return fa() + 1; }\n";
const CTOR_MAIN: &str = "int fb(void);\nint main(void) { return fb() - 2; }\n";

/// Build `lib.a` = [a.o, b.o] and `m.o` with `compiler flags`, link
/// `m.o lib.a` with `link` (driver flags choosing the linker) and return
/// what the program prints.
fn ctor_order(dir: &Path, compiler: &str, flags: &[&str], ar_tool: &str, link: &[String]) -> Option<String> {
    let main = cc(dir, compiler, flags, "m", CTOR_MAIN);
    cc(dir, compiler, flags, "a", CTOR_A);
    cc(dir, compiler, flags, "b", CTOR_B);
    let _ = std::fs::remove_file(dir.join("lib.a"));
    ok(Command::new(ar_tool).args(["rcs", "lib.a", "a.o", "b.o"]).current_dir(dir), ar_tool);
    let exe = dir.join("prog");
    let _ = std::fs::remove_file(&exe);
    ok(
        Command::new(compiler)
            .args(flags)
            .args(link)
            .arg(&main)
            .arg(dir.join("lib.a"))
            .arg("-o")
            .arg(&exe)
            .env("BALD_CACHE", "0"),
        "link",
    );
    let run = ok(&mut Command::new(&exe), "program");
    Some(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// Severity: runtime. Input: compiler-generated (`-flto` static library
/// whose members have constructors).
/// IR archive members reach LTO in the order the reference extracts them,
/// as native members reach the output (F1179's repair): `m.o` calls `fb`
/// from `lib.a`'s second member `b.o`, whose `fb` calls `fa` from the first
/// member `a.o`. GNU ld hands the GCC plugin `b.o` before `a.o` (the `.res`
/// file lists `lib.a@<b> ` first), and ld.lld adds `b.o`'s module to LTO
/// before `a.o`'s, so their programs print `ctor a, ctor b` (GCC) and
/// `ctor b, ctor a` (LLVM, the same order as without LTO). bald claims the
/// IR members in archive position order (`a.o` first) in both
/// personalities, so the constructors run the other way round.
#[test]
fn lto_archive_members_are_claimed_in_extraction_order() {
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld.lld")).unwrap();
    let mut checked = false;
    if have(&["clang", "llvm-ar"]) {
        let reference = bald_test_support_lld::reference_lld_path(bald_test_support_lld::Flavor::LdLld);
        let lld = |path: &Path| vec!["-fuse-ld=lld".to_string(), format!("--ld-path={}", path.display())];
        let flags = ["-flto", "-O2"];
        let expected = ctor_order(dir, "clang", &flags, "llvm-ar", &lld(&reference)).unwrap();
        let bald = ctor_order(dir, "clang", &flags, "llvm-ar", &lld(&dir.join("ld.lld"))).unwrap();
        assert_eq!(bald, expected, "ld.lld 23 adds b.o's module to LTO before a.o's");
        checked = true;
    }
    let gnu = Path::new("/opt/bald-test/binutils-2.44/bin/ld");
    if gnu.exists() && have(&["gcc", "gcc-ar"]) {
        let bin = dir.join("bin");
        std::fs::create_dir_all(&bin).unwrap();
        std::os::unix::fs::symlink(bald_executable(), bin.join("ld")).unwrap();
        let flags = ["-flto", "-O2"];
        let with = |dir: &Path| vec![format!("-B{}/", dir.display())];
        let expected = ctor_order(dir, "gcc", &flags, "gcc-ar", &with(gnu.parent().unwrap())).unwrap();
        let bald = ctor_order(dir, "gcc", &flags, "gcc-ar", &with(&bin)).unwrap();
        assert_eq!(bald, expected, "GNU ld 2.44 claims b.o before a.o");
        checked = true;
    }
    if !checked {
        eprintln!("skipping: neither clang nor gcc LTO is available");
    }
}

/// The functions `image`'s initializer table runs, in order: the
/// `__init_offsets` records or the `__mod_init_func` pointers (chained
/// fixup rebases keep the target in their low 36 bits).
fn macho_initializers(image: &Path) -> Vec<String> {
    use bald_test_support_macho::image::{le32, le64, section, symbol_table};
    let data = std::fs::read(image).unwrap();
    let base = 0x1_0000_0000u64;
    let targets: Vec<u64> = if let Some(offsets) = section(&data, "__init_offsets") {
        (0..offsets.size as usize / 4)
            .map(|i| base + u64::from(le32(&data, offsets.file_offset as usize + 4 * i)))
            .collect()
    } else {
        let pointers = section(&data, "__mod_init_func").expect("an initializer table");
        (0..pointers.size as usize / 8)
            .map(|i| {
                let target = le64(&data, pointers.file_offset as usize + 8 * i) & 0xf_ffff_ffff;
                if target < base { base + target } else { target }
            })
            .collect()
    };
    let symbols = symbol_table(&data);
    targets
        .iter()
        .map(|&target| {
            symbols
                .iter()
                .find(|symbol| symbol.n_value == target && symbol.name.starts_with("_ctor_"))
                .map_or_else(|| format!("{target:#x}"), |symbol| symbol.name.clone())
        })
        .collect()
}

/// Severity: runtime. Input: compiler-generated (C/C++ static library with
/// constructors in several members).
/// ld64.lld (like ld64) loads archive members in the order it fetches them
/// and lays out sections and the initializer table in that load order:
/// `lib.a` = [d.o, b.o, c.o], `m.o` calls `fb` (b.o), b.o calls `fc`
/// (c.o, whose lazy symbol is added after b.o is fetched) and c.o calls
/// `fd` (d.o, fetched while c.o loads), so ld64.lld 23 runs the
/// constructors b, d, c. bald's Mach-O link orders the extracted members by
/// archive position (d, b, c), so its initializers run d, b, c: a static
/// library's constructors run in a different order than with ld64.lld (the
/// ELF personalities follow extraction order since F1179's repair).
#[test]
fn macho_archive_members_are_laid_out_in_load_order() {
    if !bald_test_support_macho::macho::have_tools() || !have(&["llvm-ar"]) {
        eprintln!("skipping: Mach-O tools missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let flags = ["-target", "arm64-apple-macos13", "-O1"];
    let ctor = |name: &str, body: &str| {
        format!(
            "int puts(const char *);\n__attribute__((constructor)) static void ctor_{name}(void) {{ puts(\"{name}\"); }}\n{body}"
        )
    };
    let main = cc(dir, "clang", &flags, "m", "int fb(void);\nint main(void) { return fb(); }\n");
    cc(dir, "clang", &flags, "b", &ctor("b", "int fc(void);\nint fb(void) { return fc(); }\n"));
    cc(dir, "clang", &flags, "c", &ctor("c", "int fd(void);\nint fc(void) { return fd(); }\n"));
    cc(dir, "clang", &flags, "d", &ctor("d", "int fd(void) { return 4; }\n"));
    ok(Command::new("llvm-ar").args(["rcs", "lib.a", "d.o", "b.o", "c.o"]).current_dir(dir), "llvm-ar");
    write(
        dir,
        "sdk/libSystem.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
         current-version: 1\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _puts, dyld_stub_binder ]\n...\n",
    );
    let link = |mut command: Command, out: &str| {
        ok(
            command
                .env("BALD_CACHE", "0")
                .args(["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-o"])
                .arg(dir.join(out))
                .arg(&main)
                .arg(dir.join("lib.a"))
                .arg("-L")
                .arg(dir.join("sdk"))
                .arg("-lSystem"),
            out,
        );
        macho_initializers(&dir.join(out))
    };
    let expected = link(bald_test_support_lld::reference_lld(bald_test_support_lld::Flavor::Ld64Lld), "ref");
    assert_eq!(expected, ["_ctor_b", "_ctor_d", "_ctor_c"], "ld64.lld 23's initializer order");
    let bald = link(bald_as(dir, "ld64.lld"), "bald");
    assert_eq!(bald, expected, "initializers run in ld64.lld's member load order");
}

/// Severity: runtime. Input: compiler-generated (MinGW static library whose
/// members have constructors).
/// GNU ld walks an archive's symbol map in member order and extracts each
/// member whose name is undefined *at that moment*, so a name that a member
/// extracted earlier in the same walk made undefined extracts its member in
/// that walk too (ELF and PE alike; bald's ELF GNU personality does this).
/// `lib.a` = [b.o, c.o, a.o], `m.o` calls `fa` and `fb`, b.o's `fb` calls
/// `fc`: GNU ld extracts b, c, a and lays them out (and their `.ctors`) in
/// that order, so MinGW's CRT runs the constructors a, c, b (it walks
/// `.ctors` backwards). bald as `x86_64-w64-mingw32-ld` extracts b, a, c,
/// deferring c.o to a later walk as if the map were checked against the
/// names undefined when the walk began, and the program runs c, a, b.
/// (ld.lld's MinGW driver and lld-link load b, a, c, and bald matches them.)
#[test]
fn gnu_mingw_archive_walk_extracts_names_made_undefined_during_the_walk() {
    if !have(&["x86_64-w64-mingw32-gcc", "llvm-nm"]) {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let dir = dir.path();
    let gcc = "x86_64-w64-mingw32-gcc";
    let ctor = |name: &str, body: &str| {
        format!("static volatile int n;\n__attribute__((constructor)) static void ctor_{name}(void) {{ n++; }}\n{body}")
    };
    let main = cc(dir, gcc, &["-O1"], "m", "int fa(void), fb(void);\nint start(void) { return fa() + fb(); }\n");
    cc(dir, gcc, &["-O1"], "a", &ctor("a", "int fa(void) { return 1; }\n"));
    cc(dir, gcc, &["-O1"], "b", &ctor("b", "int fc(void);\nint fb(void) { return fc(); }\n"));
    cc(dir, gcc, &["-O1"], "c", &ctor("c", "int fc(void) { return 3; }\n"));
    ar(dir, "rcs", "lib.a", &["b.o", "c.o", "a.o"]);
    ok(bald_as(dir, "x86_64-w64-mingw32-ld").args(["-e", "start", "-o", "out.exe"]).arg(&main).arg("lib.a"), "bald");
    let symbols = ok(Command::new("llvm-nm").arg("-n").arg(dir.join("out.exe")), "llvm-nm");
    let order: Vec<String> = String::from_utf8_lossy(&symbols.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().last().filter(|name| name.starts_with("ctor_")).map(str::to_owned))
        .collect();
    assert_eq!(order, ["ctor_b", "ctor_c", "ctor_a"], "GNU ld extracts b.o, c.o, a.o in one walk of the map");
}
