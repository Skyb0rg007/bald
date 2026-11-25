#![cfg(target_os = "linux")]
//! Round-17 audit: sweep of the GNU-personality resolution, LTO and
//! partial-link repairs (expression reads settling on existing definitions,
//! actual archive arrivals, `.gnu_object_only`), found by re-running the
//! round-14/15 differential fuzzers against GNU ld 2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn gnu_ld() -> &'static Path {
    static GNU_LD: std::sync::OnceLock<PathBuf> = std::sync::OnceLock::new();
    GNU_LD.get_or_init(|| {
        if let Some(path) = std::env::var_os("BALD_REFERENCE_GNU_LD") {
            return path.into();
        }
        let pinned = PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld");
        if !pinned.is_file()
            && Command::new("/usr/bin/ld").arg("--version").output().is_ok_and(|out| {
                out.status.success()
                    && String::from_utf8_lossy(&out.stdout).lines().next().is_some_and(|line| line.ends_with(" 2.44"))
            })
        {
            PathBuf::from("/usr/bin/ld")
        } else {
            pinned
        }
    })
}

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.env("BALD_CACHE", "0").output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

/// A scratch directory with `bald/ld` (bald's GNU personality) and, when
/// GNU ld 2.44 is installed, `ref/ld`, for `gcc -B`.
fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit17-gnusweep-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    for sub in ["bald", "ref"] {
        std::fs::create_dir_all(dir.join(sub)).unwrap();
    }
    std::os::unix::fs::symlink(bald_executable(), dir.join("bald/ld")).unwrap();
    if gnu_ld().is_file() {
        std::os::unix::fs::symlink(gnu_ld(), dir.join("ref/ld")).unwrap();
    }
    dir
}

/// Compile `source` with `gcc -O1 <flags> -c` into `dir/<stem>.o`.
fn cc(dir: &Path, stem: &str, flags: &[&str], source: &str) {
    std::fs::write(dir.join(format!("{stem}.c")), source).unwrap();
    ok(
        Command::new("gcc")
            .arg("-O1")
            .args(flags)
            .args(["-c", &format!("{stem}.c"), "-o", &format!("{stem}.o")])
            .current_dir(dir),
        "gcc -c",
    );
}

/// Link `args` with `gcc -B<dir>/<linker>` into `<linker>.out`; on success
/// return the program's output.
fn gcc_link_and_run(dir: &Path, linker: &str, args: &[&str]) -> Result<String, String> {
    let out = format!("{linker}.out");
    let link = Command::new("gcc")
        .arg(format!("-B{}", dir.join(linker).display()))
        .args(args)
        .args(["-o", &out])
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .output()
        .unwrap();
    if !link.status.success() {
        return Err(String::from_utf8_lossy(&link.stderr).into_owned());
    }
    let run = Command::new(dir.join(&out)).env("LD_LIBRARY_PATH", dir).output().unwrap();
    assert!(run.status.success(), "{linker} program failed: {}", String::from_utf8_lossy(&run.stderr));
    Ok(String::from_utf8_lossy(&run.stdout).into_owned())
}

/// Severity: rejection. Input: compiler-generated (an `--defsym` alias, or
/// the same `hook_alias = hook;` assignment in a linker script, named before
/// the objects as `LDFLAGS` puts it; a library installed both as an
/// `--as-needed` shared library and as a static archive later on the line;
/// found by the round-17 expression-read sweep around 237d57f88).
///
/// GNU ld reads `hook` for the expression when it opens the `--defsym`, so
/// `hook` is undefined when `libhook.so` is loaded; the expression is not a
/// regular reference, so `--as-needed` drops `libhook.so` again and its
/// definition goes with it. `hook` is then still undefined at
/// `libhook_static.a`, which supplies it: GNU ld 2.44 links, prints
/// `archive` and records no `NEEDED libhook.so` (same for the script
/// assignment; with the `--defsym` after the libraries, or `-u hook`
/// before the objects, bald agrees). bald settles the expression read on
/// the dropped shared library's definition, extracts nothing and refuses the
/// link: "--defsym target `hook` is undefined" (scripts: "undefined symbol
/// `hook` in a script expression").
/// Likely: crates/bald-resolve-extract-expressions /
/// crates/bald-resolve-extract-queue (`QueueEntry::expression` treats any
/// definition, including an as-needed DSO's that is later discarded, as
/// settling the read).
#[test]
fn expression_read_does_not_settle_on_a_dropped_as_needed_library() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("expr-asneeded");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern const char *hook_alias(void);\nint main(void) { puts(hook_alias()); return 0; }\n",
    );
    cc(&dir, "shared", &["-fPIC"], "const char *hook(void) { return \"shared\"; }\n");
    cc(&dir, "member", &[], "const char *hook(void) { return \"archive\"; }\n");
    ok(Command::new("gcc").args(["-shared", "shared.o", "-o", "libhook.so"]).current_dir(&dir), "libhook.so");
    ok(Command::new("ar").args(["rcs", "libhook_static.a", "member.o"]).current_dir(&dir), "ar");
    std::fs::write(dir.join("alias.ld"), "hook_alias = hook;\n").unwrap();
    for alias in ["-Wl,--defsym=hook_alias=hook", "alias.ld"] {
        let args = [alias, "main.o", "-L.", "-Wl,--as-needed", "-lhook", "-Wl,--no-as-needed", "libhook_static.a"];
        if gnu_ld().is_file() {
            assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("archive\n"), "GNU ld 2.44 with {alias}");
        }
        let bald = gcc_link_and_run(&dir, "bald", &args);
        assert_eq!(
            bald.as_deref(),
            Ok("archive\n"),
            "bald with {alias}: the dropped libhook.so must not settle `hook`"
        );
    }
    let _ = std::fs::remove_dir_all(&dir);
}

/// Severity: rejection. Input: compiler-generated (a partial link that
/// forces members out of a static library with `-u` for each name of a
/// list, where one member tests an optional hook through a weak
/// declaration; round-17 `-r` fuzzer seed 5090).
///
/// In a relocatable link GNU ld writes an undefined symbol with the binding
/// of its object references: `-u f2` (or `--undefined`, `EXTERN(f2)`) adds
/// no strong reference to the output, so `ld -r -u f1 -u f2 libpart.a`,
/// where the extracted member only references `f2` weakly, keeps `f2` as
/// `WEAK UND` (GNU ld 2.44, x86-64 and AArch64), and the final link of the
/// partial object without any `f2` succeeds (the hook is null). bald writes
/// `f2` as `GLOBAL UND`, so the final link fails with "undefined symbol:
/// f2" (GNU ld: "undefined reference to `f2'") for the bald-made object.
/// Likely: crates/bald-output-rel-plan (output binding of an undefined
/// global taken from the `-u` root instead of the input references).
#[test]
fn partial_link_keeps_weak_binding_of_a_forced_undefined() {
    if !have(&["gcc", "ar"]) {
        return;
    }
    let dir = scratch("r-u-weak");
    cc(&dir, "part", &[], "extern int f2(void) __attribute__((weak));\nint f1(void) { return f2 ? f2() : 41; }\n");
    cc(&dir, "main", &[], "#include <stdio.h>\nint f1(void);\nint main(void) { printf(\"%d\\n\", f1()); return 0; }\n");
    ok(Command::new("ar").args(["rcs", "libpart.a", "part.o"]).current_dir(&dir), "ar");
    let binding = |object: &str| {
        let out = ok(Command::new("readelf").args(["-sW", object]).current_dir(&dir), "readelf");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .find(|line| line.ends_with(" f2"))
            .and_then(|line| line.split_whitespace().nth(4).map(str::to_owned))
            .unwrap_or_default()
    };
    if gnu_ld().is_file() {
        ok(
            Command::new(gnu_ld()).args(["-r", "-u", "f1", "-u", "f2", "libpart.a", "-o", "ref.o"]).current_dir(&dir),
            "GNU ld -r",
        );
        assert_eq!(binding("ref.o"), "WEAK");
        assert_eq!(gcc_link_and_run(&dir, "ref", &["main.o", "ref.o"]).as_deref(), Ok("41\n"));
    }
    ok(
        Command::new(bald_executable())
            .args(["-r", "-u", "f1", "-u", "f2", "libpart.a", "-o", "bald.o"])
            .current_dir(&dir),
        "bald -r",
    );
    let bound = binding("bald.o");
    let linked = gcc_link_and_run(&dir, "bald", &["main.o", "bald.o"]);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bound, "WEAK", "-u must not strengthen the weak reference in the partial object");
    assert_eq!(linked.as_deref(), Ok("41\n"));
}

/// GCC's LTO plugin, which `gcc -flto` hands to the linker.
fn have_gcc_lto() -> bool {
    let output = Command::new("gcc").arg("-print-prog-name=liblto_plugin.so").output();
    let found = output.is_ok_and(|output| {
        let path = String::from_utf8_lossy(&output.stdout).trim().to_owned();
        Path::new(&path).is_file()
            || Command::new("gcc")
                .arg("-print-file-name=liblto_plugin.so")
                .output()
                .is_ok_and(|o| Path::new(String::from_utf8_lossy(&o.stdout).trim()).is_file())
    });
    if !found {
        eprintln!("skipping: GCC LTO plugin missing");
    }
    found
}

/// Severity: rejection. Input: compiler-generated (`gcc -flto` link of a
/// static library built with `-flto -ffat-lto-objects`, as distribution
/// LTO builds ship static libraries, followed by an `-flto` object that
/// calls into it; round-17 `-r`/LTO fuzzer seed 5131 and GNU resolution
/// fuzzer seed 5181, where the later caller is a native object).
///
/// GNU ld scans an archive that comes after the first plugin-claimed file
/// again once the plugin has added its objects. On that rescan a fat LTO
/// member is loaded from its machine code: `gcc -flto main.o libfat.a
/// use.o`, where only the IR `use.o` (after the archive) calls `f3` and
/// `libfat.a(fat.o)` defines it with `-ffat-lto-objects`, links with GNU ld
/// 2.44 and prints `1`. bald refuses the link ("undefined symbol: f3
/// (strong reference from claimed IR)"); it does extract native members on
/// that rescan (audit14 seed 719), but not fat ones. With a weak `f3` in the
/// fat member and a strong one in a later native member of the same
/// archive, GNU ld 2.44 takes the fat member (`1`) and bald the native one
/// (`2`). A slim member is refused by both linkers.
/// Likely: crates/bald-resolve-extract (post-plugin rescan) /
/// crates/bald-resolve-scan-order (fat GCC IR members treated as slim IR
/// once the plugin has run).
#[test]
fn post_plugin_rescan_loads_a_fat_lto_member() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("fat-rescan");
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nint use(void);\nint main(void) { printf(\"%d\\n\", use()); return 0; }\n",
    );
    cc(&dir, "fat", &["-flto", "-ffat-lto-objects"], "int f3(void) { return 1; }\n");
    cc(&dir, "use", &["-flto"], "int f3(void);\nint use(void) { return f3(); }\n");
    ok(Command::new("ar").args(["rcs", "libfat.a", "fat.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "libfat.a", "use.o"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("1\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("1\n"), "the rescan must load libfat.a(fat.o) from its machine code");
}

fn fat_rescan_fixture(label: &str, source: &str) -> PathBuf {
    let dir = scratch(label);
    cc(
        &dir,
        "main",
        &["-flto"],
        "#include <stdio.h>\nint use(void);\nint main(void) { printf(\"%d\\n\", use()); return 0; }\n",
    );
    cc(&dir, "use", &["-flto"], "int f3(void);\nint use(void) { return f3(); }\n");
    cc(&dir, "fat", &["-flto", "-ffat-lto-objects"], source);
    dir
}

fn check_fat_rescan(dir: &Path, message: &str) {
    let args = ["-flto", "main.o", "libfat.a", "use.o"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(dir, "ref", &args).as_deref(), Ok("1\n"), "GNU ld 2.44: {message}");
    }
    let bald = gcc_link_and_run(dir, "bald", &args);
    let _ = std::fs::remove_dir_all(dir);
    assert_eq!(bald.as_deref(), Ok("1\n"), "{message}");
}

/// A native assembly alias is absent from GCC's IR symbol summary. LLVM ar
/// retains it in the archive index, so GNU's native rescan can discover it.
#[test]
fn post_plugin_rescan_keeps_native_only_fat_exports() {
    if !have(&["gcc", "llvm-ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = fat_rescan_fixture(
        "fat-native-export",
        "int placeholder(void) { return 1; }\n__asm__(\".globl f3\\n.set f3,placeholder\\n\");\n",
    );
    ok(Command::new("llvm-ar").args(["rcs", "libfat.a", "fat.o"]).current_dir(&dir), "llvm-ar");
    check_fat_rescan(&dir, "the native-only assembly export must survive deferred fat-member scanning");
}

/// A rescan must inspect the earlier fat member before a later native
/// provider, including when its machine-code definition is weak.
#[test]
fn post_plugin_rescan_prefers_an_earlier_weak_fat_member() {
    if !have(&["gcc", "llvm-ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = fat_rescan_fixture("fat-weak-first", "__attribute__((weak)) int f3(void) { return 1; }\n");
    cc(&dir, "later", &[], "int f3(void) { return 2; }\n");
    ok(Command::new("llvm-ar").args(["rcs", "libfat.a", "fat.o", "later.o"]).current_dir(&dir), "llvm-ar");
    check_fat_rescan(&dir, "the earlier weak fat definition must load before the later native definition");
}

/// A native-only forced export still needs its provider when no IR was
/// selected, so the plugin path returns without generating an object.
#[test]
fn unclaimed_fat_native_export_satisfies_a_forced_root() {
    if !have(&["gcc", "llvm-ar", "readelf"]) || !have_gcc_lto() {
        return;
    }
    let dir = fat_rescan_fixture(
        "fat-forced-native-export",
        "int placeholder(void) { return 1; }\n__asm__(\".globl f3\\n.set f3,placeholder\\n\");\n",
    );
    cc(&dir, "main", &[], "int main(void) { return 0; }\n");
    ok(Command::new("llvm-ar").args(["rcs", "libfat.a", "fat.o"]).current_dir(&dir), "llvm-ar");
    let defined = |linker: &str| {
        let output = ok(Command::new("readelf").args(["-sW", &format!("{linker}.out")]).current_dir(&dir), "readelf");
        String::from_utf8_lossy(&output.stdout)
            .lines()
            .any(|line| line.ends_with(" f3") && line.split_whitespace().nth(6) != Some("UND"))
    };
    let args = ["-flto", "main.o", "-Wl,-u,f3", "libfat.a"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok(""), "GNU ld 2.44");
        assert!(defined("ref"), "GNU ld retains the forced native export");
    }
    assert_eq!(gcc_link_and_run(&dir, "bald", &args).as_deref(), Ok(""));
    let retained = defined("bald");
    let _ = std::fs::remove_dir_all(&dir);
    assert!(retained, "the no-codegen return must retain the native-only forced export");
}

/// Severity: runtime. Input: compiler-generated (legacy `-fcommon` C built
/// with `-flto`, linked against a static library mixing GCC IR and native
/// members; round-17 GNU resolution fuzzer seed 5238).
///
/// GNU ld walks an archive's symbol index in order and keeps walking after
/// it extracts a member, so a name that the extracted member leaves
/// undefined is satisfied by the next member in index order. With `gcc
/// -flto main.o lib.a`, the IR `main.o` holding the common `v0` and `lib.a`
/// being `[a00.o (IR, int v1 = 1), a01.o (int v0 = 2, reads v1), a02.o (int
/// v1; common, with a constructor)]`, GNU ld 2.44 extracts `a01.o` for the
/// common `v0`, then `a02.o` for `v1` later in the same walk, then `a00.o`
/// (its IR definition upgrades the common): the program prints `ctor a02`
/// and `2`. bald takes `a00.o` for `v1` and leaves `a02.o` out, so its
/// constructor never runs. With a native `main.o`, or a native `a00.o`,
/// bald agrees with GNU ld.
/// Likely: crates/bald-resolve-extract / crates/bald-resolve-extract-seeds
/// (an extraction for an IR common is not replayed at its archive-index
/// position).
#[test]
fn ir_common_extraction_continues_the_archive_walk() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("ir-common-walk");
    cc(
        &dir,
        "main",
        &["-fcommon", "-flto"],
        "#include <stdio.h>\nint v0;\nint main(void) { printf(\"%d\\n\", v0); return 0; }\n",
    );
    cc(&dir, "a00", &["-flto"], "int v1 = 1;\n");
    cc(&dir, "a01", &[], "int v0 = 2;\nextern int v1;\nint get_v1(void) { return v1; }\n");
    cc(
        &dir,
        "a02",
        &["-fcommon"],
        "#include <stdio.h>\nint v1;\n__attribute__((constructor)) static void c(void) { puts(\"ctor a02\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "lib.a", "a00.o", "a01.o", "a02.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "lib.a"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("ctor a02\n2\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("ctor a02\n2\n"), "lib.a(a02.o) must be extracted for v1 in the same walk");
}

/// Severity: runtime. Input: compiler-generated (`gcc -flto` link of a
/// native static library listed before the `-flto` static library whose
/// member calls into it from a function the program does not use, as with
/// `-lfoo -lbar` in the wrong order; round-17 GNU resolution fuzzer seed
/// 5476).
///
/// When the first file the plugin claims is an archive member, GNU ld scans
/// the archives after the last object before it again once the plugin has
/// added its objects, and on that rescan the claimed IR's own references
/// still count, even those LTO then removes. With `gcc -flto main.o
/// libnative.a libir.a`, where `main.o` reads `v0`, the IR
/// `libir.a(ir.o)` defines `v0` and has an unused `m_ir` calling `m_native`,
/// and `libnative.a(native.o)` defines `m_native` and has a constructor,
/// GNU ld 2.44 extracts `native.o` on the rescan: the program prints `ctor
/// native` and `v0=193`. bald extracts nothing and the constructor never
/// runs. With `main.o` calling `m_ir` both linkers extract `native.o`; with
/// `ir.o` given as an object (no rescan of `libnative.a`) neither does
/// (audit14 `lenient_backward_extraction_ignores_references_lto_removes`).
/// Likely: crates/bald-resolve-extract-demand (`PluginRescan`: IR
/// references keep their original, backward position on the rescan) /
/// crates/bald-resolve-scan-order.
#[test]
fn post_plugin_rescan_counts_references_of_a_claimed_member() {
    if !have(&["gcc", "ar"]) || !have_gcc_lto() {
        return;
    }
    let dir = scratch("rescan-ir-refs");
    cc(
        &dir,
        "main",
        &[],
        "#include <stdio.h>\nextern int v0;\nint main(void) { printf(\"v0=%d\\n\", v0); return 0; }\n",
    );
    cc(&dir, "ir", &["-flto"], "int v0 = 193;\nlong m_native(void);\nlong m_ir(void) { return m_native(); }\n");
    cc(
        &dir,
        "native",
        &[],
        "#include <stdio.h>\nlong m_native(void) { return 195; }\n\
         __attribute__((constructor)) static void c(void) { puts(\"ctor native\"); }\n",
    );
    ok(Command::new("ar").args(["rcs", "libnative.a", "native.o"]).current_dir(&dir), "ar");
    ok(Command::new("ar").args(["rcs", "libir.a", "ir.o"]).current_dir(&dir), "ar");
    let args = ["-flto", "main.o", "libnative.a", "libir.a"];
    if gnu_ld().is_file() {
        assert_eq!(gcc_link_and_run(&dir, "ref", &args).as_deref(), Ok("ctor native\nv0=193\n"), "GNU ld 2.44");
    }
    let bald = gcc_link_and_run(&dir, "bald", &args);
    let _ = std::fs::remove_dir_all(&dir);
    assert_eq!(bald.as_deref(), Ok("ctor native\nv0=193\n"), "the rescan must extract libnative.a(native.o)");
}
