#![cfg(not(windows))]

use bald_test_support_base::bald_as;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::available;
use bald_test_support_elf::elf_harness::{assert_success, driver};
use bald_test_support_incremental::loader_view::{assert_loads_like, loader_view};
use std::process::Command;

const MAIN: &str = r#"
#include <stdio.h>
#include <string.h>
#include <execinfo.h>
int value(int x);
const char *greet(void);
int main(int argc, char **argv) {
    void *frames[4];
    if (argc > 5) { backtrace(frames, 4); puts(argv[0]); }
    printf("%s %d\n", greet(), value(argc));
    return 0;
}
"#;

/// Unoptimized, a function has room at its old address for the jump to
/// where it moves: 9 bytes when the compiler marks it for IBT.
const FLAGS: &[&str] = &["-O0", "-fPIE", "-fasynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections"];

const LINK: &[&str] = &["-pie", "-Wl,--incremental", "-Wl,--gc-sections", "-Wl,--stats", "-Wl,--no-fork"];

fn link(t: &TestDir, inputs: &[std::path::PathBuf], cold: bool) -> (std::path::PathBuf, String) {
    let image = t.path(if cold { "fresh" } else { "out" });
    let mut command = driver(t, "cc");
    command.args(LINK).arg("-o").arg(&image).args(inputs);
    command.env("BALD_CACHE", if cold { "0".into() } else { t.path("cache") });
    let out = command.output().unwrap();
    assert_success(&out);
    (image, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn stdout(image: &std::path::Path, args: &[&str]) -> String {
    let out = Command::new(image).args(args).output().unwrap();
    assert!(out.status.success(), "{} failed", image.display());
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn route(log: &str) -> &'static str {
    if log.contains("replace-link") {
        "replace"
    } else if log.contains("patch-link") {
        "patch"
    } else if log.contains("null-link") {
        "null"
    } else {
        "full"
    }
}

/// Link `inputs` into `image` through the C driver with `flags` and bald
/// `--incremental`: the image named `cached` keeps a cache, others link
/// cold. Returns stderr.
fn driver_relink(t: &TestDir, flags: &[&str], cached: &str, image: &str, inputs: &[std::path::PathBuf]) -> String {
    let mut command = driver(t, "cc");
    command.args(flags).args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
    let cache = if image == cached { t.path("cache") } else { "0".into() };
    let out = command.arg(t.path(image)).args(inputs).env("BALD_CACHE", cache).output().unwrap();
    assert_success(&out);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// A build's codegen units, by name and source, compiled and renamed as
/// rustc names them for `session`; the units of another session are gone.
fn rcgu_build(t: &mut TestDir, session: &str, units: &[(&str, &str)]) -> Vec<std::path::PathBuf> {
    let mut inputs = Vec::new();
    for (unit, source) in units {
        let object = t.obj(&format!("{unit}.c"), source, FLAGS);
        let named = t.path(&format!("prog-0123456789abcdef.{unit}.{session}.rcgu.o"));
        std::fs::rename(object, &named).unwrap();
        inputs.push(named);
    }
    for stale in std::fs::read_dir(t.path("")).unwrap() {
        let stale = stale.unwrap().path();
        if stale.to_string_lossy().ends_with(".rcgu.o") && !inputs.contains(&stale) {
            std::fs::remove_file(stale).unwrap();
        }
    }
    inputs
}

/// Compile the C++ file `name` without exceptions or RTTI.
fn compile_cxx(t: &TestDir, name: &str, source: &str) -> std::path::PathBuf {
    let src = t.path(name);
    std::fs::write(&src, source).unwrap();
    let object = src.with_extension("o");
    let mut command = Command::new("c++");
    command.args(FLAGS).args(["-fno-exceptions", "-fno-rtti", "-c", "-o"]);
    output_ok(command.arg(&object).arg(&src), "compile C++");
    object
}

/// Link `inputs` with [`LINK`] and `extra` flags, as bald's `personality`
/// does, to `fresh` from no cache or to `out` from one. Returns the image's
/// output and the link's stderr.
fn personality_link(
    t: &TestDir,
    personality: &str,
    extra: &[&str],
    inputs: &[std::path::PathBuf],
    cold: bool,
) -> (String, String) {
    let image = t.path(if cold { "fresh" } else { "out" });
    let mut command = driver(t, "cc");
    command.args(LINK).args(extra).arg("-o").arg(&image).args(inputs);
    command
        .arg(if personality == "lld" { "-fuse-ld=lld" } else { "-fuse-ld=bfd" })
        .env("BALD_CACHE", if cold { "0".into() } else { t.path("cache") });
    let out = command.output().unwrap();
    assert_success(&out);
    (stdout(&image, &[]), String::from_utf8_lossy(&out.stderr).into_owned())
}

/// [`MAIN`]'s object where rustc leaves it: in a temporary directory of
/// its own, as `symbols.o`.
fn rustc_main(t: &mut TestDir) -> std::path::PathBuf {
    let main = t.obj("main.c", MAIN, FLAGS);
    std::fs::create_dir(t.path("rustcABC123")).unwrap();
    let rustc_main = t.path("rustcABC123/symbols.o");
    std::fs::rename(main, &rustc_main).unwrap();
    rustc_main
}

#[test]
fn ld_so_conf_directory_notes_do_not_disable_structural_replacement() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::create_dir_all(t.path("sysroot/etc/ld.so.conf.d")).unwrap();
    std::fs::write(t.path("sysroot/etc/ld.so.conf"), "include ld.so.conf.d/*.conf\n").unwrap();
    // Use the host's runtime files with a private configuration directory.
    for name in ["lib", "lib64", "usr"] {
        bald_test_support_lld::stage_elf_linker(format!("/{name}"), t.path(&format!("sysroot/{name}"))).unwrap();
    }
    // An unused --as-needed library whose dependency only the configuration
    // finds: a library on the line is found at its own path instead.
    std::fs::create_dir_all(t.path("sysroot/private")).unwrap();
    std::fs::write(t.path("sysroot/etc/ld.so.conf.d/private.conf"), "/private\n").unwrap();
    let shared = |t: &mut TestDir, name: &str, source: &str, needed: &[&std::path::Path]| {
        let object = t.obj(&format!("{name}.c"), source, &["-fPIC"]);
        let library = t.path(&format!("sysroot/private/lib{name}.so"));
        output_ok(
            Command::new(bald_test_support_base::bald_bfd_executable())
                .args(["-flavor", "ld.bfd", "-shared", "-soname", &format!("lib{name}.so"), "-o"])
                .arg(&library)
                .arg(object)
                .args(needed),
            "bald -shared",
        );
        library
    };
    let inner = shared(&mut t, "inner", "int inner(void) { return 1; }", &[]);
    let outer = shared(&mut t, "outer", "int inner(void);\nint outer(void) { return inner(); }", &[&inner]);
    std::fs::rename(&outer, t.path("libouter.so")).unwrap();
    let outer = t.path("libouter.so");
    let main = t.obj("main.c", MAIN, FLAGS);
    let greet = t.obj("greet.c", "const char *greet(void) { return \"hello\"; }", FLAGS);
    let value = t.obj("value.c", "int value(int x) { return x; }", FLAGS);
    let link_private = |t: &TestDir| {
        let mut command = driver(t, "cc");
        command
            .args(LINK)
            .arg(format!("-Wl,--sysroot={}", t.path("sysroot").display()))
            .arg("-o")
            .arg(t.path("out"))
            .args([&main, &greet, &value])
            .args(["-Wl,--as-needed".as_ref(), outer.as_os_str()])
            .env("BALD_CACHE", t.path("cache"));
        let out = command.output().unwrap();
        assert_success(&out);
        String::from_utf8(out.stderr).unwrap()
    };
    link_private(&t);
    let directory = t.path("sysroot/etc/ld.so.conf.d");
    let bytes = std::fs::read(t.path("cache")).unwrap();
    assert!(bytes.windows(directory.as_os_str().len()).any(|w| w == directory.as_os_str().as_encoded_bytes()));
    t.obj("value.c", "int helper(int x) { return x + 7; } int value(int x) { return helper(x); }", FLAGS);
    let log = link_private(&t);
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "hello 8\n");
    std::fs::write(directory.join("new.conf"), "/lib/x86_64-linux-gnu\n").unwrap();
    let log = link_private(&t);
    assert_eq!(route(&log), "full", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "hello 8\n");
}

/// Each edit's relink must run as a fresh link of the same objects does.
#[track_caller]
fn assert_runs_like_fresh(t: &TestDir, inputs: &[std::path::PathBuf], log: &str, verdict: &str) {
    assert_eq!(route(log), verdict, "{log}");
    let (fresh, _) = link(t, inputs, true);
    for args in [&[][..], &["a", "b"]] {
        assert_eq!(stdout(&t.path("out"), args), stdout(&fresh, args));
    }
    assert_loads_like(&t.path("out"), &fresh);
}

/// A re-placing patch moves the objects it lays out again, and the tables
/// that describe them. Another object is where the link put it: an edit of
/// one that changes a section's bytes and nothing of its size, its symbols
/// or its relocations is still patched there, as it is before any patch
/// re-places. One of an object a patch laid out again is re-placed.
#[test]
fn what_no_patch_moved_is_still_patched_in_place() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let value = |body: &str| format!("int value(int x) {{ return {body}; }}\n");
    let greet = |word: &str| format!("const char *greet(void) {{ return \"{word}\"; }}\n");
    let inputs = [
        t.obj("main.c", MAIN, FLAGS),
        t.obj("value.c", &value("x * 5"), FLAGS),
        t.obj("greet.c", &greet("hello"), FLAGS),
    ];
    let (_, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    let edits = [
        // One object grows: it is laid out again.
        ("value.c", value("x * 5 + (x > 3 ? x * x : 7)"), "replace"),
        // The other's bytes change where it is, twice.
        ("greet.c", greet("howdy"), "patch"),
        ("greet.c", greet("salut"), "patch"),
        // The one that was laid out again is not where the records say.
        ("value.c", value("x * 9 + (x > 3 ? x * x : 2)"), "replace"),
        // Nor, once it grows, is the other.
        ("greet.c", greet("good morning to you"), "replace"),
        ("greet.c", greet("good evening to you"), "replace"),
    ];
    for (file, source, verdict) in edits {
        t.obj(file, &source, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

/// A link that sends a branch to a branch on to where that goes
/// (`--branch-to-branch`, LLD's at `-O2`) has a call to a function that
/// only jumps on call where the jump went. A patch lays out the code it is
/// given and reads no other object's: so an edit that changes an object's
/// jumps links in full, where the callers are read again, and one that
/// leaves them is re-placed.
#[test]
fn an_edit_of_a_jump_other_code_was_sent_through_links_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    let flags = ["-O2", "-fPIE", "-fno-inline"];
    let mut t = TestDir::new();
    let main =
        "#include <stdio.h>\nint g(int);\nint main(int c, char **v) { printf(\"%d\\n\", g(c + 20)); return 0; }\n";
    let inputs = [
        t.obj("main.c", main, &flags),
        t.obj("g.c", "int h(int);\nint g(int x) { return h(x); }\n", &flags),
        t.obj("h.c", "int h(int x) { return x * 2; }\n", &flags),
    ];
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-Wl,-O2", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        command.arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).arg("-fuse-ld=lld");
        let out = command.output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "42\n");
    let edits = [
        ("g.c", "int h(int);\nint g(int x) { return h(x) + 1000; }\n", "full", "1042\n"),
        ("h.c", "int h(int x) { return x * 3 + (x > 5 ? x : 7); }\n", "replace", "1084\n"),
    ];
    for (file, source, verdict, says) in edits {
        t.obj(file, source, &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), verdict, "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), says, "{log}");
        relink(&t, "fresh");
        assert_eq!(stdout(&t.path("fresh"), &[]), says);
    }
}

/// An object a patch laid out again is where that patch put it. An edit of
/// it that only changes bytes of its code and data, with the sections, the
/// symbols and the relocations it had, is written there between the fields
/// a link relocates: nothing is asked of the image again. One that names
/// another function in the same bytes is laid out again.
#[test]
fn a_quiet_edit_of_an_object_a_patch_moved_is_written_where_it_is() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let value = |calls: &str, body: &str, word: &str| {
        format!(
            "int one(int x);\nint two(int x);\nstatic const char *const words[] = {{ \"{word}\", \"last\" }};\n\
             int value(int x) {{ return {calls}(x) + {body} + words[x & 1][0]; }}\n"
        )
    };
    let helpers = "int one(int x) { return x + 100; }\nint two(int x) { return x + 200; }\n";
    let inputs = [
        t.obj("main.c", MAIN, FLAGS),
        t.obj("value.c", &value("one", "x * 5", "alpha"), FLAGS),
        t.obj("helpers.c", helpers, FLAGS),
        t.obj("greet.c", "const char *greet(void) { return \"hello\"; }\n", FLAGS),
    ];
    let (_, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    let edits = [
        // It grows: laid out again, with everything asked of the image.
        (value("one", "x * 5 + (x > 3 ? x * x : 7)", "alpha"), true),
        // A constant, then a string of the same length: written where it is.
        (value("one", "x * 9 + (x > 3 ? x * x : 2)", "alpha"), false),
        (value("one", "x * 9 + (x > 3 ? x * x : 2)", "omega"), false),
        // Another function called from the same bytes: another relocation.
        (value("two", "x * 9 + (x > 3 ? x * x : 2)", "omega"), true),
        (value("two", "x * 7 + (x > 3 ? x * x : 3)", "gamma"), false),
    ];
    for (source, asked) in edits {
        t.obj("value.c", &source, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_eq!(log.contains("replace-scan"), asked, "{source}: {log}");
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

/// Where a patch re-places, an `--incremental` link lays code out as a plain
/// link does. A link no patch re-places (one that wraps a name, say) gives
/// each function a slot to grow in, which is all a patch in place can use.
#[test]
fn code_gets_no_slots_where_edits_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let inputs = [
        t.obj("main.c", MAIN, FLAGS),
        t.obj("value.c", "int value(int x) { return x * 5; }\n", FLAGS),
        t.obj("greet.c", "const char *greet(void) { return \"hello\"; }\n", FLAGS),
    ];
    let text = |extra: &[&str]| {
        let image = t.path("sized");
        let mut command = driver(&t, "cc");
        command.args(["-pie", "-Wl,--no-fork"]).args(extra).arg("-o").arg(&image).args(&inputs);
        assert_success(&command.env("BALD_CACHE", "0").output().unwrap());
        let sections = Command::new("readelf").args(["-W", "-S"]).arg(&image).output().unwrap();
        let sections = String::from_utf8_lossy(&sections.stdout).into_owned();
        let row = sections.lines().find(|line| line.contains(" .text ")).expect("no .text");
        let size = row.split(" .text ").nth(1).unwrap().split_whitespace().nth(3).unwrap();
        u64::from_str_radix(size, 16).unwrap()
    };
    let plain = text(&[]);
    assert_eq!(text(&["-Wl,--incremental"]), plain);
    assert!(text(&["-Wl,--incremental", "-Wl,--wrap=nothing"]) > plain);
}

/// The first patch adds its names to `.strtab` where the full link wrote
/// it: nothing a patch keeps follows it in the file.
#[test]
fn the_first_patch_leaves_the_names_where_they_are() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let inputs = [t.obj("main.c", MAIN, FLAGS), t.obj("lib.c", "int value(int x) { return x * 3; }\n", FLAGS)];
    let greet = "const char *greet(void) { return \"hello\"; }\n";
    t.obj("lib.c", &format!("int value(int x) {{ return x * 3; }}\n{greet}"), FLAGS);
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let names = |image: &std::path::Path| {
        let sections = Command::new("readelf").args(["-W", "-S"]).arg(image).output().unwrap();
        let sections = String::from_utf8_lossy(&sections.stdout).into_owned();
        let row = sections.lines().find(|line| line.contains(" .strtab ")).expect("no .strtab");
        let mut fields = row.split(" .strtab ").nth(1).unwrap().split_whitespace().skip(2);
        let mut hex = || u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        (hex(), hex())
    };
    let (at, size) = names(&t.path("out"));
    let added = "int a_function_with_a_name_the_image_lacked(int x) { return x + 4; }\n";
    t.obj(
        "lib.c",
        &format!("{added}int value(int x) {{ return a_function_with_a_name_the_image_lacked(x); }}\n{greet}"),
        FLAGS,
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    let (now, grown) = names(&t.path("out"));
    assert!(now == at && grown > size, "{at:#x}+{size:#x} became {now:#x}+{grown:#x}");
    let symbols = Command::new("nm").arg(t.path("out")).output().unwrap();
    assert!(String::from_utf8_lossy(&symbols.stdout).contains("a_function_with_a_name_the_image_lacked"));
}

/// The first patch adds its unwind records after the image's, where the
/// full link left room for them, and its entries to the search table where
/// that is: it moved both to have room (most of a million records of a
/// large program, 100 ms of the first patch after every full link), and
/// left the original records a section of their own.
#[test]
fn the_first_patch_leaves_the_unwind_records_where_they_are() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let lib = |extra: &str| {
        format!(
            "#include <execinfo.h>\n#include <stdio.h>\n{extra}\
             __attribute__((noinline)) static int deep(int x) {{\n  void *frames[32];\n  \
             printf(\"frames %d\\n\", backtrace(frames, 32));\n  return x * 3;\n}}\n\
             int value(int x) {{ return deep(x) + 1; }}\nconst char *greet(void) {{ return \"hello\"; }}\n"
        )
    };
    let inputs = [t.obj("main.c", MAIN, FLAGS), t.obj("lib.c", &lib(""), FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let sections = |image: &std::path::Path| {
        let sections = Command::new("readelf").args(["-W", "-S"]).arg(image).output().unwrap();
        String::from_utf8_lossy(&sections.stdout).into_owned()
    };
    let place = |sections: &str, name: &str| {
        let row = sections.lines().find(|line| line.contains(name)).unwrap_or_else(|| panic!("no{name}"));
        let mut fields = row.split(name).nth(1).unwrap().split_whitespace().skip(1);
        let mut hex = || u64::from_str_radix(fields.next().unwrap(), 16).unwrap();
        (hex(), hex(), hex())
    };
    let before = sections(&t.path("out"));
    for round in 1..=3 {
        let more: String = (0..round).map(|n| format!("int more_{n}(int x) {{ return x + {n}; }}\n")).collect();
        t.obj("lib.c", &lib(&more), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        let after = sections(&t.path("out"));
        assert!(!after.contains(".bald.eh_frame.orig"), "{after}");
        for (name, grows) in [(" .eh_frame ", true), (" .eh_frame_hdr ", false)] {
            let ((at, offset, size), (now, now_offset, grown)) = (place(&before, name), place(&after, name));
            assert_eq!((at, offset), (now, now_offset), "{name}");
            assert!(if grows { grown > size } else { grown >= size }, "{name}: {size:#x} became {grown:#x}");
        }
    }
}

/// A link that packs its relative relocations (`-z pack-relative-relocs`,
/// which some distributions make every link) is patched as another is: the
/// table (`.relr.dyn`) is written again without the changed objects' old
/// places and with their new ones, in the room the link left after it, and
/// each new place holds the value the loader adds to. Such an image was
/// never patched before.
#[test]
fn packed_relative_relocations_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    // Under each behaviour: LLD marks the versions only weak imports need,
    // and the one a link requires of the loader for its packed table
    // (`GLIBC_ABI_DT_RELR`) is no import's. An edit that adds an import
    // writes the requirements again.
    for behaviour in ["gnu", "lld"] {
        packed_relocations(behaviour);
    }
}

fn packed_relocations(behaviour: &str) {
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint pick(int x);\nextern const char *const names[];\nextern int count;\n\
        static const char *const own[] = {\"one\", \"two\", \"three\"};\n\
        int main(int argc, char **argv) {\n  \
        printf(\"%d %s %s %d\\n\", pick(argc), names[argc % count], own[argc % 3], count);\n  return 0;\n}\n";
    let lib = |count: usize| {
        let names: String = (0..count).map(|n| format!("\"name {n}\", ")).collect();
        let import = if count.is_multiple_of(2) { " + (getppid() > 0)" } else { "" };
        format!(
            "#include <unistd.h>\nint count = {count};\nconst char *const names[] = {{{names}}};\n\
             int add(int x) {{ return x + {count}{import}; }}\nint scale(int x) {{ return x * {count}; }}\n\
             static int (*const table[])(int) = {{add, scale, add}};\n\
             __attribute__((noinline)) int pick(int x) {{ return table[x % 3](x) + {count}; }}\n"
        )
    };
    let inputs = [t.obj("main.c", main, FLAGS), t.obj("lib.c", &lib(3), FLAGS)];
    let link = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-Wl,-z,pack-relative-relocs").arg("-o").arg(t.path(image)).args(&inputs);
        command.arg(if behaviour == "lld" { "-fuse-ld=lld" } else { "-fuse-ld=bfd" });
        let out =
            command.env("BALD_CACHE", if image == "out" { t.path("cache") } else { "0".into() }).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    let table = |t: &TestDir, image: &str| {
        let sections = Command::new("readelf").args(["-W", "-S"]).arg(t.path(image)).output().unwrap();
        let sections = String::from_utf8_lossy(&sections.stdout).into_owned();
        let row = sections.lines().find(|line| line.contains(" .relr.dyn ")).expect("no .relr.dyn").to_owned();
        row.split(" .relr.dyn ").nth(1).unwrap().split_whitespace().take(3).map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(route(&link(&t, "out")), "full");
    let placed = table(&t, "out");
    for count in [40, 7, 150, 2] {
        t.obj("lib.c", &lib(count), FLAGS);
        let log = link(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        link(&t, "fresh");
        for args in [&[][..], &["a", "b"], &["a", "b", "c", "d"]] {
            assert_eq!(stdout(&t.path("out"), args), stdout(&t.path("fresh"), args), "{count}: {log}");
        }
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        // Where the link wrote it, whatever its size has become.
        assert_eq!(table(&t, "out")[..2], placed[..2], "{log}");
    }
}

/// A load through the global offset table that no link relaxes reads the
/// slot the image has for the address: a patch adds none for it, patch
/// after patch, and adds one for an address the table lacks.
#[test]
fn a_load_through_the_table_reads_the_slot_the_image_has() {
    if !elf_x86_64_host() {
        return;
    }
    let probe = |more: &str, after: &str| {
        format!(
            ".text\n.globl probe\n.type probe,@function\nprobe:\n leaq value(%rip), %rax\n{more}\
              cmpq value@GOTPCREL(%rip), %rax\n sete %al\n movzbl %al, %eax\n ret\n.size probe,.-probe\n{after}\
             .section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    let main = "#include <stdio.h>\nint probe(void); int value(int x) { return x; }\n\
                int main(void) { printf(\"%d\\n\", probe()); return 0; }\n";
    let mut t = TestDir::new();
    let inputs = [t.obj("main.c", main, FLAGS), t.obj("probe.s", &probe("", ""), &[])];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "1\n");
    for more in [" nop\n", " nop\n nop\n nop\n", ""] {
        t.obj("probe.s", &probe(more, ""), &[]);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        assert!(log.contains("relocated 0 of"), "{log}");
    }
    // The address of a function the edit adds has no slot yet.
    let added = probe(" cmpq added@GOTPCREL(%rip), %rax\n", ".globl added\n.type added,@function\nadded: ret\n");
    t.obj("probe.s", &added, &[]);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    assert!(log.contains("relocated 8 of"), "{log}");
}

#[test]
fn replaced_local_symbols_do_not_become_global_definitions() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // Keep property notes consistent with the hand-written assembly inputs.
    let flags = [FLAGS, &["-fcf-protection=none"]].concat();
    let main = t.obj("main.c", MAIN, &flags);
    let hidden = |name: &str, nops: usize| {
        format!(
            ".text\n.local dupe\n.hidden dupe\n.type dupe,@function\n\
         dupe: .rept {nops}\n nop\n.endr\n leal 1(%rdi),%eax; ret\n.size dupe,.-dupe\n\
         .globl {name}\n.type {name},@function\n{name}: .rept 8\n nop\n.endr\n jmp dupe\n\
         .size {name},.-{name}\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    let first = t.obj("first.s", &hidden("first", 0), &[]);
    let second = t.obj("second.s", &hidden("second", 0), &[]);
    let lib = |extra: &str, body: &str| {
        format!(
            "int first(int), second(int);\n{extra}\nint value(int x) {{ {body} }}\n\
         const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("", "return first(x) + second(x);"), &flags);
    let inputs = [main, t.path("lib.o"), first, second];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // Replacements must normalize genuine locals just as full links do.
    for name in ["first", "second"] {
        t.obj(&format!("{name}.s"), &hidden(name, 512), &[]);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    // Existing duplicate hidden locals do not matter until the edit asks for them.
    t.obj("lib.c", &lib("", "return first(x) + second(x) + first(x + 1) + second(x + 2);"), &flags);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    t.obj("lib.c", &lib("int dupe(int x) { return x * 3; }", "return dupe(x) + first(x) + second(x);"), &flags);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

#[test]
fn repeated_hidden_global_replacements_keep_one_current_definition() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint value(int), hidden_value(int);\nconst char *greet(void);\n\
         int main(int argc, char **argv) { printf(\"%s %d %d\\n\", greet(), value(argc), hidden_value(argc)); return 0; }\n",
        FLAGS,
    );
    let lib = |nops: usize| {
        format!(
            "__attribute__((visibility(\"hidden\"),noinline)) int hidden_value(int x) {{\n\
         __asm__ volatile(\".rept {nops}; nop; .endr\"); return x * 3 + 1; }}\n\
         int value(int x) {{ return hidden_value(x); }}\n\
         const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib(0), FLAGS);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for nops in [512, 1024, 1536] {
        t.obj("lib.c", &lib(nops), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        assert_eq!(stdout(&t.path("out"), &[]), "hi 4 4\n");
        let metadata = |image: &str| {
            let table = bald_test_support_base::elf_tools::readelf_stdout(&["--syms", "-W"], &t.path(image));
            let names: Vec<_> = table.lines().filter(|line| line.ends_with(" hidden_value")).collect();
            assert_eq!(names.len(), 1, "{image}: {table}");
            let fields: Vec<_> = names[0].split_whitespace().collect();
            assert_eq!(fields[3], "FUNC", "{image}: {table}");
            assert_eq!(fields[4], "LOCAL", "{image}: {table}");
            assert_ne!(fields[6], "UND", "{image}: {table}");
            fields[2..6].iter().map(|field| (*field).to_owned()).collect::<Vec<_>>()
        };
        // Calls localize hidden globals: GNU clears visibility, LLD keeps it.
        // The current body size and metadata must agree with the fresh link too.
        assert_eq!(metadata("out"), metadata("fresh"));
    }
}

#[test]
fn edits_that_change_shape_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let edits = [
        // Grows past its slot, so it moves; a new static function calls
        // existing imports, walks its own frames, and returns a new string.
        r#"#include <stdio.h>
#include <execinfo.h>
__attribute__((noinline)) static int deep(int x) {
    void *frames[32];
    printf("frames %d\n", backtrace(frames, 32));
    puts("deep");
    return x * 7;
}
int value(int x) { return deep(x) + 1; }
const char *greet(void) { return "hello there"; }
"#,
        // A pointer table needs new relative relocations, and a counter
        // lives in new writable data.
        r#"#include <stdio.h>
static const char *const names[] = {"zero", "one", "two", "three", "four"};
static int calls;
__attribute__((noinline)) static int deep(int x) {
    calls++;
    printf("name %s calls %d\n", names[x % 5], calls);
    return x * 9;
}
int value(int x) { return deep(x) + deep(x + 1); }
const char *greet(void) { return names[2]; }
"#,
        "int value(int x) { return x * 3 + 1; }\nconst char *greet(void) { return \"hello\"; }\n",
    ];
    let lib = t.obj("lib.c", edits[2], FLAGS);
    let inputs = [main, lib];
    let (_, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    for edit in edits.iter().cycle().take(5) {
        t.obj("lib.c", edit, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    // Nothing changed: the patched output is the cached one.
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
}

#[test]
fn edits_a_re_placing_patch_cannot_place_link_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let spare = "__attribute__((noinline)) int spare(int x) { return x; }\n";
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    let base = format!("{spare}int value(int x) {{ return spare(x) + 1; }}\n{greet}");
    let lib = t.obj("lib.c", &base, FLAGS);
    let inputs = [main, lib];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let debug = [FLAGS, &["-g"]].concat();
    // Shape changes may re-place, an import that comes and goes with them.
    for (edit, flags, verdict) in [
        // A global nothing else uses goes away.
        (format!("int value(int x) {{ return x + 2; }}\n{greet}"), FLAGS, "replace"),
        (base.clone(), FLAGS, "replace"),
        // A new import is added to the image's dynamic symbols.
        (
            format!(
                "#include <stdlib.h>\n{spare}int value(int x) {{ return spare(x) + (getenv(\"BALD_UNSET\") != 0); }}\n{greet}"
            ),
            FLAGS,
            "replace",
        ),
        // Returning to the base removes the last reference to getenv:
        // an import a patch added, which a patch takes out again.
        (base.clone(), FLAGS, "replace"),
        // An image without debug sections has none to add to; one with
        // them empties the units that go.
        (base.clone(), &debug[..], "full"),
        (base.clone(), FLAGS, "replace"),
    ] {
        t.obj("lib.c", &edit, flags);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

#[test]
fn unchanged_boundary_references_still_require_full_links() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nextern char _end[], __bss_start[];\nint value(int);\nint main(int argc, char **argv) { printf(\"%ld %d\\n\", _end - __bss_start, value(argc)); }\n",
        FLAGS,
    );
    let body = |size| {
        format!(
            "static volatile char bytes[{size}];\nint value(int x) {{ bytes[x] = x; return bytes[x] + sizeof bytes; }}\n"
        )
    };
    let lib = t.obj("lib.c", &body(32), FLAGS);
    let inputs = [main, lib];
    link(&t, &inputs, false);
    t.obj("lib.c", &body(160), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("is bound in unchanged code"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "full");
}

#[test]
fn an_unchanged_object_can_keep_an_import_the_edit_stops_using() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\n#include <stdlib.h>\nint value(int);\nint main(int argc, char **argv) { printf(\"%d %d\\n\", getenv(\"BALD_UNSET\") != 0, value(argc)); }\n",
        FLAGS,
    );
    let lib =
        t.obj("lib.c", "#include <stdlib.h>\nint value(int x) { return x + (getenv(\"BALD_UNSET\") != 0); }\n", FLAGS);
    let inputs = [main, lib];
    link(&t, &inputs, false);
    t.obj("lib.c", "int value(int x) { return x * 7 + 3; }\n", FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// What gdb says at a breakpoint on line `line` of `lib.c`.
fn gdb(image: &std::path::Path, line: usize) -> String {
    let out = Command::new("gdb")
        .args(["-batch", "-nx", "-ex", &format!("break lib.c:{line}"), "-ex", "run"])
        .args(["-ex", "bt", "-ex", "info functions deep", "-ex", "info functions value"])
        .arg(image)
        .env("DEBUGINFOD_URLS", "")
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn edits_with_debug_information_are_re_placed() {
    if !elf_x86_64_host() || Command::new("gdb").arg("--version").output().is_err() {
        return;
    }
    let mut t = TestDir::new();
    let flags = [FLAGS, &["-g"]].concat();
    let main = t.obj("main.c", MAIN, &flags);
    let edits = [
        "int value(int x) { return x * 3 + 1; }\nconst char *greet(void) { return \"hello\"; }\n",
        r#"#include <stdio.h>
__attribute__((noinline)) static int deep(int x) {
    printf("deep %d\n", x);
    return x * 7;
}


int value(int x) {
    return deep(x) + 1;
}
const char *greet(void) { return "hello there"; }
"#,
    ];
    let lib = t.obj("lib.c", edits[0], &flags);
    let inputs = [main, lib];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for (n, edit) in edits.iter().cycle().take(4).enumerate().skip(1) {
        t.obj("lib.c", edit, &flags);
        let (image, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        // A debugger sees the edit's functions and lines, once each.
        let lines: Vec<&str> = edit.lines().collect();
        let start = lines.iter().position(|l| l.starts_with("int value")).unwrap();
        let line = start + lines[start..].iter().position(|l| l.contains("return")).unwrap() + 1;
        let seen = gdb(&image, line);
        assert!(seen.contains("#0  value (x="), "{n}: {seen}");
        assert!(seen.contains(&format!("lib.c:{line}\n")), "{n}: {seen}");
        assert!(seen.contains("in main"), "{n}: {seen}");
        assert_eq!(seen.matches("int value(int);").count(), 1, "{n}: {seen}");
        assert_eq!(seen.contains("static int deep"), n % 2 == 1, "{n}: {seen}");
        // Its DWARF is as sound as a fresh link's.
        let errors = |image: &std::path::Path| {
            let dump = Command::new("llvm-dwarfdump").arg("--verify").arg(image).output();
            dump.map(|d| String::from_utf8_lossy(&d.stdout).matches("error:").count())
        };
        if let (Ok(patched), Ok(fresh)) = (errors(&image), errors(&t.path("fresh"))) {
            assert_eq!(patched, fresh, "{n}");
        }
    }
}

#[test]
fn a_new_global_another_changed_object_calls_is_kept() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    let lib = t.obj("lib.c", &format!("int value(int x) {{ return x; }}\n{greet}"), FLAGS);
    let helper = t.obj("helper.c", "int unused(void) { return 0; }\n", FLAGS);
    let inputs = [main, lib, helper];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // One edit: the helper gains a function nothing else in it uses, which
    // the other object now calls.
    t.obj("helper.c", "int unused(void) { return 0; }\nint twice(int x) { return 2 * x; }\n", FLAGS);
    t.obj("lib.c", &format!("int twice(int);\nint value(int x) {{ return twice(x) + 1; }}\n{greet}"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

#[test]
fn names_keep_their_addresses_across_changed_objects() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // `main` calls `value` through a pointer it keeps, and directly.
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint value(int);\nint bump(void);\nconst char *greet(void);\nint (*kept)(int) = value;\n\
         int main(int c, char **v) { bump(); printf(\"%s %d %d\\n\", greet(), value(c), kept(c) + (kept == value)); return 0; }\n",
        FLAGS,
    );
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    let value = "int value(int x) { return x * 5; }\n";
    let lib = t.obj("lib.c", &format!("{value}{greet}"), FLAGS);
    let other = t.obj("other.c", "int other(void) { return 1; }\n", FLAGS);
    // `helper` is unused until an edit calls it, so a full link drops it;
    // it shares a counter with a function the image has.
    let unused = t.obj(
        "unused.c",
        "static int counter;\nint bump(void) { return ++counter; }\nint helper(int x) { return x - 3 + counter; }\n",
        FLAGS,
    );
    let inputs = [main, lib, other, unused];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // `value` moves from one changed object to another.
    t.obj("lib.c", greet, FLAGS);
    t.obj("other.c", &format!("int other(void) {{ return 1; }}\n{value}"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // A changed object calls what an unchanged one defines and nothing used.
    t.obj(
        "lib.c",
        "int helper(int);\nconst char *greet(void) { return helper(2) ? \"counted\" : \"not counted\"; }\n",
        FLAGS,
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An rlib's codegen units come and go as rustc partitions a crate: a
/// function moves from a unit that goes to one that comes, and another unit
/// starts calling a function in a unit the link had not selected.
#[test]
fn rlib_members_that_come_and_go_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint f(int);\nint g(int);\nint (*kept)(int) = f;\n\
         int main(int c, char **v) { printf(\"%d %d %d\\n\", f(c), g(c), kept(c) + (kept == f)); return 0; }\n",
        FLAGS,
    );
    let rmeta = t.obj("rmeta.c", "", FLAGS);
    std::fs::copy(rmeta, t.path("lib.rmeta")).unwrap();
    let archive = t.path("libcrate.rlib");
    let pack = |t: &TestDir, members: &[&str]| {
        let _ = std::fs::remove_file(&archive);
        let mut command = Command::new("ar");
        command.arg("rcs").arg(&archive);
        for member in members {
            command.arg(t.path(member));
        }
        output_ok(&mut command, "pack the rlib");
    };
    t.obj("a.c", "int f(int x) { return x * 5; }\n", FLAGS);
    t.obj("b.c", "int g(int x) { return x + 7; }\n", FLAGS);
    pack(&t, &["lib.rmeta", "a.o", "b.o"]);
    let inputs = [main, archive.clone()];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // `f` moves to a new unit, its body edited.
    t.obj("c.c", "int f(int x) { return x * 6 + 1; }\n", FLAGS);
    pack(&t, &["lib.rmeta", "b.o", "c.o"]);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // `g` calls a function only a new unit defines.
    t.obj("b.c", "int h(int);\nint g(int x) { return h(x) + 7; }\n", FLAGS);
    t.obj("d.c", "int h(int x) { return x * x; }\n", FLAGS);
    pack(&t, &["lib.rmeta", "b.o", "c.o", "d.o"]);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

#[test]
fn rebuilt_archives_keep_identically_named_units_separate() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let metadata = t.obj("rmeta.c", "", FLAGS);
    std::fs::copy(metadata, t.path("lib.rmeta")).unwrap();
    let archives = [t.path("libfirst.rlib"), t.path("libsecond.rlib")];
    let inputs = [main, archives[0].clone(), archives[1].clone()];
    for (edit, session) in ["aaaaaaa", "bbbbbbb", "ccccccc"].iter().enumerate() {
        t.obj("first.c", &format!("int value(int x) {{ return x * {} + 1; }}\n", edit + 3), FLAGS);
        t.obj("second.c", &format!("const char *greet(void) {{ return \"edit {edit}\"; }}\n"), FLAGS);
        for (index, source) in ["first.o", "second.o"].iter().enumerate() {
            let directory = t.path(&format!("archive{index}"));
            std::fs::create_dir_all(&directory).unwrap();
            // Both archives deliberately use the same codegen-unit name.
            // Move one definition out of that unit and then back. Removal
            // must retain the other archive's identically named unit.
            let unit = if index == 0 && edit == 1 { "moved" } else { "unit" };
            let member = directory.join(format!("crate-hash.{unit}.{session}.rcgu.o"));
            std::fs::copy(t.path(source), &member).unwrap();
            let _ = std::fs::remove_file(&archives[index]);
            output_ok(
                Command::new("ar").arg("rcs").arg(&archives[index]).arg(t.path("lib.rmeta")).arg(member),
                "pack renamed archive unit",
            );
        }
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, if edit == 0 { "full" } else { "replace" });
    }
}

#[test]
fn edited_archive_members_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    t.obj("other.c", "int other(int x) { return x - 1; }\n", FLAGS);
    let archive = t.path("liblib.a");
    let pack = |t: &TestDir| {
        let _ = std::fs::remove_file(&archive);
        output_ok(
            Command::new("ar").arg("rcs").arg(&archive).arg(t.path("lib.o")).arg(t.path("other.o")),
            "pack archive",
        );
    };
    let inputs = [main, archive.clone()];
    for (n, body) in ["x * 3 + 1", "x * 5 + 2 + (x > 1 ? 7 : 0)", "x * 3 + 1"].iter().enumerate() {
        t.obj(
            "lib.c",
            &format!(
                "#include <stdio.h>\nint value(int x) {{ printf(\"v\\n\"); return {body}; }}\nconst char *greet(void) {{ return \"hey {n}\"; }}\n"
            ),
            FLAGS,
        );
        pack(&t);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, if n == 0 { "full" } else { "replace" });
    }
    let _ = run;
}

/// A binary crate's codegen units are direct inputs, renamed on every build
/// (`crate-hash.unit.session.rcgu.o`): rustc adds a unit, then drops one,
/// changing the command line, and each relink is re-placed.
#[test]
fn a_binary_crates_codegen_units_come_and_go() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint f(int);\nint g(int);\n\
                int main(int c, char **v) { printf(\"%d %d\\n\", f(c), g(c)); return 0; }\n";
    let inputs = rcgu_build(
        &mut t,
        "aaaaaaa",
        &[("main", main), ("unita", "int f(int x) { return x * 5; }\n"), ("unitb", "int g(int x) { return x + 7; }\n")],
    );
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // `g` calls a function in a unit that is new.
    let inputs = rcgu_build(
        &mut t,
        "bbbbbbb",
        &[
            ("main", main),
            ("unita", "int f(int x) { return x * 5; }\n"),
            ("unitb", "int h(int);\nint g(int x) { return h(x) + 7; }\n"),
            ("unitc", "int h(int x) { return x * x; }\n"),
        ],
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // `f` moves into another unit, and its own unit goes.
    let inputs = rcgu_build(
        &mut t,
        "ccccccc",
        &[
            ("main", main),
            ("unitb", "int h(int);\nint g(int x) { return h(x) + 7; }\n"),
            ("unitc", "int h(int x) { return x * x; }\nint f(int x) { return x * 6 + 1; }\n"),
        ],
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // The cache follows: a later rebuild renames every unit again.
    let inputs = rcgu_build(
        &mut t,
        "ddddddd",
        &[
            ("main", main),
            ("unitb", "int h(int);\nint g(int x) { return h(x) + 9; }\n"),
            ("unitc", "int h(int x) { return x * x; }\nint f(int x) { return x * 6 + 1; }\n"),
        ],
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // One unit comes as another goes. The list is as long as it was, but
    // pairing it with the old one by position would take the unit that came
    // for an edit of its neighbour, and the neighbour for the unit that went.
    let inputs = rcgu_build(
        &mut t,
        "eeeeeee",
        &[
            ("main", main),
            ("unita", "int h(int x) { return x * x + 1; }\nint f(int x) { return x * 6 + 2; }\n"),
            ("unitb", "int h(int);\nint g(int x) { return h(x) + 9; }\n"),
        ],
    );
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("after ManifestRejected"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit drops the last call to a function of a codegen unit rustc
/// renamed with the rest of the session's: what a full link drops with it
/// is read from the unit where it is now.
#[test]
fn a_renamed_units_function_loses_its_last_use() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint f(int);\nint main(int c, char **v) { printf(\"%d\\n\", f(c)); return 0; }\n";
    let helper = "int helper(int x) { return x * 3; }\nint other(int x) { return x - 1; }\n";
    let inputs = rcgu_build(
        &mut t,
        "aaaaaaa",
        &[("main", main), ("unita", helper), ("unitb", "int helper(int);\nint f(int x) { return helper(x) + 1; }\n")],
    );
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let inputs = rcgu_build(
        &mut t,
        "bbbbbbb",
        &[("main", main), ("unita", helper), ("unitb", "int f(int x) { return x + 2; }\n")],
    );
    let (_, log) = link(&t, &inputs, false);
    assert!(!log.contains("is not told"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// One newly reached unchanged provider calls another; closure must grow
/// through both before the changed code can be placed.
#[test]
fn newly_reached_providers_form_a_transitive_closure() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let first = t.obj("first.c", "int second(int); int first(int x) { return second(x) + 3; }\n", FLAGS);
    let second = t.obj("second.c", "int second(int x) { return x * 7; }\n", FLAGS);
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    t.obj("lib.c", &format!("int value(int x) {{ return x; }}\n{greet}"), FLAGS);
    let inputs = [main, t.path("lib.o"), first, second];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &format!("int first(int); int value(int x) {{ return first(x); }}\n{greet}"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // Both providers are now in the image: this edit needs no provider walk.
    t.obj("lib.c", &format!("int second(int); int value(int x) {{ return second(x) + 1; }}\n{greet}"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit first calls a function of an unchanged object the full link
/// dropped, whose initialized data the image lacks too: it is added. Its
/// zero-filled data may be in the image without a record of where, so a
/// function using that links in full.
#[test]
fn an_unchanged_objects_dropped_data_is_added() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let util = t.obj(
        "util.c",
        "static int counter = 10;\nint bump(int x) { counter += x; return counter; }\n\
         static int zeros[4];\nint tally(int x) { zeros[x & 3] += x; return zeros[x & 3]; }\n",
        FLAGS,
    );
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    t.obj("lib.c", &format!("int value(int x) {{ return x; }}\n{greet}"), FLAGS);
    let inputs = [main, t.path("lib.o"), util];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &format!("int bump(int);\nint value(int x) {{ bump(x); return bump(x); }}\n{greet}"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // A dead new function's reference must not make the missing BSS live.
    t.obj(
        "lib.c",
        &format!("int bump(int);\nint tally(int);\nint dead(int x) {{ return tally(x); }}\nint value(int x) {{ return bump(x); }}\n{greet}"),
        FLAGS,
    );
    let (_, log) = link(&t, &inputs, false);
    assert!(!log.contains("early writable-data refusal"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    t.obj(
        "lib.c",
        &format!("int bump(int);\nint tally(int);\nint value(int x) {{ return bump(x) + tally(x); }}\n{greet}"),
        FLAGS,
    );
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("zero-filled") || log.contains("writable data would be added"), "{log}");
    assert!(log.contains("early writable-data refusal"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "full");
}

/// A changed object defines a function the full link dropped, which an
/// unchanged object refers to only from code it dropped too: no live code
/// bound the name elsewhere, so the edit is re-placed.
#[test]
fn a_dropped_definition_used_only_by_dropped_code_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let user = t.obj("user.c", "int spare(int);\nint unused_caller(int x) { return spare(x) * 2; }\n", FLAGS);
    let lib = |body: &str| {
        format!(
            "int spare(int x) {{ return x - 1; }}\nint value(int x) {{ {body} }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("return x * 3;"), FLAGS);
    let inputs = [main, t.path("lib.o"), user];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &lib("static int calls = 1; calls += x; return calls * 3;"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit first calls an inline function another object's copy of which
/// the image has: input order picks between plain weak copies, but a
/// COMDAT group's copies are one definition, so the edit is re-placed.
#[test]
fn a_new_copy_of_a_comdat_function_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let twice = "inline int twice(int x) { return 2 * x + 1; }\n";
    let helper =
        compile_cxx(&t, "helper.cc", &format!("{twice}extern \"C\" int helped(int x) {{ return twice(x); }}\n"));
    let lib = |value: &str| {
        format!(
            "{twice}extern \"C\" int helped(int);\nextern \"C\" int value(int x) {{ {value} }}\n\
             extern \"C\" const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    let inputs = [main, compile_cxx(&t, "lib.cc", &lib("return helped(x);")), helper];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    compile_cxx(&t, "lib.cc", &lib("static int calls = 1; calls += x; return helped(x) + twice(calls);"));
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit adds a weak copy of data another object's identical weak copy
/// of which the image has, as rustc gives each codegen unit its
/// `__rustc_debug_gdb_scripts_section__`: either copy is the same.
#[test]
fn an_identical_weak_copy_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let tag = "__attribute__((weak)) const char tag[8] = \"shared!\";\n";
    let helper = t.obj("helper.c", &format!("{tag}const char *helped(void) {{ return tag; }}\n"), FLAGS);
    let lib = |extra: &str, body: &str| {
        format!(
            "{extra}const char *helped(void);\nint value(int x) {{ {body} }}\n\
             const char *greet(void) {{ return helped(); }}\n"
        )
    };
    t.obj("lib.c", &lib("", "return x;"), FLAGS);
    let inputs = [main, t.path("lib.o"), helper];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &lib(tag, "static int calls = 1; calls += x; return calls + tag[0];"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit drops an object's copy of an inline function that an earlier
/// object's copy beat, and a selected archive member has too: the copy was
/// a definition, not what selected the member, so the edit is re-placed.
#[test]
fn a_dropped_comdat_copy_is_no_lost_archive_demand() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let twice = "inline int twice(int x) { return 2 * x + 1; }\n";
    let copy = |name: &str| format!("{twice}extern \"C\" int {name}(int x) {{ return twice(x); }}\n");
    let first = compile_cxx(&t, "first.cc", &copy("first"));
    let member = compile_cxx(&t, "h.cc", &copy("helped"));
    let archive = t.path("libh.a");
    output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack the archive");
    let lib = |value: &str| {
        format!(
            "{twice}extern \"C\" int helped(int), first(int);\n\
             extern \"C\" int value(int x) {{ {value} }}\n\
             extern \"C\" const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    let lib_object = compile_cxx(&t, "lib.cc", &lib("return first(x) + helped(x) + twice(x);"));
    let inputs = [main, first, lib_object, archive];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    compile_cxx(&t, "lib.cc", &lib("static int calls = 1; calls += x; return first(x) + helped(calls);"));
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// An edit stops calling one of an archive member's functions but still
/// calls another: a full link selects the member still, so the edit is
/// re-placed.
#[test]
fn a_member_still_demanded_stays_selected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let member = t.obj("m.c", "int first(int x) { return x + 11; }\nint second(int x) { return x * 13; }\n", FLAGS);
    let archive = t.path("libm1.a");
    output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack the archive");
    // An unselected competitor in another input must not move ahead of the
    // selected provider when the shelf collects archives on different workers.
    let competitor =
        t.obj("competitor.c", "int first(int x) { return x + 99; }\nint second(int x) { return x * 77; }\n", FLAGS);
    let other = t.path("libm2.a");
    output_ok(Command::new("ar").arg("rcs").arg(&other).arg(competitor), "pack the competing archive");
    let lib = |body: &str| {
        format!(
            "int first(int), second(int);\nint value(int x) {{ {body} }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("return first(x) + second(x);"), FLAGS);
    let inputs = [main, t.path("lib.o"), archive, other];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // Establish saved undefined names before testing a removed demand.
    t.obj("lib.c", &lib("static int calls = 1; calls += x; return first(calls) + second(calls);"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    t.obj("lib.c", &lib("static int calls = 1; calls += x; return second(calls);"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // Losing the final demand uses the same refusal before member fingerprints.
    t.obj("lib.c", &lib("static int calls = 1; calls += x; return calls;"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "full");
    assert!(log.contains("no longer demands its selected archive member"), "{log}");
    assert!(!log.contains("bald: replace-inputs:"), "{log}");
}

/// An earlier archive has a copy of one of a selected member's names, and
/// an edit stops calling another: GNU ld still meets the member's unique
/// name undefined at its archive and selects it, so the edit is re-placed.
#[test]
fn a_member_with_an_earlier_copy_of_another_name_stays_selected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let early = t.obj("early.c", "__attribute__((weak)) int first(int x) { return x + 5; }\n", FLAGS);
    let earlier = t.path("libe.a");
    output_ok(Command::new("ar").arg("rcs").arg(&earlier).arg(early), "pack the earlier archive");
    let member = t.obj(
        "m.c",
        "int first(int x) { return x + 11; }\nint second(int x) { return x * 13; }\nint third(int x) { return x - 3; }\n",
        FLAGS,
    );
    let archive = t.path("libm.a");
    output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack the archive");
    let lib = |body: &str| {
        format!(
            "int first(int), second(int), third(int);\nint value(int x) {{ {body} }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("return first(x) + second(x) + third(x);"), FLAGS);
    let inputs = [main, t.path("lib.o"), earlier, archive];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj(
        "lib.c",
        &lib("static int calls = 1; calls += x; return first(calls) + second(calls) + third(calls);"),
        FLAGS,
    );
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    t.obj("lib.c", &lib("static int calls = 1; calls += x; return first(calls) + second(calls);"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

#[cfg(target_os = "linux")]
#[test]
fn refused_restored_output_is_written_over_and_rearms() {
    use std::os::unix::fs::MetadataExt as _;

    if !elf_x86_64_host() {
        return;
    }
    for unlink in [false, true] {
        let mut t = TestDir::new();
        let rustc_main = rustc_main(&mut t);
        let member = t.obj("m.c", "int helped(int x) { return x * 7; }", FLAGS);
        let archive = t.path("libhelp.a");
        output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack helper");
        let lib = |body: &str| {
            format!("int helped(int); int value(int x) {{ {body} }} const char *greet(void) {{ return \"hi\"; }}")
        };
        t.obj("lib.c", &lib("return helped(x);"), FLAGS);
        let inputs = [rustc_main, t.path("lib.o"), archive];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj(
            "lib.c",
            &lib(r#"__asm__ volatile(".rept 512; nop; .endr"); volatile int y = x + 3; return helped(y);"#),
            FLAGS,
        );
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        let previous = std::fs::metadata(t.path(if unlink { "cache.output" } else { "out" })).unwrap().ino();
        if unlink {
            std::fs::remove_file(t.path("out")).unwrap();
        }
        t.obj("lib.c", &lib("return x + 9;"), FLAGS);
        let (image, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "full");
        assert!(log.contains("no longer demands its selected archive member"), "{log}");
        assert_eq!(std::fs::metadata(&image).unwrap().ino(), previous);
        std::fs::remove_file(&image).unwrap();
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "null");
    }
}

/// A link no relink serves (here, of another command line) writes over the
/// copy kept of the output rustc deleted, whose pages are in memory, and
/// keeps a copy of what it wrote.
#[cfg(target_os = "linux")]
#[test]
fn a_full_link_writes_over_the_kept_copy_of_a_deleted_output() {
    use std::os::unix::fs::MetadataExt as _;

    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let rustc_main = rustc_main(&mut t);
    t.obj("lib.c", "int value(int x) { return x + 2; } const char *greet(void) { return \"hi\"; }", FLAGS);
    let inputs = [rustc_main, t.path("lib.o")];
    let (image, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    let expected = stdout(&image, &[]);
    let kept = std::fs::metadata(t.path("cache.output")).unwrap().ino();
    let bound = || {
        std::fs::remove_file(t.path("out")).unwrap();
        let mut command = driver(&t, "cc");
        command
            .args(LINK)
            .arg("-Wl,-z,now")
            .arg("-o")
            .arg(t.path("out"))
            .args(&inputs)
            .env("BALD_CACHE", t.path("cache"));
        let out = command.output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&bound()), "full");
    assert_eq!(std::fs::metadata(&image).unwrap().ino(), kept);
    assert_eq!(stdout(&image, &[]), expected);
    assert_eq!(route(&bound()), "null");
    assert_eq!(stdout(&image, &[]), expected);
}

/// An object compiled without a section for each function moves its code
/// whole when it grows, and each function leaves a jump where it was, by
/// itself: one that cannot (its address is taken through another, local
/// name of it) moves with what names it, and the others' callers stay as
/// they are. Two names of one function share its jump.
#[test]
fn each_function_of_a_whole_text_jumps_or_moves_by_itself() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let whole = ["-O0", "-fPIE", "-fasynchronous-unwind-tables"];
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint known(int);\nint (*taken(void))(int);\nint uses(int);\n\
         int main(int argc, char **argv) {\n  printf(\"%d %d %d\\n\", known(argc), taken() == known, uses(argc));\n  return 0;\n}\n",
        FLAGS,
    );
    let user =
        t.obj("user.c", "int plain(int);\nint twin(int);\nint uses(int x) { return plain(x) * 3 + twin(x); }\n", FLAGS);
    let lib = |nops: usize| {
        format!(
            "int known(int x) {{ __asm__ volatile(\".rept {nops}; nop; .endr\"); return x + 5; }}\n\
             static int inner(int) __attribute__((alias(\"known\")));\n\
             int (*taken(void))(int) {{ return inner; }}\n\
             int plain(int x) {{ return x + 7; }}\n\
             int twin(int) __attribute__((alias(\"plain\")));\n"
        )
    };
    t.obj("lib.c", &lib(0), &whole);
    let inputs = [main, user, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for nops in [600, 1200] {
        t.obj("lib.c", &lib(nops), &whole);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        // `main` names what moved; `user` calls through the jumps.
        assert!(log.contains("1 objects changed, 1 added") && !log.contains("2 added"), "{log}");
    }
}

/// An object compiled without a section for each variable has its
/// zero-filled ones together in `.bss`. The link notes where that section
/// is, so an edit that leaves it as it was leaves it there, and what names
/// its variables alone.
#[test]
fn a_zero_filled_section_of_several_variables_stays_where_it_was() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let together = ["-O0", "-fPIE", "-fasynchronous-unwind-tables", "-ffunction-sections"];
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nextern int first[3], second[5];\nstatic int *const at = second;\nint value(int);\n\
         int main(int argc, char **argv) {\n  first[1] = argc; second[4] = 7;\n\
           printf(\"%d %d\\n\", value(argc), at == second);\n  return 0;\n}\n",
        FLAGS,
    );
    let lib = |add: i32| {
        format!(
            "int first[3];\nstatic int hidden[4];\nint second[5];\n\
             int value(int x) {{ hidden[x & 3] += first[1]; return hidden[x & 3] + second[4] + {add}; }}\n"
        )
    };
    t.obj("lib.c", &lib(0), &together);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for add in [100, 200] {
        t.obj("lib.c", &lib(add), &together);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        assert!(!log.contains("1 objects changed, 1 added"), "{log}");
    }
}

/// A jump table's words are measured from the table's base, which the
/// compiler's code takes, and name places inside a function. Measured as an
/// instruction's field is, from their own ends, one named the entry of the
/// function eight bytes after its target: that function then left no jump,
/// and whatever called it was laid out again (two of DuckDB's, whose callers
/// were 388 MiB).
#[test]
fn a_jump_tables_word_does_not_name_the_function_after_its_target() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint pick(long);\nint after(void);\nint grown(void);\n\
         int main(int argc, char **argv) {\n  printf(\"%d %d %d %d\\n\", pick(0), pick(1), after(), grown());\n  return 0;\n}\n",
        FLAGS,
    );
    // The table's second word holds `.text + (.Lone + 4)`, less its own
    // place: `after` is at `.Lone + 8`.
    let lib = |nops: usize| {
        format!(
            ".text\n.globl pick\n.type pick,@function\npick:\n  lea .Ltable(%rip), %rax\n\
               movslq (%rax,%rdi,4), %rcx\n  add %rax, %rcx\n  jmp *%rcx\n\
             .Lzero:\n  mov $10, %eax\n  ret\n.Lone:\n  mov $20, %eax\n  ret\n  nop\n  nop\n.size pick, .-pick\n\
             .globl after\n.type after,@function\nafter:\n  mov $30, %eax\n  ret\n.size after, .-after\n\
             .globl grown\n.type grown,@function\ngrown:\n  .rept {nops}\n  nop\n  .endr\n  mov $40, %eax\n  ret\n.size grown, .-grown\n\
             .section .rodata\n.p2align 2\n.Ltable:\n  .long .Lzero - .Ltable\n  .long .Lone - .Ltable\n\
             .ident \"GCC: (a compiler wrote this)\"\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    t.obj("lib.s", &lib(0), &[]);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for nops in [600, 1200] {
        t.obj("lib.s", &lib(nops), &[]);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        assert!(!log.contains("1 objects changed, 1 added"), "{log}");
    }
}

/// A word of data that holds a function's distance from itself, by a
/// local label at its entry, is a way to its address that no name goes
/// through: the function moves with what names it, and leaves no jump for
/// the two addresses to differ by.
#[test]
fn a_function_a_data_word_finds_by_its_distance_keeps_one_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint known(void);\nint (*found(void))(void);\nint grown(void);\n\
         int main(int argc, char **argv) {\n  printf(\"%d %d %d\\n\", found() == known, found()(), grown());\n  return 0;\n}\n",
        FLAGS,
    );
    let lib = |nops: usize| {
        format!(
            ".text\n.globl known\n.type known,@function\nknown:\n.Lknown:\n  mov $50, %eax\n  ret\n.size known, .-known\n\
             .globl found\n.type found,@function\nfound:\n  lea .Lword(%rip), %rax\n  movslq (%rax), %rcx\n\
               add %rcx, %rax\n  ret\n.size found, .-found\n\
             .globl grown\n.type grown,@function\ngrown:\n  .rept {nops}\n  nop\n  .endr\n  mov $60, %eax\n  ret\n.size grown, .-grown\n\
             .section .rodata\n.p2align 2\n.Lword:\n  .long .Lknown - .\n\
             .ident \"GCC: (a compiler wrote this)\"\n.section .note.GNU-stack,\"\",@progbits\n"
        )
    };
    t.obj("lib.s", &lib(0), &[]);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for nops in [600, 1200] {
        t.obj("lib.s", &lib(nops), &[]);
        let (_, log) = link(&t, &inputs, false);
        assert_eq!(stdout(&t.path("out"), &[]), "1 50 60\n", "{log}");
        assert_runs_like_fresh(&t, &inputs, &log, route(&log));
    }
}

/// A function that leaves a jump where it was keeps that address for every
/// name it has, one an edit gives it too: a second name it gains is the
/// jump's, not where the code went, or the two names of one function would
/// compare unequal.
#[test]
fn a_name_an_edit_gives_a_function_that_jumps_has_the_functions_address() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |twin: bool| {
        let (declared, same) = if twin { ("int twin(int);\n", "twin == known") } else { ("", "held() == known") };
        format!(
            "#include <stdio.h>\nint known(int);\nint (*held(void))(int);\n{declared}\
             int main(int argc, char **argv) {{ printf(\"%d %d\\n\", {same}, known(argc)); return 0; }}\n"
        )
    };
    let lib = |twin: bool| {
        let (more, alias) = if twin {
            ("  x = x * 7 + 3;\n", "__typeof__(known) twin __attribute__((alias(\"known\")));\n")
        } else {
            ("", "")
        };
        format!(
            "__attribute__((noinline)) int known(int x) {{\n{more}  return x + 50;\n}}\n{alias}\
             int (*held(void))(int) {{ static int (*volatile const at)(int) = known; return at; }}\n"
        )
    };
    let inputs = [t.obj("main.c", &main(false), FLAGS), t.obj("lib.c", &lib(false), FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("main.c", &main(true), FLAGS);
    t.obj("lib.c", &lib(true), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_eq!(stdout(&t.path("out"), &[]), "1 60\n", "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// Of two archives that define a name, a link takes the member of the one
/// first on its command line, and what says which members a full link
/// would select takes it from there too: not from the one whose path sorts
/// first, nor from the unchanged one.
#[test]
fn a_name_two_archives_define_is_the_first_archives_on_the_command_line() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |gone: bool| {
        let (declared, called) = if gone { ("int gone_name(int);\n", " + gone_name(argc)") } else { ("", "") };
        format!(
            "#include <stdio.h>\nint shared_helper(int);\n{declared}\
             int main(int argc, char **argv) {{ printf(\"%d\\n\", shared_helper(argc){called}); return 0; }}\n"
        )
    };
    let archive = |t: &mut TestDir, name: &str, source: &str| {
        let member = t.obj(&format!("{name}.c"), source, FLAGS);
        let archive = t.path(&format!("lib{name}.a"));
        output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack");
        archive
    };
    // The first on the line sorts last by its path.
    let first = archive(
        &mut t,
        "zfirst",
        "int shared_helper(int x) { return x + 1; }\nint gone_name(int x) { return x * 2; }\n",
    );
    let second = archive(&mut t, "afterwards", "int shared_helper(int x) { return x + 100; }\n");
    let inputs = [t.obj("main.c", &main(true), FLAGS), first, second];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // The edit stops asking for one of the member's names: it is still
    // selected for the other, in the archive it was selected from.
    t.obj("main.c", &main(false), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

/// GNU ld takes a name from the first archive after the object that asks
/// for it; LLD, from the first archive on the line. An object between two
/// archives that both define its names gets the later one's member from
/// the one and the earlier one's from the other, and an edit to it is
/// patched, or linked in full, to what a full link of each makes.
#[test]
fn each_dialects_choice_between_two_archives_survives_an_edit() {
    if !elf_x86_64_host() {
        return;
    }
    for (dialect, verdict) in [("lld", "replace"), ("gnu", "full")] {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nint user(int);\nint main(int argc, char **argv) { printf(\"%d\\n\", user(argc)); return 0; }\n",
            FLAGS,
        );
        let archive = |t: &mut TestDir, name: &str, add: i32| {
            let source = format!("int both(int x) {{ return x + {add}; }}\nint gone(int x) {{ return x * {add}; }}\n");
            let member = t.obj(&format!("{name}.c"), &source, FLAGS);
            let archive = t.path(&format!("lib{name}.a"));
            output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack");
            archive
        };
        let (early, late) = (archive(&mut t, "early", 1), archive(&mut t, "late", 1000));
        let user = |gone: bool| {
            let called = if gone { " + gone(x)" } else { "" };
            format!("int both(int);\nint gone(int);\nint user(int x) {{ return both(x){called}; }}\n")
        };
        let inputs = [main, early, t.obj("user.c", &user(true), FLAGS), late];
        let link = |t: &TestDir, cold: bool| personality_link(t, dialect, &[], &inputs, cold);
        assert_eq!(route(&link(&t, false).1), "full");
        t.obj("user.c", &user(false), FLAGS);
        let (patched, log) = link(&t, false);
        assert_eq!((route(&log), patched), (verdict, link(&t, true).0), "{dialect}: {log}");
    }
}

/// GNU ld takes a name from the first archive it comes to after something
/// asks for it. With a copy of a member in each of two archives, which copy
/// a link has follows from who asks: an object ahead of both archives has
/// the first archive's, and with only the second archive's own member
/// asking, the second's. An edit that starts or stops the object's asking
/// changes the copy, and is linked in full; LLD takes the first archive's
/// either way.
#[test]
fn the_copy_of_a_member_two_archives_hold_follows_who_asks_for_it() {
    if !elf_x86_64_host() {
        return;
    }
    for dialect in ["gnu", "lld"] {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nint user(int);\nint keeper(int);\n\
             int main(int argc, char **argv) { printf(\"%d %d\\n\", user(argc), keeper(argc)); return 0; }\n",
            FLAGS,
        );
        let pack = |t: &mut TestDir, archive: &str, members: &[(&str, String)]| {
            let objects: Vec<_> =
                members.iter().map(|(name, source)| t.obj(&format!("{name}.c"), source, FLAGS)).collect();
            let archive = t.path(&format!("lib{archive}.a"));
            output_ok(Command::new("ar").arg("rcs").arg(&archive).args(objects), "pack");
            archive
        };
        let both = |add: i32| format!("int both(int x) {{ return x + {add}; }}\n");
        let first = pack(&mut t, "first", &[("first_both", both(1))]);
        let keeper = "int both(int);\nint keeper(int x) { return both(x) * 2; }\n".to_owned();
        let second = pack(&mut t, "second", &[("second_both", both(1000)), ("keeper", keeper)]);
        let user = |asks: bool, add: i32| {
            let asked = if asks { " + both(x)" } else { "" };
            format!("int both(int);\nint user(int x) {{ return x + {add}{asked}; }}\n")
        };
        let inputs = [main, t.obj("user.c", &user(false, 0), FLAGS), first, second];
        let link = |t: &TestDir, cold: bool| personality_link(t, dialect, &[], &inputs, cold);
        assert_eq!(route(&link(&t, false).1), "full");
        for (asks, add) in [(true, 10), (true, 20), (false, 30), (false, 40), (true, 50)] {
            t.obj("user.c", &user(asks, add), FLAGS);
            let (patched, log) = link(&t, false);
            assert_eq!(patched, link(&t, true).0, "{dialect}, asks {asks}: {log}");
        }
    }
}

/// `--shuffle-sections` orders a table's members by the seed, the table's
/// name and how many they are: an edit that gives another object a section
/// an earlier input did not have, so that the link meets its output
/// sections in another order, leaves the table as it was, and as the patch
/// leaves it.
#[test]
fn a_shuffled_table_keeps_its_order_when_another_object_changes() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nextern unsigned __start_tab[], __stop_tab[];\nint first(int);\n\
         int main(int argc, char **argv) {\n  unsigned h = first(argc);\n\
           for (unsigned *m = __start_tab; m < __stop_tab; m++) h = h * 31u + *m;\n\
           printf(\"%u\\n\", h);\n  return 0;\n}\n",
        FLAGS,
    );
    // With the table of addresses, this object is the first to have
    // relocated constants; without, a member of the table comes first.
    let first = |pointers: bool| {
        let table = if pointers { "static int one; static int *const at[] = {&one, &one};\n" } else { "" };
        let read = if pointers { " + (at[x & 1] != 0)" } else { " + 1" };
        format!("{table}int first(int x) {{ return x{read}; }}\n")
    };
    let member = |n: u32| {
        format!(
            "static int own{n};\nunsigned member{n} __attribute__((section(\"tab\"), used)) = {n};\n\
             int *const at{n}[] __attribute__((used)) = {{&own{n}}};\n"
        )
    };
    t.obj("first.c", &first(true), FLAGS);
    let mut inputs = vec![main, t.path("first.o")];
    inputs.extend((1..=5).map(|n| t.obj(&format!("m{n}.c"), &member(n), FLAGS)));
    let link = |t: &TestDir, cold: bool| {
        personality_link(t, "lld", &["-Wl,--shuffle-sections=*=3", "-Wl,-z,nostart-stop-gc"], &inputs, cold)
    };
    let (with, log) = link(&t, false);
    assert_eq!(route(&log), "full");
    t.obj("first.c", &first(false), FLAGS);
    let (patched, log) = link(&t, false);
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!((patched.as_str(), link(&t, true).0.as_str()), (with.as_str(), with.as_str()), "{log}");
}

/// An edit to code using thread-local variables, in each access model: the
/// variables stay where the full link put them, and each access becomes
/// local-exec, as a full link relaxes it. A thread of its own sees fresh
/// values. A new variable would change the template, so links in full.
#[test]
fn thread_local_accesses_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let main = r#"
#include <pthread.h>
#include <stdio.h>
int value(int x);
const char *greet(void);
static void *run(void *arg) { return (void *)(long)value((int)(long)arg); }
int main(int argc, char **argv) {
    pthread_t thread;
    void *other;
    int here = value(argc);
    pthread_create(&thread, 0, run, (void *)5L);
    pthread_join(thread, &other);
    printf("%s %d %d %d\n", greet(), here, (int)(long)other, value(argc));
    return 0;
}
"#;
    let lib = |body: &str, extra: &str| {
        format!(
            "__thread int counter = 3;\n__thread int zeroed;\n{extra}\
             int helped(int);\nint value(int x) {{ {body} }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    for model in ["global-dynamic", "local-dynamic", "initial-exec", "local-exec"] {
        let mut t = TestDir::new();
        let flag = format!("-ftls-model={model}");
        let flags: Vec<&str> = FLAGS.iter().copied().chain(["-fPIC", &flag]).collect();
        let main = t.obj("main.c", main, &flags);
        let helper =
            t.obj("helper.c", "extern __thread int counter;\nint helped(int x) { return counter + x; }\n", &flags);
        t.obj("lib.c", &lib("counter += x; zeroed += 2; return helped(counter) * 10 + zeroed;", ""), &flags);
        let inputs = [main, t.path("lib.o"), helper];
        let mut command = driver(&t, "cc");
        command.args(LINK).arg("-pthread").arg("-o").arg(t.path("out")).args(&inputs);
        command.env("BALD_CACHE", t.path("cache"));
        let out = command.output().unwrap();
        assert_success(&out);
        assert_eq!(route(&String::from_utf8_lossy(&out.stderr)), "full");
        let relink = |t: &TestDir| {
            let mut command = driver(t, "cc");
            command.args(LINK).arg("-pthread").arg("-o").arg(t.path("out")).args(&inputs);
            command.env("BALD_CACHE", t.path("cache"));
            let out = command.output().unwrap();
            assert_success(&out);
            let mut fresh = driver(t, "cc");
            fresh.args(LINK).arg("-pthread").arg("-o").arg(t.path("fresh")).args(&inputs);
            fresh.env("BALD_CACHE", "0");
            assert_success(&fresh.output().unwrap());
            for args in [&[][..], &["a", "b"]] {
                assert_eq!(stdout(&t.path("out"), args), stdout(&t.path("fresh"), args), "{model}");
            }
            assert_loads_like(&t.path("out"), &t.path("fresh"));
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        t.obj(
            "lib.c",
            &lib(
                "static int calls = 1; calls += x; counter += x * 2; zeroed += 3; \
                 return helped(counter + calls) * 100 + zeroed;",
                "",
            ),
            &flags,
        );
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{model}: {log}");
        t.obj(
            "lib.c",
            &lib(
                "extra += x; counter += x; zeroed += 1; return helped(counter) + extra + zeroed;",
                "__thread int extra = 9;\n",
            ),
            &flags,
        );
        // A thread-local more: the template is laid out afresh.
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{model}: {log}");
    }
}

#[test]
fn replaced_bss_and_tls_symbols_describe_current_storage() {
    if !elf_x86_64_host() {
        return;
    }
    for mode in 0..3 {
        let tls = mode != 0;
        let initializer = if mode == 2 { "={1}" } else { "" };
        let mut t = TestDir::new();
        let main = t.obj("main.c", "int fa(int); int main(void){return fa(3)==0;}", FLAGS);
        let qualifier = if tls { "__thread" } else { "static" };
        let initial =
            format!("{qualifier} int counter[4]{initializer}; int fa(int x){{counter[x&3]+=x; return counter[x&3];}}");
        let object = t.obj("a.c", &initial, FLAGS);
        let inputs = [main, object];
        link(&t, &inputs, false);
        for count in [2, 1] {
            let source = format!(
                "{qualifier} int counter[{count}]{initializer}; int other[8]={{1}}; int fa(int x){{counter[x%{count}]+=x*2; for(int i=0;i<x;i++)counter[i%{count}]^=i; return counter[x%{count}]+other[0];}}"
            );
            t.obj("a.c", &source, FLAGS);
            let (image, log) = link(&t, &inputs, false);
            // A thread-local that changes size changes the block each
            // thread gets, which the loader reads from the image: the
            // patch lays the template out afresh, as a full link would.
            assert_runs_like_fresh(&t, &inputs, &log, "replace");
            let symbols = bald_test_support_base::elf_tools::readelf_stdout(&["-sW"], &image);
            let entries: Vec<_> =
                symbols.lines().filter(|line| line.split_whitespace().last() == Some("counter")).collect();
            assert_eq!(entries.len(), 1, "{symbols}");
            assert_eq!(entries[0].split_whitespace().nth(2).unwrap().parse::<usize>().unwrap(), count * 4, "{symbols}");
        }
    }
}

#[test]
fn new_linker_set_contribution_under_gc_requires_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c",
        "extern int __start_set_b[], __stop_set_b[]; int fa(void); int main(void){return fa()+(__stop_set_b-__start_set_b);}", FLAGS);
    let b = t.obj("b.c", r#"__attribute__((used,section("set_b"))) int b=9;"#, FLAGS);
    let a = t.obj("a.c", "int fa(void){return 1;}", FLAGS);
    let inputs = [main, a, b];
    link(&t, &inputs, false);
    t.obj("a.c", r#"__attribute__((used,section("set_b"))) int a=2; int fa(void){return 2;}"#, FLAGS);
    let (image, log) = link(&t, &inputs, false);
    assert_ne!(route(&log), "replace", "{log}");
    let fresh = link(&t, &inputs, true).0;
    assert_eq!(Command::new(image).status().unwrap().code(), Command::new(fresh).status().unwrap().code());
}

fn repack_null_proof_archive(t: &TestDir, marker: u8) {
    use std::os::unix::fs::FileExt as _;
    let metadata_path = t.path("lib.rmeta");
    let metadata = std::fs::File::create(&metadata_path).unwrap();
    // Force structural null proof rather than the ordinary patch route.
    metadata.set_len((64 << 20) + 4096).unwrap();
    metadata.write_all_at(&[marker], 0).unwrap();
    let archive = t.path("libproof.rlib");
    let _ = std::fs::remove_file(&archive);
    output_ok(
        Command::new("ar").arg("rcs").arg(&archive).arg(&metadata_path).arg(t.path("value.o")).arg(t.path("greet.o")),
        "pack the null-proof rlib",
    );
    // Let the 25 ms timestamp-race window expire before recording the
    // mapped archive's stamp; rehashing this large input exceeds the budget.
    std::thread::sleep(std::time::Duration::from_millis(50));
}

fn first_null_proof_fixture() -> (TestDir, Vec<std::path::PathBuf>) {
    let mut t = TestDir::new();
    let rustc_main = rustc_main(&mut t);
    t.obj("value.c", "int value(int x) { return x * 5; }\n", FLAGS);
    t.obj("greet.c", "const char *greet(void) { return \"hello\"; }\n", FLAGS);
    repack_null_proof_archive(&t, 1);
    let inputs = vec![rustc_main, t.path("libproof.rlib")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    repack_null_proof_archive(&t, 2);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
    assert!(t.path("cache.elf-verified").is_file(), "{log}");
    assert!(!t.path("cache.elf-replace").exists());
    (t, inputs)
}

#[test]
fn first_null_member_proofs_survive_without_activating_replacement_geometry() {
    if !elf_x86_64_host() {
        return;
    }
    let (mut t, inputs) = first_null_proof_fixture();
    t.obj("value.c", "int value(int x) { return x * 9 + 2; }\n", FLAGS);
    repack_null_proof_archive(&t, 3);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("archive member proofs: 2 retained hashes"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    assert!(t.path("cache.elf-replace").is_file());
}

#[test]
fn ordinary_nulls_preserve_member_proofs_with_and_without_output_restoration() {
    if !elf_x86_64_host() {
        return;
    }
    for restore in [false, true] {
        let (mut t, inputs) = first_null_proof_fixture();
        for _ in 0..2 {
            if restore {
                assert!(t.path("cache.output").is_file());
                std::fs::remove_file(t.path("out")).unwrap();
            }
            let (_, log) = link(&t, &inputs, false);
            assert_runs_like_fresh(&t, &inputs, &log, "null");
            assert!(!log.contains("archive member proofs:"), "{log}");
            assert!(!t.path("cache.elf-replace").exists());
        }
        t.obj("value.c", "int value(int x) { return x * 9 + 2; }\n", FLAGS);
        repack_null_proof_archive(&t, 3);
        let (_, log) = link(&t, &inputs, false);
        assert!(log.contains("archive member proofs: 2 retained hashes"), "{log}");
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

#[test]
fn ordinary_null_after_a_patch_does_not_revive_stale_member_proofs() {
    if !elf_x86_64_host() {
        return;
    }
    let (mut t, inputs) = first_null_proof_fixture();
    // An edit that keeps every size: only that is patched in place.
    let main = t.obj("main.c", &MAIN.replace("argc > 5", "argc > 6"), FLAGS);
    std::fs::copy(main, &inputs[0]).unwrap();
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "patch");
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
    t.obj("value.c", "int value(int x) { return x * 9 + 2; }\n", FLAGS);
    repack_null_proof_archive(&t, 3);
    let (_, log) = link(&t, &inputs, false);
    assert!(!log.contains("retained hashes"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
}

#[test]
fn damaged_and_stale_first_null_ledgers_reprove_members() {
    if !elf_x86_64_host() {
        return;
    }
    for damage in ["checksum", "generation", "oversized"] {
        let (t, inputs) = first_null_proof_fixture();
        if damage == "generation" {
            std::fs::remove_file(t.path("cache")).unwrap();
            assert_eq!(route(&link(&t, &inputs, false).1), "full");
        } else if damage == "oversized" {
            std::fs::OpenOptions::new()
                .write(true)
                .open(t.path("cache.elf-verified"))
                .unwrap()
                .set_len((8 << 20) + 1)
                .unwrap();
        } else {
            let ledger = t.path("cache.elf-verified");
            let mut bytes = std::fs::read(&ledger).unwrap();
            let last = bytes.len() - 1;
            bytes[last] ^= 1;
            std::fs::write(ledger, bytes).unwrap();
        }
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "null");
        repack_null_proof_archive(&t, 4);
        let (_, log) = link(&t, &inputs, false);
        assert!(!log.contains("retained hashes"), "{log}");
        assert_runs_like_fresh(&t, &inputs, &log, "null");
        assert!(!t.path("cache.elf-replace").exists());
    }
}

#[test]
fn unavailable_first_null_ledger_keeps_the_successful_null_link() {
    if !elf_x86_64_host() {
        return;
    }
    let (t, inputs) = first_null_proof_fixture();
    let ledger = t.path("cache.elf-verified");
    std::fs::remove_file(&ledger).unwrap();
    std::fs::create_dir(&ledger).unwrap();
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
    repack_null_proof_archive(&t, 5);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "null");
    assert!(ledger.is_dir());
    assert!(!t.path("cache.elf-replace").exists());
}

#[test]
fn shared_mapping_aliases_defer_occurrence_sensitive_replacement_proofs() {
    if !elf_x86_64_host() {
        return;
    }
    for padding in [0, 65536] {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.c",
            &MAIN
                .replace("int value(int x);", "int observer(void); int value(int x);")
                .replace("value(argc)", "value(argc) + observer()"),
            FLAGS,
        );
        let observer = t.obj("observer.c", &format!("__attribute__((used,section(\".debug_padding\"))) static const char pad[{padding}] = {{}};\n__attribute__((weak)) int maybe(void) {{ return 1; }}\n__attribute__((weak)) int observer(void) {{ return 7; }}\n"), FLAGS);
        let alias = t.path("alias.o");
        std::fs::hard_link(&observer, &alias).unwrap();
        let base = "int spare(void) { return 1; } int value(int x) { return x + 2; } const char *greet(void) { return \"hi\"; }\n";
        let lib = t.obj("lib.c", base, FLAGS);
        let inputs = [main, lib, observer, alias];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        // A name the edit newly uses is one the two define, in a section
        // the link dropped: they are read, and are one mapping.
        let uses = "__attribute__((weak)) int maybe(void); int value(int x) { return x + 2 + (maybe ? maybe() : 0); }";
        t.obj("lib.c", &base.replace("int value(int x) { return x + 2; }", uses), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert!(log.contains("shares an input mapping"), "{log}");
        assert_runs_like_fresh(&t, &inputs, &log, "full");
    }
}

/// A new shared-library import requires a full link whether the edit also
/// makes previously dropped writable data live or only changes code.
#[test]
fn writable_additions_do_not_bypass_new_binding_checks() {
    if !elf_x86_64_host() {
        return;
    }
    for writable in [true, false] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let util = t.obj(
            "util.c",
            "static int zeros[4]; int tally(int x) { zeros[x & 3] += x; return zeros[x & 3]; }\n",
            FLAGS,
        );
        let greet = "const char *greet(void) { return \"hi\"; }\n";
        // A patch adds an import, but does not drop the image's last use
        // of one: the binding check an edit must still meet here.
        let uses = "#include <stdlib.h>\nint value(int x) { return x + (getenv(\"BALD_REFUSAL_UNSET\") != 0); }\n";
        let lib = t.obj("lib.c", &format!("{uses}{greet}"), FLAGS);
        let inputs = [main, lib, util];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        let extra = if writable { " + tally(x)" } else { "" };
        t.obj("lib.c", &format!("int tally(int); int value(int x) {{ return x{extra}; }}\n{greet}"), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert!(
            log.contains("an import lost its last strong reference")
                || log.contains("getenv loses its last import reference")
                || writable && log.contains("early writable-data refusal"),
            "{log}"
        );
        assert_runs_like_fresh(&t, &inputs, &log, "full");
    }
}

/// A hidden reference that comes or goes changes no visibility a full link
/// would give, where the image shows the name hidden already; one to a
/// default definition would hide it, and one that goes may export it.
#[test]
fn hidden_references_come_and_go_without_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    for exported in [false, true] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let util = t.obj(
            "util.c",
            "__attribute__((visibility(\"hidden\"))) int helper(int x) { return x + 5; }\n\
             int other(int x) { return helper(x) * 2; }\n",
            FLAGS,
        );
        let lib = |declared: &str, body: &str| {
            format!(
                "int other(int);\n{declared}\nint value(int x) {{ return {body}; }}\n\
                 const char *greet(void) {{ return \"hi\"; }}\n"
            )
        };
        let hidden = "__attribute__((visibility(\"hidden\"))) int helper(int);";
        t.obj("lib.c", &lib(hidden, "other(x) + helper(x)"), FLAGS);
        let inputs = [main, t.path("lib.o"), util];
        let relink = |t: &TestDir| {
            let mut command = driver(t, "cc");
            command.args(LINK).args(exported.then_some("-Wl,--export-dynamic")).arg("-o").arg(t.path("out"));
            let out = command.args(&inputs).env("BALD_CACHE", t.path("cache")).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let runs = |t: &TestDir, expected: &str| {
            assert_eq!(stdout(&t.path("out"), &[]), format!("hi {expected}\n"));
        };
        assert_eq!(route(&relink(&t)), "full");
        runs(&t, "18");
        // Without the reference `helper` is hidden still, by its definition.
        // A link that exports every default name writes hidden names as
        // plain locals, which do not show that: the object that defines
        // it does.
        t.obj("lib.c", &lib("", "other(x) + 1"), FLAGS);
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{log}");
        runs(&t, "13");
        // A reference that comes finds `helper` hidden: the image says so,
        // or the object that defines it does.
        t.obj("lib.c", &lib(hidden, "other(x) + helper(x)"), FLAGS);
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{log}");
        runs(&t, "18");
        // Hiding `other`, which the image holds default, is a full link's.
        t.obj(
            "lib.c",
            &lib("__attribute__((visibility(\"hidden\"))) int other(int);", "other(x) + 2").replacen(
                "int other(int);\n",
                "",
                1,
            ),
            FLAGS,
        );
        let log = relink(&t);
        assert_eq!(route(&log), "full", "{log}");
        assert!(log.contains("undefined visibility"), "{log}");
        runs(&t, "14");
    }
}

/// A program that calls each function its arguments name, found as a
/// plugin would find it: by name, in what the image exports.
const LOOKUP: &str = r#"
#include <dlfcn.h>
#include <stdio.h>
int value(int x);
int main(int argc, char **argv) {
    void *self = dlopen(NULL, RTLD_NOW);
    fprintf(stdout, "%d", value(argc));
    for (int i = 1; i < argc; i++) {
        int (*found)(int) = (int (*)(int))dlsym(self, argv[i]);
        fprintf(stdout, " %s=%d", argv[i], found ? found(i) : -1);
    }
    fputc('\n', stdout);
    return 0;
}
"#;

#[test]
fn exported_functions_come_and_go_without_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    for gc in [false, true] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", LOOKUP, FLAGS);
        let lib = |extra: &[(&str, i32)]| {
            let mut source = "int value(int x) { return x + 1; }\n".to_owned();
            for (name, add) in extra {
                source += &format!("int {name}(int x) {{ return x * 2 + {add}; }}\n");
            }
            source
        };
        t.obj("lib.c", &lib(&[("first", 100)]), FLAGS);
        let inputs = [main, t.path("lib.o")];
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            command.args(["-pie", "-rdynamic", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]);
            command.args(gc.then_some("-Wl,--gc-sections")).arg("-o").arg(t.path(image)).args(&inputs);
            let cached = image == "out";
            let out = command.env("BALD_CACHE", if cached { t.path("cache") } else { "0".into() }).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let asked = ["first", "second", "third_function", "value", "absent"];
        let patched = |t: &TestDir, expected: &str| {
            let log = relink(t, "out");
            assert_eq!(route(&log), "replace", "{log}");
            relink(t, "fresh");
            assert_loads_like(&t.path("out"), &t.path("fresh"));
            assert_eq!(stdout(&t.path("out"), &asked), expected, "{log}");
            assert_eq!(stdout(&t.path("fresh"), &asked), expected);
        };
        assert_eq!(route(&relink(&t, "out")), "full");
        assert_eq!(stdout(&t.path("out"), &asked), "7 first=102 second=-1 third_function=-1 value=5 absent=-1\n");
        // Two names more: the tables that say what is exported move.
        t.obj("lib.c", &lib(&[("first", 100), ("second", 200), ("third_function", 300)]), FLAGS);
        patched(&t, "7 first=102 second=204 third_function=306 value=5 absent=-1\n");
        // One fewer and one changed, in the tables where they moved.
        t.obj("lib.c", &lib(&[("second", 201), ("third_function", 300)]), FLAGS);
        patched(&t, "7 first=-1 second=205 third_function=306 value=5 absent=-1\n");
        // Enough names at once to fill every chain of the hash table.
        let names: Vec<String> = (0..300).map(|i| format!("generated_{i}")).collect();
        let mut many: Vec<(&str, i32)> = names.iter().map(|name| (name.as_str(), 7)).collect();
        many.push(("first", 100));
        t.obj("lib.c", &lib(&many), FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        let all: Vec<&str> = names.iter().map(String::as_str).chain(asked).collect();
        let found = stdout(&t.path("out"), &all);
        assert!(found.starts_with("307 generated_0=9 generated_1=11 "), "{found}");
        assert!(found.ends_with(" generated_299=607 first=702 second=-1 third_function=-1 value=305 absent=-1\n"));
        // The image is one a full link of the same inputs could follow.
        t.obj("lib.c", &lib(&[("first", 100)]), FLAGS);
        patched(&t, "7 first=102 second=-1 third_function=-1 value=5 absent=-1\n");
    }
}

#[test]
fn a_patch_changes_only_the_exports_its_link_says_it_may() {
    if !elf_x86_64_host() {
        return;
    }
    let lib = |names: &[&str]| {
        let mut source = "int value(int x) { return x + 1; }\n".to_owned();
        for name in names {
            source += &format!("int {name}(int x) {{ return x * 2 + 100; }}\n");
        }
        source
    };
    let asked = ["listed", "unlisted", "used"];
    for (policy, verdict, found) in [
        // A dynamic list exports the name it lists and no other.
        ("list", "replace", "5 listed=102 unlisted=-1 used=-1\n"),
        // A version script that names a version gives each export one: a
        // full link's to write.
        ("script", "full", "5 listed=102 unlisted=104 used=-1\n"),
    ] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", LOOKUP, FLAGS);
        t.obj("lib.c", &lib(&[]), FLAGS);
        let inputs = [main, t.path("lib.o")];
        std::fs::write(t.path("list"), "{ listed; };\n").unwrap();
        std::fs::write(t.path("script"), "NAMED { global: *; };\n").unwrap();
        let relink = |t: &TestDir| {
            let mut command = driver(t, "cc");
            command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path("out"));
            if policy == "list" {
                command.arg(format!("-Wl,--dynamic-list={}", t.path("list").display()));
            } else {
                command.arg("-rdynamic").arg(format!("-Wl,--version-script={}", t.path("script").display()));
            }
            let out = command.args(&inputs).env("BALD_CACHE", t.path("cache")).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        assert_eq!(route(&relink(&t)), "full");
        t.obj("lib.c", &lib(&["listed", "unlisted"]), FLAGS);
        let log = relink(&t);
        assert_eq!(route(&log), verdict, "{log}");
        assert_eq!(stdout(&t.path("out"), &asked), found, "{log}");
    }
    // A shared library that uses an export keeps it: without it a full
    // link decides what becomes of the library's reference.
    let mut t = TestDir::new();
    let main = t.obj("main.c", LOOKUP, FLAGS);
    t.obj("lib.c", &lib(&["used", "unlisted"]), FLAGS);
    let plugin = t.obj("plugin.c", "int used(int);\nint plugin(int x) { return used(x); }\n", &["-fPIC"]);
    output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("libplugin.so")).arg(&plugin), "plugin");
    let inputs = [main, t.path("lib.o"), t.path("libplugin.so")];
    let relink = |t: &TestDir| {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-rdynamic", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        let out = command.arg(t.path("out")).args(&inputs).env("BALD_CACHE", t.path("cache")).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t)), "full");
    t.obj("lib.c", &lib(&["used"]), FLAGS);
    let log = relink(&t);
    assert_eq!(route(&log), "replace", "{log}");
    t.obj("lib.c", &lib(&[]), FLAGS);
    let log = relink(&t);
    assert_eq!(route(&log), "full", "{log}");
    assert!(log.contains("a shared library uses used, which goes"), "{log}");
}

/// A link with no policy for exports exports what a shared library names.
/// An object with such an export may gain a definition none names, which
/// stays unexported; one a library names takes a full link.
#[test]
fn an_object_with_an_export_gains_definitions_no_library_names() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "int plugin(int);\nint main(int argc, char **argv) { return plugin(argc) == 0; }\n";
    let main = t.obj("main.c", main, FLAGS);
    let lib = |more: &str| format!("int used(int x) {{ return x * 3; }}\n{more}");
    t.obj("lib.c", &lib(""), FLAGS);
    let plugin = "int used(int);\n__attribute__((weak)) int late(int);\nint plugin(int x) { return used(x) + (late ? late(x) : 0); }\n";
    let plugin = t.obj("plugin.c", plugin, &["-fPIC"]);
    output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("libplugin.so")).arg(&plugin), "plugin");
    let inputs = [main, t.path("lib.o"), t.path("libplugin.so")];
    let relink = |t: &TestDir, cold: bool| {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-Wl,-rpath,$ORIGIN", "-o"]);
        let (image, cache) = if cold { (t.path("fresh"), "0".into()) } else { (t.path("out"), t.path("cache")) };
        let out = command.arg(&image).args(&inputs).env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, false)), "full");
    t.obj("lib.c", &lib("int unnamed_by_any_library(int x) { return x + 1; }\n"), FLAGS);
    let log = relink(&t, false);
    assert_eq!(route(&log), "replace", "{log}");
    relink(&t, true);
    assert_loads_like(&t.path("out"), &t.path("fresh"));
    t.obj("lib.c", &lib("int late(int x) { return x + 2; }\n"), FLAGS);
    let log = relink(&t, false);
    assert_eq!(route(&log), "full", "{log}");
    assert!(log.contains("the image would export late to a shared library"), "{log}");
}

#[test]
fn a_shared_librarys_thread_local_is_read_through_a_slot() {
    if !elf_x86_64_host() {
        return;
    }
    // Initial-exec as a PIE's code reads it; general-dynamic, as a static
    // library built for shared use does, is a full link's.
    for model in ["-fPIE", "-fPIC"] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let shared = t.obj(
            "shared.c",
            "__thread int counter = 40;\n__thread int other = 2;\nint bump(void) { return ++counter; }\n",
            &["-fPIC"],
        );
        output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("libshared.so")).arg(&shared), "library");
        // A patch adds no import: `keeper` has the image read both already.
        let keeper = t.obj(
            "keeper.c",
            "extern __thread int counter, other;\nint bump(void);\n\
             int keep(void) { return counter; }\nint unused(void) { return other + bump(); }\n",
            FLAGS,
        );
        let flags: Vec<&str> = FLAGS.iter().copied().filter(|flag| *flag != "-fPIE").chain([model]).collect();
        let lib = |body: &str| {
            format!(
                "extern __thread int counter, other;\nint bump(void);\nint keep(void);\n\
                 int value(int x) {{ return {body}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n"
            )
        };
        t.obj("lib.c", &lib("x + keep()"), &flags);
        let inputs = [main, t.path("lib.o"), keeper, t.path("libshared.so")];
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
            command.arg(format!("-Wl,-rpath,{}", t.path("").display())).args(&inputs);
            let cached = image == "out";
            let out = command.env("BALD_CACHE", if cached { t.path("cache") } else { "0".into() }).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        assert_eq!(route(&relink(&t, "out")), "full");
        assert_eq!(stdout(&t.path("out"), &[]), "hi 41\n");
        for (body, expected) in [
            ("x + counter + bump()", "hi 82\n"),
            ("x + counter + other + bump() + keep()", "hi 125\n"),
            ("x + other", "hi 3\n"),
        ] {
            t.obj("lib.c", &lib(body), &flags);
            let log = relink(&t, "out");
            // A general-dynamic access calls `__tls_get_addr` in a full
            // link, which imports it from the loader: that is not a
            // patch's to add.
            let verdict = if model == "-fPIE" { "replace" } else { "full" };
            assert_eq!(route(&log), verdict, "{model} {body}: {log}");
            relink(&t, "fresh");
            assert_loads_like(&t.path("out"), &t.path("fresh"));
            assert_eq!(stdout(&t.path("out"), &[]), expected, "{model} {body}");
            assert_eq!(stdout(&t.path("fresh"), &[]), expected, "{model} {body}");
        }
    }
}

#[test]
fn objects_built_without_function_sections_or_unwind_tables_are_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // One `.text` whose functions call each other where the assembler put
    // them, `.debug_frame` in place of `.eh_frame`, name tables and macros.
    let flags = ["-O0", "-fPIE", "-g3", "-ggnu-pubnames", "-fno-asynchronous-unwind-tables", "-fno-exceptions"];
    let lib = |extra: &str, body: &str| {
        format!(
            "static int depth(int x) {{ return x <= 0 ? 0 : 1 + depth(x - 1); }}\n{extra}\n\
             int value(int x) {{ return {body}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("", "depth(x) + 1"), &flags);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 2\n");
    for (extra, body) in [
        ("int added(int x) { return depth(x) * 3; }", "added(x) + depth(x + 4) + 1"),
        ("int added(int x) { return depth(x) * 5; }\nint more(int x) { return added(x) + 2; }", "more(x) + depth(x)"),
        ("", "depth(x) + 7"),
    ] {
        t.obj("lib.c", &lib(extra, body), &flags);
        let (image, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        // Each function's frame description is the one for where it is now.
        let frames = Command::new("readelf").arg("--debug-dump=frames").arg(&image).output().unwrap();
        let frames = String::from_utf8_lossy(&frames.stdout).into_owned();
        let symbols = Command::new("nm").arg(&image).output().unwrap();
        let value = String::from_utf8_lossy(&symbols.stdout)
            .lines()
            .find_map(|line| line.strip_suffix(" T value").map(str::to_owned))
            .expect("value is defined");
        let described = frames.lines().filter(|line| line.contains(&format!("pc={value}.."))).count();
        assert!(described <= 1, "{frames}");
    }
}

#[test]
fn an_objects_initializers_keep_their_place_among_the_others() {
    if !elf_x86_64_host() {
        return;
    }
    for pie in ["-pie", "-no-pie"] {
        let model = if pie == "-pie" { "-fPIE" } else { "-fno-pie" };
        let flags = ["-O0", model, "-fasynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections"];
        let mut t = TestDir::new();
        // Each object's constructor multiplies or adds: the order shows.
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nextern int state;\nint value(int);\n\
             __attribute__((constructor)) static void first(void) { state += 1; }\n\
             int main(int argc, char **argv) { (void)argv; printf(\"%d %d\\n\", state, value(argc)); return 0; }\n",
            &flags,
        );
        let last = t.obj(
            "last.c",
            "extern int state;\n__attribute__((constructor)) static void third(void) { state *= 10; }\n",
            &flags,
        );
        let lib = |constructors: &str, body: &str| {
            format!("int state = 1;\n{constructors}\nint value(int x) {{ return {body}; }}\n")
        };
        let second = |by: i32| format!("__attribute__((constructor)) static void second(void) {{ state *= {by}; }}");
        t.obj("lib.c", &lib(&second(3), "x + 1"), &flags);
        let inputs = [main, t.path("lib.o"), last];
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            command.args([pie, "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
            let cached = image == "out";
            let cache = if cached { t.path("cache") } else { "0".into() };
            let out = command.args(&inputs).env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let check = |t: &TestDir, verdict: &str, expected: &str| {
            let log = relink(t, "out");
            assert_eq!(route(&log), verdict, "{pie}: {log}");
            relink(t, "fresh");
            assert_loads_like(&t.path("out"), &t.path("fresh"));
            assert_eq!(stdout(&t.path("out"), &[]), expected, "{pie}: {log}");
            assert_eq!(stdout(&t.path("fresh"), &[]), expected);
        };
        check(&t, "full", "60 2\n");
        // The constructor changes and its function moves: its entry in
        // the array is still between the other two.
        t.obj("lib.c", &lib(&second(5), "x + state"), &flags);
        check(&t, "replace", "100 101\n");
        t.obj("lib.c", &lib(&second(7), "x + 2"), &flags);
        check(&t, "replace", "140 3\n");
        // One more or one fewer takes a full link to order.
        let two = format!("{}\n__attribute__((constructor)) static void extra(void) {{ state += 4; }}", second(7));
        t.obj("lib.c", &lib(&two, "x + 2"), &flags);
        check(&t, "full", "180 3\n");
        t.obj("lib.c", &lib("", "x + 2"), &flags);
        check(&t, "full", "20 3\n");
    }
}

/// GNU ld's symbol table names an import with its version, and LLD's
/// without: a patch that adds one names it as the image's link would.
#[test]
fn a_patch_names_a_new_import_as_the_images_linker_does() {
    if !elf_x86_64_host() {
        return;
    }
    for lld in [false, true] {
        let mut t = TestDir::new();
        let main = "int value(int);\nint main(int argc, char **argv) { (void)argv; return value(argc); }\n";
        let inputs = [t.obj("main.c", main, FLAGS), t.path("lib.o")];
        t.obj("lib.c", "int value(int x) { volatile int y = x; return y + 1; }\n", FLAGS);
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            if lld {
                bald_as(&t.path("bdir"), "ld.lld");
                command.arg("-fuse-ld=lld");
            }
            command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]);
            let cache = if image == "out" { t.path("cache") } else { "0".into() };
            let out = command.arg("-o").arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        assert_eq!(route(&relink(&t, "out")), "full");
        t.obj("lib.c", "#include <stdio.h>\nint value(int x) { puts(\"edited\"); return x + 1; }\n", FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        let named = |image: &str| {
            let symbols = bald_test_support_base::elf_tools::readelf_stdout(&["-sW"], &t.path(image));
            let table = symbols.split("'.symtab'").nth(1).unwrap_or_default();
            let name = table.lines().filter_map(|line| line.split_whitespace().nth(7)).find(|n| n.starts_with("puts"));
            name.map(str::to_owned)
        };
        assert_eq!(named("out"), named("fresh"));
        assert_eq!(named("out").is_some_and(|name| name.contains('@')), !lld);
    }
}

#[test]
fn a_patch_imports_what_its_objects_newly_use() {
    if !elf_x86_64_host() {
        return;
    }
    let main = "int value(int);\nint main(int argc, char **argv) { (void)argv; return value(argc); }\n";
    // Position-independent, so that data a library defines is read
    // through the GOT and not copied into the image.
    let flags = ["-O0", "-fPIC", "-fasynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections"];
    let printing = "#include <math.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n\
        __attribute__((weak)) int abs(int);\n__attribute__((weak)) int defined_nowhere(int);\n\
        int value(int x) {\n    char text[64];\n    volatile double root = 16.0 * x;\n\
        snprintf(text, sizeof text, \"%s %d\", getenv(\"BALD_TEST_UNSET\") ? \"set\" : \"unset\", x);\n\
        puts(text);\n    fprintf(stdout, \"%d %d %d\\n\", abs ? abs(-7) : 0, defined_nowhere ? 1 : 0, (int)sqrt(root));\n\
        return (int)strlen(text);\n}\n";
    for needed in [true, false] {
        let mut t = TestDir::new();
        let inputs = [t.obj("main.c", main, &flags), t.path("lib.o")];
        t.obj("lib.c", "int value(int x) { volatile int y = x; return y + 1; }\n", &flags);
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            // Exporting, so that the imports are numbered among other symbols.
            command.args(["-pie", "-rdynamic", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]);
            // Without it the link drops the math library, which nothing uses yet.
            command.args(needed.then_some("-Wl,--no-as-needed")).arg("-o").arg(t.path(image)).args(&inputs).arg("-lm");
            let cached = image == "out";
            let out = command.env("BALD_CACHE", if cached { t.path("cache") } else { "0".into() }).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let run = |t: &TestDir, image: &str| {
            let out = Command::new(t.path(image)).env("LD_BIND_NOW", "1").output().unwrap();
            (out.status.code(), String::from_utf8_lossy(&out.stdout).into_owned())
        };
        assert_eq!(route(&relink(&t, "out")), "full");
        assert_eq!(run(&t, "out"), (Some(2), String::new()));
        // Functions, a variable, a weak reference, a library the image
        // loads but used nothing of, and versions it did not require.
        t.obj("lib.c", printing, &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), if needed { "replace" } else { "full" }, "{log}");
        assert_eq!(log.contains("sqrt is in a library the image does not load"), !needed, "{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(run(&t, "out"), (Some(7), "unset 1\n7 0 4\n".to_owned()), "{log}");
        assert_eq!(run(&t, "out"), run(&t, "fresh"));
        if !needed {
            continue;
        }
        // The loader's tables are as a full link's: every import with its
        // binding and the version its library defines it with, and the
        // versions required of each library.
        let listed = |t: &TestDir, image: &str| {
            let read = |arguments: &[&str]| {
                let out = Command::new("readelf").args(arguments).arg(t.path(image)).output().unwrap();
                String::from_utf8_lossy(&out.stdout).into_owned()
            };
            let mut lines: Vec<String> = (read(&["--dyn-syms", "-W"]).lines())
                .filter(|line| line.contains(" UND ") && !line.contains(" LOCAL "))
                .filter_map(|line| {
                    Some(format!("{} {}", line.split_whitespace().nth(4)?, line.split_whitespace().nth(7)?))
                })
                .collect();
            let versions = read(&["-V", "-W"]);
            let required = versions.lines().filter(|line| line.contains("File: ") || line.contains("Name: "));
            lines.extend(required.map(|line| line.split_whitespace().skip(1).take(3).collect::<Vec<_>>().join(" ")));
            lines.sort();
            lines
        };
        assert_eq!(listed(&t, "out"), listed(&t, "fresh"));
        assert!(listed(&t, "out").iter().any(|line| line == "WEAK defined_nowhere"), "{:?}", listed(&t, "out"));
        // What is loaded with the image may define the name nothing did.
        let late = t.obj("late.c", "int defined_nowhere(int x) { return x; }\n", &["-fPIC"]);
        output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("late.so")).arg(&late), "library");
        let preloaded = Command::new(t.path("out")).env("LD_PRELOAD", t.path("late.so")).output().unwrap();
        assert_eq!(String::from_utf8_lossy(&preloaded.stdout), "unset 1\n7 1 4\n");
        // One more, in the tables where the last patch left them.
        let more = "return (int)strtol(text + 6, 0, 10) + 33 + (int)strlen(text);";
        t.obj("lib.c", &printing.replace("return (int)strlen(text);", more), &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(run(&t, "out"), (Some(41), "unset 1\n7 0 4\n".to_owned()), "{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(listed(&t, "out"), listed(&t, "fresh"));
        // Nothing uses them any more: the patch takes its imports out, and
        // the versions only they required.
        t.obj("lib.c", "int value(int x) { volatile int y = x; return y + 3; }\n", &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(run(&t, "out"), (Some(4), String::new()));
        assert_eq!(listed(&t, "out"), listed(&t, "fresh"));
        assert!(!listed(&t, "out").iter().any(|line| line.contains("puts") || line.contains("GLIBC_2.4")));
        // And puts them back.
        t.obj("lib.c", printing, &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
        assert_eq!(run(&t, "out"), (Some(7), "unset 1\n7 0 4\n".to_owned()), "{log}");
        assert_eq!(listed(&t, "out"), listed(&t, "fresh"));
    }
}

#[test]
fn assembly_that_may_read_where_it_runs_leaves_no_jump_behind() {
    if !elf_x86_64_host() {
        return;
    }
    // `value` calls a local routine the assembler binds without a
    // relocation. Compiled code may do that and leave a jump where it was;
    // assembly may be using the return address, so its section moves whole
    // and what calls it is laid out again, to call it where it is.
    let assembly = |pad: usize, add: i32| {
        format!(
            ".text\n.globl value\n.type value,@function\nvalue:\n  endbr64\n  call helper\n  add ${add}, %eax\n{}  ret\n\
             .type helper,@function\nhelper:\n  mov %edi, %eax\n  ret\n.size value, .-value\n\
             .section .note.GNU-stack,\"\",@progbits\n",
            "  nop\n".repeat(pad)
        )
    };
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let greet = t.obj("greet.c", "const char *greet(void) { return \"hi\"; }\n", FLAGS);
    let assemble = |t: &TestDir, text: &str| {
        std::fs::write(t.path("lib.s"), text).unwrap();
        output_ok(driver(t, "cc").arg("-c").arg(t.path("lib.s")).arg("-o").arg(t.path("lib.o")), "assemble");
    };
    assemble(&t, &assembly(0, 1));
    let inputs = [main, t.path("lib.o"), greet];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 2\n");
    // Grown past its place, `value` would have to move.
    assemble(&t, &assembly(64, 5));
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("1 added from unchanged inputs"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 6\n");
}

#[test]
fn the_loader_view_tells_images_apart() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let plain = t.obj("plain.c", "int value(int x) { return x; }\nconst char *greet(void) { return \"hi\"; }\n", FLAGS);
    let other = t.obj(
        "other.c",
        "#include <stdlib.h>\n__thread int counter;\n__attribute__((weak)) int nowhere(int);\n\
         __attribute__((constructor)) static void start(void) { counter = 1; }\n\
         int value(int x) { return x + counter + (getenv(\"BALD_UNSET\") != 0) + (nowhere ? 1 : 0); }\n\
         const char *greet(void) { return \"hi\"; }\n",
        FLAGS,
    );
    let (image, _) = link(&t, &[main.clone(), plain], true);
    let view = loader_view(&image);
    for expected in [
        "dynamic NEEDED Shared library: [libc.so.6]",
        "dynamic symbol puts@GLIBC_2.2.5 FUNC GLOBAL DEFAULT undefined",
        "version libc.so.6 GLIBC_2.2.5 none",
        "segment GNU_STACK RW",
        "segment INTERP",
        "relocation binds puts@GLIBC_2.2.5",
        "Type: DYN (Position-Independent Executable file)",
    ] {
        assert!(view.iter().any(|line| line == expected), "no {expected:?} in {view:#?}");
    }
    std::fs::rename(&image, t.path("plain")).unwrap();
    let (image, _) = link(&t, &[main, other], true);
    let (plain, other) = (loader_view(&t.path("plain")), loader_view(&image));
    let more: Vec<&String> = other.iter().filter(|line| !plain.contains(line)).collect();
    for expected in [
        "dynamic symbol getenv@GLIBC_2.2.5 FUNC GLOBAL DEFAULT undefined",
        "dynamic symbol nowhere NOTYPE WEAK DEFAULT undefined",
        "relocation binds getenv@GLIBC_2.2.5",
        "relocation binds nowhere",
        "segment TLS 0x000004 0x4",
    ] {
        assert!(more.iter().any(|line| *line == expected), "no {expected:?} in {more:#?}");
    }
}

#[test]
fn a_definition_that_turns_weak_is_chosen_again() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // Two definitions of `pick`: the strong one wins. Once it is weak too,
    // the first in the link does, which only a full link finds.
    let first = t.obj("first.c", "__attribute__((weak, noinline)) int pick(int x) { return x + 10; }\n", FLAGS);
    let lib = |attribute: &str, add: i32| {
        format!(
            "{attribute} int pick(int x) {{ return x + {add}; }}\n\
             int value(int x) {{ return pick(x); }}\nconst char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("__attribute__((noinline))", 20), FLAGS);
    let inputs = [main, first, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 21\n");
    // Still strong: it stays the image's.
    t.obj("lib.c", &lib("__attribute__((noinline))", 30), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_ne!(route(&log), "full", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 31\n");
    t.obj("lib.c", &lib("__attribute__((weak, noinline))", 40), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("a definition that may have turned weak"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 11\n");
}

#[test]
fn a_newly_used_name_binds_to_the_definition_a_link_chooses() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // Two definitions of `pick`, the weak one first and hidden, which
    // hides the name: an exporting link then holds it as a local, and a
    // patch finds its definition in the inputs. The strong one is the
    // link's choice.
    let weak = t.obj(
        "weak.c",
        "__attribute__((weak, visibility(\"hidden\"), noinline)) int pick(int x) { return x + 10; }\n\
         int through_weak(int x) { return pick(x); }\n",
        FLAGS,
    );
    let strong = t.obj("strong.c", "__attribute__((noinline)) int pick(int x) { return x + 20; }\n", FLAGS);
    let lib = |body: &str| {
        format!("int pick(int);\nint value(int x) {{ return {body}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n")
    };
    t.obj("lib.c", &lib("x + 1"), FLAGS);
    let inputs = [main, t.path("lib.o"), weak, strong];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-rdynamic"], "out", image, &inputs);
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 2\n");
    t.obj("lib.c", &lib("pick(x)"), FLAGS);
    let log = relink(&t, "out");
    relink(&t, "fresh");
    assert_eq!(stdout(&t.path("fresh"), &[]), "hi 21\n");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 21\n", "{log}");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

#[test]
fn a_thread_locals_alignment_is_the_blocks() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // The same sixteen bytes, aligned to 4, to 64 and to 4 again: the
    // loader aligns each thread's block as the image says, and pads it.
    let lib = |aligned: &str, add: i32| {
        format!(
            "{aligned} __thread int counter[4] = {{1, 2, 3, 4}};\n\
             int value(int x) {{ return counter[x & 3] + {add} + (int)((unsigned long)counter & 63); }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib("", 0), FLAGS);
    let inputs = [main, t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    // Only the code changes: the block is what it was.
    t.obj("lib.c", &lib("", 100), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_ne!(route(&log), "full", "{log}");
    for (aligned, add) in [("_Alignas(64)", 200), ("", 300)] {
        t.obj("lib.c", &lib(aligned, add), FLAGS);
        // The loader aligns each thread's block as the image says: the
        // template is laid out afresh, with the alignment a full link's has.
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    let aligned = Command::new(t.path("out")).output().unwrap();
    assert!(aligned.status.success());
}

/// What follows the thread-local template in memory starts at the address
/// of its zero-filled part, which takes no room there: a changed object's
/// relocated constants at such an address are not thread-local data of its
/// own, and its edit leaves each thread's block, and the objects that have
/// part in it, alone.
#[test]
fn what_shares_the_zeroed_templates_addresses_is_not_thread_local_data() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let other = t.obj("other.c", "__thread char zeros[512];\nchar *zero(void) { return zeros; }\n", FLAGS);
    let lib = |add: i32| {
        format!(
            "char *zero(void);\n__thread int seed = 7;\n\
             static const char *const names[] = {{\"a\", \"b\"}};\n\
             int value(int x) {{ return seed + zero()[x & 1] + names[x & 1][0] + {add}; }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    t.obj("lib.c", &lib(0), FLAGS);
    let inputs = [main, t.path("lib.o"), other];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for add in [100, 200] {
        t.obj("lib.c", &lib(add), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        // Laid out afresh, the template takes the other object with it.
        assert!(!log.contains("1 objects changed, 1 added"), "{log}");
    }
}

#[test]
fn a_changed_objects_weak_hidden_copy_yields_to_the_strong_one() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // The changed object holds the weak hidden `pick` itself. An exporting
    // link wrote the strong one as a local, so the image has no global of
    // the name: the patch must not take the changed object's copy for it.
    // Each change adds a function, which re-places the object.
    let weak = |add: i32| {
        let extra = if add == 0 { "" } else { "int extra_weak(int x) { return pick(x) * 3; }\n" };
        format!(
            "__attribute__((weak, visibility(\"hidden\"), noinline)) int pick(int x) {{ return x + 10; }}\n\
             int through_weak(int x) {{ return pick(x) + {add}; }}\n{extra}"
        )
    };
    t.obj("weak.c", &weak(0), FLAGS);
    let strong = t.obj("strong.c", "__attribute__((noinline)) int pick(int x) { return x + 20; }\n", FLAGS);
    // Another changed object calls it by name.
    let lib = |add: i32| {
        let extra = if add == 0 { "" } else { "int extra_lib(int x) { return pick(x) * 5; }\n" };
        format!(
            "int through_weak(int);\nint pick(int);\n\
             int value(int x) {{ return through_weak(x) + pick(x) + {add}; }}\n\
             const char *greet(void) {{ return \"hi\"; }}\n{extra}"
        )
    };
    t.obj("lib.c", &lib(0), FLAGS);
    let inputs = [main, t.path("lib.o"), t.path("weak.o"), strong];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-rdynamic"], "out", image, &inputs);
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 42\n");
    t.obj("weak.c", &weak(100), FLAGS);
    t.obj("lib.c", &lib(1000), FLAGS);
    let log = relink(&t, "out");
    relink(&t, "fresh");
    assert_eq!(stdout(&t.path("fresh"), &[]), "hi 1142\n");
    assert_eq!(stdout(&t.path("out"), &[]), "hi 1142\n", "{log}");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

/// A global whose data outgrows its place moves, and the unchanged objects
/// that read it are laid out again: nothing forwards a read of data.
#[test]
fn grown_data_moves_with_the_objects_that_read_it() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\n\
         extern int table[]; extern int count; extern char zeroed[]; extern int zeros;\n\
         extern int *third; int doubled(void); int *where(void); int plugin(void);\n\
         int *kept = table;\n\
         int main(void) {\n\
           int sum = 0, clear = 1;\n\
           for (int i = 0; i < count; i++) sum += table[i];\n\
           for (int i = 0; i < zeros; i++) clear &= zeroed[i] == 0;\n\
           printf(\"%d %d %d %d %d %d %d\\n\", sum, doubled(), *third, kept[1], where() == table, clear, plugin());\n\
           return 0;\n\
         }\n",
        FLAGS,
    );
    let other = t.obj(
        "other.c",
        "extern int table[]; extern int count;\n\
         int *third = &table[2];\n\
         int doubled(void) { int sum = 0; for (int i = 0; i < count; i++) sum += 2 * table[i]; return sum; }\n",
        FLAGS,
    );
    // A shared library reads the table by name, through the image's export.
    let plugin = t.obj("plugin.c", "extern int table[]; int plugin(void) { return table[0] * 1000; }\n", &["-fPIC"]);
    output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("libplugin.so")).arg(&plugin), "plugin");
    let data = |values: &[i32], zeros: usize| {
        let values: Vec<String> = values.iter().map(i32::to_string).collect();
        format!(
            "int table[] = {{{}}};\nint count = sizeof table / sizeof *table;\n\
             char zeroed[{zeros}];\nint zeros = {zeros};\nint *where(void) {{ return table; }}\n",
            values.join(", ")
        )
    };
    t.obj("data.c", &data(&[1, 2, 3], 8), FLAGS);
    let inputs = [main, other, t.path("data.o"), t.path("libplugin.so")];
    let relink = |t: &TestDir, image: &str, more: &[&str]| {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-rdynamic", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-Wl,-rpath,$ORIGIN"]);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.args(more).arg("-o").arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).output();
        let out = out.unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out", &[])), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "6 12 3 2 1 1 1000\n");
    // Grown, grown again, and shrunk: initialized and zero-filled data.
    for (values, zeros, says) in [
        (&[7, 2, 3, 4, 5, 6][..], 8, "27 54 3 2 1 1 7000\n"),
        (&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12][..], 4096, "78 156 3 2 1 1 1000\n"),
        (&[4, 5, 6][..], 16, "15 30 6 5 1 1 4000\n"),
    ] {
        t.obj("data.c", &data(values, zeros), FLAGS);
        let log = relink(&t, "out", &[]);
        assert_eq!(route(&log), "replace", "{log}");
        relink(&t, "fresh", &[]);
        assert_eq!(stdout(&t.path("fresh"), &[]), says);
        assert_eq!(stdout(&t.path("out"), &[]), says, "{log}");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
    }
    // Another name the link gave the data would be left where it was.
    let alias = ["-Wl,--defsym=alias=table"];
    t.obj("data.c", &data(&[1, 2, 3], 8), FLAGS);
    assert_eq!(route(&relink(&t, "out", &alias)), "full");
    t.obj("data.c", &data(&[1, 2, 3, 4, 5, 6, 7, 8, 9], 8), FLAGS);
    let log = relink(&t, "out", &alias);
    assert!(log.contains("a name the link itself refers to would move"), "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "45 90 3 2 1 1 1000\n");
}

/// An object's hidden definition hides the name for the whole link, even
/// where another object's wins. When that view goes, a full link exports
/// the name again; while another object still hides it, nothing changes.
#[test]
fn a_dropped_hidden_definition_no_longer_hides_the_name() {
    if !elf_x86_64_host() {
        return;
    }
    for still_hidden in [false, true] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let strong = t.obj("strong.c", "__attribute__((noinline)) int pick(int x) { return x + 20; }\n", FLAGS);
        let hides = "__attribute__((weak, visibility(\"hidden\"), noinline)) int pick(int x) { return x + 10; }\n";
        let other = t.obj("other.c", &format!("{}int other(int x) {{ return pick(x); }}\n", hides), FLAGS);
        let lib = |hidden: bool, add: i32| {
            format!(
                "{}int value(int x) {{ return x + {add}; }}\n\
                 const char *greet(void) {{ return \"hi\"; }}\nint extra{add}(int x) {{ return x; }}\n",
                if hidden { hides } else { "" }
            )
        };
        t.obj("lib.c", &lib(true, 0), FLAGS);
        let mut inputs = vec![main, t.path("lib.o"), strong];
        inputs.extend(still_hidden.then_some(other));
        let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-rdynamic"], "out", image, &inputs);
        assert_eq!(route(&relink(&t, "out")), "full");
        t.obj("lib.c", &lib(false, 100), FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), if still_hidden { "replace" } else { "full" }, "{log}");
        assert_eq!(log.contains("pick loses the view that hid it"), !still_hidden, "{log}");
        relink(&t, "fresh");
        assert_eq!(stdout(&t.path("out"), &[]), "hi 101\n", "{log}");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
    }
}

/// A version script that keeps a few names global and makes the rest
/// local: the image holds those as plain locals, which a patch finds
/// through the link's records, exports only what the script keeps, and
/// writes the rest local again.
#[test]
fn a_version_scripts_local_names_are_found_and_stay_local() {
    if !elf_x86_64_host() {
        return;
    }
    for flavour in ["ld", "ld.lld"] {
        let clang = available("clang");
        if flavour == "ld.lld" && !clang {
            continue;
        }
        let mut t = TestDir::new();
        bald_as(t.dir.path(), "ld.lld");
        std::fs::write(t.path("script"), "{ global: keep*; local: *; };\n").unwrap();
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nint value(int); int shared(int); int keep_shared(int);\n\
             int main(void) { printf(\"%d\\n\", value(1) + shared(1) + keep_shared(1)); return 0; }\n",
            FLAGS,
        );
        // Two objects define `shared` and `keep_shared` weakly: the first
        // one's wins, which the script makes local.
        let twin = "__attribute__((weak, noinline)) int shared(int x) { return x + 7; }\n\
                    __attribute__((weak, noinline)) int keep_shared(int x) { return x + 9; }\n";
        let first = t.obj("first.c", &format!("{twin}int first(int x) {{ return shared(x); }}\n"), FLAGS);
        let lib = |body: &str, more: &str| {
            format!(
                "{twin}int helper(int x) {{ return x * 2; }}\n\
                 __attribute__((visibility(\"hidden\"))) int hidden(int x) {{ return x * 3; }}\n\
                 __attribute__((visibility(\"protected\"))) int guarded(int x) {{ return x * 5; }}\n\
                 int keep_value(int x) {{ return x + 1; }}\n\
                 int first(int); int keep_more(int); int more(int);\n\
                 int value(int x) {{ return {body}; }}\n{more}"
            )
        };
        t.obj("lib.c", &lib("helper(x) + hidden(x) + guarded(x)", ""), FLAGS);
        let inputs = [main, first, t.path("lib.o")];
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, if flavour == "ld" { "cc" } else { "clang" });
            if flavour == "ld.lld" {
                command.arg("-fuse-ld=lld").arg(format!("--ld-path={}", t.path("ld.lld").display()));
            }
            command.args(["-pie", "-rdynamic", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork"]);
            command.arg(format!("-Wl,--version-script={}", t.path("script").display()));
            let cache = if image == "out" { t.path("cache") } else { "0".into() };
            let out = command.arg("-o").arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        assert_eq!(route(&relink(&t, "out")), "full");
        assert_eq!(stdout(&t.path("out"), &[]), "28\n");
        // New names the script keeps and makes local, a call to another
        // object's local-made name, and then all of them gone again.
        for (body, more, says) in [
            (
                "helper(x) + hidden(x) + guarded(x) + keep_more(x) + more(x) + first(x) + shared(x)",
                "int keep_more(int x) { return x + 100; }\nint more(int x) { return x + 1000; }\n\
                 int keep_data[3] = {1, 2, 3};\nint data[3] = {4, 5, 6};\n",
                "1146\n",
            ),
            ("helper(x) + hidden(x) + guarded(x) + 1", "", "29\n"),
        ] {
            t.obj("lib.c", &lib(body, more), FLAGS);
            let log = relink(&t, "out");
            assert_eq!(route(&log), "replace", "{flavour}: {log}");
            relink(&t, "fresh");
            assert_eq!(stdout(&t.path("fresh"), &[]), says);
            assert_eq!(stdout(&t.path("out"), &[]), says, "{flavour}: {log}");
            assert_loads_like(&t.path("out"), &t.path("fresh"));
        }
    }
}

/// One object without the CET property note leaves the image without it,
/// though every other object has it. A changed object whose note is what
/// it was changes nothing in what the link merges; one that gains the
/// note may, and links in full.
#[test]
fn an_unchanged_property_note_merges_as_it_did() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let noted = [FLAGS, &["-fcf-protection=full"]].concat();
    let plain = [FLAGS, &["-fcf-protection=none"]].concat();
    let main = t.obj("main.c", MAIN, &noted);
    let bare = t.obj("bare.c", "int bare(int x) { return x; }\n", &plain);
    let lib = |add: i32| {
        format!(
            "int value(int x) {{ return x + {add}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n\
             int more{add}(int x) {{ return x; }}\n"
        )
    };
    t.obj("lib.c", &lib(1), &noted);
    let inputs = [main, t.path("lib.o"), bare];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &lib(2), &noted);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // Without the note it is one more object that keeps the property off.
    t.obj("lib.c", &lib(3), &plain);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    // With it again, it may have been the last one without.
    t.obj("lib.c", &lib(4), &noted);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("changed GNU properties need a full link"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "full");
}

/// A GNU link that exports dynamically writes a hidden name local with its
/// visibility cleared, so the image does not show what a hidden reference
/// that goes leaves behind. The other objects do: while one still hides
/// the name the patch is made, and when the reference was the only view
/// that hid it, the name is global and exported again, in a full link.
#[test]
fn a_dropped_hidden_reference_is_judged_by_the_other_views() {
    if !elf_x86_64_host() {
        return;
    }
    for hidden_definition in [true, false] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let attribute = if hidden_definition { "__attribute__((visibility(\"hidden\"))) " } else { "" };
        let helper = t.obj("helper.c", &format!("{attribute}int helper(int x) {{ return x + 20; }}\n"), FLAGS);
        let lib = |calls: bool, add: i32| {
            let (declared, body) = if calls {
                ("__attribute__((visibility(\"hidden\"))) int helper(int);\n", "helper(x)")
            } else {
                ("", "x + 20")
            };
            format!(
                "{declared}int value(int x) {{ return {body} + {add}; }}\n\
                 const char *greet(void) {{ return \"hi\"; }}\nint extra{add}(int x) {{ return x; }}\n"
            )
        };
        t.obj("lib.c", &lib(true, 0), FLAGS);
        let inputs = [main, t.path("lib.o"), helper];
        let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-rdynamic"], "out", image, &inputs);
        assert_eq!(route(&relink(&t, "out")), "full");
        t.obj("lib.c", &lib(false, 100), FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), if hidden_definition { "replace" } else { "full" }, "{log}");
        relink(&t, "fresh");
        assert_eq!(stdout(&t.path("out"), &[]), "hi 121\n", "{log}");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
    }
}

/// A thread-local that comes, changes shape or goes changes every thread's
/// block, and on x86-64 each variable's offset from the block's end. The
/// template is laid out afresh, with every object that has or reads
/// thread-local data, to the size and alignment a full link gives it.
#[test]
fn thread_locals_come_and_go_with_a_template_laid_out_afresh() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\n#include <pthread.h>\n\
         extern __thread int counter; int bump(int); int other(void); int more(void);\n\
         static void *run(void *p) { counter = 100; return (void *)(long)(bump(1) + other() + more()); }\n\
         int main(void) {\n  pthread_t thread; void *result; counter = 5;\n\
           pthread_create(&thread, 0, run, 0); pthread_join(thread, &result);\n\
           printf(\"%d %ld %d %d\\n\", bump(2), (long)result, other(), more());\n  return 0;\n}\n",
        FLAGS,
    );
    let other = t.obj(
        "other.c",
        "__thread int counter = 1; static __thread char tag[3] = {7, 8, 9}; __thread long zero;\n\
         int other(void) { return tag[1] + (int)zero; }\n",
        FLAGS,
    );
    let lib = |declared: &str, added: &str, more: &str| {
        format!(
            "extern __thread int counter;\n{declared}\nint bump(int x) {{ counter += x; return counter {added}; }}\n\
             int more(void) {{ return {more}; }}\n"
        )
    };
    t.obj("lib.c", &lib("", "", "0"), FLAGS);
    let inputs = [main, t.path("lib.o"), other];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "7 109 8 0\n");
    for (declared, added, more, says) in [
        (
            "static __thread int mine = 40; _Alignas(32) __thread char wide[5];",
            "+ mine++ + wide[0]",
            "mine",
            "47 190 8 40\n",
        ),
        ("static __thread long mine = 40;", "+ (int)mine++", "(int)mine", "47 190 8 40\n"),
        ("", "", "0", "7 109 8 0\n"),
    ] {
        t.obj("lib.c", &lib(declared, added, more), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_eq!(stdout(&t.path("out"), &[]), says, "{log}");
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        // The template is where the loader protects it once it has
        // relocated the image, as a full link's is.
        let segments = Command::new("readelf").args(["-W", "-l"]).arg(t.path("out")).output().unwrap();
        let segments = String::from_utf8_lossy(&segments.stdout).into_owned();
        let extent = |kind: &str| {
            let row = segments.lines().find(|line| line.trim_start().starts_with(kind)).expect(kind);
            let hex = |field: usize| {
                u64::from_str_radix(row.split_whitespace().nth(field).unwrap().trim_start_matches("0x"), 16).unwrap()
            };
            (hex(2), hex(2) + hex(4))
        };
        let (template, protected) = (extent("TLS"), extent("GNU_RELRO"));
        assert!(protected.0 <= template.0 && template.1 <= protected.1, "{template:x?} in {protected:x?}");
    }
}

/// A slot a patch makes for one object is that object's: it goes when the
/// object changes again. Another object patched in between does not read
/// it, though it holds the address the object wants: it gets its own.
#[test]
fn a_slot_a_patch_made_for_one_object_is_not_read_by_another() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let pic = [FLAGS, &["-fPIC"]].concat();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\n#include <dlfcn.h>\n\
         int main(void) {\n\
           void *library = dlopen(\"libuse.so\", RTLD_NOW);\n\
           if (!library) return 1;\n\
           int (*first)(int) = dlsym(library, \"first\");\n\
           int (*second)(int) = dlsym(library, \"second\");\n\
           if (!first || !second) return 2;\n\
           int a = first(1), b = second(2);\n\
           if (dlclose(library)) return 3;\n\
           printf(\"%d %d\\n\", a, b); return 0;\n}\n",
        FLAGS,
    );
    // An export of the library's own: what reads it loads its address
    // from a slot the loader fills, and at first nothing reads it.
    let unit = |name: &str, reads: bool, add: i32| {
        let read = if reads { " + shared_value" } else { "" };
        format!("extern int shared_value;\nint {name}(int x) {{ return x + {add}{read}; }}\n")
    };
    t.obj("value.c", "int shared_value = 500;\n", &pic);
    t.obj("first.c", &unit("first", false, 10), &pic);
    t.obj("second.c", &unit("second", false, 20), &pic);
    let inputs = [t.path("value.o"), t.path("first.o"), t.path("second.o")];
    let relink = |t: &TestDir| {
        let mut command = driver(t, "cc");
        command.args(["-shared", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        let out = command.arg(t.path("libuse.so")).args(&inputs).env("BALD_CACHE", t.path("cache")).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t)), "full");
    let mut program = driver(&t, "cc");
    // Release the library with dlclose before the child exits. A completed
    // process can leave its final mapped-file release pending beyond wait,
    // which correctly refuses the next patch's exclusive output lease.
    program.arg("-o").arg(t.path("program")).arg(&main).arg("-ldl");
    program.args(["-Wl,-rpath,$ORIGIN", "-Wl,--no-fork"]);
    output_ok(&mut program, "program");
    assert_eq!(stdout(&t.path("program"), &[]), "11 22\n");
    // The first object reads it, then the second too, then the first no more.
    for (name, reads, add, says) in [
        ("first", true, 10, "511 22\n"),
        ("second", true, 20, "511 522\n"),
        ("first", false, 30, "31 522\n"),
        ("second", true, 40, "31 542\n"),
    ] {
        t.obj(&format!("{name}.c"), &unit(name, reads, add), &pic);
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(stdout(&t.path("program"), &[]), says, "{log}");
    }
}

/// A link that takes one member of a name, and not the first of that name,
/// reads that member in a patch: one that lays the thread-local template
/// out again gives the member's function the data's new offset.
#[test]
fn a_member_taken_alone_of_its_name_is_the_one_a_patch_reads() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |t: &mut TestDir, count: usize| {
        let values = (1..=count).map(|value| value.to_string()).collect::<Vec<_>>().join(", ");
        let source = format!(
            "#include <stdio.h>\n__thread int block[{count}] = {{ {values} }};\nint reads(void);\n\
             int main(void) {{ printf(\"%d %d\\n\", reads(), block[{count} - 1]); return 0; }}\n"
        );
        t.obj("main.c", &source, FLAGS)
    };
    let archive = t.path("liblib.a");
    for (directory, source) in [
        ("a", "int unused(int x) { return x + 1; }\n"),
        ("b", "extern __thread int block[];\nint reads(void) { return block[0]; }\n"),
    ] {
        std::fs::create_dir_all(t.path(directory)).unwrap();
        let object = t.obj("util.c", source, FLAGS);
        std::fs::rename(object, t.path(directory).join("util.o")).unwrap();
    }
    let mut ar = Command::new("ar");
    ar.arg("qcs").arg(&archive).args(["a", "b"].map(|directory| t.path(directory).join("util.o")));
    output_ok(&mut ar, "pack archive");
    let inputs = [main(&mut t, 2), archive];
    let (image, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    assert_eq!(stdout(&image, &[]), "1 2\n");
    main(&mut t, 23);
    let (image, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&image, &[]), "1 23\n", "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, route(&log));
}

/// A library of objects from several directories holds members of one
/// name. Each is told from the others by its place among them, and an edit
/// of any member is patched: of one that shares its name, of the first of
/// the name, and of one that does not.
#[test]
fn members_of_one_name_are_told_apart() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint first(int); int second(int); int third(int); int other(int);\n\
         int main(void) { printf(\"%d %d %d %d\\n\", first(1), second(1), third(1), other(1)); return 0; }\n",
        FLAGS,
    );
    let archive = t.path("liblib.a");
    // Three `util.o`, each from a directory of its own, and one `other.o`.
    let unit = |t: &mut TestDir, directory: &str, name: &str, add: i32| {
        std::fs::create_dir_all(t.path(directory)).unwrap();
        let source = format!("int {name}(int x) {{ volatile int y = x + {add}; return y; }}\n");
        let object = t.obj("util.c", &source, FLAGS);
        std::fs::rename(object, t.path(directory).join("util.o")).unwrap();
    };
    let pack = |t: &TestDir| {
        let _ = std::fs::remove_file(&archive);
        let mut ar = Command::new("ar");
        // `q` appends: `r` would replace the member of the same name.
        ar.arg("qcs").arg(&archive).arg(t.path("other.o"));
        ar.args(["a", "b", "c"].map(|directory| t.path(directory).join("util.o")));
        output_ok(&mut ar, "pack archive");
    };
    t.obj("other.c", "int other(int x) { return x - 1; }\n", FLAGS);
    for (directory, name, add) in [("a", "first", 10), ("b", "second", 20), ("c", "third", 30)] {
        unit(&mut t, directory, name, add);
    }
    pack(&t);
    let inputs = [main, archive.clone()];
    let (image, log) = link(&t, &inputs, false);
    assert_eq!(route(&log), "full");
    assert_eq!(stdout(&image, &[]), "11 21 31 0\n");
    let edits = [
        ("b", "second", 200, "11 201 31 0\n"),
        ("a", "first", 100, "101 201 31 0\n"),
        ("c", "third", 3, "101 201 4 0\n"),
    ];
    for (directory, name, add, says) in edits {
        unit(&mut t, directory, name, add);
        pack(&t);
        let (image, log) = link(&t, &inputs, false);
        assert!(matches!(route(&log), "patch" | "replace"), "{directory}: {log}");
        assert_eq!(stdout(&image, &[]), says, "{directory}: {log}");
        assert_runs_like_fresh(&t, &inputs, &log, route(&log));
    }
    // And of the member no other is named as.
    t.obj("other.c", "int other(int x) { volatile int y = x * 9; return y; }\n", FLAGS);
    pack(&t);
    let (image, log) = link(&t, &inputs, false);
    assert!(matches!(route(&log), "patch" | "replace"), "{log}");
    assert_eq!(stdout(&image, &[]), "101 201 4 9\n", "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, route(&log));
}

/// A build whose patches were refused links some times without a try. All
/// of those links but the last are made as links no patch is asked of,
/// which keep nothing for one; the last keeps it, and the next is patched.
#[test]
fn links_no_patch_is_tried_for_keep_nothing_for_one_but_the_last() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    // Each edit adds a function: none is patched where the last was.
    let lib = |add: i32| {
        let more: String = (0..add).map(|k| format!("int more{k}(int x) {{ return x * {k}; }}\n")).collect();
        let sum: String = (0..add).map(|k| format!(" + more{k}(x)")).collect();
        format!("{more}int value(int x) {{ return x{sum}; }} const char *greet(void) {{ return \"hi\"; }}")
    };
    t.obj("lib.c", &lib(2), FLAGS);
    let inputs = [main, t.path("lib.o")];
    // As a build's links are: the attempts spaced by how the last went.
    let relink = |t: &TestDir, cold: bool| {
        let image = t.path(if cold { "fresh" } else { "out" });
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-o").arg(&image).args(&inputs).env_remove("BALD_INTERNAL_REPLACE_SPACING");
        let out = command.env("BALD_CACHE", if cold { "0".into() } else { t.path("cache") }).output().unwrap();
        assert_success(&out);
        (image, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    assert_eq!(route(&relink(&t, false).1), "full");
    // Five refusals, and three links not to try.
    let record: Vec<u8> = [5u32, 3, 1, 0, 0].iter().flat_map(|word| word.to_le_bytes()).collect();
    std::fs::write(t.path("cache.elf-refused"), record).unwrap();
    let says = ["resting: 2 more links", "resting: 1 more link before", "were refused: 0 more links", ""];
    for (add, said) in (3..).zip(says) {
        t.obj("lib.c", &lib(add), FLAGS);
        let (image, log) = relink(&t, false);
        assert!(log.contains(said), "{add}: {log}");
        // Each is a link in full, and the one after the last is patched.
        assert_eq!(route(&log), if add == 6 { "replace" } else { "full" }, "{add}: {log}");
        assert_eq!(log.contains("incremental re-place"), add >= 5, "{add}: {log}");
        let (fresh, _) = relink(&t, true);
        assert_eq!(stdout(&image, &[]), stdout(&fresh, &[]), "{add}: {log}");
        assert_loads_like(&image, &fresh);
    }
}

/// The copy kept of a large output rustc drives is made in the file the
/// output before it was, once cargo's name for that file has gone: it is
/// the output's bytes in a file of its own, and the next link patches it.
#[cfg(target_os = "linux")]
#[test]
fn the_copy_of_a_large_output_is_kept_in_the_file_the_last_one_was() {
    use std::os::unix::fs::MetadataExt as _;

    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let rustc_main = rustc_main(&mut t);
    let lib =
        |add: i32| format!("int value(int x) {{ return x + {add}; }} const char *greet(void) {{ return \"hi\"; }}");
    t.obj("lib.c", &lib(2), FLAGS);
    let inputs = [rustc_main, t.path("lib.o")];
    // Pages of 64 MiB: the output is some of them, mostly holes.
    let link = |t: &TestDir, cold: bool| {
        let image = t.path(if cold { "fresh" } else { "out" });
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-Wl,-z,max-page-size=0x4000000").arg("-o").arg(&image).args(&inputs);
        let out = command.env("BALD_CACHE", if cold { "0".into() } else { t.path("cache") }).output().unwrap();
        assert_success(&out);
        (image, String::from_utf8_lossy(&out.stderr).into_owned())
    };
    let (image, log) = link(&t, false);
    assert_eq!(route(&log), "full");
    assert!(std::fs::metadata(&image).unwrap().len() >= 64 << 20);
    let (kept, uplifted) = (t.path("cache.output"), t.path("uplifted"));
    let inode = |path: &std::path::Path| std::fs::metadata(path).unwrap().ino();
    let mut reused = Vec::new();
    for add in 3..7 {
        // cargo names the output; the compiler deletes it for the next link,
        // which this patches the copy for. cargo's name for the output
        // before goes with every second link here before the copy is made.
        let last = inode(&image);
        std::fs::hard_link(&image, &uplifted).unwrap();
        std::fs::remove_file(&image).unwrap();
        if add % 2 == 0 {
            std::fs::remove_file(&uplifted).unwrap();
        }
        t.obj("lib.c", &lib(add), FLAGS);
        let (_, log) = link(&t, false);
        assert!(matches!(route(&log), "patch" | "replace"), "{log}");
        let (fresh, _) = link(&t, true);
        assert_eq!(stdout(&image, &[]), stdout(&fresh, &[]));
        assert_loads_like(&image, &fresh);
        assert_eq!(std::fs::read(&kept).unwrap(), std::fs::read(&image).unwrap(), "{log}");
        assert_ne!(inode(&kept), inode(&image));
        if add % 2 != 0 {
            // What cargo names is not written.
            assert_ne!(inode(&kept), last);
            assert_ne!(std::fs::read(&uplifted).unwrap(), std::fs::read(&image).unwrap());
            std::fs::remove_file(&uplifted).unwrap();
        } else {
            reused.push(inode(&kept) == last);
        }
    }
    // Each time, where the file system grants a lease; or never.
    assert!(reused.iter().all(|&again| again) || reused.iter().all(|&again| !again), "{reused:?}");
    assert!(reused[0] || std::env::var_os("BALD_TEST_SPARE").is_none(), "the old output's file was not used");
}

/// A function another object's identical one was folded into stays where
/// it is when its object, unchanged, is laid out again for data that
/// moved: the bytes are the other's too. It is named there once, and the
/// next patch, which lays the object out again, leaves the bytes alone.
#[test]
fn a_function_others_were_folded_into_stays_through_two_patches() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.obj(
        "main.c",
        "#include <stdio.h>\nint same_b(void); int same_c(void); int reads(void); int size(void);\n\
         int main(void) { printf(\"%d %d %d %d\\n\", same_b(), same_c(), reads(), size()); return 0; }\n",
        FLAGS,
    );
    t.obj("b.c", "extern int table[];\nint same_b(void) { return 7; }\nint reads(void) { return table[1]; }\n", FLAGS);
    t.obj("c.c", "int same_c(void) { return 7; }\n", FLAGS);
    let table = |count: usize| {
        format!("int table[{count}] = {{ 3, {count} }};\nint size(void) {{ return sizeof table / sizeof *table; }}\n")
    };
    t.obj("a.c", &table(2), FLAGS);
    let inputs = [t.path("main.o"), t.path("b.o"), t.path("c.o"), t.path("a.o")];
    let relink = |t: &TestDir| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-Wl,--icf=all").arg("-o").arg(t.path("out")).args(&inputs);
        let out = command.env("BALD_CACHE", t.path("cache")).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t)), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "7 7 2 2\n");
    for count in [4000, 9000] {
        t.obj("a.c", &table(count), FLAGS);
        let log = relink(&t);
        assert_eq!(route(&log), "replace", "{log}");
        assert!(log.contains("1 added from unchanged inputs"), "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), format!("7 7 {count} {count}\n"), "{log}");
        let names = output_ok(Command::new("readelf").arg("-sW").arg(t.path("out")), "readelf");
        let named = String::from_utf8_lossy(&names.stdout).lines().filter(|line| line.ends_with(" same_b")).count();
        assert_eq!(named, 1, "{log}");
    }
}

/// A function of a changed object that another object's identical one was
/// folded into keeps its name where it is: the patch does not lay it out
/// again, and the name the image has for it is the only one.
#[test]
fn a_changed_objects_function_others_were_folded_into_keeps_its_name() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.obj(
        "main.c",
        "#include <stdio.h>\nint same_b(void); int same_c(void); int value(int);\n\
         int main(void) { printf(\"%d %d %d\\n\", same_b(), same_c(), value(1)); return 0; }\n",
        FLAGS,
    );
    let edited = |add: i32| format!("int same_b(void) {{ return 7; }}\nint value(int x) {{ return x + {add}; }}\n");
    t.obj("b.c", &edited(1), FLAGS);
    t.obj("c.c", "int same_c(void) { return 7; }\n", FLAGS);
    let inputs = [t.path("main.o"), t.path("b.o"), t.path("c.o")];
    let relink = |t: &TestDir| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-Wl,--icf=all").arg("-o").arg(t.path("out")).args(&inputs);
        let out = command.env("BALD_CACHE", t.path("cache")).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t)), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "7 7 2\n");
    for add in [40, 500, 6000] {
        // A constant of another width: the function is laid out again.
        t.obj("b.c", &edited(add).replace("x + ", "x * 3 + x / 2 + "), FLAGS);
        let log = relink(&t);
        assert_ne!(route(&log), "full", "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), format!("7 7 {}\n", 3 + add), "{log}");
        let names = output_ok(Command::new("readelf").arg("-sW").arg(t.path("out")), "readelf");
        let names = String::from_utf8_lossy(&names.stdout).into_owned();
        // (A link in full leaves a folded function's own name out.)
        assert_eq!(names.lines().filter(|line| line.ends_with(" same_b")).count(), 1, "{log}");
    }
}

/// A shared library is re-placed. Its default-visibility exports may be
/// defined by whatever is loaded before it, so its own references to them
/// go through slots and procedure linkage entries the loader binds: a
/// patch keeps to that, for the exports the image has and the ones it adds.
#[test]
fn a_shared_library_is_re_placed_with_its_exports_interposable() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let pic = [FLAGS, &["-fPIC"]].concat();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint api(int); int twice(int); extern int counter; int added(int) __attribute__((weak));\n\
         int main(void) { counter += 1; printf(\"%d %d %d\\n\", api(1), twice(2), added ? added(3) : -1); return 0; }\n",
        FLAGS,
    );
    let first = t.obj("first.c", "int api(int x) { return 1000 + x; }\n", &pic);
    output_ok(driver(&t, "cc").arg("-shared").arg("-o").arg(t.path("libfirst.so")).arg(&first), "library");
    let lib = |add: i32, more: &str, length: usize| {
        format!(
            "int counter = 3; static int own = 4; int table[{length}] = {{5}};\n\
             __attribute__((visibility(\"hidden\"))) int helper(int x) {{ return x + own + table[0]; }}\n\
             int api(int x) {{ return helper(x) + counter + {add}; }}\nint twice(int x) {{ return api(x) * 2; }}\n{more}\n"
        )
    };
    t.obj("lib.c", &lib(0, "", 1), &pic);
    let inputs = [t.path("lib.o")];
    let relink =
        |t: &TestDir, image: &str| driver_relink(t, &["-shared", "-Wl,-soname,libuse.so"], "libuse.so", image, &inputs);
    assert_eq!(route(&relink(&t, "libuse.so")), "full");
    // Child exit can precede the kernel's final mapped-file release. Keep
    // all compiler, loader, and readelf readers off the inode being patched.
    let snapshot = |t: &TestDir| {
        let dir = tempfile::tempdir_in(t.dir.path()).unwrap();
        std::fs::copy(t.path("libuse.so"), dir.path().join("libuse.so")).unwrap();
        dir
    };
    let initial = snapshot(&t);
    let mut program = driver(&t, "cc");
    program.arg("-o").arg(t.path("program")).arg(&main).arg(initial.path().join("libuse.so"));
    program.arg("-Wl,--no-fork");
    output_ok(&mut program, "program");
    // Alone, and with a library loaded first that defines `api`.
    let runs = |t: &TestDir| {
        let image = snapshot(t);
        let run = |preload: bool| {
            let mut command = Command::new(t.path("program"));
            command.env("LD_LIBRARY_PATH", image.path());
            if preload {
                command.env("LD_PRELOAD", t.path("libfirst.so"));
            }
            let out = command.output().unwrap();
            assert_success(&out);
            String::from_utf8(out.stdout).unwrap()
        };
        format!("{}{}", run(false), run(true))
    };
    assert_eq!(runs(&t), "14 30 -1\n1001 2004 -1\n");
    for (add, more, length, says) in [
        (10, "", 1, "24 50 -1\n1001 2004 -1\n"),
        // A new export that calls old ones, new data, a pointer to an export.
        (
            20,
            "int added(int x) { return twice(x) + counter + helper(x); }\nint fresh = 9; int *to = &counter;",
            1,
            "34 70 88\n1001 2004 2022\n",
        ),
        // The new export goes, and exported data grows out of its place.
        (30, "", 9, "44 90 -1\n1001 2004 -1\n"),
        (40, "int added(int x) { return twice(x); }", 9, "54 110 112\n1001 2004 2006\n"),
    ] {
        t.obj("lib.c", &lib(add, more, length), &pic);
        let log = relink(&t, "libuse.so");
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(runs(&t), says, "{log}");
        relink(&t, "fresh.so");
        let observed = snapshot(&t);
        assert_loads_like(&observed.path().join("libuse.so"), &t.path("fresh.so"));
    }
    // Its thread-locals are found by module and offset, where the loader
    // is told they are: one more is a full link's to tell it of.
    t.obj("lib.c", &lib(50, "__thread int each = 1; int added(int x) { return each + x; }", 9), &pic);
    let log = relink(&t, "libuse.so");
    assert!(log.contains("the image has no thread-local segment to lay out again"), "{log}");
    assert_eq!(runs(&t), "64 130 4\n1001 2004 4\n", "{log}");
}

/// A link that folds identical sections is re-placed. The image does not
/// show what was folded into what, so the full link records it. A changed
/// function that others were folded into leaves its old bytes to them and
/// goes elsewhere with no jump from there: the objects that name it are
/// laid out again. The patch folds nothing anew, which `--icf=all` allows.
#[test]
fn a_folding_link_is_re_placed_around_what_it_folded() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint a1(int); int a2(int); int b1(int); int b2(int); int c1(int);\n\
         int main(void) { printf(\"%d %d %d %d %d\\n\", a1(1), a2(2), b1(3), b2(4), c1(5)); return 0; }\n",
        FLAGS,
    );
    // `b1` and `b2` are `a1` and `a2` again: one copy of each is kept.
    let b = t.obj(
        "b.c",
        "int b1(int x) { return x * 7 + 1; }\nint b2(int x) { return x * 9 + 2; }\n\
         int c1(int x) { return b1(x) + 100; }\n",
        FLAGS,
    );
    let a = |add: i32, more: &str| {
        format!("int a1(int x) {{ return x * 7 + {add}; }}\nint a2(int x) {{ return x * 9 + 2; }}\n{more}\n")
    };
    t.obj("a.c", &a(1, ""), FLAGS);
    let inputs = [main, t.path("a.o"), b];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-Wl,--icf=all"], "out", image, &inputs);
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "8 20 22 38 136\n");
    for (add, more, says) in [
        (5, "int extra(int x) { return a2(x) + 1; }", "12 20 22 38 136\n"),
        (6, "int extra(int x) { return a1(x) + 2; }", "13 20 22 38 136\n"),
        (1, "", "8 20 22 38 136\n"),
    ] {
        t.obj("a.c", &a(add, more), FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), says, "{log}");
        relink(&t, "fresh");
        assert_eq!(stdout(&t.path("fresh"), &[]), says);
        bald_test_support_incremental::loader_view::loads_like_folded(&t.path("out"), &t.path("fresh")).unwrap();
    }
}

/// An object whose relocation tables are compact (`SHT_CREL`, as Chromium's
/// are) is re-placed by them, as it is by `SHT_RELA` ones: read as no
/// relocations at all, its code would be placed as the assembler left it.
#[test]
fn an_object_with_compact_relocation_tables_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let lib = |extra: &str, body: &str| {
        format!(
            "extern int printf(const char *, ...);\nstatic int twice(int x) {{ return x * 2; }}\n{extra}\n\
             int value(int x) {{ return {body}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    for unwind in ["-fasynchronous-unwind-tables", "-fno-asynchronous-unwind-tables"] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let flags = ["-O0", "-fPIE", "-ffunction-sections", unwind];
        let compact = |t: &mut TestDir, source: &str| {
            let object = t.obj("lib.c", source, &flags);
            bald_test_support_incremental::crel::rela_to_crel(&object);
            object
        };
        let inputs = [main, compact(&mut t, &lib("", "twice(x) + 1"))];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        for (extra, body) in [
            ("int added(int x) { return twice(x) * 3 + (printf(\"\") != 0); }", "added(x) + twice(x + 4) + 1"),
            ("", "twice(x) + 7"),
        ] {
            compact(&mut t, &lib(extra, body));
            let (_, log) = link(&t, &inputs, false);
            assert_runs_like_fresh(&t, &inputs, &log, "replace");
        }
    }
}

/// A function the link folded into another object's stays folded while it
/// is what the image has there, though the patch places the string it
/// returns again: the two are still one function, as a full link has them.
#[test]
fn a_folded_function_that_reads_a_constant_stays_folded() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    // Optimized, the compiler puts the text where equal ones are merged.
    let flags = ["-O1", "-fPIE", "-fasynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections"];
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nconst char *a1(void); const char *b1(void); int a2(int);\n\
         const char *(*volatile first)(void) = a1, *(*volatile second)(void) = b1;\n\
         int main(void) { printf(\"%s %d %d\\n\", a1(), first == second, a2(2)); return 0; }\n",
        &flags,
    );
    // The first of the two is the one kept: `a1` is folded into `b1`.
    let b = t.obj("b.c", "const char *b1(void) { return \"one folded text\"; }\n", &flags);
    let a = |add: i32| {
        format!("const char *a1(void) {{ return \"one folded text\"; }}\nint a2(int x) {{ return x + {add}; }}\n")
    };
    t.obj("a.c", &a(1), &flags);
    let inputs = [main, b, t.path("a.o")];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-pie", "-Wl,--icf=all"], "out", image, &inputs);
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "one folded text 1 3\n");
    for add in [5, 9] {
        t.obj("a.c", &a(add), &flags);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), format!("one folded text 1 {}\n", 2 + add), "{log}");
        relink(&t, "fresh");
        bald_test_support_incremental::loader_view::loads_like_folded(&t.path("out"), &t.path("fresh")).unwrap();
    }
}

const TABLE_MAIN: &str = "#include <stdio.h>\nextern int __start_mytab[], __stop_mytab[]; int value(int); int other(int);\n\
     int main(void) { int sum = 0; for (int *e = __start_mytab; e < __stop_mytab; e++) sum += *e;\n\
     printf(\"%d %d %d %d\\n\", (int)(__stop_mytab - __start_mytab), sum, value(1), other(2)); return 0; }\n";

/// A link that collects unused sections keeps a table's members by what
/// refers to them, and records one chain of references to each. An edit
/// to an object on no chain cannot take a member away, and is re-placed;
/// an edit to one on a chain links in full.
#[test]
fn a_collecting_links_table_keeps_its_members_through_an_unrelated_edit() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", TABLE_MAIN, FLAGS);
    let member = t.obj("member.c", "__attribute__((section(\"mytab\"))) int first = 5, second = 6;\n", FLAGS);
    let other = |add: i32| format!("int other(int x) {{ return x + {add}; }}\n");
    let lib = |add: i32| format!("int value(int x) {{ return x + {add}; }}\n");
    t.obj("other.c", &other(1), FLAGS);
    t.obj("lib.c", &lib(10), FLAGS);
    let inputs = [main, member, t.path("other.o"), t.path("lib.o")];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "2 11 11 3\n");
    for add in [2, 3] {
        t.obj("other.c", &format!("{}int more{add}(int x) {{ return x; }}\n", other(add)), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    // `main` is what refers to the table.
    t.obj("main.c", &TABLE_MAIN.replace("value(1)", "value(2)").replace("sum = 0", "sum = 1, grown = 0"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_ne!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "2 12 12 5\n");
}

/// Under `-z start-stop-gc` a member is kept only by a reference to what
/// is in it. An edit that takes the last one away, through a function of
/// another object, links in full, and the table is one member shorter;
/// an edit beside the chain is re-placed.
#[test]
fn an_edit_that_stops_reaching_a_table_member_links_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", TABLE_MAIN, FLAGS);
    let member = t.obj("member.c", "__attribute__((section(\"mytab\"))) int first = 5;\n", FLAGS);
    let reached = t.obj(
        "reached.c",
        "__attribute__((section(\"mytab\"))) int second = 6;\nint touch(void) { return second; }\n\
         extern int first; int keep(void) { return first; }\n",
        FLAGS,
    );
    let other = |add: i32| format!("int keep(void); int other(int x) {{ return x + {add} + keep() * 0; }}\n");
    let lib = |body: &str| format!("int touch(void); int value(int x) {{ return x + {body}; }}\n");
    t.obj("other.c", &other(1), FLAGS);
    t.obj("lib.c", &lib("touch()"), FLAGS);
    let inputs = [main, member, reached, t.path("other.o"), t.path("lib.o")];
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(LINK).args(["-Wl,-z,start-stop-gc", "-o"]);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "2 11 7 3\n");
    // `lib` reaches `second` through `touch`: without it the member goes.
    t.obj("lib.c", &lib("4"), FLAGS);
    let log = relink(&t, "out");
    assert!(log.contains("keeps a table's member"), "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "1 5 5 3\n");
    relink(&t, "fresh");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
    // Now on no chain, it is re-placed.
    t.obj("lib.c", &format!("{}int more(int x) {{ return x; }}\n", lib("9")), FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "1 5 10 3\n");
    relink(&t, "fresh");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

/// An object between `--start-lib` and `--end-lib` is loaded when a name
/// it defines is first asked for, and its initializers run from where it
/// was loaded. An edit that stops asking leaves a full link without the
/// object and its initializers, so it links in full; an edit that asks
/// for nothing else is re-placed.
#[test]
fn an_edit_that_stops_asking_for_a_lazily_loaded_object_links_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |uses: &str, add: i32| {
        format!(
            "#include <stdio.h>\nint lazy(void);\nint added{add}(int x) {{ return x + {add}; }}\n\
             int main(void) {{ printf(\"main %d\\n\", {uses} + added{add}(1)); return 0; }}\n"
        )
    };
    t.obj("main.c", &main("lazy()", 1), FLAGS);
    let lazy = t.obj(
        "lazy.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void init(void) { puts(\"init lazy\"); }\n\
         int lazy(void) { return 7; }\n",
        FLAGS,
    );
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-o").arg(t.path(image)).arg(t.path("main.o"));
        command.arg("-Wl,--start-lib").arg(&lazy).arg("-Wl,--end-lib");
        let out =
            command.env("BALD_CACHE", if image == "out" { t.path("cache") } else { "0".into() }).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "init lazy\nmain 9\n");
    t.obj("main.c", &main("lazy()", 2), FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "init lazy\nmain 10\n");
    t.obj("main.c", &main("3", 3), FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "full", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "main 7\n");
}

/// An object the command line names loads where it is named, whatever
/// asks for what it defines: an edit that first asks for one of its names
/// leaves its initializers where they were, and is re-placed.
#[test]
fn an_edit_that_first_asks_for_a_named_objects_definition_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |uses: &str, add: i32| {
        format!(
            "#include <stdio.h>\nint named(void);\nint added{add}(int x) {{ return x + {add}; }}\n\
             int main(void) {{ printf(\"main %d\\n\", {uses} + added{add}(1)); return 0; }}\n"
        )
    };
    t.obj("main.c", &main("3", 1), FLAGS);
    let named = t.obj(
        "named.c",
        "#include <stdio.h>\n__attribute__((constructor)) static void init(void) { puts(\"init named\"); }\n\
         int named(void) { return 7; }\n",
        FLAGS,
    );
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-o").arg(t.path(image)).arg(t.path("main.o")).arg(&named);
        let out =
            command.env("BALD_CACHE", if image == "out" { t.path("cache") } else { "0".into() }).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "init named\nmain 5\n");
    t.obj("main.c", &main("named()", 2), FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "init named\nmain 10\n");
    relink(&t, "fresh");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

/// Where the loader binds on the first call, an import's slot holds its
/// own entry's address until the function is called. Code a patch lays
/// out that reads the function's address reads a slot the loader fills
/// at once, as a full link gives it, and the address is the function's.
#[test]
fn an_imports_address_is_not_read_from_a_slot_bound_on_the_first_call() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#define _GNU_SOURCE\n#include <dlfcn.h>\n#include <stdio.h>\n#include <unistd.h>\nvoid *taken(void);\n\
         int main(void) { void *early = taken(), *real = dlsym(RTLD_DEFAULT, \"getppid\");\n\
         printf(\"%d %d %d\\n\", getppid() > 0, early == real, taken() == real); return 0; }\n",
        FLAGS,
    );
    t.obj("lib.c", "void *taken(void) { return 0; }\n", FLAGS);
    let inputs = [main, t.path("lib.o")];
    for binding in ["-Wl,-z,lazy", "-Wl,-z,now"] {
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            command.args(LINK).arg(binding).arg("-o").arg(t.path(image)).args(&inputs);
            let cache = if image == "out" { t.path(binding) } else { "0".into() };
            let out = command.env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        t.obj("lib.c", "void *taken(void) { return 0; }\n", FLAGS);
        assert_eq!(route(&relink(&t, "out")), "full");
        assert_eq!(stdout(&t.path("out"), &[]), "1 0 0\n");
        t.obj("lib.c", "#include <unistd.h>\nvoid *taken(void) { return (void *)getppid; }\n", FLAGS);
        let log = relink(&t, "out");
        assert_eq!(route(&log), "replace", "{log}");
        assert_eq!(stdout(&t.path("out"), &[]), "1 1 1\n", "{binding}\n{log}");
        relink(&t, "fresh");
        assert_loads_like(&t.path("out"), &t.path("fresh"));
    }
}

/// An object between `--start-lib` and `--end-lib` that the link loaded
/// is recorded as any object is. A patch then knows what it uses: a
/// definition it reads that an edit drops is not taken from under it, and
/// it is itself re-placed when it changes.
#[test]
fn a_lazily_loaded_objects_uses_are_known_to_a_patch() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint lz(void); int f(void);\nint main(void) { printf(\"%d %d\\n\", lz(), f()); return 0; }\n",
        FLAGS,
    );
    let lazy =
        |other: &str| format!("__attribute__((weak)) int g(void);\n{other}\nint lz(void) {{ return g ? g() : -1; }}\n");
    t.obj("lazy.c", &lazy(""), FLAGS);
    t.obj("lib.c", "int g(void) { return 5; }\nint f(void) { return 1; }\n", FLAGS);
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(LINK).arg("-o").arg(t.path(image)).arg(&main).arg(t.path("lib.o"));
        command.arg("-Wl,--start-lib").arg(t.path("lazy.o")).arg("-Wl,--end-lib");
        let out =
            command.env("BALD_CACHE", if image == "out" { t.path("cache") } else { "0".into() }).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "out")), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "5 1\n");
    // The lazily loaded object changes: it is laid out again.
    t.obj("lazy.c", &lazy("int more(int x) { return x + 1; }"), FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "replace", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "5 1\n");
    // What it reads goes: a patch that freed it would leave a trap there.
    t.obj("lib.c", "int f(void) { return 2; }\nint added(int x) { return x * 3; }\n", FLAGS);
    let log = relink(&t, "out");
    assert_eq!(route(&log), "full", "{log}");
    assert_eq!(stdout(&t.path("out"), &[]), "-1 2\n");
}

/// A link that collects unused sections imports a name only for a section
/// it keeps, and gives each thread a block for the thread-local data it
/// keeps. A patch keeps every definition the image has, used or not: what
/// only code a full link drops refers to is not imported for it, and an
/// edit that leaves an import or thread-local data with no other use links
/// in full.
#[test]
fn a_collecting_links_imports_follow_the_sections_it_keeps() {
    if !elf_x86_64_host() {
        return;
    }
    const PLAIN: &str = "int value(int x) { return x * 3 + 1; }\nint more(int x) { return x + 9; }\n";
    const OTHER: &str = "int other(void) { return 1; }\n";
    let cases = [
        // A new function nothing calls names an import the image lacks.
        (
            "int value(int x) { return x * 3; }\n",
            "int value(int x) { return x * 3; }\nint idle(void) { return getpgrp(); }\n",
            OTHER,
            "replace",
        ),
        // The last call to a function that uses an import goes, and the
        // function stays.
        (
            "int helper(void) { return getpgrp() > 0; }\nint value(int x) { return x * 3 + helper(); }\n",
            "int helper(void) { return getpgrp() > 0; }\nint value(int x) { return x * 3 + 1; }\nint more(int x) { return x + 9; }\n",
            OTHER,
            "full",
        ),
        // The only use left is in code of an unchanged object the link dropped.
        (
            "int value(int x) { return x * 3 + (getpgrp() > 0); }\n",
            PLAIN,
            "int other(void) { return 1; }\nint dropped(void) { return getpgrp(); }\n",
            "full",
        ),
        // An unchanged object's kept code still uses it.
        (
            "int value(int x) { return x * 3 + (getpgrp() > 0); }\n",
            PLAIN,
            "int other(void) { return getpgrp() > 0; }\n",
            "replace",
        ),
        // Thread-local data only an uncalled function reads.
        (
            "__thread int tv = 5;\nint helper(void) { return tv; }\nint value(int x) { return x * 3 + helper(); }\n",
            "__thread int tv = 5;\nint helper(void) { return tv; }\nint value(int x) { return x * 3 + 1; }\nint more(int x) { return x + 9; }\n",
            OTHER,
            "full",
        ),
    ];
    // The unchanged object is named outright, or is an archive's member.
    for ((before, after, other, verdict), archived) in cases.into_iter().flat_map(|case| [(case, false), (case, true)])
    {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nint value(int); int other(void);\nint main(void) { printf(\"%d %d\\n\", value(2), other()); return 0; }\n",
            FLAGS,
        );
        let unit = |text: &str| format!("#include <unistd.h>\n{text}");
        let mut inputs = [main, t.obj("lib.c", &unit(before), FLAGS), t.obj("other.c", &unit(other), FLAGS)];
        if archived {
            let archive = t.path("libother.a");
            output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(&inputs[2]), "pack the archive");
            inputs[2] = archive;
        }
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj("lib.c", &unit(after), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

/// A link that collects unused sections keeps a definition for what uses
/// it. An edit that leaves an unchanged object's definition with no use in
/// a section the link keeps links in full, where it would drop the
/// definition and what only that uses (here an import): whether the
/// changed object is as the full link had it or as an earlier patch placed
/// it. A definition its own object still uses stays, and the edit is
/// re-placed; as it is where what a full link would drop uses nothing the
/// loader sees.
#[test]
fn a_definition_an_edit_stops_using_is_collected_as_a_full_link_would() {
    if !elf_x86_64_host() {
        return;
    }
    const CALLS: &str = "int deep(void);\nint value(int x) { return x * 3 + deep(); }\n";
    const GROWN: &str =
        "int deep(void);\nint value(int x) { return x * 3 + deep(); }\nint more(int x) { return x + 9; }\n";
    const DROPS: &str = "int value(int x) { return x * 3 + 1; }\nint further(int x) { return x + 5; }\n";
    const DEEP: &str = "#include <unistd.h>\nint deep(void) { return getpgrp() > 0; }\nint other(void) { return 1; }\n";
    const KEPT: &str =
        "#include <unistd.h>\nint deep(void) { return getpgrp() > 0; }\nint other(void) { return deep(); }\n";
    for (steps, other, verdict) in [
        (&[CALLS, DROPS][..], DEEP, "full"),
        (&[CALLS, GROWN, DROPS], DEEP, "full"),
        (&[CALLS, DROPS], KEPT, "replace"),
        (&[CALLS, DROPS], "int deep(void) { return 1; }\nint other(void) { return 1; }\n", "replace"),
    ] {
        let mut t = TestDir::new();
        let main = t.obj(
            "main.c",
            "#include <stdio.h>\nint value(int); int other(void);\nint main(void) { printf(\"%d %d\\n\", value(2), other()); return 0; }\n",
            FLAGS,
        );
        let inputs = [main, t.obj("lib.c", steps[0], FLAGS), t.obj("other.c", other, FLAGS)];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        for (step, text) in steps.iter().enumerate().skip(1) {
            t.obj("lib.c", text, FLAGS);
            let (_, log) = link(&t, &inputs, false);
            let last = step + 1 == steps.len();
            assert_runs_like_fresh(&t, &inputs, &log, if last { verdict } else { "replace" });
        }
    }
}

/// GCC's driver asks for no unwind search table in a static link. An
/// incremental link makes one all the same, where a patch tells an
/// unwinder of the records it adds: a static program is re-placed, and an
/// exception unwinds through the code a patch laid out.
#[test]
fn a_static_program_is_re_placed_with_its_unwind_records() {
    if !elf_x86_64_host() || !bald_test_support_base::elf_libc::glibc_static_available() {
        return;
    }
    if !available("g++") {
        return;
    }
    let t = TestDir::new();
    let compile = |t: &TestDir, name: &str, text: &str| {
        std::fs::write(t.path(name), text).unwrap();
        let object = t.path(name).with_extension("o");
        let mut command = Command::new("g++");
        command.args(["-O0", "-c", "-o"]).arg(&object).arg(t.path(name));
        output_ok(&mut command, "compile");
        object
    };
    let main = "#include <cstdio>\nint f(int);\nint main() { try { return f(2); } catch (int e) { std::printf(\"caught %d\\n\", e); } return 0; }\n";
    let inputs =
        [compile(&t, "main.cc", main), compile(&t, "lib.cc", "int f(int x) { if (x > 1) throw x * 3; return x; }\n")];
    let link = |t: &TestDir, image: &str, cache: std::ffi::OsString| {
        let mut command = driver(t, "c++");
        command.args(["-static", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
        let out = command.args(&inputs).env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&link(&t, "out", t.path("cache").into())), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "caught 6\n");
    compile(
        &t,
        "lib.cc",
        "int g(int x) { if (x > 3) throw x + 7; return x; }\nint f(int x) { return g(x * 2) * 3 + 1; }\n",
    );
    let log = link(&t, "out", t.path("cache").into());
    assert_eq!(route(&log), "replace", "{log}");
    link(&t, "fresh", "0".into());
    assert_eq!(stdout(&t.path("out"), &[]), "caught 11\n");
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

/// Two functions that call each other keep neither: a link that collects
/// unused sections drops both once their one outside caller goes, with
/// the import one of them uses. A patch takes an unchanged section for a
/// use only while the chain of references that kept it holds, so it sees
/// that each was kept through the object that changes, and links in full.
#[test]
fn sections_that_keep_only_each_other_are_no_use() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\nint value(int);\nint main(void) { printf(\"%d\\n\", value(2)); return 0; }\n",
        FLAGS,
    );
    let ping = t.obj("ping.c", "int pong(int);\nint ping(int n) { return n > 0 ? pong(n - 1) : 0; }\n", FLAGS);
    let pong = "#include <unistd.h>\nint ping(int);\nint pong(int n) { return (getpgrp() > 0) + (n > 0 ? ping(n - 1) : 0); }\n";
    let pong = t.obj("pong.c", pong, FLAGS);
    let lib = t.obj("lib.c", "int ping(int);\nint value(int x) { return x * 3 + ping(1); }\n", FLAGS);
    let inputs = [main, lib, ping, pong];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", "int value(int x) { return x * 3 + 1; }\nint more(int x) { return x + 5; }\n", FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "full");
}

/// A link loads an archive's member where something first asks for a name
/// it defines, and members with constructors run them in that order. An
/// edit that asks one for another name after the first, or asks a member
/// that an object before the archive asks for anyway, loads them as before
/// and is re-placed; one that asks them in another order links in full.
#[test]
fn asking_more_of_a_member_with_constructors_keeps_its_place() {
    if !elf_x86_64_host() {
        return;
    }
    let member = |n: u32| {
        format!(
            "#include <stdio.h>\nint f{n}(int x) {{ return x + {n}; }}\nint g{n}(int x) {{ return x * {n}; }}\n\
             __attribute__((constructor)) static void init{n}(void) {{ puts(\"init {n}\"); }}\n"
        )
    };
    let lib = |body: &str| format!("int f1(int), g1(int), f2(int), g2(int);\nint value(int x) {{ return {body}; }}\n");
    // (what main asks for itself, the library before, the library after, the route)
    let cases = [
        ("0", "f1(x) + f2(x)", "f1(x) + f2(x) + g1(x) + g2(x)", "replace"),
        ("0", "f1(x) + f2(x)", "f2(x) + f1(x)", "full"),
        ("0", "f1(x)", "f1(x) + f2(x)", "full"),
        ("f1(1)", "f2(x)", "f2(x) + g2(x)", "replace"),
        // The object before the archive asks for the member, the only one
        // of its archive with a constructor: the edit's request is not
        // what loads it.
        ("f1(1)", "x", "g1(x)", "replace"),
        ("0", "x", "g1(x)", "full"),
    ];
    for (asks, before, after, verdict) in cases {
        let mut t = TestDir::new();
        let main = format!(
            "#include <stdio.h>\nint value(int); int f1(int);\nint main(void) {{ printf(\"%d %d\\n\", {asks}, value(2)); return 0; }}\n"
        );
        let main = t.obj("main.c", &main, FLAGS);
        let members = [t.obj("m1.c", &member(1), FLAGS), t.obj("m2.c", &member(2), FLAGS)];
        let archive = t.path("libreg.a");
        // The last two cases' archive holds the first member alone.
        let held = if before == "x" { &members[..1] } else { &members[..] };
        output_ok(Command::new("ar").arg("rcs").arg(&archive).args(held), "pack the archive");
        let inputs = [main, t.obj("lib.c", &lib(before), FLAGS), archive];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj("lib.c", &lib(after), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

/// What an object has that no global name pins (a table of addresses, a
/// table of constants) goes where the object had such a section before,
/// while it fits: each patch took new room for it in a patch segment once,
/// and the second or the sixth such edit linked in full.
#[test]
fn unnamed_tables_go_where_they_were_patch_after_patch() {
    if !elf_x86_64_host() {
        return;
    }
    let lib = |n: usize| {
        let count = 25_000 - 8 * n;
        format!(
            "static int a = 1, b = 2;\n\
             static int *const places[{count}] = {{ [0 ... {last}] = &a, [{n}] = &b }};\n\
             static const long numbers[{count}] = {{ [0 ... {last}] = 7, [{n}] = {n} }};\n\
             int value(int i) {{ return *places[i] + (int)numbers[i]; }}\n",
            last = count - 1
        )
    };
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint value(int);\n\
                int main(int argc, char **argv) { printf(\"%d %d\\n\", value(argc), value(20)); return 0; }\n";
    let inputs = [t.obj("main.c", main, FLAGS), t.obj("lib.c", &lib(0), FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for n in 1..=8 {
        t.obj("lib.c", &lib(n), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

/// A hidden reference that goes, to a name the image does not hold (its
/// definition was collected with the code that used it), changes nothing
/// when nothing refers to the name any more: the edit that removes a
/// function's last use, with the function or without, is re-placed in a
/// link that exports nothing. While another object still refers to it, a
/// full link decides what the name is without that view.
#[test]
fn a_hidden_reference_that_goes_with_its_last_use_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let helper = "int helper(void) { return 1; }\n";
    let other = "int other(void) { return 2; }\n";
    let unused = "extern int helper(void) __attribute__((visibility(\"hidden\")));\n\
                  int unused(void) { return helper(); }\n";
    let value = "int value(void) { return 3; }\n";
    let main = "#include <stdio.h>\nint value(void), other(void);\n\
                int main(void) { printf(\"%d %d\\n\", value(), other()); return 0; }\n";
    let user = "int helper(void);\nint also_unused(void) { return helper(); }\n";
    // (the definer after the edit, whether another object refers to the name, the route)
    let cases = [
        (other.to_string(), false, "replace"),
        (format!("{helper}{other}\n"), false, "replace"),
        (format!("{helper}{other}\n"), true, "full"),
    ];
    for (definer, used, verdict) in cases {
        let mut t = TestDir::new();
        let mut inputs = vec![
            t.obj("main.c", main, FLAGS),
            t.obj("a.c", &format!("{helper}{other}"), FLAGS),
            t.obj("b.c", &format!("{unused}{value}"), FLAGS),
        ];
        if used {
            inputs.push(t.obj("c.c", user, FLAGS));
        }
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj("a.c", &definer, FLAGS);
        t.obj("b.c", value, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

/// A name another view hides still is what it was when one hidden view of
/// it goes: the definition's own, as rustc's items have, or an unchanged
/// object's reference.
#[test]
fn a_hidden_reference_that_goes_leaves_a_name_another_view_hides() {
    if !elf_x86_64_host() {
        return;
    }
    let hidden = "__attribute__((visibility(\"hidden\")))";
    let unused = format!("extern int helper(void) {hidden};\nint unused(void) {{ return helper(); }}\n");
    let value = "int value(void) { return 3; }\n";
    let main = "#include <stdio.h>\nint value(void), other(void);\n\
                int main(void) { printf(\"%d %d\\n\", value(), other()); return 0; }\n";
    let user = format!("extern int helper(void) {hidden};\nint also_unused(void) {{ return helper(); }}\n");
    // (how the definer has the name, whether an unchanged object refers to it hidden)
    for (how, used) in [(hidden, false), ("", true)] {
        let definer = |n: u32| format!("{how} int helper(void) {{ return 1; }}\nint other(void) {{ return {n}; }}\n");
        let mut t = TestDir::new();
        let mut inputs = vec![
            t.obj("main.c", main, FLAGS),
            t.obj("a.c", &definer(2), FLAGS),
            t.obj("b.c", &format!("{unused}{value}"), FLAGS),
        ];
        if used {
            inputs.push(t.obj("c.c", &user, FLAGS));
        }
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj("a.c", &definer(4), FLAGS);
        t.obj("b.c", value, FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

/// A full link notes what each archive member it read hashes to, and the
/// first patch tells a rebuilt archive's unchanged members by that: it
/// proves none of them against the image.
#[test]
fn the_first_patch_knows_a_rebuilt_archives_unchanged_members_by_hash() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint value(int), other(int);\n\
                int main(int argc, char **argv) { printf(\"%d %d\\n\", value(argc), other(argc)); return 0; }\n";
    let main = t.obj("main.c", main, FLAGS);
    t.obj("other.c", "int other(int x) { return x - 1; }\n", FLAGS);
    let archive = t.path("liblib.a");
    let inputs = [main, archive.clone()];
    for (n, body) in ["x * 3 + 1", "x * 5 + 2 + (x > 1 ? 7 : 0)", "x * 3 + 1"].iter().enumerate() {
        let lib = format!(
            "#include <stdio.h>\nint value(int x) {{ printf(\"v\\n\"); return {body}; }}\n\
             const char *greet(void) {{ return \"hey {n}\"; }}\n"
        );
        t.obj("lib.c", &lib, FLAGS);
        let _ = std::fs::remove_file(&archive);
        let members = [t.path("lib.o"), t.path("other.o")];
        output_ok(Command::new("ar").arg("rcs").arg(&archive).args(members), "pack archive");
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, if n == 0 { "full" } else { "replace" });
        // The first patch has the link's hashes; the second has its own state.
        assert_eq!(log.contains("archive member hashes: 2 noted by the link"), n == 1, "{log}");
    }
}

/// A function too short to hold a jump (rustc's empty functions are one
/// `ret`) that grows has nowhere to leave one: it moves as data does, and
/// the objects that call it are laid out again.
#[test]
fn a_function_with_no_room_for_a_jump_moves_with_its_callers() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint tiny(int);\nint (*taken)(int) = tiny;\n\
                int main(int argc, char **argv) { printf(\"%d %d\\n\", tiny(argc), taken(4)); return 0; }\n";
    let inputs = [
        t.obj("main.c", main, FLAGS),
        t.obj("lib.c", "__attribute__((naked)) int tiny(int x) { __asm__(\"ret\"); }\n", FLAGS),
    ];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", "int tiny(int x) { return x * 3 + 1; }\n", FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("1 added from unchanged inputs"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    assert_eq!(stdout(&t.path("out"), &[]), "4 13\n");
}

/// An unchanged object a patch added a section to (one the link had
/// collected, which an edit elsewhere came to use) is laid out again whole
/// when it changes itself, unless the link's record says it keeps a
/// table's member: it linked in full whenever the link collected sections.
#[test]
fn an_object_placed_in_part_is_laid_out_again_when_it_changes() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = t.obj("main.c", MAIN, FLAGS);
    let util = |n: u32| format!("int one(int x) {{ return x + {n}; }}\nint two(int x) {{ return x * 2 + {n}; }}\n");
    let greet = "const char *greet(void) { return \"hi\"; }\n";
    let lib = |body: &str| format!("int one(int), two(int);\nint value(int x) {{ return {body}; }}\n{greet}");
    let inputs = [main, t.obj("lib.c", &lib("one(x)"), FLAGS), t.obj("util.c", &util(1), FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    t.obj("lib.c", &lib("one(x) + two(x)"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert!(log.contains("1 added from unchanged inputs"), "{log}");
    assert_runs_like_fresh(&t, &inputs, &log, "replace");
    for n in [300, 70_000] {
        t.obj("util.c", &util(n), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

/// An edit that asks an archive's member for another name is re-placed
/// though a patch has placed the member since the link, as when none has:
/// only a member with a part in a section ordered by place (an
/// initializer) is one whose loading the request could move.
#[test]
fn asking_more_of_a_member_a_patch_has_placed_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    for (constructor, verdict) in
        [("", "replace"), ("__attribute__((constructor)) static void init(void) {}\n", "full")]
    {
        let mut t = TestDir::new();
        let main = "#include <stdio.h>\nint value(int);\n\
                    int main(int argc, char **argv) { printf(\"%d\\n\", value(argc)); return 0; }\n";
        let member = |more: &str| {
            // The member uses the other name itself: it has that section already.
            format!("{constructor}int g1(int x) {{ return x * 3; }}\nint f1(int x) {{ return g1(x) + {more}; }}\n")
        };
        let lib = |body: &str| format!("int f1(int), g1(int);\nint value(int x) {{ return {body}; }}\n");
        let archive = t.path("libu.a");
        let pack = |t: &mut TestDir, more: &str| {
            let member = t.obj("m1.c", &member(more), FLAGS);
            let _ = std::fs::remove_file(&archive);
            output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack the archive");
        };
        pack(&mut t, "2");
        let inputs = [t.obj("main.c", main, FLAGS), t.obj("lib.c", &lib("f1(x)"), FLAGS), archive.clone()];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        // A patch places the member.
        pack(&mut t, "(x > 3 ? g1(x + 1) : 7) + 9");
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        t.obj("lib.c", &lib("f1(x) + g1(x)"), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
    }
}

/// A function that moves takes the objects that call it with it, one a
/// patch placed in part among them (an unchanged object given a section
/// the link had collected), in an earlier patch or in this one: it is laid
/// out again whole.
#[test]
fn what_moves_takes_an_object_placed_in_part_with_it() {
    if !elf_x86_64_host() {
        return;
    }
    for together in [false, true] {
        let mut t = TestDir::new();
        let main = t.obj("main.c", MAIN, FLAGS);
        let util = "int tiny(int);\nint one(int x) { return tiny(x) + 1; }\nint two(int x) { return tiny(x) * 2; }\n";
        let greet = "const char *greet(void) { return \"hi\"; }\n";
        let lib = |body: &str| format!("int one(int), two(int);\nint value(int x) {{ return {body}; }}\n{greet}");
        let short = "__attribute__((naked)) int tiny(int x) { __asm__(\"mov %edi, %eax; ret\"); }\n";
        let inputs =
            [main, t.obj("lib.c", &lib("one(x)"), FLAGS), t.obj("util.c", util, FLAGS), t.obj("tiny.c", short, FLAGS)];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        t.obj("lib.c", &lib("one(x) + two(x)"), FLAGS);
        if !together {
            let (_, log) = link(&t, &inputs, false);
            assert!(log.contains("1 added from unchanged inputs"), "{log}");
            assert_runs_like_fresh(&t, &inputs, &log, "replace");
        }
        t.obj("tiny.c", "int tiny(int x) { return x * 5 + 3; }\n", FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
}

/// A first strong reference to a name the image defines weak is re-placed
/// while nothing a link could still load defines the name. Where an
/// archive's member the link did not take defines it, a full link would
/// take the member for a reference that comes before the weak definition,
/// and bind to it.
#[test]
fn a_new_reference_to_a_weak_definition_minds_what_a_link_could_load() {
    if !elf_x86_64_host() {
        return;
    }
    for (provider, verdict, printed) in [(false, "replace", "6 1\n"), (true, "full", "105 100\n")] {
        let mut t = TestDir::new();
        let main = "#include <stdio.h>\nint value(void), g(void);\n\
                    int main(void) { printf(\"%d %d\\n\", value(), g()); return 0; }\n";
        let lib = |body: &str| format!("int used(void), f(void);\nint value(void) {{ return {body}; }}\n");
        let weak = "__attribute__((weak)) int f(void) { return 1; }\nint g(void) { return f(); }\n";
        let mut members = vec![t.obj("u.c", "int used(void) { return 5; }\n", FLAGS)];
        if provider {
            members.push(t.obj("s.c", "int f(void) { return 100; }\n", FLAGS));
        }
        let archive = t.path("liba.a");
        output_ok(Command::new("ar").arg("rcs").arg(&archive).args(members), "pack the archive");
        let inputs = [
            t.obj("main.c", main, FLAGS),
            t.obj("lib.c", &lib("used()"), FLAGS),
            archive,
            t.obj("weak.c", weak, FLAGS),
        ];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        assert_eq!(stdout(&t.path("out"), &[]), "5 1\n");
        t.obj("lib.c", &lib("used() + f()"), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, verdict);
        assert_eq!(stdout(&t.path("out"), &[]), printed);
    }
}

/// The addresses `name` and the image's read-only-after-relocation range
/// have in `image`.
fn protected(image: &std::path::Path, name: &str) -> (u64, std::ops::Range<u64>) {
    let run = |tool: &str, flag: &str| {
        let out = Command::new(tool).arg(flag).arg(image).output().unwrap();
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let hex = |word: &str| u64::from_str_radix(word.trim_start_matches("0x"), 16).unwrap();
    let symbols = run("nm", "--defined-only");
    let at = symbols.lines().find(|line| line.split_whitespace().nth(2) == Some(name)).expect("the symbol");
    let headers = run("readelf", "-lW");
    let range: Vec<&str> =
        headers.lines().find(|line| line.contains("GNU_RELRO")).unwrap().split_whitespace().collect();
    (hex(at.split_whitespace().next().unwrap()), hex(range[2])..hex(range[2]) + hex(range[5]))
}

/// What the loader makes read-only once it has relocated it stays so in a
/// patched image: a table of addresses that outgrows its place and a slot
/// the patch adds to the global offset table go to the room the full link
/// left at the table's end, inside the protected range, and not to a patch
/// segment that stays writable. A full link after the patches clears it.
#[test]
fn relocated_data_a_patch_moves_stays_protected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "#include <stdio.h>\nint value(int);\nextern int *const table[];\n\
                int main(int argc, char **argv) { printf(\"%d %d\\n\", value(argc), *table[0]); return 0; }\n";
    let lib = |count: usize, extra: &str| {
        format!(
            "extern int other;\nint a = 4, b = 6;\nint *const table[{count}] = {{ &a, &b }};\n\
             int value(int x) {{ return *table[x & 1] + x{extra}; }}\n"
        )
    };
    let inputs =
        [t.obj("main.c", main, FLAGS), t.obj("lib.c", &lib(2, ""), FLAGS), t.obj("other.c", "int other = 9;\n", FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for (count, extra) in [(300, ""), (500, " + other"), (800, " + other")] {
        t.obj("lib.c", &lib(count, extra), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        let (at, range) = protected(&t.path("out"), "table");
        assert!(range.contains(&at) && range.contains(&(at + 8 * count as u64 - 1)), "{at:#x} {range:#x?}");
    }
    // The same objects linked in full over the patched output: as a fresh link.
    std::fs::remove_file(t.path("cache")).unwrap();
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    let (fresh, _) = link(&t, &inputs, true);
    assert!(std::fs::read(t.path("out")).unwrap() == std::fs::read(fresh).unwrap(), "a patch's bytes stay in the room");
}

/// A link that takes a shared library only as needed names it while an
/// object refers strongly to a name it defines. An edit that drops the
/// last such reference, or adds the first, changes the libraries a full
/// link names: it is linked in full, and re-placed while another strong
/// import of the library stays.
#[test]
fn an_edit_that_changes_the_libraries_a_link_needs_links_in_full() {
    if !elf_x86_64_host() {
        return;
    }
    for (other, verdict) in [("0", "full"), ("xother()", "replace")] {
        let mut t = TestDir::new();
        let library = t.obj("x.c", "int xvalue(void) { return 40; }\nint xother(void) { return 2; }\n", &["-fPIC"]);
        output_ok(Command::new("cc").arg("-shared").arg("-o").arg(t.path("libx.so")).arg(library), "link the library");
        let main = format!(
            "#include <stdio.h>\nint value(void), xother(void);\n\
             int main(void) {{ printf(\"%d %d\\n\", value(), {other}); return 0; }}\n"
        );
        // The reference is in code the link collects: it imports nothing
        // for it, and still takes the library for it.
        let lib = |body: &str| {
            format!("int xvalue(void);\nint unused(void) {{ return {body}; }}\nint value(void) {{ return 7; }}\n")
        };
        let inputs = [
            t.obj("main.c", &main, FLAGS),
            t.obj("lib.c", &lib("xvalue()"), FLAGS),
            "-Wl,--as-needed".into(),
            t.path("libx.so"),
            format!("-Wl,-rpath,{}", t.dir.path().display()).into(),
        ];
        assert_eq!(route(&link(&t, &inputs, false).1), "full");
        // The last reference goes, and then comes again.
        for body in ["7", "xvalue()"] {
            t.obj("lib.c", &lib(body), FLAGS);
            let (_, log) = link(&t, &inputs, false);
            assert_runs_like_fresh(&t, &inputs, &log, verdict);
        }
    }
}

/// An archive's member goes when the one name that selected it does: the
/// edit that removes a function from the member and its call from the
/// program leaves nothing a link would take the member for, though no
/// member defines the name any more to say which it was.
#[test]
fn a_member_whose_selecting_name_is_removed_is_selected_no_longer() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = |call: &str| {
        format!(
            "#include <stdio.h>\nint sel(void);\nvoid p_rep(void) __attribute__((weak));\n\
             int main(void) {{ printf(\"%d\\n\", {call}); if (p_rep) p_rep(); return 0; }}\n"
        )
    };
    let member = |sel: &str| format!("#include <stdio.h>\n{sel}void p_rep(void) {{ puts(\"p linked\"); }}\n");
    let archive = t.path("libp.a");
    let pack = |t: &mut TestDir, sel: &str| {
        let member = t.obj("p.c", &member(sel), FLAGS);
        let _ = std::fs::remove_file(&archive);
        output_ok(Command::new("ar").arg("rcs").arg(&archive).arg(member), "pack the archive");
    };
    pack(&mut t, "int sel(void) { return 5; }\n");
    let inputs = [t.obj("main.c", &main("sel()"), FLAGS), archive.clone()];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    assert_eq!(stdout(&t.path("out"), &[]), "5\np linked\n");
    pack(&mut t, "");
    t.obj("main.c", &main("0"), FLAGS);
    let (_, log) = link(&t, &inputs, false);
    assert_runs_like_fresh(&t, &inputs, &log, "full");
    assert_eq!(stdout(&t.path("out"), &[]), "0\n");
}

/// An object with several initializer sections (a C++ object has one for
/// its own initializers and one for each inline variable's) is re-placed
/// when it has as many as it had, each of its size: each takes the place
/// the one before it had among the program's initializers, in turn.
#[test]
fn an_object_with_several_initializer_sections_is_re_placed() {
    if !elf_x86_64_host() {
        return;
    }
    let lib = |n: u32, more: &str| {
        format!(
            "#include <stdio.h>\nvoid second(void) {{ printf(\"second {n}\\n\"); }}\n\
             __asm__(\".pushsection .init_array,\\\"aw\\\",@init_array,unique,7\\n.quad second\\n.popsection\");\n\
             __attribute__((constructor)) static void first(void) {{ printf(\"first {n}\\n\"); }}\n\
             int value(int x) {{ return x + {n}{more}; }}\nconst char *greet(void) {{ return \"hi\"; }}\n"
        )
    };
    let mut t = TestDir::new();
    let early = "#include <stdio.h>\n__attribute__((constructor)) static void early(void) { puts(\"early\"); }\n";
    let late = "#include <stdio.h>\n__attribute__((constructor)) static void late(void) { puts(\"late\"); }\n";
    let inputs = [
        t.obj("main.c", MAIN, FLAGS),
        t.obj("early.c", early, FLAGS),
        t.obj("lib.c", &lib(1, ""), FLAGS),
        t.obj("late.c", late, FLAGS),
    ];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for (n, more) in [(2, " + (x > 2 ? 40 : 4)"), (3, ""), (4, " * 3 + (x & 1)")] {
        t.obj("lib.c", &lib(n, more), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
        assert!(stdout(&t.path("out"), &[]).starts_with(&format!("early\nsecond {n}\nfirst {n}\nlate\n")));
    }
}

/// An inline function one object compiles hidden is hidden in the image
/// whatever the others say of it. An edit to an object that leaves its own
/// copy default, as it was, is re-placed: the image differs from that
/// object's view, and did before.
#[test]
fn a_name_another_object_hides_does_not_stop_an_edit() {
    if !elf_x86_64_host() {
        return;
    }
    let shared = |how: &str| format!("{how} __attribute__((weak, noinline)) int inlined(int x) {{ return x + 1; }}\n");
    let lib = |body: &str| format!("{}int value(int x) {{ return {body}; }}\n", shared(""));
    let hider =
        format!("{}int hides(int x) {{ return inlined(x); }}\n", shared("__attribute__((visibility(\"hidden\")))"));
    let main = "#include <stdio.h>\nint value(int), hides(int);\n\
                int main(int argc, char **argv) { printf(\"%d %d\\n\", value(argc), hides(argc)); return 0; }\n";
    let mut t = TestDir::new();
    let inputs =
        [t.obj("main.c", main, FLAGS), t.obj("hider.c", &hider, FLAGS), t.obj("lib.c", &lib("inlined(x) * 3"), FLAGS)];
    assert_eq!(route(&link(&t, &inputs, false).1), "full");
    for body in ["inlined(x) * 5 + (x > 1 ? inlined(x + 2) : 9)", "inlined(x)"] {
        t.obj("lib.c", &lib(body), FLAGS);
        let (_, log) = link(&t, &inputs, false);
        assert_runs_like_fresh(&t, &inputs, &log, "replace");
    }
    // An inline function of C++ is in a group, and the edited object's
    // copy is the image's, a local there: the other object's view hid it.
    let shared = |how: &str| format!("{how} inline __attribute__((noinline)) int inlined(int x) {{ return x + 1; }}\n");
    let lib = |body: &str| format!("{}extern \"C\" int value(int x) {{ return {body}; }}\n", shared(""));
    let hider = format!(
        "{}extern \"C\" int hides(int x) {{ return inlined(x); }}\n",
        shared("__attribute__((visibility(\"hidden\")))")
    );
    let mut t = TestDir::new();
    let plus = [FLAGS, &["-fno-exceptions"]].concat();
    let inputs = [
        t.obj("main.c", main, FLAGS),
        t.obj("lib.cc", &lib("inlined(x) * 3"), &plus),
        t.obj("hider.cc", &hider, &plus),
    ];
    // As GNU ld leaves a hidden name global, and as LLD makes it local.
    for personality in ["gnu", "lld"] {
        let relink = |t: &TestDir, cold: bool| {
            let mut command = driver(t, "cc");
            command.args(LINK).arg("-o").arg(t.path(if cold { "fresh" } else { "out" })).args(&inputs);
            command.arg(if personality == "lld" { "-fuse-ld=lld" } else { "-fuse-ld=bfd" });
            let cache = if cold { "0".into() } else { t.path(&format!("cache-{personality}")) };
            let out = command.env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let named = |t: &TestDir, image: &str| {
            let symbols = Command::new("readelf").arg("-Ws").arg(t.path(image)).output().unwrap();
            let symbols = String::from_utf8_lossy(&symbols.stdout).into_owned();
            let row = symbols.lines().find(|line| line.ends_with(" _Z7inlinedi")).expect("no inlined").to_owned();
            row.split_whitespace().skip(4).take(2).collect::<Vec<_>>().join(" ")
        };
        t.obj("lib.cc", &lib("inlined(x) * 3"), &plus);
        let _ = std::fs::remove_file(t.path("out"));
        assert_eq!(route(&relink(&t, false)), "full", "{personality}");
        for body in ["inlined(x) * 5 + (x > 1 ? inlined(x + 2) : 9)", "inlined(x)"] {
            t.obj("lib.cc", &lib(body), &plus);
            let log = relink(&t, false);
            assert_eq!(route(&log), "replace", "{personality}: {log}");
            relink(&t, true);
            assert_eq!(stdout(&t.path("out"), &[]), stdout(&t.path("fresh"), &[]));
            assert_loads_like(&t.path("out"), &t.path("fresh"));
            assert_eq!(named(&t, "out"), named(&t, "fresh"), "{personality}");
        }
    }
}

/// A GNU link of a shared library leaves the address of a protected export
/// to the loader, in the word or the slot that holds it, though calls go
/// to it directly. A patch would give the address itself: an edit to an
/// object that takes one links in full, and one that only calls it is
/// re-placed.
#[test]
fn the_address_of_a_protected_export_takes_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let pic = [FLAGS, &["-fPIC"]].concat();
    let guarded = "__attribute__((visibility(\"protected\")))";
    let lib = |taken: bool, body: &str| {
        let table = if taken { "int (*const table[2])(int) = { kept, kept };\n" } else { "" };
        format!("{guarded} int kept(int x) {{ return x + 1; }}\n{table}int api(int x) {{ return {body}; }}\n")
    };
    for (taken, verdict) in [(false, "replace"), (true, "full")] {
        let mut t = TestDir::new();
        t.obj("lib.c", &lib(taken, "kept(x) * 2"), &pic);
        let inputs = [t.path("lib.o")];
        let relink = |t: &TestDir, image: &str| driver_relink(t, &["-shared"], "libuse.so", image, &inputs);
        assert_eq!(route(&relink(&t, "libuse.so")), "full");
        t.obj("lib.c", &lib(taken, "kept(x) * 5 + (x > 3 ? kept(x + 2) * kept(x) : 3)"), &pic);
        let log = relink(&t, "libuse.so");
        assert_eq!(route(&log), verdict, "{log}");
        relink(&t, "fresh.so");
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh.so"));
    }
}

/// A shared library binds a reference to its own export as it does one to
/// an import, and the last reference to go takes the binding with it. An
/// object that defines the name refers to it too where its code reads it:
/// every object that uses a C++ class defines its table of virtual
/// functions, and none leaves it undefined. An edit of one of them that
/// does not read the name leaves the others' references, and is re-placed.
#[test]
fn an_object_that_defines_a_name_refers_to_it_too() {
    if !elf_x86_64_host() {
        return;
    }
    let pic = [FLAGS, &["-fPIC"]].concat();
    let mut t = TestDir::new();
    let table = "__attribute__((weak)) int table[2] = { 40, 2 };\n";
    let quiet = |body: &str| format!("{table}int quiet(int x) {{ return {body}; }}\n");
    t.obj("quiet.c", &quiet("x + 1"), &pic);
    t.obj("reads.c", &format!("{table}int reads(int i) {{ return table[i]; }}\n"), &pic);
    let inputs = [t.path("quiet.o"), t.path("reads.o")];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-shared"], "libuse.so", image, &inputs);
    assert_eq!(route(&relink(&t, "libuse.so")), "full");
    for body in ["x * 5 + (x > 3 ? x * x : 7)", "x - 9"] {
        t.obj("quiet.c", &quiet(body), &pic);
        let log = relink(&t, "libuse.so");
        assert_eq!(route(&log), "replace", "{log}");
        relink(&t, "fresh.so");
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh.so"));
    }
}

/// A shared library's code reaches a thread-local through slots the loader
/// fills: a pair for a variable another module may define, the library's
/// own module for one it alone names, an offset from the thread pointer
/// for one read initial-exec. Its link made one for each access some
/// object has. An edit that leaves an object's accesses what they were is
/// re-placed, and its code reads those slots; one that reads another
/// thread-local so, or stops reading one, has a full link make other
/// slots.
#[test]
fn a_shared_librarys_code_reads_thread_locals_through_the_slots_its_link_made() {
    if !elf_x86_64_host() {
        return;
    }
    let pic = [FLAGS, &["-fPIC"]].concat();
    let mut t = TestDir::new();
    let main = t.obj(
        "main.c",
        "#include <stdio.h>\n#include <dlfcn.h>\n\
         int main(void) {\n\
           void *library = dlopen(\"libuse.so\", RTLD_NOW);\n\
           if (!library) return 1;\n\
           int (*first)(int) = dlsym(library, \"first\");\n\
           int (*second)(int) = dlsym(library, \"second\");\n\
           int (*third)(int) = dlsym(library, \"third\");\n\
           if (!first || !second || !third) return 2;\n\
           int a = first(1), b = second(2), c = first(3), d = third(4);\n\
           if (dlclose(library)) return 3;\n\
           printf(\"%d %d %d %d\\n\", a, b, c, d); return 0;\n}\n",
        FLAGS,
    );
    let hidden = "__attribute__((visibility(\"hidden\")))";
    // The object that has the thread-locals: its data stays where it is
    // while it is of the same shape; of another, every thread's block is
    // laid out again, and the loader told where each variable is. (It reads
    // the one another object reads by its offset as that object does: a GNU
    // link makes every access to such a variable one by its offset, which
    // no patch does.)
    let value = |counter: i32, add: i32, more: &str| {
        format!(
            "{more}__thread int counter = {counter};\n__thread int spare = 9000;\n{hidden} __thread int quiet = 70;\n\
             __thread int early __attribute__((tls_model(\"initial-exec\"))) = 3000;\n\
             int own(void) {{ return counter + quiet + early + spare + {add}; }}\n"
        )
    };
    t.obj("value.c", &value(500, 0, ""), &pic);
    // Each of the first's calls counts: the variable is the thread's.
    let first = |add: i32, reads: &str| {
        format!(
            "extern __thread int counter, spare;\nextern {hidden} __thread int quiet;\n\
             int first(int x) {{ return x + {add} + {reads}; }}\n"
        )
    };
    let second = |add: i32| {
        format!(
            "extern __thread int early __attribute__((tls_model(\"initial-exec\")));\n\
             int second(int x) {{ return x + {add} + early; }}\n"
        )
    };
    // Optimized, a compiler reads the hidden one from the library's own
    // block: through the library's module, at an offset the code holds.
    let third =
        |add: i32| format!("extern {hidden} __thread int quiet;\nint third(int x) {{ return x + {add} + quiet; }}\n");
    let optimized = [&pic[..], &["-O2"]].concat();
    t.obj("first.c", &first(10, "counter++ + quiet"), &pic);
    t.obj("second.c", &second(20), &pic);
    t.obj("third.c", &third(5), &optimized);
    let inputs = [t.path("value.o"), t.path("first.o"), t.path("second.o"), t.path("third.o")];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-shared"], "libuse.so", image, &inputs);
    assert_eq!(route(&relink(&t, "libuse.so")), "full");
    let mut program = driver(&t, "cc");
    program.arg("-o").arg(t.path("program")).arg(&main).arg("-ldl");
    program.args(["-Wl,-rpath,$ORIGIN", "-Wl,--no-fork"]);
    output_ok(&mut program, "program");
    assert_eq!(stdout(&t.path("program"), &[]), "581 3022 584 79\n");
    let extra = "static __thread int extra = 4;\nint reads_extra(void) { return extra++; }\n\
                 static __thread int direct __attribute__((tls_model(\"initial-exec\"))) = 1;\n\
                 int reads_direct(void) { return direct; }\n";
    let edits = [
        // The same accesses, twice over, and the other object's.
        ("first.c", first(100, "counter++ + quiet"), "replace", "671 3022 674 79\n"),
        ("second.c", second(200), "replace", "671 3202 674 79\n"),
        ("third.c", third(50), "replace", "671 3202 674 124\n"),
        ("first.c", first(1000, "quiet + counter++"), "replace", "1571 3202 1574 124\n"),
        // One more thread-local, read through the pair another object's
        // access had the link make.
        ("first.c", first(10, "counter++ + quiet + spare"), "replace", "9581 3202 9584 124\n"),
        ("first.c", first(20, "counter++ + quiet + spare"), "replace", "9591 3202 9594 124\n"),
        // And one fewer.
        ("first.c", first(30, "counter++ + spare"), "full", "9531 3202 9534 124\n"),
        // The code of the object that has them, and what one starts as.
        ("value.c", value(500, 7, ""), "replace", "9531 3202 9534 124\n"),
        ("value.c", value(600, 7, ""), "patched", "9631 3202 9634 124\n"),
        // Another thread-local, before the others, moves each of them in
        // every thread's block; so does one that grows, and one that goes.
        ("value.c", value(600, 7, "__thread int more = 4;\n"), "replace", "9631 3202 9634 124\n"),
        ("value.c", value(600, 8, "__thread long more[3] = {4};\n"), "replace", "9631 3202 9634 124\n"),
        ("value.c", value(700, 8, "__thread long more[3] = {4};\n"), "patched", "9731 3202 9734 124\n"),
        ("value.c", value(700, 9, ""), "replace", "9731 3202 9734 124\n"),
        // Thread-locals only the object names, read through slots the link
        // made none for: the patch makes them, and drops them with their readers.
        ("value.c", value(700, 9, extra), "replace", "9731 3202 9734 124\n"),
        ("value.c", value(700, 10, extra), "patched", "9731 3202 9734 124\n"),
        ("value.c", value(700, 11, ""), "replace", "9731 3202 9734 124\n"),
    ];
    for (file, source, verdict, says) in edits {
        t.obj(file, &source, if file == "third.c" { &optimized } else { &pic });
        let log = relink(&t, "libuse.so");
        // (An edit of data alone is patched where the data is.)
        let verdict = if verdict == "patched" && route(&log) != "full" { route(&log) } else { verdict };
        assert_eq!(route(&log), verdict, "{says}: {log}");
        assert_eq!(stdout(&t.path("program"), &[]), says, "{log}");
        relink(&t, "fresh.so");
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh.so"));
    }
}

/// A link makes a slot for each thread-local that only its object names
/// and reads through the loader. An edit that reads one fewer leaves a
/// slot, and what tells the loader to fill it, that a full link would not
/// have; so it links in full, though every slot the edit reads is there.
#[test]
fn a_local_thread_local_no_longer_read_through_the_loader_takes_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let pic = ["-O0", "-fPIC"];
    let unit = |both: bool, add: i32| {
        let reads = if both { "one + two" } else { "one" };
        format!(
            "static __thread long one = 1;\n__attribute__((used)) static __thread long two = 2;\n\
             int reads(int x) {{ return (int)({reads}) + x + {add}; }}\n"
        )
    };
    let mut t = TestDir::new();
    t.obj("unit.c", &unit(true, 0), &pic);
    let relink = |t: &TestDir, image: &str| {
        let mut command = driver(t, "cc");
        command.args(["-shared", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        let cache = if image == "libuse.so" { t.path("cache") } else { "0".into() };
        let out = command.arg(t.path(image)).arg(t.path("unit.o")).env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    assert_eq!(route(&relink(&t, "libuse.so")), "full");
    for (both, add, patched) in [(true, 100, true), (false, 100, false), (false, 2000, true), (true, 2000, false)] {
        t.obj("unit.c", &unit(both, add), &pic);
        let log = relink(&t, "libuse.so");
        assert_eq!(route(&log) != "full", patched, "{both} {add}: {log}");
        if !patched {
            // (One fewer is a slot too many; one more has no slot.)
            let why = if both { "the link made no slot" } else { "an edit changes which thread-locals" };
            assert!(log.contains(why), "{log}");
        }
        relink(&t, "fresh.so");
        assert_loads_like(&t.path("libuse.so"), &t.path("fresh.so"));
    }
}

/// An object compiled without a section for each variable has its
/// zero-filled thread-locals in one, which the image's symbols show only
/// the named parts of: the link notes where the whole of it is, so an edit
/// of the object's code finds its thread-local data where it was.
#[test]
fn zero_filled_thread_locals_in_one_section_stay_where_they_are() {
    if !elf_x86_64_host() {
        return;
    }
    let unit = |add: i32| {
        format!(
            "static __thread long tally;\nstatic __thread char started;\n__thread long shown[4];\n\
             int bump(int x) {{\n  if (!started) {{ started = 1; tally = 5; }}\n\
               tally += x; shown[1] += tally;\n  return (int)shown[1] + {add};\n}}\n"
        )
    };
    let main = "#include <stdio.h>\nint bump(int);\nextern __thread long shown[4];\n\
                int main(void) { int a = bump(1), b = bump(2); printf(\"%d %d %ld\\n\", a, b, shown[1]); return 0; }\n";
    for shared in [true, false] {
        let mut t = TestDir::new();
        let pic: &[&str] = if shared { &["-O1", "-fPIC"] } else { &["-O1", "-fPIE"] };
        let main = t.obj("main.c", main, pic);
        t.obj("unit.c", &unit(10), pic);
        let relink = |t: &TestDir, image: &str| {
            let mut command = driver(t, "cc");
            command.args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
            if shared {
                command.arg("-shared").arg(t.path("unit.o"));
            } else {
                command.arg("-pie").arg(&main).arg(t.path("unit.o"));
            }
            let cache = if image.starts_with("fresh") { "0".into() } else { t.path("cache") };
            let out = command.env("BALD_CACHE", cache).output().unwrap();
            assert_success(&out);
            String::from_utf8_lossy(&out.stderr).into_owned()
        };
        let image = if shared { "libunit.so" } else { "program" };
        assert_eq!(route(&relink(&t, image)), "full");
        if shared {
            let mut program = driver(&t, "cc");
            program.arg("-o").arg(t.path("program")).arg(&main).arg(t.path("libunit.so"));
            program.args(["-Wl,-rpath,$ORIGIN", "-Wl,--no-fork"]);
            output_ok(&mut program, "program");
        }
        assert_eq!(stdout(&t.path("program"), &[]), "16 24 14\n");
        for (add, says) in [(1000, "1006 1014 14\n"), (20, "26 34 14\n")] {
            t.obj("unit.c", &unit(add), pic);
            let log = relink(&t, image);
            assert_eq!(route(&log), "replace", "shared {shared}: {log}");
            assert!(!log.contains("thread-local"), "shared {shared}: {log}");
            assert_eq!(stdout(&t.path("program"), &[]), says, "shared {shared}: {log}");
            relink(&t, "fresh");
            assert_loads_like(&t.path(image), &t.path("fresh"));
        }
    }
}

/// So does the address of one the edit adds, taken by another object than
/// the one that defines it: that object sees a name that is not its own,
/// and the image does not export it yet.
#[test]
fn the_address_of_a_protected_export_an_edit_adds_takes_a_full_link() {
    if !elf_x86_64_host() {
        return;
    }
    let pic = [FLAGS, &["-fPIC"]].concat();
    let def = |added: bool| {
        let more = "__attribute__((visibility(\"protected\"))) int added(int x) { return x * 3; }\n";
        format!("int kept(int x) {{ return x + 1; }}\n{}", if added { more } else { "" })
    };
    let user = |added: bool| {
        let table = "int added(int);\nint (*const table[2])(int) = { added, added };\n";
        format!("int kept(int);\n{}int api(int x) {{ return kept(x) * 2; }}\n", if added { table } else { "" })
    };
    let mut t = TestDir::new();
    t.obj("def.c", &def(false), &pic);
    t.obj("user.c", &user(false), &pic);
    let inputs = [t.path("def.o"), t.path("user.o")];
    let relink = |t: &TestDir, image: &str| driver_relink(t, &["-shared"], "libuse.so", image, &inputs);
    assert_eq!(route(&relink(&t, "libuse.so")), "full");
    t.obj("def.c", &def(true), &pic);
    t.obj("user.c", &user(true), &pic);
    let log = relink(&t, "libuse.so");
    assert!(log.contains("give the address of added, a protected export"), "{log}");
    relink(&t, "fresh.so");
    assert_loads_like(&t.path("libuse.so"), &t.path("fresh.so"));
}

/// Relink `main.o` and `edit.o` through gcc and bald `--incremental` into
/// `out` with the cache, or `cold` without it. The link's stderr.
fn gcc_relink(t: &TestDir, cold: bool) -> String {
    let mut command = driver(t, "gcc");
    command.arg(t.path("main.o")).arg(t.path("edit.o")).arg("-Wl,--incremental,--stats,--no-fork,--threads=1");
    command.arg("-o").arg(t.path(if cold { "cold" } else { "out" }));
    command.env("BALD_CACHE", if cold { "0".into() } else { t.path("cache") });
    let out = command.output().unwrap();
    assert_success(&out);
    String::from_utf8_lossy(&out.stderr).into_owned()
}

fn readelf(flag: &str, image: &std::path::Path) -> String {
    let out = Command::new("readelf").args([flag, "-W"]).arg(image).output().unwrap();
    assert_success(&out);
    String::from_utf8_lossy(&out.stdout).into_owned()
}

#[test]
fn renamed_and_removed_static_functions_leave_the_symbol_table() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    t.obj("main.c", "int g(int); int main(void){return g(3)==13 ? 0 : 1;}", &["-O0"]);
    let names = ["old_helper", "fresh_func", "last_helper"];
    for (step, name) in names.into_iter().enumerate() {
        let edit = format!(
            "static int {name}(int x){{volatile int y=x; return y*y+3;}} int g(int x){{volatile int y=x;return {name}(y)+1;}}"
        );
        t.obj("edit.c", &edit, &["-O0"]);
        let log = gcc_relink(&t, false);
        if step > 0 {
            assert!(log.contains("replace-link:"), "{log}");
        }
        let symbols = readelf("-s", &t.path("out"));
        for dead in names {
            assert_eq!(symbols.contains(dead), dead == name, "step {step}: {dead}");
        }
        assert!(run(&t.path("out")).status.success(), "step {step}");
    }
}

#[test]
fn removed_thread_locals_leave_the_geometry_of_a_cold_link() {
    if !elf_x86_64_host() {
        return;
    }
    for keep_template in [true, false] {
        let mut t = TestDir::new();
        let main = if keep_template {
            "__thread int retained_tls=1; int g(int); int main(void){return g(3)<0 || retained_tls!=1;}"
        } else {
            "int g(int); int main(void){return g(3)<0;}"
        };
        t.obj("main.c", main, &["-O1"]);
        let edits = [
            "__thread int tl_a=3; __thread int tl_z; int g(int x){volatile int y=x;tl_z+=y;return y+1+tl_a+tl_z;}",
            "__thread int tl_a=3; __thread int tl_z; int g(int x){volatile int y=x;tl_z+=y;y=y*y*7+5;return y+1+tl_a+tl_z;}",
            "int g(int x){volatile int y=x;y=y*y*3+1;return y+x;}",
        ];
        for (step, edit) in edits.into_iter().enumerate() {
            t.obj("edit.c", edit, &["-O1"]);
            let log = gcc_relink(&t, false);
            if step == 1 || (step == 2 && keep_template) {
                assert!(log.contains("replace-link:"), "step {step}: {log}");
            } else if step == 2 {
                assert!(!log.contains("replace-link:"), "{log}");
                assert!(log.contains("the last thread-local data goes, and its segment with it"), "{log}");
            }
        }
        gcc_relink(&t, true);
        for image in [t.path("out"), t.path("cold")] {
            let symbols = readelf("-s", &image);
            assert!(!symbols.contains("tl_z") && !symbols.contains("tl_a"), "{}", image.display());
            let has_tls = readelf("-l", &image).lines().any(|line| line.trim_start().starts_with("TLS "));
            assert_eq!(has_tls, keep_template, "{}", image.display());
            assert!(run(&image).status.success(), "{}", image.display());
        }
    }
}

/// A non-PIE executable hashes its canonical PLT entries, imports whose
/// addresses it publishes, before the names it defines: an edit that
/// exports a name more rebuilds the table with them among the hashed
/// entries, where the loader still finds them.
#[test]
fn a_non_pie_images_canonical_plt_entries_stay_hashed() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let flags = ["-O0", "-fno-pie", "-fasynchronous-unwind-tables", "-ffunction-sections", "-fdata-sections"];
    let main = "#include <stdio.h>\nint value(int);\nint main(int argc, char **argv) {\n\
                int (*volatile say)(const char *) = puts; (void)argv;\n\
                say(\"hi\"); printf(\"%d %d\\n\", value(argc), say == puts); return 0; }\n";
    let value = |extra: &str| format!("{extra}int value(int x) {{ return x * 3; }}\n");
    let inputs = [t.obj("main.c", main, &flags), t.obj("value.c", &value(""), &flags)];
    let link_flags = ["-no-pie", "-rdynamic"];
    assert_eq!(route(&driver_relink(&t, &link_flags, "out", "out", &inputs)), "full");
    t.obj("value.c", &value("int exported_too(int y) { return y + 1; }\n"), &flags);
    let log = driver_relink(&t, &link_flags, "out", "out", &inputs);
    assert_eq!(route(&log), "replace", "{log}");
    driver_relink(&t, &link_flags, "out", "fresh", &inputs);
    assert_eq!(stdout(&t.path("out"), &[]), stdout(&t.path("fresh"), &[]));
    assert_loads_like(&t.path("out"), &t.path("fresh"));
}

/// Set the addend of the second record of the RELA section whose name
/// starts with `prefix` in the ELF64 object `bytes`.
fn set_second_addend(bytes: &mut [u8], prefix: &str, addend: i64) {
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, size, count, names) =
        (u64_at(bytes, 0x28), u16_at(bytes, 0x3a), u16_at(bytes, 0x3c), u16_at(bytes, 0x3e));
    let header = |i: usize| shoff + i * size;
    let strings = u64_at(bytes, header(names) + 0x18);
    for i in 0..count {
        let name = strings + u32::from_le_bytes(bytes[header(i)..header(i) + 4].try_into().unwrap()) as usize;
        let end = name + bytes[name..].iter().position(|&b| b == 0).unwrap();
        if bytes[name..end].starts_with(prefix.as_bytes())
            && u32::from_le_bytes(bytes[header(i) + 4..header(i) + 8].try_into().unwrap()) == 4
        {
            let at = u64_at(bytes, header(i) + 0x18) + 24 + 16;
            bytes[at..at + 8].copy_from_slice(&addend.to_le_bytes());
            return;
        }
    }
    panic!("no {prefix} RELA section");
}

/// A patch reads changed objects with its own reader. One a full link
/// refuses (here a pointer past its string section, which a full link finds
/// in no merged piece) is not patched in: the relink fails as a full link
/// does, rather than writing a program that reads past the strings.
#[test]
fn a_changed_object_a_full_link_refuses_is_not_patched_in() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main =
        "#include <stdio.h>\nextern const char *tab[];\nint main(void) { puts(tab[0]); puts(tab[1]); return 0; }\n";
    // Optimized, without -fdata-sections: the pointers name the merged
    // string section itself.
    let flags = ["-O1", "-fPIE"];
    let inputs = [t.obj("a.c", main, &flags), t.obj("b.c", "const char *tab[] = {\"hello\", \"world\"};\n", &flags)];
    assert_eq!(route(&driver_relink(&t, &["-pie"], "out", "out", &inputs)), "full");
    let mut bytes = std::fs::read(&inputs[1]).unwrap();
    set_second_addend(&mut bytes, ".rela.data.rel", 0x4000_0000);
    std::fs::write(&inputs[1], &bytes).unwrap();
    for image in ["out", "fresh"] {
        let mut command = driver(&t, "cc");
        command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.args(&inputs).env("BALD_CACHE", cache).output().unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success() && stderr.contains("merge fragment"), "{image}: {stderr}");
    }
}

/// A changed object's `.note.GNU-stack` of a type PROGBITS cannot join
/// is no stack marker: a GNU link makes the stack executable (an LLD one
/// refuses the clash), which the image, where the marker is not, cannot
/// tell. The relink lays the program out as a full link does.
#[test]
fn a_changed_objects_stack_marker_of_another_type_is_not_patched_in() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let main = "int value(int x);\nint main(int argc, char **argv) { (void)argv; return value(argc); }\n";
    let inputs = [t.obj("a.c", main, FLAGS), t.obj("b.c", "int value(int x) { return x - 1; }\n", FLAGS)];
    assert_eq!(route(&driver_relink(&t, &["-pie"], "out", "out", &inputs)), "full");
    let mut bytes = std::fs::read(&inputs[1]).unwrap();
    let u16_at = |b: &[u8], at: usize| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
    let u64_at = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let (shoff, size, count, names) =
        (u64_at(&bytes, 0x28), u16_at(&bytes, 0x3a), u16_at(&bytes, 0x3c), u16_at(&bytes, 0x3e));
    let strings = u64_at(&bytes, shoff + names * size + 0x18);
    let marker = (0..count)
        .map(|i| shoff + i * size)
        .find(|&header| {
            let name = strings + u32::from_le_bytes(bytes[header..header + 4].try_into().unwrap()) as usize;
            bytes[name..].starts_with(b".note.GNU-stack\0")
        })
        .expect("a stack marker");
    // SHT_GNU_verneed, which no PROGBITS section can join.
    bytes[marker + 4..marker + 8].copy_from_slice(&0x6fff_fffeu32.to_le_bytes());
    std::fs::write(&inputs[1], &bytes).unwrap();
    let log = driver_relink(&t, &["-pie"], "out", "out", &inputs);
    driver_relink(&t, &["-pie"], "out", "fresh", &inputs);
    let stack = |image: &str| {
        let segments = bald_test_support_base::elf_tools::readelf_stdout(&["-lW"], &t.path(image));
        segments.lines().find(|l| l.contains("GNU_STACK")).map(|l| l.split_whitespace().nth(6).unwrap_or("").to_owned())
    };
    assert_eq!(stack("fresh").as_deref(), Some("RWE"));
    assert_eq!(stack("out"), stack("fresh"), "{log}");
}

/// An edit that drops a unit's last reference to a name an `--as-needed`
/// library alone provides drops that import and the library, as a full
/// link does, also where the unit's name carries rustc's session, which the
/// patch's records leave out.
#[test]
fn a_session_named_unit_that_stops_using_a_library_drops_it() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    for (name, body) in [("dA", "int dA_f(int x) { return x + 100; }\n"), ("dB", "int dB_f(int x) { return x + 1; }\n")]
    {
        std::fs::write(t.path(&format!("{name}.c")), body).unwrap();
        let out = Command::new("cc")
            .args(["-fPIC", "-shared", "-o"])
            .arg(t.path(&format!("lib{name}.so")))
            .arg(t.path(&format!("{name}.c")))
            .output()
            .unwrap();
        assert_success(&out);
    }
    let main = "#include <stdio.h>\nint u(int);\nint main(void) { printf(\"%d\\n\", u(1)); return 0; }\n";
    fn link(t: &TestDir, inputs: &[std::path::PathBuf], image: &str) -> String {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-Wl,--as-needed", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        command.arg(t.path(image)).args(inputs).arg(format!("-L{}", t.path("").display())).args(["-ldA", "-ldB"]);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    }
    let both = "int dA_f(int), dB_f(int);\nint u(int x) { return dA_f(x) + dB_f(x) + 10; }\n";
    let inputs = rcgu_build(&mut t, "aaaaaaa", &[("m", main), ("u", both)]);
    assert_eq!(route(&link(&t, &inputs, "out")), "full");
    let one = "int dA_f(int);\nint u(int x) { return dA_f(x) + 20; }\n";
    let inputs = rcgu_build(&mut t, "bbbbbbb", &[("m", main), ("u", one)]);
    let log = link(&t, &inputs, "out");
    link(&t, &inputs, "fresh");
    let needed = |image: &str| {
        let dynamic = bald_test_support_base::elf_tools::readelf_stdout(&["-dW"], &t.path(image));
        dynamic.lines().filter(|l| l.contains("NEEDED")).map(str::to_owned).collect::<Vec<_>>()
    };
    assert_eq!(needed("out"), needed("fresh"), "{log}");
    assert!(!needed("out").iter().any(|l| l.contains("libdB.so")), "{log}");
}

/// An input that comes from another directory from one link to the next is
/// one input renamed: what the cache records of it goes by its new name, or
/// a later link back to the old path would re-place it over a record of
/// code no longer there.
#[test]
fn an_input_that_moves_between_directories_relinks_as_a_fresh_link_would() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    std::fs::create_dir_all(t.path("a")).unwrap();
    std::fs::create_dir_all(t.path("b")).unwrap();
    let compile = |source: &str, path: &str| {
        std::fs::write(t.path("src.c"), source).unwrap();
        let out = Command::new("cc").args(["-c", "-o"]).arg(t.path(path)).arg(t.path("src.c")).output().unwrap();
        assert_success(&out);
    };
    compile("#include <stdio.h>\nint f(int);\nint main(void) { printf(\"%d\\n\", f(2)); return 0; }\n", "main.o");
    let f = |dir: &str, body: &str| compile(&format!("int f(int x) {{ {body} return x; }}\n"), &format!("{dir}/f.o"));
    let link = |dir: &str, image: &str| {
        let mut command = driver(&t, "cc");
        command.args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
        command.arg(t.path("main.o")).arg(t.path(&format!("{dir}/f.o")));
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        let run = Command::new(t.path(image)).output().unwrap();
        (String::from_utf8_lossy(&run.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    f("a", "");
    link("a", "out");
    f("b", "x = x * 2 + 1;");
    link("b", "out");
    f("a", "x = x * 2 + 1; x = x * 3;");
    link("a", "out");
    let (output, log) = link("b", "out");
    assert_eq!(output, link("b", "fresh").0, "{log}");
}

/// A function identical code folding put at its twin's address keeps that
/// address in its unit's debug information when a patch re-places the
/// unit: it is not a dropped section.
#[test]
fn a_re_placed_unit_describes_its_folded_function_at_its_twin() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let big =
        |name: &str| format!("int {name}(int x) {{ volatile int r = x; r = r * 3 + 1; r = r * 5 + 2; return r; }}\n");
    let unit = |unit: &str, source: &str| {
        std::fs::write(t.path(&format!("{unit}.c")), source).unwrap();
        let object = t.path(&format!("prog-0123456789abcdef.{unit}.rcgu.o"));
        let mut command = Command::new("cc");
        command.args(FLAGS).args(["-g", "-c", "-o"]).arg(&object).arg(t.path(&format!("{unit}.c")));
        assert_success(&command.output().unwrap());
        object
    };
    let main = "#include <stdio.h>\nint a_f(int), c_f(int);\nint main(void) { printf(\"%d %d\\n\", a_f(1), c_f(2)); return 0; }\n";
    let inputs = [
        unit("m", main),
        unit("a", &(big("a_big") + "int a_f(int x) { return a_big(x) + 5; }\n")),
        unit("c", &(big("c_big") + "int c_f(int x) { return c_big(x) + 2; }\n")),
    ];
    let link = |image: &str| {
        let mut command = driver(&t, "cc");
        command.args(["-pie", "-Wl,--icf=all", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.arg(t.path(image)).args(&inputs).env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        String::from_utf8_lossy(&out.stderr).into_owned()
    };
    link("out");
    unit("a", &(big("a_big") + "int a_f(int x) { return a_big(x) + 6; }\n"));
    let log = link("out");
    assert_eq!(route(&log), "replace", "{log}");
    link("fresh");
    // The address of each description of `a_big` that has one.
    let described = |image: &str| {
        let info = bald_test_support_base::elf_tools::readelf_stdout(&["-wi"], &t.path(image));
        let lines: Vec<&str> = info.lines().collect();
        let starts = lines.iter().enumerate().filter(|(_, l)| l.contains("DW_AT_name") && l.ends_with(": a_big"));
        let low = starts.filter_map(|(i, _)| {
            lines[i..].iter().take_while(|l| !l.contains("Abbrev Number")).find(|l| l.contains("DW_AT_low_pc"))
        });
        low.map(|l| l.rsplit(':').next().unwrap().trim().to_owned()).collect::<Vec<_>>()
    };
    assert_eq!(described("out"), described("fresh"), "{log}");
}

/// An object a patch re-placed with its own copy of an inline function the
/// image keeps another object's copy of holds that copy spare. When the
/// other object stops defining the function, the spare copy is what a link
/// has: the function is still named, and the program runs as a fresh link.
#[test]
fn an_inline_function_whose_kept_copy_goes_stays_for_its_spare_copy() {
    if !elf_x86_64_host() || !available("g++") {
        return;
    }
    let t = TestDir::new();
    let compile = |name: &str, source: &str| {
        std::fs::write(t.path(&format!("{name}.cpp")), source).unwrap();
        let mut command = Command::new("g++");
        command.args(["-c", "-o"]).arg(t.path(&format!("{name}.o"))).arg(t.path(&format!("{name}.cpp")));
        assert_success(&command.output().unwrap());
    };
    let uses = |name: &str| compile(name, &format!("inline int f() {{ return 10; }} int {name}() {{ return f(); }}\n"));
    let plain = |name: &str, value: i32| compile(name, &format!("int {name}() {{ return {value}; }}\n"));
    let link = |image: &str| {
        let mut command = driver(&t, "c++");
        command.args(["-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
        command.args(["m.o", "ua.o", "ub.o"].map(|o| t.path(o)));
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        let run = Command::new(t.path(image)).output().unwrap();
        (String::from_utf8_lossy(&run.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    };
    compile(
        "m",
        "#include <cstdio>\nint ua(); int ub();\nint main() { int a = ua(); std::printf(\"%d %d\\n\", a, ub()); }\n",
    );
    plain("ua", 7);
    uses("ub");
    link("out");
    uses("ua");
    link("out");
    plain("ub", 8);
    let (output, log) = link("out");
    assert_eq!(output, "10 8\n", "{log}");
}

/// rustc renames a dependency's codegen unit when its items move: the
/// rlib's member is another. After a patch placed the binary's unit from a
/// later session, the full link's tables say nothing of what that unit
/// uses: the patch's record does, and the renamed member is placed for it.
#[test]
fn a_renamed_rlib_member_after_a_patch_still_serves_the_binary() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    std::fs::create_dir_all(t.path("dep")).unwrap();
    let rlib = t.path("libdep-21022ada7620830a.rlib");
    let dep = |t: &TestDir, unit: &str, source: &str| {
        let member = t.path(&format!("dep/dep-21022ada7620830a.{unit}.1k1xlcs.rcgu.o"));
        std::fs::write(t.path("dep/dep.c"), source).unwrap();
        let mut compile = Command::new("cc");
        compile.args(FLAGS).args(["-c", "-o"]).arg(&member).arg(t.path("dep/dep.c"));
        assert_success(&compile.output().unwrap());
        std::fs::write(t.path("dep/lib.rmeta"), b"rust metadata").unwrap();
        let _ = std::fs::remove_file(&rlib);
        let mut ar = Command::new("ar");
        ar.arg("rcs").arg(&rlib).arg(t.path("dep/lib.rmeta")).arg(&member);
        assert_success(&ar.output().unwrap());
        std::fs::remove_file(member).unwrap();
    };
    fn link(t: &TestDir, inputs: &[std::path::PathBuf], rlib: &std::path::Path, image: &str) -> (String, String) {
        let mut command = driver(t, "cc");
        command.args(["-pie", "-Wl,--incremental", "-Wl,--stats", "-Wl,--no-fork", "-o"]).arg(t.path(image));
        command.args(inputs).arg(rlib);
        let cache = if image == "out" { t.path("cache") } else { "0".into() };
        let out = command.env("BALD_CACHE", cache).output().unwrap();
        assert_success(&out);
        let run = Command::new(t.path(image)).output().unwrap();
        (String::from_utf8_lossy(&run.stdout).into_owned(), String::from_utf8_lossy(&out.stderr).into_owned())
    }
    // One unit, as rustc makes of a crate with one codegen unit: the edit
    // re-places the unit that uses the dependency.
    let main = |extra: &str| {
        format!(
            "#include <stdio.h>\nint report(void); int get(int);\n\
             __attribute__((noinline)) int f4(int x) {{ return x * 32 + 50{extra}; }}\n\
             int main(void) {{ printf(\"%d %d\\n\", report(), f4(2)); return 0; }}\n"
        )
    };
    let library = |extra: &str| {
        format!(
            "int get(int x) {{ return x * 5 + 1; }}\n__attribute__((noinline)) int f3(int x) {{ return x * 63 + 49; }}\n\
             int f1(int x) {{ return x * 56 + 46{extra}; }}\nint report(void) {{ return f1(1) * 31 + f3(1); }}\n"
        )
    };
    dep(&t, "24p2y6weh7g6el3jrhb3skbre", &library(""));
    let inputs = rcgu_build(&mut t, "aaaaaaa", &[("m", &main(""))]);
    link(&t, &inputs, &rlib, "out");
    // The binary alone changes, and rustc names its unit anew: a patch
    // places it, with no entry in the full link's tables.
    let inputs = rcgu_build(&mut t, "bbbbbbb", &[("n", &main(" + get(x)"))]);
    link(&t, &inputs, &rlib, "out");
    // The dependency's unit is renamed.
    dep(&t, "dgobza48uyv8zhxd4tq1pbww3", &library(" + 56"));
    let (output, log) = link(&t, &inputs, &rlib, "out");
    assert_eq!(output, link(&t, &inputs, &rlib, "fresh").0, "{log}");
}
