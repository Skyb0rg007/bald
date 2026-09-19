#![cfg(not(windows))]

//! ELF end-to-end tests: ordering debug.

use bald_test_support_base::elf_core::*;
use bald_test_support_elf::elf_fixtures::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_elf::elf_metadata::*;
use bald_test_support_elf::elf_script::*;
use bald_test_support_base::elf_tools::readelf;
use std::{path::Path, process::Command};

/// Call-graph ordering: the objects of a profiled build carry measured call
/// counts, and the linker's job is to put the two ends of a hot call on the
/// same page. The assembler writes the profile from `.cg_profile`
/// directives, which is how this test gets one without a profiling run.
#[test]
fn call_graph_profile_puts_hot_callers_next_to_their_callees() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let source = r#"
    .section .text.cold1,"ax",@progbits
    .globl cold1
cold1: ret
    .section .text.hot_a,"ax",@progbits
    .globl hot_a
hot_a: ret
    .section .text.cold2,"ax",@progbits
    .globl cold2
cold2: ret
    .section .text.hot_b,"ax",@progbits
    .globl hot_b
hot_b: ret
    .section .text._start,"ax",@progbits
    .globl _start
_start:
    mov $60, %eax
    xor %edi, %edi
    syscall
    .cg_profile hot_a, hot_b, 5000
    .cg_profile cold1, cold2, 3
"#;
    let src = t.path("cg.s");
    std::fs::write(&src, source).expect("write");
    let obj = t.path("cg.o");
    let out = Command::new("cc")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("cc");
    if !out.status.success() {
        eprintln!("note: this assembler has no .cg_profile directive, skipping");
        return;
    }
    // Some assemblers accept the directive and emit nothing.
    let sections = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&obj)
        .output()
        .expect("readelf");
    if !String::from_utf8_lossy(&sections.stdout).contains("call") {
        eprintln!("note: assembler emitted no call-graph profile section, skipping");
        return;
    }
    t.objects.push(obj);

    let order = |exe: &Path| -> Vec<String> {
        let out = Command::new("nm").arg("-n").arg(exe).output().expect("nm");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(" T "))
            .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
            .collect()
    };
    let plain = t.path("plain");
    let (_, out) = t.link(&[
        "--no-call-graph-profile-sort",
        "-o",
        plain.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(
        order(&plain),
        ["cold1", "hot_a", "cold2", "hot_b", "_start"],
        "without the sort the input order stands"
    );
    // The default is on, as it is in lld.
    let sorted = t.link_ok(&[]);
    assert_eq!(
        order(&sorted),
        ["hot_a", "hot_b", "cold1", "cold2", "_start"],
        "the hot pair should lead, and be adjacent"
    );
    assert_eq!(run(&sorted).status.code(), Some(0));
    let code_order = order(&sorted);
    let with_data_compression = t.link_ok(&["--bp-compression-sort=data"]);
    assert_eq!(
        order(&with_data_compression),
        code_order,
        "data compression must preserve profile-guided code order"
    );

    // The profile section and the relocations that name its symbols are the
    // linker's input, not the program's output. (bald used to copy the
    // relocation section forward, and nm refused to read the result.)
    let sections = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&sorted)
        .output()
        .expect("readelf");
    let sections = String::from_utf8_lossy(&sections.stdout);
    assert!(!sections.contains("call-graph"), "{sections}");
    assert!(!sections.contains("call_graph"), "{sections}");
}

/// The same ordering from a text file, for a build that has measurements but
/// not instrumented objects — and `--print-symbol-order`, which writes the
/// answer back out in the form `--symbol-ordering-file` reads.
#[test]
fn call_graph_ordering_file_orders_and_can_be_replayed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::new();
    for f in ["f1", "f2", "f3", "f4"] {
        source.push_str(&format!(
            "    .section .text.{f},\"ax\",@progbits\n    .globl {f}\n{f}: ret\n"
        ));
    }
    source.push_str(
        "    .section .text._start,\"ax\",@progbits\n    .globl _start\n         _start: mov $60,%eax\n    xor %edi,%edi\n    syscall\n",
    );
    t.compile("cgt.s", &source, &[]);
    let graph = t.path("cg.txt");
    std::fs::write(&graph, "f3 f1 1000\nf1 f4 900\nf2 f3 10\n").expect("write");
    let printed = t.path("order.txt");
    let exe = t.link_ok(&[
        &format!("--call-graph-ordering-file={}", graph.display()),
        &format!("--print-symbol-order={}", printed.display()),
    ]);
    let order = |exe: &Path| -> Vec<String> {
        let out = Command::new("nm").arg("-n").arg(exe).output().expect("nm");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(" T "))
            .filter_map(|l| l.split_whitespace().nth(2).map(str::to_string))
            .collect()
    };
    let sorted = order(&exe);
    // f3 calls f1 calls f4: the chain is contiguous and in call order, and
    // f2 — whose only edge is a light one into f3 — leads the cluster it
    // starts.
    let at = |n: &str| sorted.iter().position(|s| s == n).unwrap();
    assert_eq!(at("f1") + 1, at("f4"), "{sorted:?}");
    assert_eq!(at("f3") + 1, at("f1"), "{sorted:?}");

    // Replaying the printed order as a symbol ordering file reproduces it,
    // which is the whole reason to print it.
    let text = std::fs::read_to_string(&printed).expect("no --print-symbol-order file");
    assert!(text.contains("f1\n"), "{text}");
    let replayed = t.path("replayed");
    let (_, out) = t.link(&[
        "--no-call-graph-profile-sort",
        &format!("--symbol-ordering-file={}", printed.display()),
        "-o",
        replayed.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(order(&replayed), sorted);
}

/// `--no-define-common` turns a common symbol from storage the library
/// provides into one it imports, which is a statement about who allocates it
/// at run time — so the test is a run: the executable defines it, the
/// library writes through it, and the executable sees the write.
#[test]
fn no_define_common_makes_commons_imports_of_a_shared_library() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "ndc.c",
        "int shared_counter;\nvoid bump(void){ shared_counter += 1; }\n",
        &["-fPIC", "-fcommon"],
    );
    let lib = t.path("libndc.so");
    let (_, out) = t.link(&["-shared", "--no-define-common", "-o", lib.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Undefined in the library, with a dynamic relocation to bind it.
    let syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&lib)
        .output()
        .expect("readelf");
    let syms = String::from_utf8_lossy(&syms.stdout);
    let line = syms
        .lines()
        .find(|l| l.ends_with(" shared_counter"))
        .unwrap_or_else(|| panic!("no shared_counter in:\n{syms}"));
    assert!(line.contains("UND"), "{line}");
    let relocs = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&lib)
        .output()
        .expect("readelf");
    let relocs = String::from_utf8_lossy(&relocs.stdout);
    assert!(relocs.contains("shared_counter"), "{relocs}");

    // And it binds at run time to the executable's definition.
    let main = t.path("ndcmain.c");
    std::fs::write(
        &main,
        "extern int shared_counter;\nextern void bump(void);\n         int main(void){ bump(); bump(); return shared_counter - 2; }\n",
    )
    .expect("write");
    let exe = t.path("ndcexe");
    let out = Command::new("cc")
        .arg(&main)
        .arg(&lib)
        .arg("-o")
        .arg(&exe)
        .arg(format!("-Wl,-rpath,{}", t.dir.path().display()))
        .output()
        .expect("cc");
    if !out.status.success() {
        eprintln!(
            "note: system cc could not link against the library: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        return;
    }
    assert_eq!(run(&exe).status.code(), Some(0));

    // Only a shared library has somewhere for the storage to come from; ld
    // rejects the option otherwise and so does this.
    let (_, out) = t.link(&["--no-define-common"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("without -shared"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--default-symver` gives every unversioned export a version named after
/// the soname — the same version definition table ld writes, checked against
/// ld's own output for the same library.
#[test]
fn default_symver_versions_exports_with_the_soname() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("dsv.c", "int exported(void){return 1;}\n", &["-fPIC"]);
    let lib = t.path("libdsv.so");
    let (_, out) = t.link(&[
        "-shared",
        "-soname",
        "libdsv.so.3",
        "--default-symver",
        "-o",
        lib.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let syms = Command::new(readelf())
        .args(["--dyn-syms", "-W"])
        .arg(&lib)
        .output()
        .expect("readelf");
    let syms = String::from_utf8_lossy(&syms.stdout);
    assert!(syms.contains("exported@@libdsv.so.3"), "{syms}");
    let versions = Command::new(readelf())
        .args(["-V", "-W"])
        .arg(&lib)
        .output()
        .expect("readelf");
    let versions = String::from_utf8_lossy(&versions.stdout);
    assert!(versions.contains("Flags: BASE"), "{versions}");
    assert_eq!(versions.matches("libdsv.so.3").count(), 3, "{versions}");

    // The version name comes from the soname; with no soname there is no
    // name, and ld's own answer is to refuse rather than invent one.
    let (_, out) = t.link(&["-shared", "--default-symver"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("soname"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Bare `--unique` gives every ORPHAN input section an output section of its
/// own, and leaves the sections a script names alone. Checked against ld,
/// which is where the definition of "orphan" comes from.
#[test]
fn unique_splits_orphan_sections_and_nothing_else() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let source = |n: u32| {
        format!(
            "__attribute__((section(\"orphaned\"))) int v{n} = {n};\n             int f{n}(void){{ return v{n}; }}\n"
        )
    };
    t.compile("uq1.c", &source(1), PLAIN);
    t.compile("uq2.c", &source(2), PLAIN);
    let count = |path: &Path, name: &str| -> usize {
        let out = Command::new(readelf())
            .args(["-S", "-W"])
            .arg(path)
            .output()
            .expect("readelf");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains(&format!(" {name} ")))
            .count()
    };
    let plain = t.link_ok(&["-e", "f1"]);
    assert_eq!(count(&plain, "orphaned"), 1);
    assert_eq!(count(&plain, ".text"), 1);

    let unique = t.path("unique");
    let (_, out) = t.link(&["-e", "f1", "--unique", "-o", unique.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // One per input section — and .text, which the default script names, is
    // not touched.
    assert_eq!(count(&unique, "orphaned"), 2);
    assert_eq!(count(&unique, ".text"), 1);
}

/// `--remap-inputs` rewrites a path just before it is opened. The test links
/// the same command line twice and gets a different program, which is the
/// whole point of the option.
#[test]
fn remap_inputs_substitutes_a_file_at_open_time() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "rmmain.c",
        r#"
extern int value(void);
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(value()));
    __builtin_unreachable();
}
"#,
        PLAIN,
    );
    t.compile("rmvalue.c", "int value(void){return 4;}\n", PLAIN);
    let other = t.obj("rmother.c", "int value(void){return 9;}\n", PLAIN);
    assert_eq!(run(&t.link_ok(&[])).status.code(), Some(4));
    let rule = format!("*rmvalue.o={}", other.display());
    assert_eq!(
        run(&t.link_ok(&[&format!("--remap-inputs={rule}")]))
            .status
            .code(),
        Some(9)
    );
    // The same rules from a file, comments and all.
    let rules = t.path("rules.txt");
    std::fs::write(&rules, format!("# swap it\n\n{rule}\n")).expect("write");
    assert_eq!(
        run(&t.link_ok(&[&format!("--remap-inputs-file={}", rules.display())]))
            .status
            .code(),
        Some(9)
    );
}

/// `--gdb-index` builds the section gdb would otherwise spend its startup
/// deriving. The test is a differential against gdb itself: `gdb-add-index`
/// writes an index for the same binary, and the compilation-unit table and
/// the address ranges have to agree, since both describe the same DWARF.
#[test]
fn gdb_index_agrees_with_the_index_gdb_writes_itself() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let flags = [
        "-g",
        "-ggnu-pubnames",
        "-O0",
        "-ffreestanding",
        "-fno-pic",
        "-fno-asynchronous-unwind-tables",
    ];
    t.compile("gi1.c", "int one(int x){return x+1;}\n", &flags);
    t.compile("gi2.c", "int two(int x){return x+2;}\n", &flags);
    t.compile(
        "gi3.c",
        r#"
extern int one(int), two(int);
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(one(1) + two(2) - 6));
    __builtin_unreachable();
}
"#,
        &flags,
    );
    let exe = t.link_ok(&["--gdb-index"]);
    assert_eq!(run(&exe).status.code(), Some(0));

    let dump = |path: &Path| -> String {
        let out = Command::new(readelf())
            .args(["--debug-dump=gdb_index"])
            .arg(path)
            .output()
            .expect("readelf");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let ours = dump(&exe);
    assert!(ours.contains("Version 7"), "{ours}");
    // The symbols the pubnames sections named, at the slots gdb's hash puts
    // them in.
    for symbol in ["one:", "two:", "int:"] {
        assert!(ours.contains(symbol), "{symbol} missing from:\n{ours}");
    }
    // The linker consumed the pubnames sections, as lld does once they have
    // become an index.
    let sections = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let sections = String::from_utf8_lossy(&sections.stdout);
    assert!(sections.contains(" .gdb_index "), "{sections}");
    assert!(!sections.contains(".debug_gnu_pubnames"), "{sections}");

    // gdb's own index for the very same layout: link again without the flag
    // (addresses are identical, since an index is a non-allocated section)
    // and let gdb-add-index write one.
    let plain = t.path("plain");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .arg("-o")
        .arg(&plain)
        .args(&t.objects)
        .output()
        .expect("run bald");
    assert!(out.status.success());
    let added = Command::new("gdb-add-index").arg(&plain).output();
    match added {
        Ok(out) if out.status.success() => {}
        _ => {
            eprintln!("note: gdb-add-index not available, index checked structurally only");
            return;
        }
    }
    let theirs = dump(&plain);
    let table = |text: &str, from: &str, to: &str| -> Vec<String> {
        text.lines()
            .skip_while(|l| !l.starts_with(from))
            .skip(1)
            .take_while(|l| !l.starts_with(to))
            .filter(|l| !l.trim().is_empty())
            // gdb numbers units its own way when type units are present;
            // the ranges themselves are the claim being checked.
            .map(|l| l.split_whitespace().take(2).collect::<Vec<_>>().join(" "))
            .collect()
    };
    assert_eq!(
        table(&ours, "CU table", "TU table"),
        table(&theirs, "CU table", "TU table"),
        "CU tables differ\nbald:\n{ours}\ngdb:\n{theirs}"
    );
    assert_eq!(
        table(&ours, "Address table", "Symbol table"),
        table(&theirs, "Address table", "Symbol table"),
        "address tables differ\nbald:\n{ours}\ngdb:\n{theirs}"
    );
}

/// Without `-ggnu-pubnames` there is nothing to build a symbol table from.
/// The index is still worth writing — it maps addresses to units — but a
/// build that asked for one and would get half of it is told why.
#[test]
fn gdb_index_says_so_when_the_inputs_have_no_pubnames() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "gnp.c",
        r#"
int helper(int x) { return x + 1; }
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(helper(6) - 7));
    __builtin_unreachable();
}
"#,
        &[
            "-g",
            "-O0",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let (exe, out) = t.link(&["--gdb-index"]);
    assert!(out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("-ggnu-pubnames"), "{stderr}");
    assert_eq!(run(&exe).status.code(), Some(0));
    let dump = Command::new(readelf())
        .args(["--debug-dump=gdb_index"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let dump = String::from_utf8_lossy(&dump.stdout);
    // One unit, one address range, no symbols.
    assert!(dump.contains("Version 7"), "{dump}");
    assert!(dump.contains("[  0]"), "{dump}");
}

/// `--separate-debug-file` has one test that matters: gdb, given only the
/// stripped program, has to find its way to the debug file and read line
/// numbers out of it. Everything else about the split is a means to that.
#[test]
fn separate_debug_file_is_a_debuglink_gdb_can_follow() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "sdf.c",
        r#"
int helper(int x) { return x + 1; }
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(helper(6) - 7));
    __builtin_unreachable();
}
"#,
        &[
            "-g",
            "-O0",
            "-ffreestanding",
            "-fno-pic",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let exe = t.link_ok(&["--separate-debug-file"]);
    let debug = exe.with_file_name("out.dbg");
    assert!(debug.exists(), "no debug file beside the output");

    // The program is the program: still runs, and no longer carries DWARF.
    assert_eq!(run(&exe).status.code(), Some(0));
    let sections = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let sections = String::from_utf8_lossy(&sections.stdout);
    assert!(!sections.contains(" .debug_info "), "{sections}");
    assert!(sections.contains(" .gnu_debuglink "), "{sections}");
    // And readelf finds nothing structurally wrong with either file — the
    // section header table, the segments and the string table all have to be
    // rebuilt for the split, and a mistake there shows up here.
    for file in [&exe, &debug] {
        let out = Command::new(readelf())
            .args(["-a", "-W"])
            .arg(file)
            .output()
            .expect("readelf");
        let text = String::from_utf8_lossy(&out.stderr);
        // The debug file has a NOBITS .interp, which readelf remarks on
        // for objcopy's output too; nothing else is acceptable.
        let complaints: Vec<&str> = text
            .lines()
            .filter(|l| !l.contains("program interpreter"))
            .collect();
        assert!(complaints.is_empty(), "{}: {complaints:?}", file.display());
    }

    // The link between them: the name, and a CRC gdb checks before trusting
    // the file it found.
    let body = Command::new(readelf())
        .args(["-x", ".gnu_debuglink", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    let dump = String::from_utf8_lossy(&body.stdout);
    assert!(dump.contains("out.dbg"), "{dump}");
    // readelf's hex dump: an address, up to four four-byte groups, then the
    // same bytes as text — which is also hex-looking, so the groups are
    // taken while they are exactly eight hex digits.
    let bytes: Vec<u8> = dump
        .lines()
        .filter_map(|l| l.trim().strip_prefix("0x"))
        .flat_map(|l| {
            l.split_whitespace()
                .skip(1)
                .take_while(|w| w.len() == 8 && w.bytes().all(|b| b.is_ascii_hexdigit()))
                .flat_map(|w| {
                    (0..4)
                        .map(|i| u8::from_str_radix(&w[i * 2..i * 2 + 2], 16).unwrap())
                        .collect::<Vec<u8>>()
                })
                .collect::<Vec<u8>>()
        })
        .collect();
    let crc = u32::from_le_bytes(bytes[bytes.len() - 4..].try_into().unwrap());
    assert_eq!(crc, crc32(&std::fs::read(&debug).expect("debug file")));

    // The whole point, if gdb is installed to prove it.
    let gdb = Command::new("gdb")
        .args(["-batch", "-ex", "info line helper"])
        .arg(&exe)
        .output();
    match gdb {
        Ok(out) if out.status.success() => {
            let text = String::from_utf8_lossy(&out.stdout);
            assert!(
                text.contains("sdf.c"),
                "gdb did not follow the debuglink:\n{text}"
            );
        }
        _ => eprintln!("note: gdb not available, debuglink followed only structurally"),
    }
}

/// A partial link splits too, and when a debug section goes so must the
/// relocations that pointed into it — an orphaned `.rela.debug_info` is a
/// section whose `sh_info` names nothing.
#[test]
fn separate_debug_file_takes_the_debug_relocations_with_it() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("sdr1.c", "int helper(int x){return x+1;}\n", &["-g", "-O0"]);
    t.compile(
        "sdr2.c",
        "extern int helper(int);\nint start_here(void){return helper(6)-7;}\n",
        &["-g", "-O0"],
    );
    let obj = t.link_ok(&["-r", "--separate-debug-file"]);
    let out = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(&obj)
        .output()
        .expect("readelf");
    assert!(
        out.stderr.is_empty(),
        "readelf complained: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8_lossy(&out.stdout);
    assert!(!text.contains(".debug_info"), "{text}");
    assert!(!text.contains(".rela.debug_info"), "{text}");
    // The debug file keeps both halves, still pointing at each other.
    let dbg = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(obj.with_file_name("out.dbg"))
        .output()
        .expect("readelf");
    assert!(
        dbg.stderr.is_empty(),
        "readelf complained about the debug file: {}",
        String::from_utf8_lossy(&dbg.stderr)
    );
    let dbg = String::from_utf8_lossy(&dbg.stdout);
    assert!(dbg.contains(".debug_info"), "{dbg}");
    assert!(dbg.contains(".rela.debug_info"), "{dbg}");
}

/// `--why-extract` answers the question a build asks when a member it did
/// not expect is in the output: who referenced what. The transitive case is
/// the one worth testing — a member pulled in by another member's reference,
/// not by anything on the command line.
#[test]
fn why_extract_names_the_reference_that_pulled_each_member() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let deep = t.obj("wdeep.c", "int deep(void){return 4;}\n", &[]);
    let mid = t.obj(
        "wmid.c",
        "extern int deep(void);\nint mid(void){return deep();}\n",
        &[],
    );
    let unused = t.obj("wunused.c", "int unused(void){return 5;}\n", &[]);
    t.compile(
        "wmain.c",
        "extern int mid(void);\nint main(void){return mid()-4;}\n",
        &[],
    );
    let archive = t.archive("libwhy.a", &[&mid, &deep, &unused], "crs");
    let report = t.path("why.txt");
    t.link_ok(&["-e", "main", &format!("--why-extract={}", report.display())]);
    let text = std::fs::read_to_string(&report).expect("no --why-extract report");
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("reference\textracted\tsymbol"));
    let rows: Vec<&str> = lines.collect();
    let main_o = t.path("wmain.o");
    let mid_row = format!("{}\t{}(wmid.o)\tmid", main_o.display(), archive.display());
    // The reference to `deep` is inside the member that `mid` pulled in, so
    // the report has to name the MEMBER as the reference, not the object
    // that started the chain.
    let deep_row = format!(
        "{}(wmid.o)\t{}(wdeep.o)\tdeep",
        archive.display(),
        archive.display()
    );
    assert!(rows.contains(&mid_row.as_str()), "{text}");
    assert!(rows.contains(&deep_row.as_str()), "{text}");
    // Nothing referenced `unused`, so it is not in the link and not in the
    // report.
    assert!(!text.contains("wunused.o"), "{text}");
    assert_eq!(rows.len(), 2, "{text}");
}

/// A `-u NAME` extraction has no referring file. lld calls that `<internal>`
/// and so does this, because a report a build can diff against a reference
/// linker's is worth more than a spelling of our own.
#[test]
fn why_extract_reports_a_command_line_undefined_as_internal() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj("uforce.c", "int forced(void){return 1;}\n", &[]);
    t.compile("umain.c", "int main(void){return 0;}\n", &[]);
    let archive = t.archive("libforce.a", &[&member], "crs");
    let report = t.path("why.txt");
    t.link_ok(&[
        "-e",
        "main",
        "-u",
        "forced",
        &format!("--why-extract={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --why-extract report");
    assert!(
        text.contains(&format!(
            "<internal>\t{}(uforce.o)\tforced",
            archive.display()
        )),
        "{text}"
    );
}

/// `--print-archive-stats` is the whole-archive view of the same fixpoint:
/// how many members each archive holds against how many the link needed.
/// An archive nothing was taken from still gets a line — that is the row
/// that tells a build it is linking something for nothing.
#[test]
fn print_archive_stats_counts_members_against_extractions() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let used = t.obj("saused.c", "int used(void){return 1;}\n", &[]);
    let spare = t.obj("saspare.c", "int spare(void){return 2;}\n", &[]);
    let untouched = t.obj("saoff.c", "int off(void){return 3;}\n", &[]);
    t.compile(
        "samain.c",
        "extern int used(void);\nint main(void){return used()-1;}\n",
        &[],
    );
    let a = t.archive("libtaken.a", &[&used, &spare], "crs");
    let b = t.archive("libnothing.a", &[&untouched], "crs");
    let report = t.path("stats.txt");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--print-archive-stats={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --print-archive-stats report");
    let expected = format!(
        "members\textracted\tarchive\n2\t1\t{}\n1\t0\t{}\n",
        a.display(),
        b.display()
    );
    assert_eq!(text, expected, "{text}");
}

/// `--print-symbol-counts` in gold's format: what each input brought and
/// what the link took from it.
#[test]
fn print_symbol_counts_reports_definitions_offered_and_taken() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj(
        "scmem.c",
        "int taken(void){return 1;}\nint spare(void){return 2;}\n",
        &[],
    );
    t.compile(
        "scmain.c",
        "extern int taken(void);\nint main(void){return taken()-1;}\n",
        &[],
    );
    let archive = t.archive("libcounts.a", &[&member], "crs");
    let report = t.path("counts.txt");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--print-symbol-counts={}", report.display()),
    ]);
    let text = std::fs::read_to_string(&report).expect("no --print-symbol-counts report");
    // The member defines two globals and the link uses both (nothing else
    // defines them); main.o defines one.
    assert!(
        text.contains(&format!("symbols {} 1 1\n", t.path("scmain.o").display())),
        "{text}"
    );
    assert!(
        text.contains(&format!("symbols {}(scmem.o) 2 2\n", archive.display())),
        "{text}"
    );
    assert!(
        text.contains(&format!("archive {} 1 1\n", archive.display())),
        "{text}"
    );
}

/// `--time-trace` writes the Chrome trace every profiler reads. The test is
/// that it parses and that the phases are inside the link, because a trace
/// with overlapping or negative spans renders as garbage rather than failing.
#[test]
fn time_trace_writes_phase_spans_inside_the_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile("tt.c", "int main(void){return 0;}\n", &[]);
    let trace = t.path("trace.json");
    t.link_ok(&[
        "-e",
        "main",
        &format!("--time-trace={}", trace.display()),
        // Every phase, however short, so the events are not all filtered.
        "--time-trace-granularity=0",
    ]);
    let text = std::fs::read_to_string(&trace).expect("no --time-trace file");
    assert!(text.starts_with("{\"traceEvents\":["), "{text}");
    assert!(text.contains("\"beginningOfTime\":"), "{text}");
    // The whole-link event, and the phases inside it.
    let total: u64 = text
        .split("\"name\":\"link\"")
        .next()
        .and_then(|head| head.rsplit("\"dur\":").next())
        .and_then(|d| d.trim_end_matches(',').parse().ok())
        .expect("no link event");
    let mut phases = 0;
    for event in text.split("{\"pid\":").skip(1) {
        let field = |name: &str| -> Option<u64> {
            event
                .split(&format!("\"{name}\":"))
                .nth(1)?
                .split(|c: char| !c.is_ascii_digit())
                .next()?
                .parse()
                .ok()
        };
        let (Some(ts), Some(dur)) = (field("ts"), field("dur")) else {
            continue;
        };
        assert!(ts + dur <= total + 1, "{event} runs past the link: {total}");
        phases += 1;
    }
    assert!(phases > 2, "only {phases} events:\n{text}");
    // The default path is the output's, with the suffix appended.
    let mut t2 = TestDir::new();
    t2.compile("tt2.c", "int main(void){return 0;}\n", &[]);
    let exe = t2.link_ok(&["-e", "main", "--time-trace"]);
    assert!(
        exe.with_file_name("out.time-trace").exists(),
        "no default trace beside the output"
    );
}

/// Required output artifacts are one transaction: if a report written after
/// the link fails, earlier reports and reports emitted during layout return to
/// their previous contents, and the unusable executable disappears.
#[test]
fn side_artifacts_roll_back_together() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "transaction.c",
        "int f1(void){return 1;}\n\
         int f2(void){return 2;}\n\
         int main(void){return f1()+f2()-3;}\n",
        &["-ffunction-sections"],
    );
    let graph = t.path("transaction.cg");
    std::fs::write(&graph, "f1 f2 10\n").expect("write call graph");
    let order = t.path("transaction.order");
    let trace = t.path("transaction.trace");
    std::fs::write(&order, "previous order\n").expect("seed symbol order");
    std::fs::write(&trace, "previous trace\n").expect("seed time trace");
    let missing_reproducer = t.path("missing/reproducer.tar");

    let (exe, result) = t.link(&[
        "-e",
        "main",
        &format!("--call-graph-ordering-file={}", graph.display()),
        &format!("--print-symbol-order={}", order.display()),
        &format!("--time-trace={}", trace.display()),
        &format!("--reproduce={}", missing_reproducer.display()),
    ]);
    assert!(
        !result.status.success(),
        "missing report parent should fail"
    );
    assert!(!exe.exists(), "failed transaction left an executable");
    assert_eq!(std::fs::read(&order).unwrap(), b"previous order\n");
    assert_eq!(std::fs::read(&trace).unwrap(), b"previous trace\n");
    assert!(!missing_reproducer.exists());
}

/// `--reproduce` has one test that matters: unpack the tar somewhere else,
/// run the response file, and get the same bytes.
#[test]
fn reproduce_tar_relinks_byte_identically() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.obj("rpmem.c", "int helper(void){return 3;}\n", &[]);
    t.compile(
        "rpmain.c",
        "extern int helper(void);\nint main(void){return helper()-3;}\n",
        &[],
    );
    t.archive("librp.a", &[&member], "crs");
    let script = t.path("rp.ld");
    std::fs::write(&script, "PROVIDE(from_the_script = 0x1234);\n").expect("write script");
    let tar = t.path("rp.tar");
    let exe = t.link_ok(&[
        "-e",
        "main",
        "-T",
        script.to_str().unwrap(),
        &format!("--reproduce={}", tar.display()),
    ]);
    let original = std::fs::read(&exe).expect("read output");

    let unpacked = t.path("unpacked");
    std::fs::create_dir_all(&unpacked).expect("mkdir");
    let out = Command::new("tar")
        .arg("xf")
        .arg(&tar)
        .arg("-C")
        .arg(&unpacked)
        .output()
        .expect("run tar");
    assert!(
        out.status.success(),
        "tar failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // Everything lives under one directory named for the tarball, so a bug
    // report can hold several without them colliding.
    let root = unpacked.join("rp");
    assert!(root.join("response.txt").exists(), "no response file");
    assert!(root.join("version.txt").exists(), "no version file");
    // The linker script was read by the argument parser, not the input
    // layer; a tar without it does not relink.
    let response = std::fs::read_to_string(root.join("response.txt")).expect("response");
    assert!(response.contains("rp.ld"), "{response}");

    // The response file keeps the output path the link was given, which is
    // absolute here; point the reproduction at a file of its own instead of
    // overwriting what it is being compared against.
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .current_dir(&root)
        .arg("@response.txt")
        .arg("-o")
        .arg("again")
        .output()
        .expect("run bald in the unpacked tree");
    assert!(
        out.status.success(),
        "reproduction failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let again = std::fs::read(root.join("again")).expect("reproduced output");
    assert_eq!(original, again, "the reproduction is a different binary");
}

/// `-b binary` embeds a data file: its bytes become a section, and the
/// `_binary_*` symbols bracket them at exactly the addresses ld gives them.
#[test]
fn binary_input_embeds_a_data_file() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let blob = t.path("blob.txt");
    std::fs::write(&blob, "hello blob\n").unwrap();
    let src = t.path("bm.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         extern char _binary_blob_txt_start[], _binary_blob_txt_end[];\n\
         int main(void){\n\
           fwrite(_binary_blob_txt_start, 1, _binary_blob_txt_end - _binary_blob_txt_start, stdout);\n\
           return 0;\n\
         }\n",
    )
    .unwrap();
    let bdir = bald_as_ld(&t);
    let exe = t.path("bm.out");
    // The name comes from the path as written, so the link runs from the
    // directory holding the blob — exactly as a build would.
    let out = Command::new("gcc")
        .current_dir(t.dir.path())
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .args(["-Xlinker", "-b", "-Xlinker", "binary", "blob.txt"])
        .args(["-Xlinker", "-b", "-Xlinker", "default"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = run(&exe);
    assert_eq!(String::from_utf8_lossy(&r.stdout), "hello blob\n");
    // The size symbol is absolute and equal to the length, which is what
    // makes the `&_binary_..._size` idiom read as a number.
    assert_eq!(symbol_value(&exe, "_binary_blob_txt_size"), Some(11));

    // And the `-r` form, which is how a build turns a blob into an object
    // once and links it everywhere.
    let obj = t.path("blob.o");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .current_dir(t.dir.path())
        .args(["--no-fork", "-r", "-b", "binary", "-o"])
        .arg(&obj)
        .arg("blob.txt")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let syms = Command::new("nm").arg(&obj).output().unwrap();
    let text = String::from_utf8_lossy(&syms.stdout);
    for want in [
        "0000000000000000 D _binary_blob_txt_start",
        "000000000000000b D _binary_blob_txt_end",
        "000000000000000b A _binary_blob_txt_size",
    ] {
        assert!(text.contains(want), "missing `{want}` in:\n{text}");
    }
}

#[test]
fn call_graph_profiles_support_normalized_elf32_and_check_record_counts() {
    if !elf_x86_64_host() {
        return;
    }
    let source = r#"
.section .text.cold,"ax",@progbits
.globl _start
_start: ret
.section .text.hot_a,"ax",@progbits
.globl hot_a
hot_a: ret
.section .text.hot_b,"ax",@progbits
.globl hot_b
hot_b: ret
.cg_profile hot_a, hot_b, 5000
"#;
    for target in ["i386-linux-gnu", "x86_64-linux-gnu"] {
        let mut t = TestDir::new();
        let src = t.path("cg.s");
        let obj = t.path("cg.o");
        std::fs::write(&src, source).unwrap();
        let output = Command::new("clang")
            .args(["-target", target, "-c"])
            .arg(&src)
            .arg("-o")
            .arg(&obj)
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        t.objects.push(obj.clone());
        let image = t.link_ok(&[]);
        let symbols = Command::new("nm").arg("-n").arg(image).output().unwrap();
        let symbols = String::from_utf8(symbols.stdout).unwrap();
        let order: Vec<_> = symbols
            .lines()
            .filter(|line| line.contains(" T "))
            .filter_map(|line| line.split_whitespace().nth(2))
            .collect();
        assert_eq!(order, ["hot_a", "hot_b", "_start"], "{target}");
        if target.starts_with("x86_64") {
            // Truncate only the profile weight payload in the section header,
            // leaving the relocation section intact and otherwise parseable.
            let mut bytes = std::fs::read(&obj).unwrap();
            let shoff = u64::from_le_bytes(bytes[40..48].try_into().unwrap()) as usize;
            let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
            for i in 0..count {
                let header = shoff + i * 64;
                let kind = u32::from_le_bytes(bytes[header + 4..header + 8].try_into().unwrap());
                if kind == 0x6fff4c09 {
                    let payload =
                        u64::from_le_bytes(bytes[header + 24..header + 32].try_into().unwrap())
                            as usize;
                    bytes[payload..payload + 8].copy_from_slice(&0u64.to_le_bytes());
                    std::fs::write(&obj, &bytes).unwrap();
                    std::fs::File::open(&obj)
                        .unwrap()
                        .set_modified(
                            std::time::SystemTime::now() + std::time::Duration::from_secs(1),
                        )
                        .unwrap();
                    let reordered = t.link_ok(&[]);
                    let symbols = Command::new("nm")
                        .arg("-n")
                        .arg(reordered)
                        .output()
                        .unwrap();
                    let symbols = String::from_utf8(symbols.stdout).unwrap();
                    let first = symbols.lines().find(|line| line.contains(" T ")).unwrap();
                    assert!(
                        first.ends_with("_start"),
                        "changed profile reused old ordering: {symbols}"
                    );
                    bytes[header + 32..header + 40].copy_from_slice(&7u64.to_le_bytes());
                }
            }
            std::fs::write(&obj, bytes).unwrap();
            std::fs::File::open(&obj)
                .unwrap()
                .set_modified(std::time::SystemTime::now() + std::time::Duration::from_secs(1))
                .unwrap();
            let (_, output) = t.link(&[]);
            assert!(!output.status.success());
            assert!(String::from_utf8_lossy(&output.stderr).contains("call-graph profile weight"));
        }
    }
}
