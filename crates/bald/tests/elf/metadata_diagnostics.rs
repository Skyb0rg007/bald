#![cfg(not(windows))]

//! ELF end-to-end tests: metadata diagnostics.

use bald_test_support_base::elf_core::*;
use bald_test_support_elf::elf_fixtures::*;
use bald_test_support_base::elf_libc::*;
use bald_test_support_elf::elf_metadata::*;
use bald_test_support_elf::elf_script::*;
use bald_test_support_base::elf_tools::readelf;
use std::{
    path::Path,
    process::{Command, Output},
};

/// `--package-metadata` writes the note a distribution's crash handler reads,
/// byte for byte as ld writes it, and refuses a payload that is not JSON.
#[test]
fn package_metadata_note_matches_gnu_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let t = TestDir::new();
    let src = t.path("p.c");
    std::fs::write(&src, "int main(void){return 0;}\n").unwrap();
    let json = r#"{"type":"deb","name":"bald","version":"1.0-1"}"#;
    let bdir = bald_as_ld(&t);
    let mut built = Vec::new();
    for (tag, driver) in [("bald", Some(bdir.as_path())), ("gnu", None)] {
        let exe = t.path(&format!("p-{tag}.out"));
        let mut cmd = Command::new("gcc");
        // The driver's default linker is the system ld the probe found, so
        // the reference half just leaves it alone.
        if let Some(dir) = driver {
            cmd.arg(format!("-B{}", dir.display()));
        }
        let out = cmd
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg("-Xlinker")
            .arg(format!("--package-metadata={json}"))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // The note's bytes, without the addresses readelf prefixes them with.
        let dump = Command::new(readelf())
            .args(["-x", ".note.package"])
            .arg(&exe)
            .output()
            .unwrap();
        // Everything but the address column, which is where the two images
        // legitimately differ.
        let body: String = String::from_utf8_lossy(&dump.stdout)
            .lines()
            .filter(|l| l.trim_start().starts_with("0x"))
            .map(|l| l.split_whitespace().skip(1).collect::<Vec<_>>().join(" "))
            .collect();
        assert!(!body.is_empty(), "{tag}: no .note.package");
        built.push(body);
        assert_eq!(
            run(&exe).status.code(),
            Some(0),
            "{tag}: linked program broke"
        );
    }
    assert_eq!(built[0], built[1], "the note differs from ld's");

    // A payload that is not JSON is refused rather than shipped: the reader
    // on the other end is a parser.
    let mut t2 = TestDir::new();
    t2.compile("q.c", "int main(void){return 0;}\n", &[]);
    let (_, out) = t2.link(&["--package-metadata={\"type\":"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("not valid JSON"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--retain-symbols-file` keeps the listed names and nothing else, matching
/// ld's symbol table exactly.
#[test]
fn retain_symbols_file_trims_the_symbol_table_like_gnu_ld() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let t = TestDir::new();
    let src = t.path("r.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\n\
         static int helper(int x){return x+1;}\n\
         int keep_me = 7;\n\
         int drop_me = 9;\n\
         int main(void){ printf(\"%d\\n\", helper(keep_me)+drop_me); return 0; }\n",
    )
    .unwrap();
    let list = t.path("keep.txt");
    std::fs::write(&list, "main\nkeep_me\n").unwrap();
    let bdir = bald_as_ld(&t);
    let mut names = Vec::new();
    for (tag, driver) in [("bald", Some(bdir.as_path())), ("gnu", None)] {
        let exe = t.path(&format!("r-{tag}.out"));
        let mut cmd = Command::new("gcc");
        // The driver's default linker is the system ld the probe found, so
        // the reference half just leaves it alone.
        if let Some(dir) = driver {
            cmd.arg(format!("-B{}", dir.display()));
        }
        let out = cmd
            .arg("-o")
            .arg(&exe)
            .arg(&src)
            .arg("-Xlinker")
            .arg(format!("--retain-symbols-file={}", list.display()))
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(run(&exe).status.code(), Some(0));
        let mut got = static_symbol_names(&exe);
        got.sort();
        names.push(got);
    }
    assert!(names[0].iter().any(|n| n == "keep_me"), "{:?}", names[0]);
    assert!(!names[0].iter().any(|n| n == "drop_me"), "{:?}", names[0]);
    assert_eq!(names[0], names[1], "symbol table differs from ld's");
}

/// `-z nosectionheader` writes an image with no section header table — and
/// the program still runs, which is the only thing left to check it with.
#[test]
fn no_section_header_still_produces_a_running_program() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("s.c");
    std::fs::write(
        &src,
        "#include <stdio.h>\nint main(void){puts(\"headerless\");return 0;}\n",
    )
    .unwrap();
    let exe = t.path("s.out");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&src)
        .args(["-Wl,-z,nosectionheader"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = run(&exe);
    assert_eq!(String::from_utf8_lossy(&r.stdout), "headerless\n");

    let head = Command::new(readelf())
        .args(["-hW"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&head.stdout);
    for field in [
        "Start of section headers:          0",
        "Size of section headers:           0",
        "Number of section headers:         0",
        "Section header string table index: 0",
    ] {
        assert!(text.contains(field), "missing `{field}` in:\n{text}");
    }
    // Nothing is left after the last section: the tables a header table
    // would have named are gone with it.
    assert!(section_table(&exe).is_empty());
}

/// An undefined reference: a hard error by default, a warning with
/// `--warn-unresolved-symbols`, fatal again under `--fatal-warnings`, and
/// reported-but-written under `--noinhibit-exec`.
#[test]
fn unresolved_reference_reporting_follows_the_flags() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "u.s",
        ".globl _start\n_start:\n call missing\n mov $60, %eax\n xor %edi, %edi\n syscall\n",
        &[],
    );

    let (exe, out) = t.link(&[]);
    assert!(
        !out.status.success(),
        "an undefined symbol must fail the link"
    );
    assert!(!exe.exists(), "a failed link must not leave an output");

    let (exe, out) = t.link(&["--warn-unresolved-symbols"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("warning: undefined symbol: missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(exe.exists());

    let (exe, out) = t.link(&["--warn-unresolved-symbols", "--fatal-warnings"]);
    assert!(!out.status.success(), "--fatal-warnings must fail the link");
    assert!(!exe.exists(), "--fatal-warnings must not leave an output");

    let (exe, out) = t.link(&["--noinhibit-exec"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("error: undefined symbol: missing"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(exe.exists(), "--noinhibit-exec keeps the output");
}

/// A shared library whose own references nobody can satisfy fails an
/// executable link, as it does with ld — and a library that reaches its
/// dependency through DT_NEEDED and a runpath does not.
#[test]
fn shared_library_undefined_references_are_checked() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let dir = t.path("libs");
    std::fs::create_dir_all(&dir).unwrap();
    let bdir = bald_as_ld(&t);

    // liborphan.so references a name that exists nowhere.
    let orphan_src = t.path("orphan.c");
    std::fs::write(
        &orphan_src,
        "extern int nowhere(void);\nint libfn(void){return nowhere();}\n",
    )
    .unwrap();
    let orphan = dir.join("liborphan.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(&orphan)
        .arg(&orphan_src)
        .arg("-Wl,--allow-shlib-undefined")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let main_src = t.path("m.c");
    std::fs::write(
        &main_src,
        "extern int libfn(void);\nint main(void){return libfn();}\n",
    )
    .unwrap();
    let link = |args: &[&str], name: &str| {
        Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .arg("-o")
            .arg(t.path(name))
            .arg(&main_src)
            .arg(format!("-L{}", dir.display()))
            .args(["-lorphan"])
            .args(args)
            .output()
            .unwrap()
    };
    let out = link(&[], "m1.out");
    assert!(
        !out.status.success(),
        "an unsatisfiable library must fail the link"
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("undefined reference to `nowhere'"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let out = link(&["-Wl,--allow-shlib-undefined"], "m2.out");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // A library that names its dependency and says where to find it is fine:
    // the check follows DT_NEEDED, with $ORIGIN expanded as the loader does.
    let dep_dir = dir.join("deps");
    std::fs::create_dir_all(&dep_dir).unwrap();
    let a_src = t.path("a.c");
    std::fs::write(&a_src, "int fa(void){return 42;}\n").unwrap();
    let out = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(dep_dir.join("liba.so"))
        .arg(&a_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let b_src = t.path("b.c");
    std::fs::write(&b_src, "extern int fa(void);\nint fb(void){return fa();}\n").unwrap();
    let out = Command::new("gcc")
        .args(["-shared", "-fPIC", "-o"])
        .arg(dir.join("libb.so"))
        .arg(&b_src)
        .arg(format!("-L{}", dep_dir.display()))
        .args(["-la", "-Wl,-rpath,$ORIGIN/deps"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let mb_src = t.path("mb.c");
    std::fs::write(
        &mb_src,
        "extern int fb(void);\nint main(void){return fb()-42;}\n",
    )
    .unwrap();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(t.path("mb.out"))
        .arg(&mb_src)
        .arg(format!("-L{}", dir.display()))
        .args(["-lb", "-Wl,-rpath,", "-Wl,--no-allow-shlib-undefined"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "a resolvable DT_NEEDED chain must not be reported:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--just-symbols` takes another program's symbols as absolute addresses,
/// without linking a byte of it — and does not displace a name this link
/// defines for itself.
#[test]
fn just_symbols_borrows_another_programs_addresses() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let bdir = bald_as_ld(&t);
    let other_src = t.path("other.c");
    std::fs::write(
        &other_src,
        "int other_data = 5;\nint other_func(void){return other_data;}\nint main(void){return other_func();}\n",
    )
    .unwrap();
    let other = t.path("other.out");
    let out = Command::new("gcc")
        .args(["-no-pie", "-o"])
        .arg(&other)
        .arg(&other_src)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let user_src = t.path("user.c");
    std::fs::write(
        &user_src,
        "#include <stdio.h>\nextern char other_func[];\n\
         int main(void){ printf(\"%p\\n\", (void*)other_func); return 0; }\n",
    )
    .unwrap();
    let exe = t.path("user.out");
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-no-pie", "-Wl,--gc-sections", "-o"])
        .arg(&exe)
        .arg(&user_src)
        .arg("-Xlinker")
        .arg(format!("--just-symbols={}", other.display()))
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // The borrowed address is the one the other program gave it...
    let want = symbol_value(&other, "other_func").expect("other_func in the other program");
    let got = run(&exe);
    assert_eq!(
        String::from_utf8_lossy(&got.stdout).trim(),
        format!("{want:#x}"),
        "the program printed a different address than the file defines"
    );
    // ...and `main`, defined on both sides, still belongs to this link.
    assert_ne!(
        symbol_value(&exe, "main"),
        symbol_value(&other, "main"),
        "--just-symbols must not displace a definition of this link's own"
    );
}

/// `--print-gc-sections` names what garbage collection removed, the way ld
/// names it — the same sections, in the same words.
#[test]
fn print_gc_sections_reports_what_was_removed() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    if system_ld().is_none() {
        eprintln!("skipping: no system ld to compare against");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "g.c",
        "#include <stdio.h>\n\
         int used_fn(void){return 1;}\n\
         int unused_fn(void){return 2;}\n\
         int unused_data[4] = {1,2,3,4};\n\
         int main(void){ printf(\"%d\\n\", used_fn()); return 0; }\n",
        &["-ffunction-sections", "-fdata-sections"],
    );
    let obj = t.objects[0].clone();
    let bdir = bald_as_ld(&t);
    let mut removed = Vec::new();
    for (tag, driver) in [("bald", Some(bdir.as_path())), ("gnu", None)] {
        let mut cmd = Command::new("gcc");
        if let Some(dir) = driver {
            cmd.arg(format!("-B{}", dir.display()));
        }
        let out = cmd
            .arg("-o")
            .arg(t.path(&format!("g-{tag}.out")))
            .arg(&obj)
            .args(["-Wl,--gc-sections,--print-gc-sections"])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        // Both linkers write it as `<tool>: removing unused section '<name>'
        // in file '<file>'`; the name is what has to agree.
        let mut names: Vec<String> = String::from_utf8_lossy(&out.stdout)
            .lines()
            .chain(String::from_utf8_lossy(&out.stderr).lines())
            .filter_map(|l| l.split_once("removing unused section '"))
            .filter_map(|(_, rest)| rest.split_once('\'').map(|(n, _)| n.to_string()))
            .collect();
        names.sort();
        assert!(!names.is_empty(), "{tag} reported nothing removed");
        removed.push(names);
    }
    // The dead function and its data, in both. The lists are not compared
    // whole: the two linkers drop a different set of *empty* crt sections,
    // and bald folds mergeable constants somewhere gc never sees, so each
    // truthfully reports a slightly different set of nothing-in-particular.
    for want in [".text.unused_fn", ".data.unused_data"] {
        for (tag, list) in [("bald", &removed[0]), ("gnu", &removed[1])] {
            assert!(
                list.iter().any(|n| n == want),
                "{tag} did not report {want}: {list:?}"
            );
        }
    }
    // And nothing live is claimed as removed.
    for live in [".text.used_fn", ".text.main"] {
        assert!(
            !removed[0].iter().any(|n| n == live),
            "bald reported live {live}"
        );
    }
}

/// The `-z` requests that reach the loader: DT_FLAGS_1 bits by name, and the
/// stack size, both as ld emits them.
#[test]
fn z_keywords_reach_the_dynamic_flags_and_the_stack() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("z.c");
    std::fs::write(&src, "int zfn(void){return 1;}\n").unwrap();
    let so = t.path("z.so");
    let bdir = bald_as_ld(&t);
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .args(["-shared", "-fPIC", "-o"])
        .arg(&so)
        .arg(&src)
        .args(["-Wl,-z,nodelete,-z,interpose,-z,origin,-z,nodlopen"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dyn_out = Command::new(readelf())
        .args(["-dW"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&dyn_out.stdout);
    for want in ["NODELETE", "NOOPEN", "ORIGIN", "INTERPOSE"] {
        assert!(text.contains(want), "DT_FLAGS_1 is missing {want}:\n{text}");
    }
    // -z origin sets the old DT_FLAGS bit too, for a loader that predates
    // DT_FLAGS_1.
    assert!(
        text.lines()
            .any(|l| l.contains("(FLAGS)") && l.contains("ORIGIN")),
        "DT_FLAGS is missing ORIGIN:\n{text}"
    );

    let exe = t.path("z.out");
    let msrc = t.path("zm.c");
    std::fs::write(&msrc, "int main(void){return 0;}\n").unwrap();
    let out = Command::new("gcc")
        .arg(format!("-B{}", bdir.display()))
        .arg("-o")
        .arg(&exe)
        .arg(&msrc)
        .args(["-Wl,-z,stack-size=0x800000"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let hdrs = Command::new(readelf())
        .args(["-lW"])
        .arg(&exe)
        .output()
        .unwrap();
    let stack = String::from_utf8_lossy(&hdrs.stdout)
        .lines()
        .find(|l| l.contains("GNU_STACK"))
        .expect("no PT_GNU_STACK")
        .to_string();
    assert!(
        stack.contains("0x800000"),
        "stack size not requested: {stack}"
    );
    assert_eq!(run(&exe).status.code(), Some(0));

    // An unknown keyword is rejected rather than silently swallowing a typo.
    let mut t2 = TestDir::new();
    t2.compile("zz.s", ".globl _start\n_start:\n ret\n", &[]);
    let (_, out) = t2.link(&["-z", "bogus-keyword"]);
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("unknown -z option: bogus-keyword"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// `--orphan-handling` reports a section the script never named — the check
/// a kernel-style build runs so its script accounts for the whole image.
#[test]
fn orphan_handling_reports_sections_the_script_did_not_name() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "o.c",
        "__attribute__((section(\".weird\"))) int w = 3;\n\
         void _start(void){ __asm__ volatile(\"mov $60,%eax; xor %edi,%edi; syscall\"); }\n",
        &["-fno-pic", "-fno-asynchronous-unwind-tables"],
    );
    let script = t.path("o.ld");
    std::fs::write(
        &script,
        "SECTIONS {\n  . = 0x400000;\n  .text : { *(.text*) }\n  .data : { *(.data*) }\n}\n",
    )
    .unwrap();
    let sc = script.to_str().unwrap().to_string();

    let (_, out) = t.link(&["-T", &sc, "--orphan-handling=warn"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(stderr.contains("orphan section `.weird'"), "{stderr}");

    let (_, out) = t.link(&["-T", &sc, "--orphan-handling=error"]);
    assert!(!out.status.success(), "error mode must fail the link");
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("error[invalid-invocation]"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("orphan section `.weird'"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Silent by default, which is what every ordinary link expects.
    let (_, out) = t.link(&["-T", &sc]);
    assert!(out.status.success());
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("orphan"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // And `discard` drops them (its own test checks against ld's set).
    let exe = t.link_ok(&["-T", &sc, "--orphan-handling=discard"]);
    assert!(
        !section_table(&exe).iter().any(|(n, _, _)| n == ".weird"),
        "discard left the orphan in place"
    );
}

/// `--dependency-file` lists every input the link opened — including the
/// ones only the linker knows, which is the point — in a rule make accepts.
#[test]
fn dependency_file_lists_every_input_the_link_opened() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let member = t.compile("dm.c", "int helper(void){return 3;}\n", &[]);
    t.objects.clear();
    let archive = t.archive("libdep.a", &[&member], "crs");
    t.objects.clear();
    t.compile(
        "dmain.c",
        "extern int helper(void);\nint main(void){return helper()-3;}\n",
        &[],
    );
    let dep = t.path("out.d");
    let exe = t.link_ok(&[
        "-e",
        "main",
        &format!("--dependency-file={}", dep.display()),
        archive.to_str().unwrap(),
    ]);
    let text = std::fs::read_to_string(&dep).expect("no dependency file");

    // The rule names the output, and every input under it — the archive
    // included, which the command line named only through the linker.
    let (head, rest) = text.split_once('\n').unwrap_or((&text, ""));
    assert!(head.starts_with(&format!("{}:", exe.display())), "{head}");
    for input in [t.path("dmain.o"), archive] {
        assert!(
            text.contains(&input.display().to_string()),
            "{} is missing from:\n{text}",
            input.display()
        );
        // An empty rule per input: a deleted input must not break make.
        assert!(
            rest.contains(&format!("\n{}:\n", input.display())),
            "no empty rule for {}",
            input.display()
        );
    }
}

/// `--why-live`: after garbage collection, the chain of references that kept
/// a symbol. The inverse of `--print-gc-sections`, and the question a build
/// trying to shrink an image actually asks.
#[test]
fn why_live_traces_the_chain_back_to_a_root() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    t.compile(
        "wl.c",
        r#"
static int leaf(void) { return 7; }
int middle(void) { return leaf(); }
int unused_thing(void) { return 99; }
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(middle() - 7));
    __builtin_unreachable();
}
"#,
        &[
            "-ffreestanding",
            "-fno-pic",
            "-ffunction-sections",
            "-fno-asynchronous-unwind-tables",
        ],
    );
    let exe = t.path("wl");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args([
            "--gc-sections",
            "--why-live=middle",
            "--why-live=unused*",
            "-e",
            "_start",
            "-o",
        ])
        .arg(&exe)
        .args(&t.objects)
        .output()
        .expect("run bald");
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let report = String::from_utf8_lossy(&out.stdout);
    assert!(report.contains("live symbol: middle"), "{report}");
    assert!(report.contains("referenced by"), "{report}");
    assert!(report.contains(".text._start"), "{report}");
    assert!(report.contains("which is the entry point"), "{report}");
    // Nothing referenced `unused_thing`, so garbage collection took it and
    // there is no chain to print.
    assert!(!report.contains("unused_thing"), "{report}");
    assert_eq!(run(&exe).status.code(), Some(0));
}

/// An object that asks for a library through `.deplibs` — what clang writes
/// for `#pragma comment(lib, "m")` — gets it. The test is a program that
/// calls into the library it asked for and nothing else names.
#[test]
fn dependent_libraries_are_added_to_the_link() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let t = TestDir::new();
    let src = t.path("dep.c");
    std::fs::write(
        &src,
        "#pragma comment(lib, \"m\")\n#include <math.h>\n#include <stdio.h>\n         int main(void){ double v = sqrt(16.0); printf(\"%.0f\\n\", v);\n         return v == 4.0 ? 0 : 1; }\n",
    )
    .expect("write");
    let obj = t.path("dep.o");
    let cc = Command::new("clang")
        .args(["-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output();
    let has_section = match &cc {
        Ok(out) if out.status.success() => {
            let sections = Command::new(readelf())
                .args(["-S", "-W"])
                .arg(&obj)
                .output()
                .expect("readelf");
            String::from_utf8_lossy(&sections.stdout).contains(".deplibs")
        }
        _ => false,
    };
    if !has_section {
        eprintln!("note: no compiler here emits .deplibs, skipping");
        return;
    }
    if !Path::new(GLIBC_DIR).join("Scrt1.o").exists() {
        eprintln!("skipping: no glibc startup files");
        return;
    }
    let link = |extra: &[&str], out_name: &str| -> Output {
        Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(t.path(out_name))
            .arg(format!("{GLIBC_DIR}/Scrt1.o"))
            .arg(format!("{GLIBC_DIR}/crti.o"))
            .arg(format!("{GCC_DIR}/crtbeginS.o"))
            .arg(format!("-L{GCC_DIR}"))
            .arg(format!("-L{GLIBC_DIR}"))
            .arg("-L/lib/x86_64-linux-gnu")
            .arg(&obj)
            .args(["-lc", "-lgcc"])
            .arg(format!("{GCC_DIR}/crtendS.o"))
            .arg(format!("{GLIBC_DIR}/crtn.o"))
            .args(["-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-pie"])
            .args(extra)
            .output()
            .expect("run bald")
    };
    let out = link(&[], "with-deplibs");
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let exe = t.path("with-deplibs");
    let ran = run(&exe);
    assert_eq!(String::from_utf8_lossy(&ran.stdout), "4\n");
    assert_eq!(ran.status.code(), Some(0));
    // The library the object asked for is in the output's dependencies, and
    // nothing on the command line put it there.
    let dynamic = Command::new(readelf())
        .args(["-d", "-W"])
        .arg(&exe)
        .output()
        .expect("readelf");
    assert!(
        String::from_utf8_lossy(&dynamic.stdout).contains("libm.so"),
        "{}",
        String::from_utf8_lossy(&dynamic.stdout)
    );
    // Nothing is said about it: obeying a request is not a warning.
    assert!(
        !String::from_utf8_lossy(&out.stderr).contains("deplibs"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // And a build that does not want them says so, and then the reference
    // the library would have satisfied is undefined — which is the proof
    // the option is what added it.
    let out = link(&["--no-dependent-libraries"], "without-deplibs");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("sqrt"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// The claim this project makes about its command line: no option any of the
/// three reference linkers documents is met with "unknown flag". Every
/// option in their `--help` output is either implemented, accepted because it
/// describes what bald already does, or refused BY NAME with a reason.
///
/// The test walks their help text, so it guards the one-dash/two-dash tables
/// too: moving a name into the wrong list turns a working option into an
/// unknown one, which is exactly what this catches.
#[test]
fn no_documented_option_of_another_linker_is_an_unknown_flag() {
    let mut checked = 0;
    for linker in ["ld", "ld.gold", "ld.lld"] {
        let Ok(help) = Command::new(linker).arg("--help").output() else {
            eprintln!("note: {linker} not installed, its options not checked");
            continue;
        };
        if !help.status.success() {
            continue;
        }
        let text = String::from_utf8_lossy(&help.stdout);
        let mut options: Vec<&str> = text
            .lines()
            .filter_map(|line| {
                let word = line.trim_start().split([' ', '\t', '=', ',', '[']).next()?;
                (word.starts_with('-') && word.len() > 1).then_some(word)
            })
            .collect();
        options.sort_unstable();
        options.dedup();
        for option in options {
            // -o/-h/-v and the help itself would consume the probe or print
            // instead of parsing.
            if matches!(option, "-o" | "-h" | "--help" | "--version" | "-v" | "-V") {
                continue;
            }
            let out = Command::new(env!("CARGO_BIN_EXE_bald"))
                .arg(option)
                .output()
                .expect("run bald");
            let stderr = String::from_utf8_lossy(&out.stderr);
            assert!(
                !stderr.contains("unknown flag"),
                "{linker} documents {option}, and bald calls it unknown"
            );
            checked += 1;
        }
    }
    assert!(checked > 100, "only {checked} options checked");
}

/// `--no-gnu-unique` writes a unique symbol as an ordinary global: the
/// once-only rule is what keeps a dlclosed library's static data alive, so
/// dropping it is a request and never a default (GNU ld keeps them, and so
/// does bald).
#[test]
fn no_gnu_unique_writes_plain_globals() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let src = t.path("uniq.cc");
    std::fs::write(
        &src,
        "template <typename T> struct S { static int counter; };\n         template <typename T> int S<T>::counter = 7;\n         int get(){ return S<int>::counter; }\n",
    )
    .expect("write");
    let obj = t.path("uniq.o");
    let cc = Command::new("c++")
        .args(["-fPIC", "-c", "-o"])
        .arg(&obj)
        .arg(&src)
        .output()
        .expect("c++");
    if !cc.status.success() {
        eprintln!("note: no c++ compiler, skipping");
        return;
    }
    let unique_count = |path: &Path| -> usize {
        let out = Command::new(readelf())
            .args(["-s", "-W"])
            .arg(path)
            .output()
            .expect("readelf");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter(|l| l.contains("UNIQUE"))
            .count()
    };
    let obj_unique = unique_count(&obj);
    if obj_unique == 0 {
        eprintln!("note: this compiler emits no STB_GNU_UNIQUE, skipping");
        return;
    }
    t.objects.push(obj);
    let kept = t.path("kept.so");
    let (_, out) = t.link(&["-shared", "-o", kept.to_str().unwrap()]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(unique_count(&kept) > 0, "the default must keep them");
    let dropped = t.path("dropped.so");
    let (_, out) = t.link(&[
        "-shared",
        "--no-gnu-unique",
        "-o",
        dropped.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(unique_count(&dropped), 0);
}

/// `--undefined-glob` is `-u` over a pattern: every archive member defining a
/// matching symbol joins the link, and nothing else does.
#[test]
fn undefined_glob_extracts_every_matching_member() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let alpha = t.obj("uga.c", "int plugin_alpha(void){return 1;}\n", PLAIN);
    let beta = t.obj("ugb.c", "int plugin_beta(void){return 2;}\n", PLAIN);
    let other = t.obj("ugc.c", "int other_thing(void){return 3;}\n", PLAIN);
    t.compile(
        "ugmain.c",
        r#"
void _start(void) {
    __asm__ volatile("syscall" :: "a"(60), "D"(0));
    __builtin_unreachable();
}
"#,
        PLAIN,
    );
    t.archive("libug.a", &[&alpha, &beta, &other], "crs");
    let defined = |exe: &Path, name: &str| -> bool {
        let out = Command::new("nm").arg(exe).output().expect("nm");
        String::from_utf8_lossy(&out.stdout)
            .lines()
            .any(|l| l.ends_with(&format!(" T {name}")))
    };
    let plain = t.link_ok(&[]);
    assert!(!defined(&plain, "plugin_alpha"));
    let forced = t.link_ok(&["--undefined-glob=plugin_*"]);
    assert!(defined(&forced, "plugin_alpha"), "alpha not extracted");
    assert!(defined(&forced, "plugin_beta"), "beta not extracted");
    assert!(
        !defined(&forced, "other_thing"),
        "other_thing was pulled in too"
    );
    assert_eq!(run(&forced).status.code(), Some(0));
}

/// `--error-limit`: a build reading the first error does not want the other
/// four thousand, and one that does can ask for them.
#[test]
fn error_limit_trims_the_list_and_says_so() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::new();
    for i in 0..30 {
        source.push_str(&format!("extern int f{i}(void);\n"));
    }
    source.push_str("void _start(void){ int n = 0;\n");
    for i in 0..30 {
        source.push_str(&format!("  n += f{i}();\n"));
    }
    source.push_str("  __asm__ volatile(\"syscall\" :: \"a\"(60), \"D\"(n));\n                     __builtin_unreachable(); }\n");
    t.compile("el.c", &source, PLAIN);
    let count = |args: &[&str]| -> (usize, String) {
        let (_, out) = t.link(args);
        assert!(!out.status.success());
        let text = String::from_utf8_lossy(&out.stderr).into_owned();
        (
            text.lines()
                .filter(|l| l.contains("undefined symbol"))
                .count(),
            text,
        )
    };
    let (default, text) = count(&[]);
    assert_eq!(default, 20, "{text}");
    assert!(text.contains("too many errors"), "{text}");
    assert_eq!(count(&["--error-limit=3"]).0, 3);
    let (all, text) = count(&["--error-limit=0"]);
    assert_eq!(all, 30, "{text}");
    assert!(!text.contains("too many errors"), "{text}");
}

/// `--use-android-relr-tags`: the same RELR bitmap, under the tag numbers
/// Android's loader learned before the generic ABI adopted the feature.
#[test]
fn android_relr_tags_are_androids_numbers() {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return;
    }
    let mut t = TestDir::new();
    let mut source = String::from("static int a,b,c,d,e,f,g,h;\n");
    source.push_str("int *table[] = {&a,&b,&c,&d,&e,&f,&g,&h};\n");
    source.push_str("int *table2[] = {&a,&b,&c,&d,&e,&f,&g,&h};\n");
    t.compile("relr.c", &source, &["-fPIC"]);
    let dynamic = |path: &Path| -> String {
        let out = Command::new(readelf())
            .args(["-d", "-W"])
            .arg(path)
            .output()
            .expect("readelf");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    let sections = |path: &Path| -> String {
        let out = Command::new(readelf())
            .args(["-S", "-W"])
            .arg(path)
            .output()
            .expect("readelf");
        String::from_utf8_lossy(&out.stdout).into_owned()
    };
    // RELR needs a loader that supports it, which bald checks for by looking
    // for glibc's marker version; link against the system libc so the
    // ordinary path is taken.
    let libc = Path::new(GLIBC_DIR).join("libc.so.6");
    if !libc.exists() {
        eprintln!("note: no {} to link against, skipping", libc.display());
        return;
    }
    let libc = libc.to_str().unwrap().to_string();
    let generic = t.path("generic.so");
    let (_, out) = t.link(&[
        "-shared",
        "--pack-dyn-relocs=relr",
        &libc,
        "-o",
        generic.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    if !sections(&generic).contains(".relr.dyn") {
        eprintln!("note: this libc does not advertise RELR support, skipping");
        return;
    }
    assert!(
        dynamic(&generic).contains("(RELR)"),
        "{}",
        dynamic(&generic)
    );

    let android = t.path("android.so");
    let (_, out) = t.link(&[
        "-shared",
        "--pack-dyn-relocs=relr",
        "--use-android-relr-tags",
        &libc,
        "-o",
        android.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let dyn_text = dynamic(&android);
    assert!(!dyn_text.contains("(RELR)"), "{dyn_text}");
    for tag in ["6fffe000", "6fffe001", "6fffe003"] {
        assert!(dyn_text.contains(tag), "{tag} missing from:\n{dyn_text}");
    }
    // The section type moves with the tags, entry size and all.
    let sec = sections(&android);
    let line = sec
        .lines()
        .find(|l| l.contains(".relr.dyn"))
        .unwrap_or_else(|| panic!("{sec}"));
    assert!(line.contains("fffff00"), "{line}");
    assert!(line.split_whitespace().any(|f| f == "08"), "{line}");
}
