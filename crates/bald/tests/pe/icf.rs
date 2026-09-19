//! ICF preserves graph semantics, physical relocation ownership, and debug aliases.
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::*;
use std::{collections::BTreeMap, path::Path, process::Command};

#[path = "icf_safe.rs"]
mod safe;

fn run(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(
        output.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}
fn exports(image: &Path) -> BTreeMap<String, u64> {
    let dump = run(Command::new("llvm-readobj")
        .arg("--coff-exports")
        .arg(image));
    dump.split("Export {")
        .skip(1)
        .map(|block| {
            let field = |key: &str| {
                block
                    .lines()
                    .find_map(|line| line.trim().strip_prefix(key))
                    .unwrap()
                    .trim()
            };
            (
                field("Name:").to_owned(),
                u64::from_str_radix(field("RVA:").trim_start_matches("0x"), 16).unwrap(),
            )
        })
        .collect()
}
fn link(t: &P, output: &str, objs: &[&Path], flags: &[&str], names: &[&str]) {
    let mut cmd = Command::new(bald_executable());
    cmd.args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path(output))
        .args(flags)
        .args(objs);
    for name in names {
        cmd.arg(format!("/EXPORT:{name}"));
    }
    run(&mut cmd);
}
fn available() -> bool {
    if tools() {
        true
    } else {
        eprintln!("skipping: LLVM PE tools unavailable");
        false
    }
}

#[test]
fn icf_refines_recursive_relocations_offsets_and_unwind_metadata() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc("entry.c", "int mainCRTStartup(void) { return 42; }");
    // Identical cycles fold. A difference three edges away must propagate all
    // the way to the roots; comparing only initial hashes would miscompile it.
    let mut objs = vec![entry];
    let mut names = Vec::new();
    for (prefix, value) in [("a", 21), ("b", 21), ("c", 22)] {
        let mut source = String::new();
        for i in 0..4 {
            let name = format!("{prefix}{i}");
            names.push(name.clone());
            source += &format!(".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\n");
            if i == 3 {
                source += &format!("movl ${value}, %eax\n");
            }
            source += &format!("callq {prefix}{}\nretq\n", (i + 1) % 4);
        }
        objs.push(t.cc(&format!("{prefix}.s"), &source));
    }
    let names: Vec<_> = names.iter().map(String::as_str).collect();
    let refs: Vec<_> = objs.iter().map(|p| p.as_path()).collect();
    link(&t, "fold.exe", &refs, &["/OPT:REF,ICF"], &names);
    link(&t, "separate.exe", &refs, &["/OPT:REF,NOICF"], &names);
    let folded = exports(&t.path("fold.exe"));
    let separate = exports(&t.path("separate.exe"));
    for i in 0..4 {
        assert_eq!(folded[&format!("a{i}")], folded[&format!("b{i}")]);
        assert_ne!(folded[&format!("a{i}")], folded[&format!("c{i}")]);
        assert_ne!(separate[&format!("a{i}")], separate[&format!("b{i}")]);
        let call = folded[&format!("a{i}")] + if i == 3 { 5 } else { 0 };
        let bytes = read_at_rva(&t.path("fold.exe"), call, 5);
        assert_eq!(bytes[0], 0xe8);
        let destination =
            (call as i64 + 5 + i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64) as u64;
        assert_eq!(destination, folded[&format!("a{}", (i + 1) % 4)]);
    }
    assert!(
        pe_section_bytes(&t.path("fold.exe"), b".text").len()
            < pe_section_bytes(&t.path("separate.exe"), b".text").len()
    );
}

#[test]
fn icf_keeps_object_specific_weak_targets_across_repeated_relocations() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc("entry.c", "int mainCRTStartup(void) { return 42; }");
    let mut objects = vec![entry];
    for (prefix, value) in [("a", 7), ("b", 42)] {
        let mut source = format!(".weak external\n.set external, {value}\n");
        // Enough identical COMDATs to span several parallel work batches. The
        // symbol-table layout repeats in the next object, but its weak target
        // differs. Neither the repeated references nor that boundary may fold
        // functions with different relocation values together.
        for i in 0..300 {
            let name = format!("{prefix}{i}");
            source += &format!(
                ".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\nmovl $external, %eax\naddl $external, %eax\nretq\n"
            );
        }
        objects.push(t.cc(&format!("{prefix}.s"), &source));
    }
    let objects: Vec<_> = objects.iter().map(|p| p.as_path()).collect();
    link(
        &t,
        "weak.exe",
        &objects,
        &["/OPT:NOREF,ICF"],
        &["a0", "a299", "b0", "b299"],
    );
    let image = t.path("weak.exe");
    let symbols = exports(&image);
    assert_eq!(symbols["a0"], symbols["a299"]);
    assert_eq!(symbols["b0"], symbols["b299"]);
    assert_ne!(symbols["a0"], symbols["b0"]);
    for (name, value) in [("a0", 7u32), ("b0", 42)] {
        let bytes = read_at_rva(&image, symbols[name], 5);
        assert_eq!(bytes[0], 0xb8);
        assert_eq!(u32::from_le_bytes(bytes[1..5].try_into().unwrap()), value);
    }
}

#[test]
fn icf_external_definitions_preserve_absolute_values_and_section_offsets() {
    if !available() {
        return;
    }
    let t = P::new();
    let mut objects = vec![t.cc("entry.c", "int mainCRTStartup(void) { return 42; }")];
    for (name, absolute, target, padding) in [
        ("a", "absolute", "interior", 1),
        ("b", "absolute", "interior", 17),
        ("c", "absolute", "data", 3),
        ("d", "other_absolute", "interior", 5),
    ] {
        let mut source = String::new();
        for i in 0..padding {
            source += &format!(".globl pad_{name}_{i}\n.set pad_{name}_{i}, {i}\n");
        }
        source += &format!(
            ".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\nmovl ${absolute}, %eax\nretq\n.secrel32 {target}\n"
        );
        objects.push(t.cc(&format!("{name}.s"), &source));
    }
    let mut definitions = String::from(
        ".globl absolute\n.set absolute, 0xffffffff\n.globl other_absolute\n.set other_absolute, 0x7fffffff\n.data\n.globl data\ndata: .long 1\n.globl interior\ninterior: .long 2\n",
    );
    // Exercise both the scalar and sharded definition tables, with referenced
    // definitions in another object and different reference symbol-table slots.
    for i in 0..17000 {
        definitions += &format!(".globl unused_{i}\n.set unused_{i}, {i}\n");
    }
    // GC must prefer the later strong data definition over this common,
    // while ICF retains the strong definition's section-relative offsets.
    objects.push(t.cc("common.s", ".comm data, 8, 2\n"));
    objects.push(t.cc("definitions.s", &definitions));
    let objects: Vec<_> = objects.iter().map(|p| p.as_path()).collect();
    let mut images = Vec::new();
    for (optimization, threads) in [
        ("/OPT:NOREF,ICF", "1"),
        ("/OPT:NOREF,ICF", "4"),
        ("/OPT:NOREF,ICF", "default"),
        ("/OPT:REF,ICF", "1"),
        ("/OPT:REF,ICF", "4"),
        ("/OPT:REF,ICF", "default"),
    ] {
        let thread_flag = format!("--threads={threads}");
        let mut options = vec![optimization];
        if threads != "default" {
            options.push(&thread_flag);
        }
        link(
            &t,
            "external.exe",
            &objects,
            &options,
            &["a", "b", "c", "d"],
        );
        let image = t.path("external.exe");
        let symbols = exports(&image);
        assert_eq!(symbols["a"], symbols["b"]);
        assert_ne!(symbols["a"], symbols["c"]);
        assert_ne!(symbols["a"], symbols["d"]);
        for (name, absolute, offset) in [
            ("a", u32::MAX, 4),
            ("b", u32::MAX, 4),
            ("c", u32::MAX, 0),
            ("d", 0x7fffffff, 4),
        ] {
            let bytes = read_at_rva(&image, symbols[name], 10);
            assert_eq!(bytes[0], 0xb8);
            assert_eq!(
                u32::from_le_bytes(bytes[1..5].try_into().unwrap()),
                absolute
            );
            assert_eq!(u32::from_le_bytes(bytes[6..10].try_into().unwrap()), offset);
        }
        images.push(std::fs::read(&image).unwrap());
    }
    for image in &images[1..] {
        assert_eq!(&images[0], image);
    }
}

#[test]
fn large_icf_preparation_preserves_weak_bindings_and_serial_image() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc("entry.c", "int mainCRTStartup(void) { return 42; }");
    let mut objects = vec![entry];
    // More than 32K retained candidates exercise parallel ICF partitioning.
    // Half have unique bytes; the others share bytes but have object-specific
    // weak targets. Singleton pruning must preserve both kinds of sections.
    for (prefix, value) in [("a", 7), ("b", 42)] {
        let mut source = format!(".weak external\n.set external, {value}\n");
        for i in 0..17000 {
            let name = format!("{prefix}{i}");
            source += &format!(
                ".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\nmovl $external, %eax\n"
            );
            if i % 2 != 0 {
                let unique = i * 2 + usize::from(prefix == "b");
                source += &format!("movl ${unique}, %edx\n");
            }
            source += "retq\n";
        }
        objects.push(t.cc(&format!("{prefix}.s"), &source));
    }
    let objects: Vec<_> = objects.iter().map(|p| p.as_path()).collect();
    let mut images = Vec::new();
    for threads in ["1", "4"] {
        let output = "large.exe";
        let thread_flag = format!("--threads={threads}");
        link(
            &t,
            output,
            &objects,
            &["/OPT:NOREF,ICF", &thread_flag],
            &["a0", "a16998", "a16999", "b0", "b16998", "b16999"],
        );
        let image = t.path(output);
        let symbols = exports(&image);
        assert_eq!(symbols["a0"], symbols["a16998"]);
        assert_eq!(symbols["b0"], symbols["b16998"]);
        assert_ne!(symbols["a0"], symbols["b0"]);
        assert_ne!(symbols["a0"], symbols["a16999"]);
        assert_ne!(symbols["b0"], symbols["b16999"]);
        assert_ne!(symbols["a16999"], symbols["b16999"]);
        for (name, value) in [("a0", 7u32), ("a16999", 7), ("b0", 42), ("b16999", 42)] {
            let bytes = read_at_rva(&image, symbols[name], 5);
            assert_eq!(bytes[0], 0xb8);
            assert_eq!(u32::from_le_bytes(bytes[1..5].try_into().unwrap()), value);
        }
        images.push(std::fs::read(&image).unwrap());
    }
    assert_eq!(images[0], images[1]);
}

#[test]
fn icf_singletons_keep_identity_and_outgoing_relocations() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc("entry.c", "int mainCRTStartup(void) { return 42; }");
    let mut source = String::new();
    for (name, body) in [
        ("unique_a", "movl $41, %eax\ncallq unique_b\nretq"),
        ("unique_b", "movl $42, %eax\nretq"),
        ("same_a", "callq unique_a\nretq"),
        ("same_b", "callq unique_a\nretq"),
        ("different", "callq unique_b\nretq"),
    ] {
        source += &format!(".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}: {body}\n");
    }
    let object = t.cc("singletons.s", &source);
    for (output, names) in [
        ("unique.exe", vec!["unique_a", "unique_b"]),
        (
            "mixed.exe",
            vec!["unique_a", "unique_b", "same_a", "same_b", "different"],
        ),
    ] {
        link(&t, output, &[&entry, &object], &["/OPT:REF,ICF"], &names);
        let image = t.path(output);
        let symbols = exports(&image);
        assert_ne!(symbols["unique_a"], symbols["unique_b"]);
        let call = symbols["unique_a"] + 5;
        let bytes = read_at_rva(&image, call, 5);
        assert_eq!(bytes[0], 0xe8);
        let destination =
            (call as i64 + 5 + i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64) as u64;
        assert_eq!(destination, symbols["unique_b"]);
        if output == "mixed.exe" {
            assert_eq!(symbols["same_a"], symbols["same_b"]);
            assert_ne!(symbols["same_a"], symbols["different"]);
            for (wrapper, target) in [("same_a", "unique_a"), ("different", "unique_b")] {
                let call = symbols[wrapper];
                let bytes = read_at_rva(&image, call, 5);
                assert_eq!(bytes[0], 0xe8);
                let destination =
                    (call as i64 + 5 + i32::from_le_bytes(bytes[1..5].try_into().unwrap()) as i64)
                        as u64;
                assert_eq!(destination, symbols[target]);
            }
        }
    }
}

#[test]
fn icf_distinguishes_addends_symbol_offsets_and_associated_metadata() {
    if !available() {
        return;
    }
    let t = P::new();
    let mut source = String::from(
        ".data\n.globl data0\ndata0: .long 42\n.globl data1\ndata1: .long 43\n.text\n.globl mainCRTStartup\nmainCRTStartup: movl $42, %eax\nretq\n",
    );
    for (name, target, metadata) in [
        ("a", "data0", 1),
        ("b", "data0", 1),
        ("c", "data1", 1),
        ("d", "data0+4", 1),
        ("e", "data0", 2),
    ] {
        source += &format!(
            ".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}: leaq {target}(%rip), %rax\nretq\n.section .xdata,\"dr\",associative,{name}\n.long {metadata}\n"
        );
    }
    let obj = t.cc("offsets.s", &source);
    link(
        &t,
        "offsets.exe",
        &[&obj],
        &["--icf=all"],
        &["a", "b", "c", "d", "e"],
    );
    let symbols = exports(&t.path("offsets.exe"));
    assert_eq!(symbols["a"], symbols["b"]);
    for name in ["c", "d", "e"] {
        assert_ne!(symbols["a"], symbols[name]);
    }
    // An ordinary read-only object's address and writable COMDAT storage are
    // significant even with ICF enabled.
    let data = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "data.c",
        "const int ro_a=42, ro_b=42; int rw_a=42, rw_b=42;",
        &["-fdata-sections"],
    );
    link(
        &t,
        "data.exe",
        &[&obj, &data],
        &["--icf=all"],
        &["ro_a", "ro_b", "rw_a", "rw_b"],
    );
    let symbols = exports(&t.path("data.exe"));
    assert_ne!(symbols["ro_a"], symbols["ro_b"]);
    assert_ne!(symbols["rw_a"], symbols["rw_b"]);
}

#[test]
fn folded_clang_and_msvc_functions_keep_debug_aliases_and_execute() {
    if !available()
        || Command::new("llvm-pdbutil")
            .arg("--version")
            .output()
            .is_err()
    {
        return;
    }
    let t = P::new();
    let source = r#"
__declspec(noinline) int first(int n) { volatile int x=n; return x+1; }
__declspec(noinline) int second(int n) { volatile int x=n; return x+1; }
int mainCRTStartup(void) { return first(20)+second(20); }
"#;
    let clang = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "functions.c",
        source,
        &["-O0", "-ffunction-sections", "-g", "-gcodeview"],
    );
    let mut cases = vec![("clang", clang)];
    if cfg!(windows) && Command::new("cl").arg("/?").output().is_ok() {
        let obj = t.path("msvc.obj");
        run(Command::new("cl")
            .args(["/nologo", "/c", "/Od", "/Gy", "/Z7", "/Zl", "/GS-"])
            .arg(format!("/Fo{}", obj.display()))
            .arg(t.path("functions.c")));
        cases.push(("msvc", obj));
    }
    for (compiler, obj) in cases {
        let exe = format!("{compiler}.exe");
        let pdb = t.path(&format!("{compiler}.pdb"));
        link(
            &t,
            &exe,
            &[&obj],
            &["/OPT:REF,ICF", "--pdb", pdb.to_str().unwrap()],
            &["first", "second"],
        );
        let addresses = exports(&t.path(&exe));
        assert_eq!(addresses["first"], addresses["second"]);
        let dump = run(Command::new("llvm-pdbutil")
            .args(["dump", "-publics", "-globals", "-symbols"])
            .arg(pdb));
        for name in ["first", "second"] {
            assert!(dump.contains(name), "{dump}");
        }
        let unwind = run(Command::new("llvm-readobj")
            .arg("--unwind")
            .arg(t.path(&exe)));
        assert_eq!(unwind.matches("RuntimeFunction {").count(), 2, "{unwind}");
        if cfg!(windows) {
            assert_eq!(
                Command::new(t.path(&exe)).status().unwrap().code(),
                Some(42)
            );
        }
    }
}

#[test]
fn repeated_external_relocations_preserve_aliases_and_section_targets() {
    if !available() {
        return;
    }
    let t = P::new();
    let definitions = t.cc(
        "binding_definitions.s",
        ".text\n.globl callee\ncallee:\nmovl $42, %eax\nretq\n.data\n.globl target\ntarget:\n.long 42\n",
    );
    let references = t.cc(
        "binding_references.s",
        r#"
.section .text$entry,"xr",discard,mainCRTStartup
.globl mainCRTStartup
mainCRTStartup:
subq $40, %rsp
callq callee
addq $40, %rsp
retq
.section .rdata$refs,"dr"
.globl refs
refs:
.rept 32
.quad alias
.quad target
.endr
.secrel32 target
.secidx target
.section .text$dead,"xr",discard,dead
.globl dead
dead:
callq never_defined
retq
"#,
    );
    for threads in ["1", "4"] {
        let output = format!("bindings-{threads}.exe");
        let thread_flag = format!("--threads={threads}");
        link(
            &t,
            &output,
            &[&references, &definitions],
            &[
                "/OPT:REF,NOICF",
                "/alternatename:alias=target",
                &thread_flag,
            ],
            &["refs", "target"],
        );
        let image = t.path(&output);
        let symbols = exports(&image);
        let base = u64::from_str_radix(
            header_field(&image, "ImageBase").trim_start_matches("0x"),
            16,
        )
        .unwrap();
        let bytes = read_at_rva(&image, symbols["refs"], 64 * 8 + 6);
        for pointer in bytes[..64 * 8].chunks_exact(8) {
            assert_eq!(
                u64::from_le_bytes(pointer.try_into().unwrap()),
                base + symbols["target"]
            );
        }
        let data_rva = pe_section(&image, b".data").0;
        assert_eq!(
            u32::from_le_bytes(bytes[512..516].try_into().unwrap()) as u64,
            symbols["target"] - data_rva
        );
        let pe = std::fs::read(&image).unwrap();
        let header = u32::from_le_bytes(pe[0x3c..0x40].try_into().unwrap()) as usize;
        let sections = u16::from_le_bytes(pe[header + 6..header + 8].try_into().unwrap()) as usize;
        let optional =
            u16::from_le_bytes(pe[header + 20..header + 22].try_into().unwrap()) as usize;
        let section_base = header + 24 + optional;
        let data_index = (0..sections)
            .find(|&i| &pe[section_base + i * 40..section_base + i * 40 + 5] == b".data")
            .unwrap()
            + 1;
        assert_eq!(
            u16::from_le_bytes(bytes[516..518].try_into().unwrap()) as usize,
            data_index
        );
        if cfg!(windows) {
            assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
        }
    }
}

#[test]
fn output_scheduling_preserves_cross_object_addresses_and_serial_images() {
    if !available() {
        return;
    }
    let t = P::new();
    let entry = t.cc(
        "schedule_entry.c",
        "int a(void); int mainCRTStartup(void) { return a(); }",
    );
    let definitions = t.cc(
        "schedule_definitions.c",
        "int a(void) { return 42; } int b(void) { return 43; }",
    );
    let references = t.cc(
        "schedule_pointers.s",
        ".data\n.globl pointers\npointers: .quad a\n.quad b\n",
    );
    let padding = t.cc(
        "schedule_padding.s",
        ".section .rdata,\"dr\"\n.space 9437184\n",
    );
    for large in [false, true] {
        let mut objects = vec![entry.as_path(), references.as_path(), definitions.as_path()];
        if large {
            objects.push(padding.as_path());
        }
        let mut images = Vec::new();
        for threads in ["1", "4"] {
            link(
                &t,
                "schedule.exe",
                &objects,
                &[
                    "/OPT:NOREF,NOICF",
                    "/BASE:0x140000000",
                    &format!("--threads={threads}"),
                ],
                &["a", "b", "pointers"],
            );
            let image = t.path("schedule.exe");
            let symbols = exports(&image);
            let pointers = read_at_rva(&image, symbols["pointers"], 16);
            for (index, name) in ["a", "b"].iter().enumerate() {
                assert_eq!(
                    u64::from_le_bytes(pointers[index * 8..index * 8 + 8].try_into().unwrap()),
                    0x1_4000_0000 + symbols[*name]
                );
            }
            if cfg!(windows) {
                assert_eq!(Command::new(&image).status().unwrap().code(), Some(42));
            }
            images.push(std::fs::read(image).unwrap());
        }
        assert_eq!(images[0], images[1]);
    }
}

#[test]
fn first_relocation_error_precedes_later_undefined_symbol() {
    if !available() {
        return;
    }
    let t = P::new();
    let definitions = t.cc("binding_known.s", ".data\n.globl known\nknown:\n.quad 42\n");
    let references = t.cc(
        "binding_errors.s",
        ".text\n.globl mainCRTStartup\nmainCRTStartup:\nretq\n.data\n.quad known\n.quad missing\n",
    );
    let mut bytes = std::fs::read(&references).unwrap();
    let count = u16::from_le_bytes(bytes[2..4].try_into().unwrap()) as usize;
    let data = (0..count)
        .map(|i| 20 + i * 40)
        .find(|&i| &bytes[i..i + 5] == b".data")
        .unwrap();
    let relocs = u32::from_le_bytes(bytes[data + 24..data + 28].try_into().unwrap()) as usize;
    // The first reference resolves but has an unsupported relocation. The
    // later missing external must not overtake its diagnostic during binding.
    bytes[relocs + 8..relocs + 10].copy_from_slice(&0x7777u16.to_le_bytes());
    std::fs::write(&references, bytes).unwrap();
    let padding = t.cc(
        "binding_padding.s",
        ".section .rdata,\"dr\"\n.space 9437184\n",
    );
    for large in [false, true] {
        let mut command = Command::new(bald_executable());
        if large {
            command.arg(&padding);
        }
        let output = command
            .args([
                "--no-fork",
                "-e",
                "mainCRTStartup",
                "/OPT:NOREF,NOICF",
                "-o",
            ])
            .arg(t.path("binding_errors.exe"))
            .args([&references, &definitions])
            .output()
            .unwrap();
        assert!(!output.status.success());
        let error = String::from_utf8_lossy(&output.stderr);
        assert!(
            error.contains("unsupported AMD64 relocation type 0x7777"),
            "{error}"
        );
        assert!(!error.contains("undefined symbol `missing`"), "{error}");
    }
}
