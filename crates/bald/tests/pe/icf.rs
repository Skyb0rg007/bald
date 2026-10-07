//! ICF preserves graph semantics, physical relocation ownership, and debug aliases.
use bald_test_support_pe::pe::{
    P, assert_ok, assert_runs_42, assert_windows_exit, bald, has, header_field, hex, lld_link,
    pe_section, pe_section_bytes, read_at_rva, read_u32, readobj, run, run_err, stderr, tools,
};
use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
    process::Command,
};

#[path = "icf_safe.rs"]
mod safe;

/// Export name -> RVA, from `llvm-readobj --coff-exports`.
fn exports(image: &Path) -> BTreeMap<String, u64> {
    readobj(&["--coff-exports"], image)
        .split("Export {")
        .skip(1)
        .map(|block| {
            let field = |key: &str| {
                block
                    .lines()
                    .find_map(|line| line.trim().strip_prefix(key))
                    .unwrap()
            };
            (field("Name:").trim().to_owned(), hex(field("RVA:")))
        })
        .collect()
}

fn link(t: &P, output: &str, objs: &[&Path], flags: &[&str], names: &[&str]) {
    run(bald("mainCRTStartup", &t.path(output))
        .args(flags)
        .args(objs)
        .args(names.iter().map(|name| format!("/EXPORT:{name}"))));
}

fn available() -> bool {
    if tools() {
        true
    } else {
        eprintln!("skipping: LLVM PE tools unavailable");
        false
    }
}

fn entry(t: &P) -> PathBuf {
    t.cc("entry.c", "int mainCRTStartup(void) { return 42; }")
}

/// Assembly for a global function `name` in its own COMDAT section.
fn comdat(name: &str, body: &str) -> String {
    format!(".section .text,\"xr\",discard,{name}\n.globl {name}\n{name}:\n{body}\n")
}

/// Destination of the rel32 `call` whose five bytes at RVA `at` are `call`.
fn call_destination(at: u64, call: &[u8]) -> u64 {
    assert_eq!(call[0], 0xe8);
    (at as i64 + 5 + i32::from_le_bytes(call[1..5].try_into().unwrap()) as i64) as u64
}

fn call_target(image: &Path, at: u64) -> u64 {
    call_destination(at, &read_at_rva(image, at, 5))
}

/// Assert that the code at `rva` starts with `movl $value, %eax`.
fn assert_movl_eax(image: &Path, rva: u64, value: u32) {
    let bytes = read_at_rva(image, rva, 5);
    assert_eq!(bytes[0], 0xb8);
    assert_eq!(read_u32(&bytes, 1), value);
}

#[test]
fn icf_refines_recursive_relocations_offsets_and_unwind_metadata() {
    if !available() {
        return;
    }
    let t = P::new();
    // Identical cycles fold. A difference three edges away must propagate all
    // the way to the roots; comparing only initial hashes would miscompile it.
    let mut objs = vec![entry(&t)];
    let mut names = Vec::new();
    for (prefix, value) in [("a", 21), ("b", 21), ("c", 22)] {
        let mut source = String::new();
        for i in 0..4 {
            let name = format!("{prefix}{i}");
            let set = if i == 3 {
                format!("movl ${value}, %eax\n")
            } else {
                String::new()
            };
            source += &comdat(&name, &format!("{set}callq {prefix}{}\nretq", (i + 1) % 4));
            names.push(name);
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
        assert_eq!(
            call_target(&t.path("fold.exe"), call),
            folded[&format!("a{}", (i + 1) % 4)]
        );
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
    let mut objects = vec![entry(&t)];
    for (prefix, value) in [("a", 7), ("b", 42)] {
        let mut source = format!(".weak external\n.set external, {value}\n");
        // Enough identical COMDATs to span several parallel work batches; the
        // next object repeats the symbol-table layout with another weak target.
        for i in 0..300 {
            source += &comdat(
                &format!("{prefix}{i}"),
                "movl $external, %eax\naddl $external, %eax\nretq",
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
    for (name, value) in [("a0", 7), ("b0", 42)] {
        assert_movl_eax(&image, symbols[name], value);
    }
}

#[test]
fn icf_external_definitions_preserve_absolute_values_and_section_offsets() {
    if !available() {
        return;
    }
    let t = P::new();
    let mut objects = vec![entry(&t)];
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
        source += &comdat(
            name,
            &format!("movl ${absolute}, %eax\nretq\n.secrel32 {target}"),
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
    for optimization in ["/OPT:NOREF,ICF", "/OPT:REF,ICF"] {
        for threads in ["1", "4", "default"] {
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
                assert_movl_eax(&image, symbols[name], absolute);
                assert_eq!(read_u32(&read_at_rva(&image, symbols[name], 10), 6), offset);
            }
            images.push(std::fs::read(&image).unwrap());
        }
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
    let mut objects = vec![entry(&t)];
    // More than 32K retained candidates exercise parallel ICF partitioning.
    // Half have unique bytes; the others share bytes but have object-specific
    // weak targets. Singleton pruning must preserve both kinds of sections.
    for (prefix, value) in [("a", 7), ("b", 42)] {
        let mut source = format!(".weak external\n.set external, {value}\n");
        for i in 0..17000 {
            let unique = if i % 2 != 0 {
                format!("movl ${}, %edx\n", i * 2 + usize::from(prefix == "b"))
            } else {
                String::new()
            };
            source += &comdat(
                &format!("{prefix}{i}"),
                &format!("movl $external, %eax\n{unique}retq"),
            );
        }
        objects.push(t.cc(&format!("{prefix}.s"), &source));
    }
    let objects: Vec<_> = objects.iter().map(|p| p.as_path()).collect();
    let mut images = Vec::new();
    for threads in ["1", "4"] {
        link(
            &t,
            "large.exe",
            &objects,
            &["/OPT:NOREF,ICF", &format!("--threads={threads}")],
            &["a0", "a16998", "a16999", "b0", "b16998", "b16999"],
        );
        let image = t.path("large.exe");
        let symbols = exports(&image);
        assert_eq!(symbols["a0"], symbols["a16998"]);
        assert_eq!(symbols["b0"], symbols["b16998"]);
        assert_ne!(symbols["a0"], symbols["b0"]);
        assert_ne!(symbols["a0"], symbols["a16999"]);
        assert_ne!(symbols["b0"], symbols["b16999"]);
        assert_ne!(symbols["a16999"], symbols["b16999"]);
        for (name, value) in [("a0", 7), ("a16999", 7), ("b0", 42), ("b16999", 42)] {
            assert_movl_eax(&image, symbols[name], value);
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
    let entry = entry(&t);
    let mut source = String::new();
    for (name, body) in [
        ("unique_a", "movl $41, %eax\ncallq unique_b\nretq"),
        ("unique_b", "movl $42, %eax\nretq"),
        ("same_a", "callq unique_a\nretq"),
        ("same_b", "callq unique_a\nretq"),
        ("different", "callq unique_b\nretq"),
    ] {
        source += &comdat(name, body);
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
        assert_eq!(
            call_target(&image, symbols["unique_a"] + 5),
            symbols["unique_b"]
        );
        if output == "mixed.exe" {
            assert_eq!(symbols["same_a"], symbols["same_b"]);
            assert_ne!(symbols["same_a"], symbols["different"]);
            for (wrapper, target) in [("same_a", "unique_a"), ("different", "unique_b")] {
                assert_eq!(call_target(&image, symbols[wrapper]), symbols[target]);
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
        source += &comdat(
            name,
            &format!(
                "leaq {target}(%rip), %rax\nretq\n.section .xdata,\"dr\",associative,{name}\n.long {metadata}"
            ),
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
    if !available() || !has("llvm-pdbutil") {
        return;
    }
    let t = P::new();
    let source = r"
__declspec(noinline) int first(int n) { volatile int x=n; return x+1; }
__declspec(noinline) int second(int n) { volatile int x=n; return x+1; }
int mainCRTStartup(void) { return first(20)+second(20); }
";
    let clang = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "functions.c",
        source,
        &["-O0", "-ffunction-sections", "-g", "-gcodeview"],
    );
    let mut cases = vec![("clang", clang)];
    if cfg!(windows) && has("cl") {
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
        let image = t.path(&exe);
        let addresses = exports(&image);
        assert_eq!(addresses["first"], addresses["second"]);
        let dump = run(Command::new("llvm-pdbutil")
            .args(["dump", "-publics", "-globals", "-symbols"])
            .arg(pdb));
        for name in ["first", "second"] {
            assert!(dump.contains(name), "{dump}");
        }
        let unwind = readobj(&["--unwind"], &image);
        assert_eq!(unwind.matches("RuntimeFunction {").count(), 2, "{unwind}");
        assert_windows_exit(&image, 42);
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
        link(
            &t,
            &output,
            &[&references, &definitions],
            &[
                "/OPT:REF,NOICF",
                "/alternatename:alias=target",
                &format!("--threads={threads}"),
            ],
            &["refs", "target"],
        );
        let image = t.path(&output);
        let symbols = exports(&image);
        let target = hex(&header_field(&image, "ImageBase")) + symbols["target"];
        let bytes = read_at_rva(&image, symbols["refs"], 64 * 8 + 6);
        for pointer in bytes[..64 * 8].as_chunks::<8>().0 {
            assert_eq!(u64::from_le_bytes(*pointer), target);
        }
        let data_rva = pe_section(&image, b".data").0;
        assert_eq!(
            u64::from(read_u32(&bytes, 512)),
            symbols["target"] - data_rva
        );
        let pe = std::fs::read(&image).unwrap();
        let u16_at = |at: usize| u16::from_le_bytes(pe[at..at + 2].try_into().unwrap());
        let header = read_u32(&pe, 0x3c) as usize;
        let section_base = header + 24 + usize::from(u16_at(header + 20));
        let data_index = (0..u16_at(header + 6))
            .find(|&i| {
                let at = section_base + usize::from(i) * 40;
                &pe[at..at + 5] == b".data"
            })
            .unwrap()
            + 1;
        assert_eq!(
            u16::from_le_bytes(bytes[516..518].try_into().unwrap()),
            data_index
        );
        assert_windows_exit(&image, 42);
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
            assert_windows_exit(&image, 42);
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
    let relocs = read_u32(&bytes, data + 24) as usize;
    // The first reference resolves but has an unsupported relocation. The
    // later missing external must not overtake its diagnostic during binding.
    bytes[relocs + 8..relocs + 10].copy_from_slice(&0x7777u16.to_le_bytes());
    std::fs::write(&references, bytes).unwrap();
    let padding = t.cc(
        "binding_padding.s",
        ".section .rdata,\"dr\"\n.space 9437184\n",
    );
    for large in [false, true] {
        let mut command = bald("mainCRTStartup", &t.path("binding_errors.exe"));
        command.arg("/OPT:NOREF,NOICF");
        if large {
            command.arg(&padding);
        }
        let error = run_err(command.args([&references, &definitions]));
        assert!(
            error.contains("unsupported AMD64 relocation type 0x7777"),
            "{error}"
        );
        assert!(!error.contains("undefined symbol `missing`"), "{error}");
    }
}
