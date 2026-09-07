//! ICF preserves graph semantics, physical relocation ownership, and debug aliases.
use bald_test_support::{bald_executable, pe::*};
use std::{collections::BTreeMap, path::Path, process::Command};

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
