//! How IR definitions compete with native ones and each other, `--wrap`
//! across LTO, ThinLTO archive members and plugin diagnostics.
use super::*;

/// The compilers and LTO modes to try: GCC's plugin, then LLVMgold in
/// full and thin mode, as available.
fn lto_modes() -> Vec<(&'static str, &'static str)> {
    if !elf_x86_64_host() {
        eprintln!("skipping: host cannot assemble/run x86-64 Linux ELF");
        return Vec::new();
    }
    let mut modes = vec![("gcc", "-flto")];
    if clang_llvmgold_available() {
        modes.extend([("clang", "-flto=full"), ("clang", "-flto=thin")]);
    } else {
        eprintln!("skipping clang: clang + LLVMgold.so not available");
    }
    modes
}

fn link(t: &TestDir, compiler: &str, flag: &str, args: &[&str], inputs: &[&Path]) -> Output {
    let mut command = with_bald(compiler, t);
    if compiler == "clang" {
        command.arg(format!("-fuse-ld={}", bald_as_ld(t).join("ld").display()));
    }
    command.args(["-O2", flag]).args(args).args(inputs);
    command.output().unwrap()
}

fn link_and_run(
    t: &TestDir,
    compiler: &str,
    flag: &str,
    args: &[&str],
    inputs: &[&Path],
) -> String {
    let exe = t.path("t.out");
    let exe_arg = exe.to_str().unwrap();
    let mut all = vec!["-o", exe_arg];
    all.extend_from_slice(args);
    assert_success(&link(t, compiler, flag, &all, inputs));
    String::from_utf8_lossy(&run(&exe).stdout).into_owned()
}

#[test]
fn stronger_ir_definitions_prevail_over_weaker_native_ones() {
    for (cc, flag) in lto_modes() {
        let t = TestDir::new();
        let ir = |name: &str, src: &str| compile_with(&t, cc, &["-O2", flag], name, src);
        let native = |name: &str, src: &str| compile_with(&t, cc, &["-O2", "-fcommon"], name, src);
        let main = native(
            "main.c",
            "#include <stdio.h>\nint sw(void);\nint main(void){printf(\"%d\\n\",sw());return 0;}\n",
        );
        let strong = ir("strong.c", "int sw(void){return 1;}\n");
        let weak = native("weak.c", "__attribute__((weak)) int sw(void){return 2;}\n");
        assert_eq!(
            link_and_run(&t, cc, flag, &[], &[&main, &strong, &weak]),
            "1\n",
            "{cc} {flag}: a native weak definition preempted a strong IR one"
        );
        let common = native(
            "common.c",
            "#include <stdio.h>\nint cv;\nint main(void){printf(\"%d\\n\",cv);return 0;}\n",
        );
        let initialized = ir("initialized.c", "int cv = 5;\n");
        assert_eq!(
            link_and_run(&t, cc, flag, &[], &[&common, &initialized]),
            "5\n",
            "{cc} {flag}: a native common preempted an initialized IR definition"
        );
    }
}

#[test]
fn duplicate_strong_ir_definitions_are_diagnosed() {
    for (cc, flag) in lto_modes() {
        let t = TestDir::new();
        let main = compile_with(
            &t,
            cc,
            &["-O2"],
            "main.c",
            "int dupf(void);\nint main(void){return dupf();}\n",
        );
        let first = compile_with(&t, cc, &["-O2", flag], "a.c", "int dupf(void){return 1;}\n");
        let second_ir = compile_with(&t, cc, &["-O2", flag], "b.c", "int dupf(void){return 2;}\n");
        let second_native = compile_with(&t, cc, &["-O2"], "c.c", "int dupf(void){return 2;}\n");
        for second in [&second_ir, &second_native] {
            let out = t.path("dup.out");
            let output = link(
                &t,
                cc,
                flag,
                &["-o", out.to_str().unwrap()],
                &[&main, &first, second],
            );
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert!(
                !output.status.success() && stderr.contains("duplicate symbol: dupf"),
                "{cc} {flag} {}: {stderr}",
                second.display()
            );
        }
    }
}

#[test]
fn wrap_redirects_calls_llvm_resolved_inside_the_merged_module() {
    for (cc, flag) in lto_modes() {
        if cc == "gcc" {
            // GCC's plugin has no wrap interface; GNU ld prints 2 as well.
            continue;
        }
        let t = TestDir::new();
        let ir = |name: &str, src: &str| compile_with(&t, cc, &["-O2", flag], name, src);
        let main = ir(
            "main.c",
            "#include <stdio.h>\nint real_fn(int);\nint main(void){printf(\"%d\\n\",real_fn(1));return 0;}\n",
        );
        let wrapper = ir(
            "wrap.c",
            "int __real_real_fn(int);\nint __wrap_real_fn(int x){return __real_real_fn(x)+1000;}\n",
        );
        let real = ir("real.c", "int real_fn(int x){return x*2;}\n");
        assert_eq!(
            link_and_run(
                &t,
                cc,
                flag,
                &["-Wl,--wrap=real_fn"],
                &[&main, &wrapper, &real]
            ),
            "1002\n",
            "{cc} {flag}"
        );
    }
}

#[test]
fn thin_lto_keeps_same_named_archive_members_apart() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        eprintln!("skipping: clang + LLVMgold.so not available");
        return;
    }
    let t = TestDir::new();
    let mut members = Vec::new();
    for (directory, source) in [
        ("d1", "int foo(void){return 31;}\n"),
        ("d2", "int bar(void){return 41;}\n"),
    ] {
        std::fs::create_dir(t.path(directory)).unwrap();
        members.push(compile_with(
            &t,
            "clang",
            &["-O2", "-flto=thin"],
            &format!("{directory}/x.c"),
            source,
        ));
    }
    let archive = t.path("libsame.a");
    output_ok(
        Command::new("ar").arg("rc").arg(&archive).args(&members),
        "ar",
    );
    let main = compile_with(
        &t,
        "clang",
        &["-O2", "-flto=thin"],
        "main.c",
        "#include <stdio.h>\nint foo(void);int bar(void);\nint main(void){printf(\"%d\\n\",foo()+bar());return 0;}\n",
    );
    assert_eq!(
        link_and_run(&t, "clang", "-flto=thin", &[], &[&main, &archive]),
        "72\n"
    );
}

#[test]
fn plugin_messages_are_formatted_and_fatal_ones_fail_the_link() {
    if !elf_x86_64_host() || !clang_llvmgold_available() {
        eprintln!("skipping: clang + LLVMgold.so not available");
        return;
    }
    let t = TestDir::new();
    let main = compile_with(
        &t,
        "clang",
        &["-O2", "-flto"],
        "main.c",
        "int main(void){return 0;}\n",
    );
    let out = t.path("message.out");
    let output = link(
        &t,
        "clang",
        "-flto",
        &["-Wl,-plugin-opt=jobs=abc", "-o", out.to_str().unwrap()],
        &[&main],
    );
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success(), "{stderr}");
    assert!(
        stderr.contains("Invalid parallelism level: abc"),
        "{stderr}"
    );
}

/// What the compiler's usual linker prints for the same link: GNU ld for
/// GCC, lld for clang. `None` when that linker is not installed.
fn reference_output(
    t: &TestDir,
    compiler: &str,
    flag: &str,
    args: &[&str],
    inputs: &[&Path],
) -> Option<String> {
    let linker = if compiler == "gcc" { "bfd" } else { "lld" };
    if linker == "lld"
        && !Command::new("ld.lld")
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    {
        return None;
    }
    let exe = t.path("reference.out");
    output_ok(
        Command::new(compiler)
            .args(["-O2", flag, &format!("-fuse-ld={linker}"), "-o"])
            .arg(&exe)
            .args(args)
            .args(inputs),
        "reference LTO link",
    );
    Some(String::from_utf8_lossy(&run(&exe).stdout).into_owned())
}

/// Link `inputs` with bald, check the program prints `expected`, and check
/// the reference linker agrees.
fn assert_runs_like_reference(
    t: &TestDir,
    compiler: &str,
    flag: &str,
    args: &[&str],
    inputs: &[&Path],
    expected: &str,
    what: &str,
) {
    assert_eq!(
        link_and_run(t, compiler, flag, args, inputs),
        expected,
        "{compiler} {flag}: {what}"
    );
    if let Some(reference) = reference_output(t, compiler, flag, args, inputs) {
        assert_eq!(reference, expected, "{compiler} {flag}: reference {what}");
    }
}

fn archive(t: &TestDir, name: &str, members: &[&Path]) -> PathBuf {
    let path = t.path(name);
    output_ok(Command::new("ar").arg("rcs").arg(&path).args(members), "ar");
    path
}

#[test]
fn ir_archive_members_load_only_when_they_define_a_needed_symbol() {
    for (cc, flag) in lto_modes() {
        let t = TestDir::new();
        let ir = |name: &str, src: &str| compile_with(&t, cc, &["-O2", flag], name, src);
        // A program overriding a library function: the member that also
        // defines it is never loaded, so the two are not duplicates.
        let main = ir(
            "main.c",
            "#include <stdio.h>\nint foo(void){return 99;}\nint main(void){printf(\"%d\\n\",foo());return 0;}\n",
        );
        let library = ir("library.c", "int foo(void){return 20;}\n");
        let overrides = archive(&t, "liboverride.a", &[&library]);
        assert_runs_like_reference(&t, cc, flag, &[], &[&main, &overrides], "99\n", "override");

        // Two members define the name; only the first is needed.
        let main = ir(
            "main2.c",
            "#include <stdio.h>\nint pick2(void);\nint main(void){printf(\"%d\\n\",pick2());return 0;}\n",
        );
        let first = ir("first.c", "int pick2(void){return 1;}\n");
        let second = ir(
            "second.c",
            "int pick2(void){return 2;}\nint other2(void){return 3;}\n",
        );
        let both = archive(&t, "libboth.a", &[&first, &second]);
        assert_runs_like_reference(&t, cc, flag, &[], &[&main, &both], "1\n", "first member");

        // An unneeded member's constructor never runs.
        let main = ir(
            "main3.c",
            "#include <stdio.h>\nint main(void){puts(\"main\");return 0;}\n",
        );
        let constructor = ir(
            "ctor.c",
            "#include <stdio.h>\n__attribute__((constructor)) static void c(void){puts(\"CTOR\");}\nint unused_api(void){return 5;}\n",
        );
        let constructors = archive(&t, "libctor.a", &[&constructor]);
        assert_runs_like_reference(
            &t,
            cc,
            flag,
            &[],
            &[&main, &constructors],
            "main\n",
            "unused constructor",
        );

        // The entry is a root like `-u`.
        let entry = ir(
            "entry.c",
            "#include <stdio.h>\n#include <stdlib.h>\nvoid lto_entry(void){puts(\"entry\");exit(0);}\n",
        );
        let entries = archive(&t, "libentry.a", &[&entry]);
        assert_runs_like_reference(
            &t,
            cc,
            flag,
            &["-Wl,-e,lto_entry"],
            &[&main, &entries],
            "entry\n",
            "entry member",
        );
    }
}

#[test]
fn equal_weak_definitions_go_to_the_first_input() {
    for (cc, flag) in lto_modes() {
        let t = TestDir::new();
        let main = compile_with(
            &t,
            cc,
            &["-O2"],
            "main.c",
            "#include <stdio.h>\nint pick(void);\nint main(void){printf(\"%d\\n\",pick());return 0;}\n",
        );
        let ir = compile_with(
            &t,
            cc,
            &["-O2", flag],
            "w_ir.c",
            "__attribute__((weak)) int pick(void){return 1;}\n",
        );
        let native = compile_with(
            &t,
            cc,
            &["-O2"],
            "w_nat.c",
            "__attribute__((weak)) int pick(void){return 2;}\n",
        );
        assert_runs_like_reference(&t, cc, flag, &[], &[&main, &ir, &native], "1\n", "IR first");
        assert_runs_like_reference(
            &t,
            cc,
            flag,
            &[],
            &[&main, &native, &ir],
            "2\n",
            "native first",
        );
    }
}

#[test]
fn ir_definitions_a_shared_library_references_stay_exported() {
    for (cc, flag) in lto_modes() {
        let t = TestDir::new();
        // The library's strong and weak references are the definitions' only
        // users; internalizing either breaks the program at load or run time.
        let library_object = compile_with(
            &t,
            cc,
            &["-O2", "-fPIC"],
            "dsoref.c",
            "extern int ctor_acc;\nextern int weak_hook(void) __attribute__((weak));\n\
             int get(void){return ctor_acc + (weak_hook ? weak_hook() : 100);}\n",
        );
        let library = t.path("libdsoref.so");
        output_ok(
            Command::new(cc)
                .args(["-shared", "-o"])
                .arg(&library)
                .arg(&library_object),
            "shared library",
        );
        let main = compile_with(
            &t,
            cc,
            &["-O2", flag],
            "main.c",
            "#include <stdio.h>\nint ctor_acc = 42;\nint weak_hook(void){return 1;}\nint get(void);\n\
             int main(void){printf(\"%d\\n\",get());return 0;}\n",
        );
        let rpath = format!("-Wl,-rpath,{}", t.path("").display());
        assert_runs_like_reference(
            &t,
            cc,
            flag,
            &[&rpath],
            &[&main, &library],
            "43\n",
            "definitions a shared library references",
        );
        let symbols = Command::new("readelf")
            .args(["--dyn-syms", "-W"])
            .arg(t.path("t.out"))
            .output()
            .unwrap();
        let symbols = String::from_utf8_lossy(&symbols.stdout);
        for name in ["ctor_acc", "weak_hook"] {
            assert!(
                symbols
                    .lines()
                    .any(|line| line.contains(" GLOBAL ") && line.ends_with(&format!(" {name}"))),
                "{cc} {flag}: {name} not exported:\n{symbols}"
            );
        }
    }
}
