//! Several LTO plugins in one link, plugin options ld.lld ignores, libraries
//! that codegen or IR metadata bring in, and `--as-needed` libraries only IR
//! references.

use super::support::have_gcc_lto;
use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_dynamic::elf_dynamic::{clang_llvmgold_path, gcc_lto_plugin_path};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;

fn links() -> Option<AsmLinks> {
    if !elf_x86_64_host() {
        eprintln!("skipping: needs an x86-64 Linux ELF host");
        return None;
    }
    Some(AsmLinks::new())
}

fn gcc_links() -> Option<AsmLinks> {
    let t = links()?;
    have_gcc_lto(&t.path("")).then_some(t)
}

fn llvmgold() -> Option<String> {
    let path = clang_llvmgold_path();
    if path.is_none() {
        eprintln!("skipping: clang's LLVMgold.so is not available");
    }
    Some(path?.to_str()?.to_owned())
}

fn gcc_plugin() -> String {
    gcc_lto_plugin_path().expect("GCC's LTO plugin").display().to_string()
}

/// `entry.s.o`, whose `_start` exits with the result of `callee`.
fn entry(t: &AsmLinks, callee: &str) -> String {
    let source = format!(".text\n.globl _start\n_start: call {callee}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    t.compile("clang", "entry.s", &[], &source)
}

#[test]
fn multiple_plugins_keep_their_own_options_in_either_order() {
    let Some(t) = gcc_links() else { return };
    let Some(llvm) = llvmgold() else { return };
    let gcc = gcc_plugin();
    let entry = entry(&t, "gcc_func");
    for flag in ["-flto=full", "-flto=thin"] {
        let a = t.compile(
            "gcc",
            "gcc.c",
            &["-flto", "-O2"],
            "int llvm_func(void); int gcc_func(void){return llvm_func()+10;}\n",
        );
        let b = t.compile("clang", "llvm.c", &[flag, "-O2"], "int llvm_func(void){return 7;}\n");
        for reverse in [false, true] {
            let mut plugins = [
                vec!["-plugin", gcc.as_str(), "-plugin-opt=-fresolution=mixed.res"],
                vec!["-plugin", llvm.as_str(), "-plugin-opt=O2", "-plugin-opt=jobs=1"],
            ];
            if reverse {
                plugins.reverse();
            }
            t.link_ok(&t.bald("ld.bfd"), &[&[entry.as_str(), &a, &b], &plugins.concat()[..]].concat());
            assert_eq!(t.exit_code("out"), Some(17), "{flag} reverse={reverse}");
        }
    }
}

#[test]
fn a_weak_definition_in_one_plugin_yields_to_the_other_plugins_strong_one() {
    let Some(t) = gcc_links() else { return };
    let Some(llvm) = llvmgold() else { return };
    let gcc = gcc_plugin();
    let entry = entry(&t, "gcc_func");
    let a = t.compile(
        "gcc",
        "gcc.c",
        &["-flto", "-O2"],
        "__attribute__((weak,noinline)) int llvm_func(void){return 1;} int gcc_func(void){return llvm_func()+10;}\n",
    );
    let b = t.compile("clang", "llvm.c", &["-flto", "-O2"], "int llvm_func(void){return 7;}\n");
    t.link_ok(&t.bald("ld.bfd"), &[&entry, &a, &b, "-plugin", &gcc, "-plugin", &llvm]);
    assert_eq!(t.exit_code("out"), Some(17));
}

#[test]
fn llvm_plugin_override_only_applies_to_automatic_bitcode_links() {
    let Some(t) = links() else { return };
    let lld = t.bald("ld.lld");
    t.set_env("BALD_LLVM_PLUGIN", "relative");
    t.link_ok(&lld, &["entry.o"]);

    let Some(plugin) = llvmgold() else { return };
    let ir = t.compile("clang", "answer.c", &["-flto=thin"], "int answer(void) { return 42; }");
    let gnu = t.bald("ld.bfd");
    t.link_ok(&gnu, &["-shared", "-plugin", &plugin, &ir]);

    let args = ["--incremental", "--stats", "-shared", "-o", "out.so", &ir];
    let error = t.run_cached(&lld, &args, "cache");
    assert!(!error.status.success());
    assert!(String::from_utf8_lossy(&error.stderr).contains("absolute UTF-8 path"));

    t.set_env("BALD_LLVM_PLUGIN", &plugin);
    let linked = t.run_cached(&lld, &args, "cache");
    assert!(linked.status.success(), "{}", String::from_utf8_lossy(&linked.stderr));

    let again = t.run_cached(&lld, &args, "cache");
    let stats = String::from_utf8_lossy(&again.stderr);
    assert!(again.status.success() && stats.contains("null-link"), "{stats}");

    t.set_env("BALD_LLVM_PLUGIN", t.path("missing.so").to_str().unwrap());
    let changed = t.run_cached(&lld, &args, "cache");
    assert!(!changed.status.success());
    assert!(String::from_utf8_lossy(&changed.stderr).contains("BALD_LLVM_PLUGIN is not a file"));
}

#[test]
fn ld_lld_ignores_a_collect2_plugin_and_its_options() {
    let Some(t) = links() else { return };
    let plugin = gcc_plugin();
    let entry = t.compile("clang", "entry.c", &["-flto"], "void _start(void){}\n");
    let options = ["-plugin-opt=/not/a/lto-wrapper", "-plugin-opt=-fresolution=/not/a/resolution"];
    t.link_ok(
        &t.bald("ld.lld"),
        &["-plugin", &plugin, options[0], options[1], "-plugin-opt=-pass-through=-lmissing", &entry],
    );
}

#[test]
fn codegen_library_calls_rescan_archives_after_ir_extraction() {
    let Some(t) = gcc_links() else { return };
    let entry = entry(&t, "run");
    let ir = t.compile(
        "gcc",
        "ir.c",
        &["-flto", "-O2", "-mstringop-strategy=libcall", "-fno-stack-protector"],
        "int foo(void); int run(void){char buf[8192]={0}; __asm__ volatile(\"\"::\"r\"(buf):\"memory\"); return foo();}\n",
    );
    let memset = "void *memset(void *p,int c,unsigned long n){return p;}\n";
    let first = t.compile("clang", "first.c", &["-fno-builtin"], memset);
    let later = t.compile("clang", "later.c", &["-fno-builtin"], &format!("int foo(void){{return 7;}} {memset}"));
    let first = t.archive("first", &[&first]);
    let later = t.archive("later", &[&later]);
    t.link_ok(&t.bald("ld.bfd"), &[&entry, &ir, &first, &later]);
    assert_eq!(t.exit_code("out"), Some(7));
}

#[test]
fn gnu_keeps_an_as_needed_library_needed_before_optimization_and_lld_does_not() {
    let Some(t) = gcc_links() else { return };
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    let library = t.compile("clang", "lib.c", &["-fPIC"], "int value=7; int *address(void){return 0;}\n");
    t.tool(gnu_ld(), &["-shared", "-soname", "libvalue.so", "-o", "libvalue.so", &library]);
    let native = t.compile("clang", "native.c", &["-fPIC"], "int unused(void){return 0;}\n");
    for (cc, flag) in [("gcc", "-flto"), ("clang", "-flto=full"), ("clang", "-flto=thin")] {
        let source =
            "extern int value; __attribute__((weak)) int unused(void){return value;} int main(void){return 0;}\n";
        let ir = t.compile(cc, "ir.c", &[flag, "-O0", "-fPIC"], source);
        for lld in [false, true] {
            t.link_ok(
                &t.bald(if lld { "ld.lld" } else { "ld.bfd" }),
                &["-shared", &ir, &native, "--as-needed", "libvalue.so"],
            );
            assert_eq!(t.needs("libvalue.so"), !lld, "{cc} {flag} lld={lld}");
        }
    }
}

/// Only an extracted member's metadata may add a library.
#[test]
fn dependent_library_metadata_of_native_and_ir_inputs() {
    let Some(t) = links() else { return };
    let library = t.compile("clang", "lib.c", &[], "int value(void){return 0;}\n");
    t.archive("libvalue", &[&library]);
    let dead = t.compile(
        "clang",
        "dead.c",
        &["-fms-extensions"],
        "#pragma comment(lib, \"does-not-exist\")\nint dead(void){return 0;}\n",
    );
    let entry = t.compile("clang", "entry.s", &[], ".text\n.globl _start\n_start: call value\nret\n");
    for flag in [None, Some("-flto=full"), Some("-flto=thin")] {
        let flags: Vec<&str> = ["-O2", "-fms-extensions"].into_iter().chain(flag).collect();
        let source = "#pragma comment(lib, \"value\")\nint value(void); int call(void){return value();}\n";
        let caller = t.compile("clang", "caller.c", &flags, source);
        for archive in [false, true] {
            let input = if archive { t.archive("libcaller", &[&caller, &dead]) } else { caller.clone() };
            t.link_ok(&t.bald("ld.lld"), &[&entry, "-u", "call", "-L.", &input]);
            assert!(t.readelf("-sW").contains("value"), "{flag:?} archive={archive}");
        }
    }
}

#[test]
fn dependent_library_metadata_of_an_elf32_archive_member() {
    let Some(t) = links() else { return };
    let flags = ["--target=i386-linux-gnu", "-fms-extensions"];
    let library = t.compile("clang", "value.c", &flags, "int value(void){return 0;}\n");
    t.archive("libvalue32", &[&library]);
    let caller = t.compile(
        "clang",
        "caller.c",
        &flags,
        "#pragma comment(lib, \"value32\")\nint value(void); int call(void){return value();}\n",
    );
    let archive = t.archive("libcaller32", &[&caller]);
    let entry = t.compile("clang", "entry.c", &flags, "int call(void); int _start(void){return call();}\n");
    t.link_ok(&t.bald("ld.lld"), &["-L.", &entry, &archive]);
    assert!(t.readelf("-h").contains("ELF32"));
}

#[test]
fn plugin_added_libraries_and_paths_link_like_gnu() {
    let Some(t) = links() else { return };
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    }
    t.write("plugin.c", include_str!("../fixtures/lto-libraries.c"));
    t.tool("cc", &["-shared", "-fPIC", "plugin.c", "-o", "plugin.so"]);
    let ir = t.compile("clang", "ir.c", &["-flto"], "int ir_marker(void){return 0;}");
    let main = t.compile(
        "clang",
        "main.s",
        &[],
        ".text\n.globl _start\n_start: call first\nmov %eax,%edi\nmov $60,%eax\nsyscall\n",
    );
    let generated = t.compile(
        "clang",
        "generated.c",
        &[],
        "int middle(void); int first(void){return middle();} int ir_marker(void){return 0;}",
    );
    let middle = t.compile("clang", "middle.c", &[], "int last(void); int middle(void){return last();}");
    let last = t.compile("clang", "last.c", &[], "int last(void){return 42;}");
    std::fs::create_dir(t.path("libs")).unwrap();
    t.tool("ar", &["rcs", "libs/libmiddle.a", &middle]);
    t.tool("ar", &["rcs", "libs/liblast.a", &last]);
    let plugin = ["-plugin", "./plugin.so"];
    for libraries in [&["middle", "last"][..], &["middle", "last", "middle"], &["last", "middle"]] {
        for extra in [false, true] {
            let mut flags: Vec<String> = plugin.map(str::to_owned).to_vec();
            flags.push(format!("-plugin-opt={generated}"));
            flags.extend(extra.then(|| "-plugin-opt=path=libs".to_owned()));
            flags.extend(libraries.iter().map(|name| format!("-plugin-opt=lib={name}")));
            flags.extend((!extra).then(|| "-Llibs".to_owned()));
            let flags: Vec<&str> = flags.iter().map(String::as_str).collect();
            let args = [&flags[..], &[&main, &ir, "-o", "out"]].concat();
            let linked: Vec<bool> = [gnu_ld(), t.bald("ld.bfd")]
                .iter()
                .map(|linker| {
                    let linked = t.run(linker, &args).status.success();
                    if linked {
                        assert_eq!(t.exit_code("out"), Some(42), "{} {libraries:?} {extra}", linker.display());
                    }
                    linked
                })
                .collect();
            assert_eq!(linked[0], linked[1], "{libraries:?} {extra}");
        }
    }
    let generated = format!("-plugin-opt={generated}");
    // Missing callback libraries have bounded diagnostics.
    for linker in [gnu_ld(), t.bald("ld.bfd")] {
        let output =
            t.run(&linker, &[plugin[0], plugin[1], &generated, "-plugin-opt=lib=absent", &main, &ir, "-o", "missing"]);
        assert!(!output.status.success(), "{}", linker.display());
        assert!(String::from_utf8_lossy(&output.stderr).contains("absent"), "{}", linker.display());
    }
}
