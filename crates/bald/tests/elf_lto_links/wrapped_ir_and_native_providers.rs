//! `--wrap` of a call from full or thin LTO IR to IR or native providers,
//! direct or archived, against GNU ld 2.44 with LLVMgold and LLD.

use bald_test_support_dynamic::elf_dynamic::clang_llvmgold_path;
use bald_test_support_host_tools::asm_links::AsmLinks;

/// LLVMgold supplies the GNU reference ABI; bald discovers its installed
/// plugin normally, and LLD reads IR itself. A full-LTO IR provider makes
/// GNU ld resolve the wrapped call to the real definition.
#[test]
fn wrapped_ir_calls_reach_the_wrapper_from_ir_and_native_providers() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-ar"], true) else { return };
    let Some(plugin) = clang_llvmgold_path() else {
        eprintln!("skipping: clang has no LLVMgold.so");
        return;
    };
    let plugin = plugin.to_str().unwrap();
    let compile = |file: &str, mode: Option<&str>, text: &str| {
        t.compile("clang", file, &[&["-O0", "-fno-pic", "-fno-pie"], mode.as_slice()].concat(), text)
    };
    let entry =
        compile("entry.s", None, ".text\n.globl _start\n_start: call callfoo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    for mode in ["-flto=full", "-flto=thin"] {
        for ir_provider in [false, true] {
            let caller = compile("caller.c", Some(mode), "int foo(void); int callfoo(void){return foo();}\n");
            let real = compile("real.c", ir_provider.then_some(mode), "int foo(void){return 3;}\n");
            let wrapper = compile(
                "wrapper.c",
                Some(mode),
                "int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}\n",
            );
            std::fs::remove_file(t.path("ir.a")).ok();
            t.tool("llvm-ar", &["rcs", "ir.a", &wrapper, &real]);
            for (lld, [reference, candidate]) in t.pairs().into_iter().enumerate() {
                let lld = lld == 1;
                let plugin_flags: &[&str] = if lld { &[] } else { &["-plugin", plugin, "-plugin-opt=O0"] };
                for archived in [false, true] {
                    let providers = if archived {
                        ["--start-group", "ir.a", "--end-group"].to_vec()
                    } else {
                        vec![wrapper.as_str(), real.as_str()]
                    };
                    let inputs = [&[entry.as_str(), &caller][..], &providers].concat();
                    let flags = ["--wrap=foo", "--gc-sections"];
                    let why = format!("{mode} lld {lld} ir provider {ir_provider} archived {archived}");
                    t.link_to_ok(&reference, "image", &[plugin_flags, &flags, &inputs].concat(), false);
                    let expected = if !lld && ir_provider && mode == "-flto=full" { 3 } else { 13 };
                    assert_eq!(t.exit_code("image"), Some(expected), "{why}");
                    t.link_to_ok(&candidate, "image", &[&flags[..], &inputs].concat(), false);
                    assert_eq!(t.exit_code("image"), Some(13), "{why}");
                }
            }
        }
    }
}
