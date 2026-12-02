#![cfg(target_os = "linux")]
//! A common's alignment and size against a shared definition, and RELRO
//! write protection over NOBITS `.data.rel.ro`, compared with GNU ld 2.44
//! and LLD by running the outputs.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use std::os::unix::process::ExitStatusExt;
use std::process::Command;

const LOADER: &str = "/lib64/ld-linux-x86-64.so.2";

#[test]
fn a_common_takes_the_alignment_and_size_of_its_shared_definition() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], true) else { return };
    let common = t.obj(
        "common",
        ".bss\n.byte 0\n.comm value,4,4\n.text\n.globl _start\n_start: call probe@PLT\n\
         mov $60,%eax; xor %edi,%edi; syscall\n",
    );
    let root = t.path("");
    let root = root.to_str().unwrap();
    for align in [16, 64, 4096] {
        for section in [".bss", ".data"] {
            let library = t.dso(
                &gnu_ld(),
                "provider",
                &format!(
                    "{section}\n.balign {align}\n.globl value\n.type value,@object\nvalue: .zero 64\n.size value,64\n\
                     .text\n.globl probe\nprobe: mov value@GOTPCREL(%rip),%rax\nmovaps (%rax),%xmm0; ret\n"
                ),
            );
            for mode in [&[][..], &["-pie"], &["-shared"]] {
                for needed in [&[][..], &["--as-needed"]] {
                    for linker in [gnu_ld(), t.bald("ld.bfd")] {
                        let what = format!("{align} {section} {mode:?} {needed:?} {}", linker.display());
                        let args = [mode, &[&common], needed, &[&library, "-rpath", root, "-dynamic-linker", LOADER]];
                        t.link_ok(&linker, &args.concat());
                        assert_eq!(t.symbol_value("value") % align, 0, "{what}");
                        assert_eq!(t.symbol_size("value"), if section == ".bss" { 64 } else { 0 }, "{what}");
                        if mode.is_empty() || mode == ["-pie"] {
                            assert_eq!(t.exit_code("out"), Some(0), "{what}");
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn nobits_relro_sections_are_write_protected_as_the_references_do() {
    let Some(t) = AsmLinks::ready(&["clang", "as", "readelf"], true) else { return };
    t.write(
        "load.c",
        "#include <dlfcn.h>\n#include <sys/resource.h>\nint main(int argc, char **argv) {\n\
         struct rlimit none = {0, 0}; setrlimit(RLIMIT_CORE, &none);\n\
         void *lib = dlopen(argv[1], RTLD_NOW); if (!lib) return 2;\n\
         void (*probe)(void) = (void (*)(void))dlsym(lib, argv[2]); if (!probe) return 3;\n\
         probe(); return 0;\n}\n",
    );
    t.tool("clang", &["load.c", "-o", "load", "-ldl"]);
    let [gnu_pair, lld_pair] = t.pairs();
    for align in [8, 4096] {
        for tail in [false, true] {
            let mut source = format!(
                ".section .data.rel.ro,\"aw\",@nobits\n.balign {align}\n.globl protected_data\nprotected_data: .zero 8\n"
            );
            if tail {
                source += &format!(
                    ".section .bss.rel.ro,\"aw\",@nobits\n.balign {align}\n.globl protected_bss\nprotected_bss: .zero 8\n"
                );
            }
            source += ".section .got,\"aw\",@progbits\n.globl protected_got\nprotected_got: .quad 0\n\
                       .data\n.globl mutable\nmutable: .quad 0\n.text\n";
            let mut targets = vec![
                ("data", "protected_data"),
                ("dynamic", "_DYNAMIC"),
                ("got", "protected_got"),
                ("mutable", "mutable"),
            ];
            if tail {
                targets.push(("bss", "protected_bss"));
            }
            for (name, symbol) in &targets {
                source += &format!(
                    ".globl probe_{name}\nprobe_{name}: lea {symbol}(%rip),%rax\nmov (%rax),%rdx; mov %rdx,(%rax); ret\n"
                );
            }
            t.write("relro.s", &source);
            t.tool("as", &["relro.s", "-o", "relro.o"]);
            for (gnu, pair) in [(true, &gnu_pair), (false, &lld_pair)] {
                for linker in pair {
                    t.link_ok(linker, &["-shared", "-Bsymbolic", "-z", "relro", "-z", "noexecstack", "relro.o"]);
                    for (name, _) in &targets {
                        let status = Command::new(t.path("load"))
                            .arg(t.path("out"))
                            .arg(format!("probe_{name}"))
                            .status()
                            .unwrap();
                        let protected = *name != "mutable" && !(*name == "bss" && gnu);
                        let what = format!("{align} tail={tail} {} {name}", linker.display());
                        if protected {
                            assert_eq!(status.signal(), Some(11), "{what}: {status:?}");
                        } else {
                            assert_eq!(status.code(), Some(0), "{what}");
                        }
                    }
                }
            }
        }
    }
}
