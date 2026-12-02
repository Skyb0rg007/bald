#![cfg(target_os = "linux")]
//! IBT landing pads: `-z rewrite-endbr` under GNU ld's `-z ibt` and LLD's
//! `-z force-ibt`, retained across layout and reference edits, and i386
//! IBT PLT calls that keep `regparm` registers.

use bald_test_support_base::i386;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::Flavor;
use std::collections::HashMap;
use std::ffi::OsStr;

const PROPERTY: &str = ".section .note.gnu.property,\"a\"\n.p2align 3\n.long 4,16,5\n.asciz \"GNU\"\n\
                        .long 0xc0000002,4,1,0\n.text\n";
const ENDBR64: [u8; 4] = [0xf3, 0x0f, 0x1e, 0xfa];
const CALLS: &str = ".globl _start,f1,f2,f3\n_start: endbr64; call f1; lea f2@PLT(%rip),%rax; call *%rax; ret\n\
                     tab: .long f3@PLT-tab\n.type f1,@function\nf1: endbr64; ret\n.type f2,@function\nf2: endbr64; ret\n\
                     .type f3,@function\nf3: endbr64; ret\n";
const IFUNC: &str = ".globl _start\n_start: endbr64; call foo; ret\n.globl foo\n.type foo,@gnu_indirect_function\n\
                     .set foo,resolver\n.type resolver,@function\nresolver: endbr64; lea impl(%rip),%rax; ret\n\
                     impl: endbr64; ret\n";

fn head(image: &Image, name: &str) -> [u8; 4] {
    image.bytes_at(image.symbol_record(name).value, 4).try_into().unwrap()
}

/// The symbol values and `.text` bytes of `image`.
fn facts(image: &Image) -> (HashMap<String, u64>, Vec<u8>) {
    (image.symbols(), image.contents(image.expect(".text")).to_vec())
}

fn rewrite_endbr(source: &str, ifunc: bool) {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.obj("endbr", &format!("{PROPERTY}{source}"));
    for (flavor, ibt) in [("ld", "ibt"), ("ld.lld", "force-ibt")] {
        let flags = ["-z", ibt, "-z", "rewrite-endbr", "endbr.o"];
        let cache = t.path(&format!("endbr-{flavor}.cache"));
        let linker = t.bald(flavor);
        let link = |output: &str, args: &[&str], warm: bool| {
            let cache = if warm { cache.as_os_str() } else { OsStr::new("0") };
            let result = t.run_cached(&linker, &[&["-o", output], args].concat(), cache);
            assert!(result.status.success(), "{flavor} {args:?}:\n{}", String::from_utf8_lossy(&result.stderr));
            Image::read(&t.path(output))
        };
        let output = format!("endbr-{flavor}");
        let image = link(&output, &flags, true);
        for name in if ifunc { &["resolver"][..] } else { &["f2", "f3"] } {
            assert_eq!(head(&image, name), ENDBR64, "{flavor} {name}");
        }
        if !ifunc && flavor == "ld" {
            assert_ne!(head(&image, "f1"), ENDBR64);
        } else if !ifunc {
            let [lld, _] = t.lld_pair(Flavor::LdLld);
            t.link_to_ok(&lld, "endbr-reference", &flags, false);
            let reference = Image::read(&t.path("endbr-reference"));
            for name in ["f1", "f2", "f3"] {
                assert_eq!(head(&image, name), head(&reference, name), "{name}");
            }
            assert_eq!(head(&image, "f1"), ENDBR64);
        }
        let moved = [&flags[..], &["-Ttext=0x500000"]].concat();
        let image = link(&output, &moved, true);
        assert_eq!(facts(&image), facts(&link("endbr-fresh", &moved, false)), "{flavor} -Ttext");
        if !ifunc {
            t.obj("endbr", &format!("{PROPERTY}{}", source.replace("call f1;", "lea f1@PLT(%rip),%rdx; call *%rdx;")));
            let image = link(&output, &flags, true);
            assert_eq!(head(&image, "f1"), ENDBR64, "{flavor}");
            assert_eq!(facts(&image), facts(&link("endbr-fresh", &flags, false)), "{flavor} edited");
            t.obj("endbr", &format!("{PROPERTY}{source}"));
        }
    }
}

/// GNU ld drops the pad of a function only called directly, keeping those
/// reached through `@PLT` addresses; LLD 23 ignores `-z rewrite-endbr` and
/// keeps every pad. Retained links match fresh ones after layout changes
/// and after a direct call becomes an address.
#[test]
fn rewrite_endbr_keeps_the_pads_of_plt_addressed_functions() {
    rewrite_endbr(CALLS, false);
}

/// An IFUNC resolver, reached through its symbol's address, keeps its pad.
#[test]
fn rewrite_endbr_keeps_an_ifunc_resolvers_pad() {
    rewrite_endbr(IFUNC, true);
}

/// i386 IBT PLT entries keep `%ecx` for a `regparm` callee, lazily bound
/// and under `LD_BIND_NOW`. LLD 23 warns that `-z ibt` is unknown, so GNU
/// ld supplies the IBT reference and bald's LLD driver uses `force-ibt`.
#[test]
fn i386_ibt_plt_calls_keep_regparm_registers() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let loader = i386::loader();
    if !loader.exists() {
        eprintln!("skipping: no i386 glibc loader");
        return;
    }
    let library = t.obj_for(
        "regparm-lib",
        "i386-linux-gnu",
        &[],
        ".text\n.globl f\n.type f,@function\nf: endbr32; mov %ecx,%eax; ret\n",
    );
    t.link_to_ok(&gnu_ld(), "regparm.so", &["-m", "elf_i386", "-shared", library.as_str()], false);
    let main = t.obj_for(
        "regparm-main",
        "i386-linux-gnu",
        &[],
        ".text\n.globl _start\n_start:\nmov $37,%ecx\ncall f@PLT\ncmp $37,%eax\njne bad\nmov $53,%ecx\ncall f@PLT\n\
         cmp $53,%eax\njne bad\nxor %ebx,%ebx\njmp done\nbad: mov $1,%ebx\ndone: mov $1,%eax\nint $0x80\n",
    );
    let directory = t.path("").display().to_string();
    let loader = loader.display().to_string();
    let linkers = [(gnu_ld(), "ibt"), (t.bald("ld.bfd"), "ibt"), (t.bald("ld.lld"), "force-ibt")];
    for (index, (linker, ibt)) in linkers.into_iter().enumerate() {
        let output = format!("regparm-{index}");
        let args = [
            "-m",
            "elf_i386",
            "-z",
            ibt,
            "--dynamic-linker",
            loader.as_str(),
            "-rpath",
            directory.as_str(),
            main.as_str(),
            "regparm.so",
        ];
        t.link_to_ok(&linker, &output, &args, false);
        for now in [false, true] {
            let result = i386::output(&t.path(&output), |command| {
                if now {
                    command.env("LD_BIND_NOW", "1");
                }
            });
            let Ok(result) = result else {
                eprintln!("skipping: this host cannot run i386 images");
                return;
            };
            assert!(result.status.success(), "{} LD_BIND_NOW={now}: {:?}", linker.display(), result.status);
        }
    }
}
