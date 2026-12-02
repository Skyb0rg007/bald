//! Absolute and protected library symbols keep one address in full and
//! cached links.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

const STACK: &str = ".section .note.GNU-stack,\"\",@progbits\n";

/// Link `source` (assembled for `target`) with bald as ld.lld into
/// `library` with that soname.
fn library(t: &AsmLinks, target: &str, library: &str, source: &str) -> String {
    let object = t.obj_for("library", target, &[], source);
    t.link_to_ok(&t.bald("ld.lld"), library, &["-shared", "-soname", library, &object], false);
    library.to_owned()
}

/// The `.dynsym` value of `name` in `out`.
fn dynamic_value(t: &AsmLinks, name: &str) -> u64 {
    Image::read(&t.path("out")).symbol_records(true)[name].value
}

/// An absolute DSO symbol has no relocatable storage for a COPY relocation.
#[test]
fn got_and_symbolic_words_preserve_an_absolute_library_address_at_runtime() {
    let Some(t) = AsmLinks::ready(&["clang", "readelf"], false) else { return };
    let source = format!(".globl absv\n.set absv,0x1234\n.type absv,@object\n.size absv,8\n{STACK}");
    let abs = library(&t, "x86_64-linux-gnu", "libabs.so", &source);
    let root = t.path("");
    let root = root.to_str().unwrap();
    for mode in ["gnu", "lld"] {
        for pie in ["-no-pie", "-pie"] {
            for address in ["mov absv@GOTPCREL(%rip),%rdi", "mov pointer(%rip),%rdi"] {
                let object = t.obj(
                    "safe",
                    &format!(
                        ".text\n.globl _start\n_start:{address}\ncmp $0x1234,%rdi\nsetne %dil\nmovzbl %dil,%edi\n\
                         mov $60,%eax\nsyscall\n.data\npointer:.quad absv\n{STACK}"
                    ),
                );
                let personality = bald_test_support_drivers::elf_flavor(mode);
                let flags =
                    ["-flavor", &personality, pie, "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2", "-rpath", root];
                t.incremental_pair(&t.bald("ld.bfd"), &[&flags[..], &[&object, &abs]].concat(), true);
                assert!(!t.readelf("-rW").contains("R_X86_64_COPY"), "{mode} {pie} {address}");
                assert_eq!(t.exit_code("out"), Some(0), "{mode} {pie} {address}");
            }
        }
    }
}

/// Per target: a direct reference to `pv` and its data word.
const DATA_CASES: [(&str, &str, &str); 5] = [
    ("armv7a-linux-gnueabihf", ".syntax unified\nmovw r0, #:lower16:pv\nmovt r0, #:upper16:pv\n", ".long"),
    ("riscv64-linux-gnu", ".option norelax\nlui a0,%hi(pv)\nlw a0,%lo(pv)(a0)\n", ".quad"),
    ("powerpc-linux-gnu", ".long pv\n", ".long"),
    ("s390x-linux-gnu", "larl %r1,pv\nlg %r2,0(%r1)\n", ".quad"),
    ("sparcv9-linux-gnu", ".quad pv\n", ".quad"),
];

fn data_library(t: &AsmLinks, target: &str, protected: bool) -> String {
    let visibility = if protected { ".protected pv\n" } else { "" };
    let source = format!(".data\n.globl pv\n.type pv,%object\n.size pv,4\n{visibility}pv:.long 5\n");
    library(t, target, "libpv.so", &source)
}

/// Protected data must not silently acquire independent executable storage.
#[test]
fn protected_data_copies_fail_while_ordinary_copies_and_symbolic_words_link() {
    if !have(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    for (target, code, word) in DATA_CASES {
        let direct = t.obj_for("direct", target, &[], &format!(".text\n.globl _start\n_start:\n{code}"));
        let pointer =
            t.obj_for("pointer", target, &[], &format!(".text\n.globl _start\n_start:.byte 0\n.data\n{word} pv\n"));
        let readonly = t.obj_for("readonly", target, &[], &format!(".text\n.globl _start\n_start:\n{word} pv\n"));
        for flavor in ["bald", "ld.lld"] {
            let bald = t.bald(flavor);
            let flags: &[&str] = if flavor == "bald" { &["-flavor", "ld.bfd", "-no-pie"] } else { &["-no-pie"] };
            let link = |objects: &[&str], extra: &[&str], success: bool| {
                t.incremental_pair(&bald, &[flags, extra, objects].concat(), success);
            };
            let ordinary = data_library(&t, target, false);
            link(&[&direct, &ordinary], &[], true);
            assert!(t.readelf("-rW").contains("COPY"), "{target} {flavor}");
            let protected = data_library(&t, target, true);
            // GNU PPC32 can leave this full word symbolic instead of copying.
            let gnu_ppc32 = target == "powerpc-linux-gnu" && flavor == "bald";
            link(&[&direct, &protected], &[], gnu_ppc32);
            if gnu_ppc32 {
                assert!(!t.readelf("-rW").contains("COPY"), "{target} {flavor}");
            }
            // GNU SPARC's symbolic word route also requires nocopyreloc.
            let symbolic: &[&str] =
                if target == "sparcv9-linux-gnu" && flavor == "bald" { &["-z", "nocopyreloc"] } else { &[] };
            for (object, extra) in [(&pointer, &[][..]), (&readonly, &[&["-z", "notext"][..], symbolic].concat()[..])] {
                link(&[object, &protected], extra, true);
                let records = t.readelf("-rW");
                assert!(!records.contains("COPY") && records.contains("pv"), "{target} {flavor} {object}: {records}");
            }
        }
    }
}

#[test]
fn lld_data_address_equality_waiver_still_copies_protected_data() {
    if !have(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let (target, code, _) = DATA_CASES[1];
    let direct = t.obj_for("direct", target, &[], &format!(".text\n.globl _start\n_start:\n{code}"));
    let protected = data_library(&t, target, true);
    t.incremental_pair(&t.bald("ld.lld"), &["-no-pie", "--ignore-data-address-equality", &direct, &protected], true);
    assert!(t.readelf("-rW").contains("COPY"));
}

/// Per target: a return, the address of `pf` in code, a call to it and the
/// data word.
const FUNCTION_CASES: [(&str, &str, &str, &str, &str); 6] = [
    ("armv7a-linux-gnueabihf", "bx lr", "movw r0, #:lower16:pf\nmovt r0, #:upper16:pf", "bl pf", ".long"),
    ("riscv64-linux-gnu", "ret", ".option norelax\nlui a0,%hi(pf)\naddi a0,a0,%lo(pf)", "call pf", ".quad"),
    ("riscv32-linux-gnu", "ret", ".option norelax\nlui a0,%hi(pf)\naddi a0,a0,%lo(pf)", "call pf", ".long"),
    ("aarch64-linux-gnu", "ret", "adrp x0,pf\nadd x0,x0,:lo12:pf", "bl pf", ".quad"),
    ("s390x-linux-gnu", "br %r14", "larl %r1,pf", "brasl %r14,pf@PLT", ".quad"),
    ("sparcv9-linux-gnu", "retl\nnop", "sethi %hi(pf),%g1\nor %g1,%lo(pf),%g1", "call pf\nnop", ".quad"),
];

fn function_library(t: &AsmLinks, target: &str, ret: &str) -> String {
    library(t, target, "libpf.so", &format!(".text\n.globl pf\n.protected pf\n.type pf,%function\npf:\n{ret}\n"))
}

/// Protected functions retain one address unless equality is explicitly
/// waived.
#[test]
fn protected_function_address_taking_fails_while_symbolic_words_and_calls_link() {
    if !have(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    for (target, ret, address, call, word) in FUNCTION_CASES {
        let library = function_library(&t, target, ret);
        let unsafe_address = t.obj_for(
            "unsafe",
            target,
            &["-fno-pic"],
            &format!(".text\n.globl _start\n_start:\n{address}\n.data\n{word} pf\n"),
        );
        let pointer =
            t.obj_for("pointer", target, &[], &format!(".text\n.globl _start\n_start:\n{ret}\n.data\n{word} pf\n"));
        let data = t.obj_for("data", target, &[], &format!(".data\n{word} pf\n"));
        let caller = t.obj_for("caller", target, &[], &format!(".text\n.globl _start\n_start:\n{call}\n{ret}\n"));
        for personality in ["ld.bfd", "ld.lld"] {
            let link = |objects: &[&str], success: bool| {
                t.incremental_pair(
                    &t.bald("ld.bfd"),
                    &[&["-flavor", personality, "-no-pie"][..], objects].concat(),
                    success,
                );
            };
            link(&[&unsafe_address, &library], false);
            link(&[&pointer, &library], true);
            assert_eq!(dynamic_value(&t, "pf"), 0, "{target} {personality}");
            assert!(t.readelf("-rW").contains("pf"), "{target} {personality}");
            for objects in [&[caller.as_str(), &library][..], &[&caller, &data, &library]] {
                link(objects, true);
                assert_eq!(dynamic_value(&t, "pf"), 0, "{target} {personality} {objects:?}");
            }
        }
    }
}

#[test]
fn s390x_explicit_plt_address_of_a_protected_function_keeps_an_ordinary_entry() {
    if !have(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let library = function_library(&t, "s390x-linux-gnu", "br %r14");
    let object =
        t.obj_for("explicit_plt", "s390x-linux-gnu", &[], ".text\n.globl _start\n_start:larl %r1,pf@PLT\nbr %r14\n");
    for personality in ["ld.bfd", "ld.lld"] {
        t.incremental_pair(&t.bald("ld.bfd"), &["-flavor", personality, "-no-pie", &object, &library], true);
        assert_eq!(dynamic_value(&t, "pf"), 0, "{personality}");
        assert!(t.readelf("-rW").contains("R_390_JMP_SLOT"), "{personality}");
    }
}

#[test]
fn lld_function_address_equality_waiver_gives_a_protected_function_a_plt_address() {
    if !have(&["clang", "readelf"]) {
        return;
    }
    let t = AsmLinks::new();
    let (target, ret, address, _, word) = FUNCTION_CASES[1];
    let library = function_library(&t, target, ret);
    let object =
        t.obj_for("unsafe", target, &[], &format!(".text\n.globl _start\n_start:\n{address}\n.data\n{word} pf\n"));
    let flags = ["-no-pie", "--ignore-function-address-equality", &object, &library];
    t.incremental_pair(&t.bald("ld.lld"), &flags, true);
    assert_ne!(dynamic_value(&t, "pf"), 0);
}
