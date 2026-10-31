//! 32-bit ARM (EABI5, armhf) tests.
//!
//! Where the host has `arm-linux-gnueabihf-gcc` and `qemu-arm`, these link
//! real glibc C and C++ programs with bald (as the compiler driver's `ld`)
//! and run them: static, dynamic, PIE, shared libraries, ARM and Thumb code
//! calling each other, every TLS model, IFUNC, and exceptions unwinding
//! through `.ARM.exidx`. The same objects are linked with GNU ld where a
//! structural comparison says more than the program's output. Every test
//! skips cleanly when the toolchain or the emulator is missing.

use bald_test_support_base::cross::{Cross, Ld};
use bald_test_support_base::elf_tools;
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_dynamic::elf_cross_dynamic::EXC_CPP as EXCEPTIONS;
use bald_test_support_dynamic::elf_cross_dynamic::{
    cross_cxx_exceptions, cross_dso_polymorphism, interpose_intra_dso_call,
    nopie_dynamic_lazy_binding,
};
use bald_test_support_dynamic::preemption::{Reference, Target, check_preemptible_references};
use std::path::{Path, PathBuf};
use std::process::Command;

fn setup() -> Option<Cross> {
    Cross::glibc(
        "arm-linux-gnueabihf-",
        &["qemu-arm-static", "qemu-arm"],
        "/usr/arm-linux-gnueabihf",
        true,
        "skipping: no arm-linux-gnueabihf toolchain, sysroot or qemu-arm",
    )
}

const HELLO: &str =
    "#include <stdio.h>\nint main(void){ printf(\"arm ok %d\\n\", 42); return 0; }\n";

#[test]
fn glibc_c_programs_run_static_dynamic_and_pie() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", HELLO);
    for (exe, flags) in [
        ("static", &["-static"][..]),
        ("pie", &["-pie"][..]),
        ("nopie", &["-no-pie"][..]),
        ("arm", &["-marm"][..]),
        ("lazy", &["-Wl,-z,lazy"][..]),
    ] {
        let mut args = vec!["-O2", "-o", exe, "hello.c"];
        args.extend_from_slice(flags);
        t.cc(&args);
        t.expect(exe, "arm ok 42\n");
    }
    // An EABI5 hard-float image, with the unwind index its segment names.
    let header = t.readelf(&["-h", "-l"], "pie");
    assert!(header.contains("Version5 EABI, hard-float ABI"), "{header}");
    assert!(header.contains("EXIDX"), "{header}");
    assert!(header.contains("DYN (Position-Independent"), "{header}");
    let fixed = t.readelf(&["-l"], "nopie");
    assert!(
        fixed.contains("0x00010000"),
        "ld's ARM image base:\n{fixed}"
    );
    // A static glibc still finds the table through __exidx_start/__exidx_end.
    let exidx = sym_addr(&t.path("static"), "__exidx_start");
    let sections = t.readelf(&["-S"], "static");
    assert!(
        sections.contains(&format!(".ARM.exidx        ARM_EXIDX       {exidx:08x}")),
        "__exidx_start {exidx:#x} is not .ARM.exidx:\n{sections}"
    );
}

#[test]
fn cxx_exceptions_unwind_through_exidx() {
    let Some(t) = setup() else {
        return;
    };
    t.write("exc.cpp", EXCEPTIONS);
    for (exe, flags) in [
        ("static", &["-static"][..]),
        ("dynamic", &[][..]),
        ("arm", &["-marm"][..]),
        // Unreferenced unwind entries go with their code, and the ones kept
        // keep their `.ARM.extab` records.
        ("gc", &["-ffunction-sections", "-Wl,--gc-sections"][..]),
        (
            "gc_static",
            &["-static", "-ffunction-sections", "-Wl,--gc-sections"][..],
        ),
        ("icf", &["-ffunction-sections", "-Wl,--icf=all"][..]),
    ] {
        let mut args = vec!["-O2", "-o", exe, "exc.cpp"];
        args.extend_from_slice(flags);
        t.cxx(&args);
        t.expect(exe, "score=3\n");
    }
    // The table is sorted, covers the code no input described (crt's
    // assembly) with CANTUNWIND, and ends with a terminating entry.
    let unwind = t.readelf(&["-u"], "dynamic");
    assert!(!unwind.to_lowercase().contains("warning"), "{unwind}");
    let addresses: Vec<u64> = unwind
        .lines()
        .filter_map(|l| l.strip_prefix("0x"))
        .filter_map(|l| u64::from_str_radix(l.split([' ', ':']).next()?, 16).ok())
        .collect();
    assert!(addresses.len() > 4, "{unwind}");
    assert!(addresses.is_sorted(), "{unwind}");
    assert!(unwind.contains("<_start>: 0x1 [cantunwind]"), "{unwind}");
    assert!(unwind.contains("Personality routine"), "{unwind}");
}

#[test]
fn cxx_across_a_shared_library() {
    let Some(t) = setup() else {
        return;
    };
    let (prefix, qemu, sysroot) = (t.prefix, t.qemu, t.sysroot);
    cross_cxx_exceptions(prefix, qemu, sysroot);
    cross_dso_polymorphism(prefix, qemu, sysroot);
    interpose_intra_dso_call(prefix, qemu, sysroot);
    nopie_dynamic_lazy_binding(prefix, qemu, sysroot);
}

const TLS_LIB: &str = "__thread int lib_tls = 100;\n\
    static __thread int lib_local = 20;\n\
    __attribute__((visibility(\"hidden\"))) __thread int lib_hidden = 3;\n\
    int lib_get(void) { return lib_tls + lib_hidden; }\n\
    int lib_ld(void) { return lib_local + lib_hidden; }\n";

const TLS_MAIN: &str = "#include <stdio.h>\n\
    extern __thread int lib_tls;\n\
    __thread int exe_tls = 5;\n\
    static __thread int local_tls = 7;\n\
    int lib_get(void); int lib_ld(void);\n\
    int main(void) { lib_tls += 1;\n\
      printf(\"tls %d %d %d %d %d\\n\", lib_tls, exe_tls, local_tls, lib_get(), lib_ld());\n\
      return 0; }\n";

#[test]
fn tls_models_across_a_shared_library() {
    let Some(t) = setup() else {
        return;
    };
    t.write("tlslib.c", TLS_LIB);
    t.write("tls.c", TLS_MAIN);
    let want = "tls 101 5 7 104 23\n";
    // Traditional general/local-dynamic and initial/local-exec, then TLS
    // descriptors: kept in the library, relaxed in the executables.
    for (sfx, dialect) in [("", "-mtls-dialect=gnu"), ("desc", "-mtls-dialect=gnu2")] {
        let lib = format!("libtls{sfx}.so");
        t.cc(&["-O2", "-fPIC", "-shared", dialect, "-o", &lib, "tlslib.c"]);
        let link = format!("-ltls{sfx}");
        for (exe, pic, pie) in [("exe", "-fno-pic", "-no-pie"), ("pic", "-fPIC", "-pie")] {
            let exe = format!("{exe}{sfx}");
            t.cc(&["-O2", pic, pie, dialect, "-o", &exe, "tls.c", "-L.", &link]);
            t.expect(&exe, want);
        }
        let exe = format!("static{sfx}");
        t.cc(&["-O2", "-static", dialect, "-o", &exe, "tls.c", "tlslib.c"]);
        t.expect(&exe, want);
        // A GNU-linked program over bald's library reads the same values.
        let exe = format!("gnu{sfx}");
        t.gnu(&["-O2", dialect, "-o", &exe, "tls.c", "-L.", &link]);
        t.expect(&exe, want);
    }
    let relocs = t.readelf(&["-r"], "libtlsdesc.so");
    assert!(relocs.contains("R_ARM_TLS_DESC"), "{relocs}");
    let relocs = t.readelf(&["-r"], "libtls.so");
    assert!(
        relocs.contains("R_ARM_TLS_DTPMOD32") && relocs.contains("R_ARM_TLS_DTPOFF32"),
        "{relocs}"
    );
}

#[test]
fn ifunc_in_static_pie_and_fixed_images() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "ifunc.c",
        "#include <stdio.h>\n\
         static int impl_b(int x) { return x + 2; }\n\
         static void *resolve(void) { void *p = (void *)(impl_b); __asm__(\"\" : \"+r\"(p)); return p; }\n\
         int twice(int) __attribute__((ifunc(\"resolve\")));\n\
         int (*volatile fp)(int) = twice;\n\
         int main(void) { printf(\"ifunc %d %d %d\\n\", twice(40), fp(40), fp == twice); return 0; }\n",
    );
    for (exe, flag) in [("static", "-static"), ("pie", "-pie"), ("nopie", "-no-pie")] {
        // Lazy binding too: ARM's loader resolves no IRELATIVE from JMPREL.
        t.cc(&["-O2", flag, "-Wl,-z,lazy", "-o", exe, "ifunc.c"]);
        t.expect(exe, "ifunc 42 42 1\n");
    }
}

const MIX_ARM: &str = "int thumb_leaf(int); int thumb_tail(int);\n\
    __attribute__((noinline)) int arm_leaf(int x) { return x * 3; }\n\
    int arm_tail(int x) { return thumb_leaf(x + 1); }\n\
    int arm_call(int x) { return thumb_tail(x) + 1; }\n\
    extern int weak_missing(int) __attribute__((weak));\n\
    int arm_weak(int x) { if (weak_missing) return weak_missing(x); return x; }\n";

const MIX_THUMB: &str = "#include <stdio.h>\n#include <stdlib.h>\n\
    int arm_leaf(int); int arm_tail(int); int arm_call(int); int arm_weak(int);\n\
    __attribute__((noinline)) int thumb_leaf(int x) { return x + 100; }\n\
    int thumb_tail(int x) { return arm_leaf(x + 2); }\n\
    int (*volatile fps[])(int) = { arm_leaf, thumb_leaf, arm_tail, abs };\n\
    int main(void) {\n\
      int r = arm_tail(1) + arm_call(1) + thumb_tail(0) + arm_weak(5);\n\
      for (int i = 0; i < 4; i++) r += fps[i](-1);\n\
      printf(\"mix %d\\n\", r); return 0; }\n";

#[test]
fn arm_and_thumb_code_call_and_tail_call_each_other() {
    let Some(t) = setup() else {
        return;
    };
    t.write("mix_arm.c", MIX_ARM);
    t.write("mix_thumb.c", MIX_THUMB);
    t.cc(&["-O2", "-marm", "-c", "mix_arm.c"]);
    t.cc(&["-O2", "-mthumb", "-c", "mix_thumb.c"]);
    t.cc(&[
        "-O2",
        "-marm",
        "-fPIC",
        "-c",
        "mix_arm.c",
        "-o",
        "mix_arm_pic.o",
    ]);
    t.cc(&[
        "-O2",
        "-mthumb",
        "-fPIC",
        "-c",
        "mix_thumb.c",
        "-o",
        "mix_thumb_pic.o",
    ]);
    for (exe, flag) in [("pie", "-pie"), ("static", "-static"), ("nopie", "-no-pie")] {
        t.cc(&["-o", exe, flag, "mix_arm.o", "mix_thumb.o"]);
        t.expect(exe, "mix 320\n");
    }
    // Calls between states across a DSO boundary go BL/BLX to the PLT, and a
    // Thumb tail call enters a PLT entry through its Thumb stub.
    t.cc(&["-shared", "-o", "libmix.so", "mix_arm_pic.o"]);
    t.cc(&["-o", "dso", "mix_thumb_pic.o", "-L.", "-lmix"]);
    t.expect("dso", "mix 320\n");
    // BL became BLX where the callee is Thumb, and the ARM `b` to a Thumb
    // function goes through a state-changing thunk.
    let dis = t.view("objdump", &["-d", "--no-show-raw-insn"], "nopie");
    let arm_call = dis.split("<arm_call>:").nth(1).unwrap_or("");
    assert!(
        arm_call.lines().take(4).any(|l| l.contains("blx")),
        "{arm_call}"
    );
    let arm_tail = dis.split("<arm_tail>:").nth(1).unwrap_or("");
    let branch = arm_tail
        .lines()
        .find(|l| l.contains("\tb\t"))
        .unwrap_or_default();
    let thumb_leaf = sym_addr(&t.path("nopie"), "thumb_leaf") & !1;
    assert!(
        !branch.contains(&format!("{thumb_leaf:x}")),
        "an ARM b cannot enter Thumb code directly: {branch}"
    );
}

#[test]
fn range_extension_thunks_bridge_forty_megabytes() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "far.s",
        "\t.syntax unified\n\
         \t.section .text.filler,\"ax\",%progbits\n\t.space 40*1024*1024\n\
         \t.section .text.far,\"ax\",%progbits\n\
         \t.thumb\n\t.globl far_thumb\n\t.type far_thumb, %function\n\t.thumb_func\n\
         far_thumb:\n\tadds r0, r0, #1\n\tbx lr\n\
         \t.arm\n\t.align 2\n\t.globl far_arm\n\t.type far_arm, %function\n\
         far_arm:\n\tadd r0, r0, #2\n\tbx lr\n\
         \t.globl far_arm_tail\n\t.type far_arm_tail, %function\n\
         far_arm_tail:\n\tb near_thumb\n",
    );
    t.write(
        "near.c",
        "#include <stdio.h>\n\
         int far_thumb(int); int far_arm(int); int far_arm_tail(int);\n\
         __attribute__((noinline)) int near_thumb(int x) { return x + 1000; }\n\
         __attribute__((noinline, target(\"arm\"))) int arm_caller(int x) \
           { return far_thumb(x) + far_arm(x); }\n\
         __attribute__((noinline)) int tail_far(int x) { return far_arm(x + 1); }\n\
         int main(void) { printf(\"far %d %d %d %d %d\\n\", far_thumb(1), far_arm(1), \
           arm_caller(1), tail_far(1), far_arm_tail(1)); return 0; }\n",
    );
    for (exe, flag) in [("pie", "-pie"), ("static", "-static")] {
        t.cc(&["-O2", flag, "-o", exe, "near.c", "far.s"]);
        t.expect(exe, "far 2 3 5 4 1001\n");
    }
    // Mapping symbols mark the thunks' and the PLT's Thumb entries, ARM
    // code and literals, as GNU ld marks its own, so a disassembler reads
    // each in its state.
    let code = t.view("objdump", &["-d"], "pie");
    assert!(!code.contains("UNDEFINED"), "{code}");
    assert!(
        code.contains("bx\tpc") && code.contains("add\tpc, ip, pc") && code.contains(".word"),
        "{code}"
    );
    let plt = t
        .readelf(&["-SW"], "pie")
        .lines()
        .find_map(|line| {
            let line = line.split_once(']')?.1;
            let fields: Vec<&str> = line.split_whitespace().collect();
            (fields.first() == Some(&".plt")).then(|| u64::from_str_radix(fields[2], 16).ok())?
        })
        .unwrap();
    for (offset, name) in [(0, "$a"), (16, "$d"), (20, "$t"), (24, "$a")] {
        let at = format!("{:08x}", plt + offset);
        assert!(
            t.readelf(&["-sW"], "pie")
                .lines()
                .any(|line| line.contains(&at) && line.ends_with(&format!(" {name}"))),
            "no {name} at {at}"
        );
    }
}

/// A shared library calls its own exports through their PLT entries, so
/// the executable can interpose them. With 40 MiB of code between the call
/// and the PLT, or between the call and the definition, the thunk the call
/// needs goes to the PLT entry too. And the library's debug information
/// names an export by its address, not by the addend a dynamic relocation
/// would get.
#[test]
fn shared_library_calls_reach_distant_plt_entries() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "caller.c",
        "int lib_counter = 5;\nint lib_callee(int);\n\
         __attribute__((noinline)) int lib_caller(int x) { return lib_callee(x) + lib_counter; }\n",
    );
    t.write(
        "filler.s",
        "\t.section .text.filler,\"ax\",%progbits\n\t.space 40*1024*1024\n",
    );
    t.write(
        "callee.c",
        "__attribute__((noinline)) int lib_callee(int x) { return x + 7; }\n",
    );
    t.write(
        "main.c",
        "#include <stdio.h>\nint lib_caller(int);\n\
         int lib_callee(int x) { return x + 100; }\n\
         int main(void) { printf(\"far plt %d\\n\", lib_caller(1)); return 0; }\n",
    );
    for mode in ["-mthumb", "-marm"] {
        for order in [
            ["filler.s", "caller.c", "callee.c"],
            ["caller.c", "filler.s", "callee.c"],
        ] {
            let mut args = vec!["-O2", "-g", mode, "-fPIC", "-shared", "-o", "libfar.so"];
            args.extend(order);
            t.cc(&args);
            t.cc(&["-o", "main", "main.c", "-L.", "-lfar"]);
            t.expect("main", "far plt 106\n");
        }
    }
    let counter = sym_addr(&t.path("libfar.so"), "lib_counter");
    let info = t.readelf(&["--debug-dump=info"], "libfar.so");
    assert!(
        info.contains(&format!("(DW_OP_addr: {counter:x})")),
        "lib_counter's location is not its address {counter:#x}"
    );
}

#[test]
fn relocatable_output_and_emit_relocs_keep_rel_addends() {
    let Some(t) = setup() else {
        return;
    };
    t.write("mix_arm.c", MIX_ARM);
    t.write("mix_thumb.c", MIX_THUMB);
    t.cc(&["-O2", "-marm", "-c", "mix_arm.c"]);
    t.cc(&["-O2", "-mthumb", "-c", "mix_thumb.c"]);
    // The merged object's REL addends are instruction immediates written
    // back into the branches and MOVW/MOVT pairs they came from.
    t.cc(&[
        "-r",
        "-nostdlib",
        "-o",
        "merged.o",
        "mix_arm.o",
        "mix_thumb.o",
    ]);
    t.cc(&["-o", "from_r", "merged.o"]);
    t.expect("from_r", "mix 320\n");
    t.gnu(&["-o", "gnu_from_r", "merged.o"]);
    t.expect("gnu_from_r", "mix 320\n");
    // Per-function unwind indexes keep naming their functions (sh_link) in
    // the merged object, so a final link can still unwind through them.
    t.write("exc.cpp", EXCEPTIONS);
    t.cxx(&["-O2", "-ffunction-sections", "-c", "exc.cpp"]);
    t.cxx(&["-r", "-nostdlib", "-o", "exc_r.o", "exc.o"]);
    t.cxx(&["-o", "exc_r", "exc_r.o"]);
    t.expect("exc_r", "score=3\n");
    t.ok("g++", Ld::Gnu, &["-o", "exc_r_gnu", "exc_r.o"]);
    t.expect("exc_r_gnu", "score=3\n");
    t.cc(&[
        "-Wl,--emit-relocs",
        "-o",
        "emit",
        "mix_arm.o",
        "mix_thumb.o",
    ]);
    t.expect("emit", "mix 320\n");
    let relocs = t.readelf(&["-r"], "emit");
    assert!(relocs.contains(".rel.text"), "{relocs}");
}

#[test]
fn build_attributes_merge_and_float_abis_do_not_mix() {
    let Some(t) = setup() else {
        return;
    };
    t.write("hello.c", HELLO);
    t.cc(&["-O2", "-static", "-o", "hello", "hello.c"]);
    let attrs = t.readelf(&["-A", "-h"], "hello");
    assert!(attrs.contains("hard-float ABI"), "{attrs}");
    assert!(attrs.contains("Tag_ABI_VFP_args: VFP registers"), "{attrs}");
    assert!(attrs.contains("Tag_CPU_arch: v7"), "{attrs}");
    // softfp passes floats in core registers; it cannot call hard-float code.
    t.write("f.c", "double half(double x) { return x / 2; }\n");
    t.cc(&["-O2", "-mfloat-abi=softfp", "-c", "f.c"]);
    t.write(
        "m.c",
        "double half(double); int main(void) { return half(4.0) == 2.0 ? 0 : 1; }\n",
    );
    t.cc(&["-O2", "-c", "m.c"]);
    let err = t.fails(&["-o", "mixed", "m.o", "f.o"]);
    assert!(err.contains("VFP register arguments"), "{err}");
}

#[test]
fn shared_library_matches_gnu_ld_dynamic_relocations() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "lib.cpp",
        "#include <stdexcept>\n\
         struct Base { virtual ~Base(){} virtual int who(){ return 0; } };\n\
         struct Derived : Base { int v = 7; int who() override { return 1; } };\n\
         Base* make(){ return new Derived(); }\n\
         void do_throw(){ throw std::runtime_error(\"from-lib\"); }\n",
    );
    t.cxx(&["-O2", "-fPIC", "-shared", "-o", "libbald.so", "lib.cpp"]);
    t.ok(
        "g++",
        Ld::Gnu,
        &["-O2", "-fPIC", "-shared", "-o", "libgnu.so", "lib.cpp"],
    );
    let types = |lib: &str| {
        let mut relocations = t.dynamic_relocations(lib, "R_ARM_");
        relocations.retain(|r| !r.contains("__gmon_start__"));
        relocations
    };
    assert_eq!(types("libbald.so"), types("libgnu.so"));
}

/// One of each field an ARM or Thumb relocation patches, checked by the
/// program itself against the addresses C computes: MOVW/MOVT absolute and
/// PC-relative in both instruction sets, REL32, the GOT-base forms, and the
/// Thumb B<cond>.W / B<cond> / B.N branches.
const RELOCS_ASM: &str = r#"	.syntax unified
	.data
	.globl target
	.align 2
target:	.word 7
	.text
	.arm
	.globl arm_movw_abs
	.type arm_movw_abs, %function
arm_movw_abs:
	movw r0, #:lower16:target+4
	movt r0, #:upper16:target+4
	bx lr
	.globl arm_movw_prel
	.type arm_movw_prel, %function
arm_movw_prel:
	movw r0, #:lower16:target-(1f+8)
	movt r0, #:upper16:target-(1f+8)
1:	add r0, r0, pc
	bx lr
	.globl arm_rel32
	.type arm_rel32, %function
arm_rel32:
	ldr r0, 2f
1:	add r0, r0, pc
	bx lr
2:	.word target-(1b+8)
	.globl arm_gotoff
	.type arm_gotoff, %function
arm_gotoff:
	ldr r0, 3f
	ldr r1, 4f
1:	add r0, r0, pc
	add r0, r0, r1
	bx lr
3:	.word _GLOBAL_OFFSET_TABLE_-(1b+8)
4:	.word target(GOTOFF)
	.globl arm_got_brel
	.type arm_got_brel, %function
arm_got_brel:
	ldr r0, 3f
	ldr r1, 4f
1:	add r0, r0, pc
	ldr r0, [r0, r1]
	bx lr
3:	.word _GLOBAL_OFFSET_TABLE_-(1b+8)
4:	.word target(GOT)
	.globl arm_got_prel
	.type arm_got_prel, %function
arm_got_prel:
	ldr r0, 3f
1:	ldr r0, [pc, r0]
	bx lr
3:	.word target(GOT_PREL)+(.-(1b+8))
	.thumb
	.globl thumb_movw_abs
	.type thumb_movw_abs, %function
	.thumb_func
thumb_movw_abs:
	movw r0, #:lower16:target+8
	movt r0, #:upper16:target+8
	bx lr
	.globl thumb_movw_prel
	.type thumb_movw_prel, %function
	.thumb_func
thumb_movw_prel:
	movw r0, #:lower16:target-(1f+4)
	movt r0, #:upper16:target-(1f+4)
1:	add r0, pc
	bx lr
	.globl thumb_branches
	.type thumb_branches, %function
	.thumb_func
thumb_branches:
	cmp r0, #0
	beq.w thumb_other_one
	cmp r0, #1
	beq thumb_other_two
	b.n thumb_other_three
	.section .text.other,"ax",%progbits
	.thumb
	.globl thumb_other_one
	.thumb_func
thumb_other_one:
	movs r0, #41
	bx lr
	.globl thumb_other_two
	.thumb_func
thumb_other_two:
	movs r0, #2
	bx lr
	.globl thumb_other_three
	.thumb_func
thumb_other_three:
	movs r0, #3
	bx lr
"#;

const RELOCS_MAIN: &str = r#"#include <stdio.h>
extern int target;
char *arm_movw_abs(void), *arm_movw_prel(void), *arm_rel32(void), *arm_gotoff(void);
int *arm_got_brel(void), *arm_got_prel(void);
char *thumb_movw_abs(void), *thumb_movw_prel(void);
int thumb_branches(int);
int main(void) {
  char *t = (char *)&target;
  int ok = arm_movw_abs() == t + 4 && arm_movw_prel() == t && arm_rel32() == t
        && arm_gotoff() == t && arm_got_brel() == &target && arm_got_prel() == &target
        && thumb_movw_abs() == t + 8 && thumb_movw_prel() == t
        && thumb_branches(0) == 41 && thumb_branches(1) == 2 && thumb_branches(5) == 3;
  printf("relocs %s\n", ok ? "ok" : "BAD");
  return !ok;
}
"#;

#[test]
fn every_instruction_field_resolves() {
    let Some(t) = setup() else {
        return;
    };
    t.write("relocs.s", RELOCS_ASM);
    t.write("main.c", RELOCS_MAIN);
    t.cc(&["-c", "relocs.s"]);
    for (exe, flag) in [("nopie", "-no-pie"), ("static", "-static")] {
        t.cc(&[
            "-O2",
            flag,
            "-o",
            exe,
            "main.c",
            "relocs.o",
            "-Wl,-z,noexecstack",
        ]);
        t.expect(exe, "relocs ok\n");
    }
}

#[test]
fn arm_emulation_names_are_accepted() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "start.s",
        "\t.syntax unified\n\t.arm\n\t.globl _start\n_start:\n\
         \tmov r0, #42\n\tmov r7, #1\n\tsvc #0\n",
    );
    t.cc(&["-c", "start.s"]);
    for emulation in ["armelf_linux_eabi", "armelf"] {
        t.bald_ok(&["--no-fork", "-m", emulation, "-o", "bare", "start.o"]);
        let (_, code) = t.run("bare", &[]);
        assert_eq!(code, Some(42));
    }
}

/// The little-endian word at `addr` in the image `name`, through `.text`.
fn text_word(t: &Cross, name: &str, addr: u64) -> u32 {
    let headers = t.readelf(&["-SW"], name);
    let (base, offset) = headers
        .lines()
        .find_map(|line| {
            let rest = line.trim_start().strip_prefix('[')?.split_once(']')?.1;
            let fields: Vec<&str> = rest.split_whitespace().collect();
            (*fields.first()? == ".text").then_some(())?;
            Some((
                u64::from_str_radix(fields.get(2)?, 16).ok()?,
                u64::from_str_radix(fields.get(3)?, 16).ok()?,
            ))
        })
        .unwrap();
    let bytes = std::fs::read(t.path(name)).unwrap();
    let at = (offset + addr - base) as usize;
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}

#[test]
fn target1_and_target2_read_as_the_options_and_emulation_say() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "targets.s",
        "\t.syntax unified\n\t.arm\n\t.globl _start\n_start:\n\tmov r7, #1\n\tsvc #0\n\
         \t.word sym(target1)\n\t.word sym(target2)\n\t.data\nsym: .word 7\n",
    );
    t.cc(&["-c", "targets.s"]);
    // What each word holds: the address (ABS32) or the distance (REL32).
    let read = |flags: &[&str]| {
        let mut args = vec!["--no-fork", "-o", "targets", "targets.o"];
        args.extend_from_slice(flags);
        t.bald_ok(&args);
        let start = t.symbol("targets", "_start").unwrap();
        let sym = t.section("targets", ".data").unwrap().0;
        let kind = |place: u64| match text_word(&t, "targets", place) as u64 {
            word if word == sym => "abs",
            word if (place + word) & 0xffff_ffff == sym => "rel",
            _ => "got",
        };
        (kind(start + 8), kind(start + 12))
    };
    assert_eq!(read(&[]), ("abs", "got"));
    assert_eq!(read(&["--target1-rel"]), ("rel", "got"));
    assert_eq!(read(&["--target2=rel"]), ("abs", "rel"));
    assert_eq!(read(&["--target2=abs"]), ("abs", "abs"));
    // The bare-metal EABI emulation's TARGET2 is REL32, as in GNU ld.
    assert_eq!(read(&["-m", "armelf"]), ("abs", "rel"));
}

#[test]
fn thumb_entry_v4bx_and_long_plt() {
    let Some(t) = setup() else {
        return;
    };
    // --thumb-entry enters a symbol not marked as Thumb code in Thumb state.
    t.write(
        "thumb.s",
        "\t.syntax unified\n\t.thumb\n\t.globl begin\nbegin:\n\tmovs r0, #42\n\
         \tmovs r7, #1\n\tsvc #0\n",
    );
    t.cc(&["-c", "thumb.s"]);
    t.bald_ok(&["--no-fork", "--thumb-entry=begin", "-o", "thumb", "thumb.o"]);
    let begin = t.symbol("thumb", "begin").unwrap();
    assert!(
        t.readelf(&["-h"], "thumb")
            .contains(&format!("0x{:x}", begin | 1))
    );
    assert_eq!(t.run("thumb", &[]).1, Some(42));
    // --fix-v4bx turns a marked `bx lr` into `mov pc, lr`.
    t.write(
        "v4.s",
        "\t.syntax unified\n\t.arm\n\t.globl _start\n_start:\n\tmov r0, #42\n\
         \tmov r7, #1\n\tsvc #0\n\tbx lr\n",
    );
    t.tool("as", &["--fix-v4bx", "v4.s", "-o", "v4.o"]);
    t.bald_ok(&["--no-fork", "--fix-v4bx", "-o", "v4", "v4.o"]);
    let start = t.symbol("v4", "_start").unwrap();
    assert_eq!(text_word(&t, "v4", start + 12), 0xe1a0_f00e);
    // --fix-v4bx-interworking sends it to GNU ld's glue, which interworks.
    t.write(
        "v4i.s",
        "\t.syntax unified\n\t.arch armv4t\n\t.arm\n\t.globl _start\n_start:\n\
         \tldr r3, =tf\n\tmov r0, #20\n\tmov lr, pc\n\tbx r3\n\tmov r7, #1\n\tsvc #0\n\
         \t.thumb\n\t.type tf, %function\n\t.thumb_func\ntf:\n\tadds r0, r0, #22\n\tbx lr\n",
    );
    t.tool("as", &["--fix-v4bx", "v4i.s", "-o", "v4i.o"]);
    t.bald_ok(&["--no-fork", "--fix-v4bx-interworking", "-o", "v4i", "v4i.o"]);
    let start = t.symbol("v4i", "_start").unwrap();
    assert_eq!(text_word(&t, "v4i", start + 12) & 0xff00_0000, 0xea00_0000);
    assert_eq!(t.run("v4i", &[]).1, Some(42));
    // --long-plt: four-instruction entries, and the program still runs.
    t.write("hello.c", HELLO);
    t.cc(&["-o", "long", "hello.c", "-Wl,--long-plt"]);
    t.expect("long", "arm ok 42\n");
    let plt = t.view("objdump", &["-d", "-j", ".plt"], "long");
    assert!(plt.contains("add\tip, pc, #0, 4"), "{plt}");
}

#[test]
fn exidx_entries_merge_as_gnu_ld_merges_them() {
    let Some(t) = setup() else {
        return;
    };
    t.write("exc.cpp", EXCEPTIONS);
    t.cxx(&["-O2", "-c", "exc.cpp"]);
    // The distinct entries the unwinder can find: ld's walk drops a
    // CANTUNWIND after a CANTUNWIND, so its table and bald's say the same.
    let distinct = |name: &str| {
        let unwind = t.readelf(&["-u"], name);
        let mut entries: Vec<String> = unwind
            .lines()
            .filter(|line| line.starts_with("0x"))
            .map(|line| line.split_once(": ").unwrap().1.to_string())
            .collect();
        entries.dedup();
        entries
    };
    // Merging is GNU ld's default; it spells only the way out.
    for flags in [&[][..], &["-Wl,--no-merge-exidx-entries"]] {
        let args = |output| [&["-o", output, "exc.o"][..], flags].concat();
        t.ok("g++", Ld::Bald, &args("merged"));
        t.ok("g++", Ld::Gnu, &args("gnu"));
        t.expect("merged", "score=3\n");
        assert_eq!(distinct("merged").len(), distinct("gnu").len(), "{flags:?}");
    }
}

const ARMV6_ARM: &str = "\t.syntax unified\n\t.arch armv6\n\t.arm\n\t.globl _start\n_start:\n\
     \tmov r0, #20\n\tbl tf\n\tmov r7, #1\n\tsvc #0\n\
     \t.globl af\n\t.type af, %function\naf:\n\tadd r0, r0, #2\n\tbx lr\n";

const ARMV6_THUMB: &str = "\t.syntax unified\n\t.arch armv6\n\t.thumb\n\t.globl tf\n\
     \t.type tf, %function\n\t.thumb_func\ntf:\n\tpush {r4, lr}\n\tadds r0, r0, #20\n\
     \tbl af\n\tpop {r4, pc}\n";

#[test]
fn arm1176_fix_keeps_armv6_interworking_calls_off_blx() {
    let Some(t) = setup() else {
        return;
    };
    // GNU ld's default `--fix-arm1176`: ARMv6 (ARM1176) code changes state
    // through thunks, never a BLX immediate; the thunks end with `bx`, which
    // changes state before ARMv7 too. `--no-fix-arm1176` allows BLX.
    t.write("v6a.s", ARMV6_ARM);
    t.write("v6t.s", ARMV6_THUMB);
    t.tool("as", &["v6a.s", "-o", "v6a.o"]);
    t.tool("as", &["v6t.s", "-o", "v6t.o"]);
    for (flags, blx) in [(&[][..], false), (&["--no-fix-arm1176"][..], true)] {
        let mut args = vec!["--no-fork", "-o", "v6", "v6a.o", "v6t.o"];
        args.extend_from_slice(flags);
        t.bald_ok(&args);
        let code = t.view("objdump", &["-d"], "v6");
        assert_eq!(code.contains("\tblx\t"), blx, "{flags:?}:\n{code}");
        assert_eq!(t.run("v6", &[]).1, Some(42), "{flags:?}");
    }
}

#[test]
fn a_relink_over_an_old_image_matches_a_fresh_link() {
    let Some(t) = setup() else {
        return;
    };
    // The Thumb code ends on a halfword before the ARM1176 thunks; that
    // halfword of padding held the old image's code, which stayed.
    t.write("v6a.s", ARMV6_ARM);
    t.write("v6t.s", ARMV6_THUMB);
    t.tool("as", &["v6a.s", "-o", "v6a.o"]);
    t.tool("as", &["v6t.s", "-o", "v6t.o"]);
    t.bald_ok(&[
        "--no-fork",
        "--no-fix-arm1176",
        "-o",
        "v6",
        "v6a.o",
        "v6t.o",
    ]);
    t.bald_ok(&["--no-fork", "-o", "v6", "v6a.o", "v6t.o"]);
    t.bald_ok(&["--no-fork", "-o", "fresh", "v6a.o", "v6t.o"]);
    let read = |name| std::fs::read(t.path(name)).unwrap();
    assert!(read("v6") == read("fresh"));
    assert_eq!(t.run("v6", &[]).1, Some(42));
}

#[test]
fn cortex_a8_erratum_branches_go_through_stubs_on_armv7a() {
    let Some(t) = setup() else {
        return;
    };
    // A 32-bit Thumb-2 branch whose first halfword ends a page, after a
    // 32-bit non-branch, to a target in that page: GNU ld's default for
    // ARMv7-A sends it through a stub; `--no-fix-cortex-a8` does not.
    t.write(
        "a8.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\t.balign 4096\n\
         \t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\tb.w 1f\n\
         \t.org 0x800\n2:\tmovs r0, #42\n\tmovs r7, #1\n\tsvc #0\n\
         \t.org 0xffa\n1:\tmov.w r1, #1\n\tb.w 2b\n",
    );
    t.tool("as", &["a8.s", "-o", "a8.o"]);
    for (flags, fixed) in [(&[][..], true), (&["--no-fix-cortex-a8"][..], false)] {
        let mut args = vec!["--no-fork", "-o", "a8", "a8.o"];
        args.extend_from_slice(flags);
        t.bald_ok(&args);
        let start = t.symbol("a8", "_start").unwrap() & !1;
        let code = t.view("objdump", &["-d"], "a8");
        let site = code
            .lines()
            .find(|line| {
                line.trim_start()
                    .starts_with(&format!("{:x}:", start + 0xffe))
            })
            .unwrap();
        let direct = site.contains(&format!("{:x}", start + 0x800));
        assert_eq!(!direct, fixed, "{flags:?}: {site}");
        assert_eq!(t.run("a8", &[]).1, Some(42), "{flags:?}");
    }
}

/// A conditional Thumb B.W in a shared library to a preemptible function
/// goes through the function's PLT entry (its Thumb stub), as GNU ld and
/// lld send it, so the program's own definition interposes; the Cortex-A8
/// scan measures the same destination. Here the branch ends a page whose
/// start holds the library's own `g`, so a direct branch would also be an
/// erratum site the scan had missed.
/// Under a linker script a Cortex-A8 stub group between two input sections
/// keeps its room: replaying the script body put `.text.b` back on the
/// stub, which overwrote `tail` and looped. The 20 MiB after them keeps the
/// stub from waiting for the end of `.text`.
#[test]
fn cortex_a8_stubs_between_scripted_inputs_keep_their_room() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "a8s.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.section .text.a,\"ax\"\n\
         \t.balign 4096\n\t.globl _start\n\t.type _start, %function\n\t.thumb_func\n\
         _start:\n\tb.w 1f\n\t.org 0x800\n2:\tb.w tail\n\t.org 0xffa\n1:\tmov.w r1, #1\n\
         \tb.w 2b\n\t.section .text.b,\"ax\"\n\t.globl tail\n\t.thumb_func\n\
         tail:\tmovs r0, #42\n\tmovs r7, #1\n\tsvc #0\n\
         \t.section .text.fill,\"ax\"\n\t.space 0x1400000\n",
    );
    t.write(
        "a8s.ld",
        "SECTIONS { . = 0x10000; .text : { *(.text.a) *(.text.b) *(.text.fill) } }\n",
    );
    t.tool("as", &["a8s.s", "-o", "a8s.o"]);
    t.bald_ok(&[
        "--no-fork",
        "-static",
        "-e",
        "_start",
        "-T",
        "a8s.ld",
        "-o",
        "a8s",
        "a8s.o",
    ]);
    let start = t.symbol("a8s", "_start").unwrap() & !1;
    let code = t.view("objdump", &["-d"], "a8s");
    let site = (code.lines())
        .find(|line| {
            line.trim_start()
                .starts_with(&format!("{:x}:", start + 0xffe))
        })
        .unwrap();
    assert!(!site.contains(&format!("{:x}", start + 0x800)), "{site}");
    // `tail` keeps its own code: `movs r0, #42`.
    let tail = t.symbol("a8s", "tail").unwrap() & !1;
    let first = (code.lines())
        .find(|line| line.trim_start().starts_with(&format!("{tail:x}:")))
        .unwrap();
    assert!(first.contains("202a"), "{first}");
    assert_eq!(t.run("a8s", &[]).1, Some(42));
}

#[test]
fn conditional_thumb_branches_to_preemptible_functions_use_the_plt() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "a8lib.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\t.balign 4096\n\
         \t.globl g\n\t.type g, %function\n\t.thumb_func\ng:\tmovs r0, #42\n\tbx lr\n\
         \t.globl entry\n\t.type entry, %function\n\t.thumb_func\n\
         entry:\tcmp r0, r0\n\tb.w 1f\n\t.org 0xffa\n1:\tmov.w r1, #1\n\tbeq.w g\n\tbx lr\n",
    );
    t.write(
        "a8main.c",
        "#include <stdio.h>\nint g(void) { return 7; }\nint entry(void);\n\
         int main(void) { printf(\"%d\\n\", entry()); return 0; }\n",
    );
    t.tool("as", &["a8lib.s", "-o", "a8lib.o"]);
    for fix in ["--fix-cortex-a8", "--no-fix-cortex-a8"] {
        let flag = format!("-Wl,{fix}");
        t.cc(&["-shared", &flag, "a8lib.o", "-o", "liba8.so"]);
        t.cc(&["a8main.c", "-L.", "-la8", "-o", "a8main"]);
        t.expect("a8main", "7\n");
    }
}

#[test]
fn vfp11_and_stm32l4xx_fixes_move_their_sites_to_veneers() {
    let Some(t) = setup() else {
        return;
    };
    // ARM code multiplies, then overwrites an input (the VFP11 hazard);
    // Thumb code loads nine words, sixteen VFP words, and pops ten words.
    t.write(
        "fix.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.fpu vfpv3-d16\n\t.text\n\
         \t.globl _start\n\t.type _start, %function\n\t.arm\n_start:\n\
         \tldr r0, =floats\n\tvldr s1, [r0]\n\tvldr s2, [r0, #4]\n\
         \t.globl vmul\nvmul:\tvmul.f32 s0, s1, s2\n\tvldr s1, [r0, #8]\n\
         \tvadd.f32 s0, s0, s1\n\tvcvt.s32.f32 s0, s0\n\tvmov r4, s0\n\
         \tblx loads\n\tadd r0, r0, r4\n\tmov r7, #1\n\tsvc #0\n\t.ltorg\n\
         \t.thumb\n\t.globl loads\n\t.type loads, %function\n\t.thumb_func\nloads:\n\
         \tpush {r4-r11, lr}\n\tldr r0, =words\n\
         \t.globl ldm9\nldm9:\tldmia r0, {r1-r9}\n\tsub r10, r9, r1\n\
         \tldr r1, =words\n\tvldmia r1, {s0-s15}\n\tvmov r2, s15\n\tadd r0, r10, r2\n\
         \tldr r3, =words\n\tcmp r1, r3\n\tit ne\n\tmovne r0, #99\n\tsub r0, r0, #15\n\
         \tpop {r4-r11, pc}\n\t.ltorg\n\
         \t.data\nfloats:\t.float 2.0, 3.0, 28.0\nwords:\n\
         \t.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n\t.word \\n\n\t.endr\n",
    );
    t.tool("as", &["fix.s", "-o", "fix.o"]);
    let b = |site: u32| site & 0x0f00_0000 == 0x0a00_0000;
    let bw = |site: u32| site & 0xd000_f800 == 0x9000_f000;
    for (flags, vfp11, stm32) in [
        (&[][..], false, false),
        (&["--vfp11-denorm-fix=scalar"][..], true, false),
        (&["--vfp11-denorm-fix=vector"][..], true, false),
        (&["--fix-stm32l4xx-629360"][..], false, true),
        (
            &["--fix-stm32l4xx-629360=all", "--vfp11-denorm-fix=scalar"][..],
            true,
            true,
        ),
    ] {
        let mut args = vec!["--no-fork", "-o", "fix", "fix.o"];
        args.extend_from_slice(flags);
        // Without the input cache each link writes the whole file. Relinking
        // over a garbage-filled one gives the same bytes: an LDM's veneer is
        // shorter than its slot, which UDF fills.
        let link = || {
            let out = Command::new(bald_test_support_base::bald_executable())
                .current_dir(t.path(""))
                .env("BALD_CACHE", "0")
                .args(&args)
                .output()
                .unwrap();
            assert!(out.status.success(), "{flags:?}: link failed");
            std::fs::read(t.path("fix")).unwrap()
        };
        let _ = std::fs::remove_file(t.path("fix"));
        let fresh = link();
        let garbage = (0..fresh.len() + 4096).map(|i| ((i * 167) ^ (i >> 8)) as u8);
        std::fs::write(t.path("fix"), garbage.collect::<Vec<u8>>()).unwrap();
        assert!(link() == fresh, "{flags:?}: reused output differs");
        let vmul = t.symbol("fix", "vmul").unwrap();
        let ldm = t.symbol("fix", "ldm9").unwrap() & !1;
        assert_eq!(b(text_word(&t, "fix", vmul)), vfp11, "{flags:?}");
        assert_eq!(bw(text_word(&t, "fix", ldm)), stm32, "{flags:?}");
        assert_eq!(t.run("fix", &[]).1, Some(42), "{flags:?}");
    }
    // A long load inside an IT block but not last in it has no fix.
    t.write(
        "it.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\t.globl _start\n\
         \t.thumb_func\n_start:\n\titt eq\n\tldmeq r0, {r1-r9}\n\tmoveq r0, #1\n\tbx lr\n",
    );
    t.tool("as", &["-mimplicit-it=always", "it.s", "-o", "it.o"]);
    let out = t.bald(&["--no-fork", "--fix-stm32l4xx-629360", "-o", "it", "it.o"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("non-last IT block"),
        "{err}"
    );
}

/// An ARMv8-M secure image's entry functions: `foo` and `bar` (and `baz`
/// with `third`), each also defined as `__acle_se_NAME`.
fn cmse_source(third: bool) -> String {
    let mut names = vec!["foo", "bar"];
    if third {
        names.insert(0, "baz");
    }
    let mut source = String::from("\t.syntax unified\n\t.arch armv8-m.main\n\t.thumb\n\t.text\n");
    for (k, name) in names.iter().enumerate() {
        source += &format!(
            "\t.globl {name}, __acle_se_{name}\n\t.type {name}, %function\n\
             \t.type __acle_se_{name}, %function\n\t.thumb_func\n__acle_se_{name}:\n{name}:\n\
             \tmovs r0, #{k}\n\tbxns lr\n\t.size {name}, .-{name}\n\
             \t.size __acle_se_{name}, .-__acle_se_{name}\n"
        );
    }
    source + "\t.globl plain\n\t.type plain, %function\n\t.thumb_func\nplain:\n\tbl foo\n\tbx lr\n"
}

/// The import library's symbols, sorted: `(name, value, size, section)`.
fn implib_symbols(t: &Cross, name: &str) -> Vec<String> {
    let mut symbols: Vec<String> = t
        .readelf(&["-sW"], name)
        .lines()
        .filter(|line| line.contains(" GLOBAL "))
        .map(|line| {
            line.split_whitespace()
                .skip(1)
                .collect::<Vec<_>>()
                .join(" ")
        })
        .collect();
    symbols.sort();
    symbols
}

#[test]
fn cmse_entry_functions_get_secure_gateway_veneers_and_import_libraries() {
    let Some(t) = setup() else {
        return;
    };
    t.write("s.s", &cmse_source(false));
    t.write("s2.s", &cmse_source(true));
    t.tool("as", &["s.s", "-o", "s.o"]);
    t.tool("as", &["s2.s", "-o", "s2.o"]);
    let layout = [
        "--section-start",
        ".gnu.sgstubs=0x20000",
        "-Ttext=0x10000",
        "-e",
        "plain",
    ];
    let link = |extra: &[&str]| {
        let mut args = vec!["--no-fork", "--cmse-implib"];
        args.extend_from_slice(&layout);
        args.extend_from_slice(extra);
        t.bald(&args)
    };
    assert!(
        link(&["--out-implib=lib.o", "s.o", "-o", "s"])
            .status
            .success()
    );
    // `foo` names its veneer, `sg; b.w __acle_se_foo`; calls inside the
    // image still go to the function.
    let foo = t.symbol("s", "foo").unwrap();
    assert_eq!(foo, 0x20001);
    assert_eq!(text_word(&t, "s", 0x10008) & 0xffff, 0xf7ff);
    let code = t.view("objdump", &["-d"], "s");
    assert!(
        code.contains("sg") && code.contains("b.w\t10000 <__acle_se_foo>"),
        "{code}"
    );
    assert_eq!(
        implib_symbols(&t, "lib.o"),
        [
            "00020001 8 FUNC GLOBAL DEFAULT ABS foo",
            "00020009 8 FUNC GLOBAL DEFAULT ABS bar"
        ]
    );
    // The library comes from the layout, not the image's symbol table.
    assert!(
        link(&["--out-implib=stripped.o", "-s", "s.o", "-o", "s.s"])
            .status
            .success()
    );
    assert_eq!(
        implib_symbols(&t, "stripped.o"),
        implib_symbols(&t, "lib.o")
    );
    // A weak `foo` earlier does not hide the strong one its special symbol
    // pairs with, and a weak `__acle_se_foo` beside it gets no veneer.
    t.write(
        "weak.s",
        "	.syntax unified
	.arch armv8-m.main
	.thumb
	.text
         	.weak foo, __acle_se_foo
	.type foo, %function
         	.type __acle_se_foo, %function
	.thumb_func
__acle_se_foo:
foo:
         	movs r0, #9
	bxns lr
	.size foo, .-foo
	.size __acle_se_foo, .-__acle_se_foo
",
    );
    t.tool("as", &["weak.s", "-o", "weak.o"]);
    assert!(
        link(&["--out-implib=weak.lib", "weak.o", "s.o", "-o", "weak"])
            .status
            .success()
    );
    assert_eq!(implib_symbols(&t, "weak.lib"), implib_symbols(&t, "lib.o"));
    let code = t.view("objdump", &["-d"], "weak");
    assert_eq!(code.matches("\tsg").count(), 2, "{code}");
    // A later link keeps the old veneers where they were and adds `baz`
    // after them; a different start address is refused.
    assert!(
        link(&[
            "--in-implib=lib.o",
            "--out-implib=new.o",
            "s2.o",
            "-o",
            "s2"
        ])
        .status
        .success()
    );
    let mut expected = implib_symbols(&t, "lib.o");
    expected.push("00020011 8 FUNC GLOBAL DEFAULT ABS baz".into());
    expected.sort();
    assert_eq!(implib_symbols(&t, "new.o"), expected);
    // Entry functions an extracted archive member defines get veneers too,
    // as in GNU ld: `-e plain` pulls the member in.
    t.tool("ar", &["rcs", "libs.a", "s.o"]);
    assert!(
        link(&["--out-implib=ar.lib", "libs.a", "-o", "ar"])
            .status
            .success()
    );
    assert_eq!(t.symbol("ar", "foo"), Some(0x20001));
    assert_eq!(implib_symbols(&t, "ar.lib"), implib_symbols(&t, "lib.o"));
    let moved = t.bald(&[
        "--no-fork",
        "--cmse-implib",
        "--in-implib=lib.o",
        "--section-start",
        ".gnu.sgstubs=0x30000",
        "-Ttext=0x10000",
        "-e",
        "plain",
        "s2.o",
        "-o",
        "moved",
    ]);
    assert!(!moved.status.success());
    // GNU ld writes the same libraries.
    for (args, theirs, ours) in [
        (
            &["--out-implib=ld.o", "s.o", "-o", "s.ld"][..],
            "ld.o",
            "lib.o",
        ),
        (
            &[
                "--in-implib=lib.o",
                "--out-implib=ld2.o",
                "s2.o",
                "-o",
                "s2.ld",
            ][..],
            "ld2.o",
            "new.o",
        ),
    ] {
        let mut ld = vec!["--cmse-implib"];
        ld.extend_from_slice(&layout);
        ld.extend_from_slice(args);
        t.tool("ld", &ld);
        assert_eq!(implib_symbols(&t, theirs), implib_symbols(&t, ours));
    }
}

/// Thumb-1 execute-only code (Cortex-M0's `-mexecute-only`) builds an
/// address a byte at a time with `R_ARM_THM_ALU_ABS_G0_NC`..`G3_NC`, and
/// `.short`/`.byte` of a symbol take `R_ARM_ABS16`/`R_ARM_ABS8`: carried out
/// as GNU ld does, through `-r` too, and range-checked.
#[test]
fn thumb1_address_bytes_and_narrow_data_words() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "xo.s",
        "\t.syntax unified\n\t.arch armv6s-m\n\t.thumb\n\t.text\n\t.globl _start\n\
         \t.type _start, %function\n\t.thumb_func\n_start:\n\
         \tmovs r1, #:upper8_15:value\n\tlsls r1, #8\n\tadds r1, #:upper0_7:value\n\
         \tlsls r1, #8\n\tadds r1, #:lower8_15:value\n\tlsls r1, #8\n\
         \tadds r1, #:lower0_7:value\n\tldr r0, [r1]\n\
         \tldr r2, =half\n\tldrh r2, [r2]\n\tadds r0, r0, r2\n\
         \tldr r2, =byte\n\tldrb r2, [r2]\n\tadds r0, r0, r2\n\tmovs r7, #1\n\tsvc 0\n\
         \t.data\nhalf:\t.short v16\nbyte:\t.byte v8\n",
    );
    t.write(
        "values.s",
        "\t.syntax unified\n\t.arch armv6s-m\n\t.thumb\n\t.data\n\t.globl value, v16, v8\n\
         \t.balign 4\n\t.space 0x1234\nvalue:\t.word 10\n\t.set v16, 12\n\t.set v8, 20\n",
    );
    t.tool("as", &["xo.s", "-o", "xo.o"]);
    t.tool("as", &["values.s", "-o", "values.o"]);
    let layout = ["-Ttext=0x10000", "-Tdata=0x12345678"];
    let link = |out: &str, inputs: &[&str]| {
        let mut args = vec!["--no-fork", "-o", out];
        args.extend_from_slice(&layout);
        args.extend_from_slice(inputs);
        let result = t.bald(&args);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
    };
    link("xo", &["xo.o", "values.o"]);
    assert_eq!(t.run("xo", &[]).1, Some(42));
    let mut ld = vec!["-o", "xo.ld"];
    ld.extend_from_slice(&layout);
    ld.extend_from_slice(&["xo.o", "values.o"]);
    t.tool("ld", &ld);
    let text = |exe: &str| {
        t.view("objdump", &["-d"], exe)
            .lines()
            .skip(2)
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert_eq!(text("xo"), text("xo.ld"));
    // The addends survive `-r`.
    assert!(
        t.bald(&["--no-fork", "-r", "-o", "xo.r.o", "xo.o"])
            .status
            .success()
    );
    link("xo.r", &["xo.r.o", "values.o"]);
    assert_eq!(t.run("xo.r", &[]).1, Some(42));
    // A byte holds -128..255.
    let values = std::fs::read_to_string(t.path("values.s")).unwrap();
    t.write("far.s", &values.replace("v8, 20", "v8, 256"));
    t.tool("as", &["far.s", "-o", "far.o"]);
    let mut args = vec!["--no-fork", "-o", "far", "xo.o", "far.o"];
    args.extend_from_slice(&layout);
    let out = t.bald(&args);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success() && err.contains("R_ARM_ABS8"), "{err}");
}

/// Run the big-endian `exe` under qemu-armeb: its exit status, or `None`
/// when the host has no emulator for it.
fn run_be(t: &Cross, exe: &str) -> Option<Option<i32>> {
    ["qemu-armeb-static", "qemu-armeb"].iter().find_map(|qemu| {
        let out = std::process::Command::new(qemu)
            .arg(t.path(exe))
            .output()
            .ok()?;
        Some(out.status.code())
    })
}

/// Where the ARM `b` at `site` in `name` goes.
fn arm_branch_target(t: &Cross, name: &str, site: u64) -> u64 {
    let insn = text_word(t, name, site);
    assert_eq!(insn & 0x0f00_0000, 0x0a00_0000, "{insn:#x} at {site:#x}");
    site.wrapping_add(8)
        .wrapping_add_signed(i64::from((insn << 8) as i32 >> 6))
}

/// ARM code multiplying and then overwriting an input (the VFP11 hazard) at
/// `vmul`, and exiting 42 through a 2-byte Thumb function.
const VFP11_ARM: &str = "\t.syntax unified\n\t.arch armv7-a\n\t.fpu vfpv3-d16\n\t.text\n\
     \t.globl _start\n\t.type _start, %function\n\t.arm\n_start:\n\tldr r0, =floats\n\
     \tvldr s1, [r0]\n\tvldr s2, [r0, #4]\n\t.globl vmul\nvmul:\tvmul.f32 s0, s1, s2\n\
     \tvldr s1, [r0, #8]\n\tvadd.f32 s0, s0, s1\n\tvcvt.s32.f32 s0, s0\n\tvmov r0, s0\n\
     \tblx tf\n\tmov r7, #1\n\tsvc #0\n\t.ltorg\n\t.data\nfloats:\t.float 2.0, 3.0, 36.0\n";
const VFP11_THUMB: &str = "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\
     \t.globl tf\n\t.type tf, %function\n\t.thumb_func\ntf:\tbx lr\n";
/// An ARMv4T `bx r0` at `_start + 4`, to Thumb code exiting 42.
const V4BX: &str = "\t.syntax unified\n\t.arch armv4t\n\t.arm\n\t.globl _start\n_start:\n\
     \tadr r0, tf+1\n\tbx r0\n\t.thumb\n\t.thumb_func\ntf:\tmovs r0, #42\n\tmovs r7, #1\n\
     \tsvc #0\n";
/// A Thumb `vldmdb` of sixteen words, whose first and last must be 0 and 15.
const VLDMDB: &str = "\t.syntax unified\n\t.arch armv7-a\n\t.fpu vfpv3-d16\n\t.thumb\n\
     \t.text\n\t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\
     \tldr r0, =words_end\n\t.globl vldm\nvldm:\tvldmdb r0!, {s0-s15}\n\tvmov r1, s0\n\
     \tvmov r2, s15\n\tsub r0, r2, r1\n\tadds r0, r0, #27\n\tmovs r7, #1\n\tsvc #0\n\
     \t.ltorg\n\t.data\nwords:\n\t.irp n, 0,1,2,3,4,5,6,7,8,9,10,11,12,13,14,15\n\
     \t.word \\n\n\t.endr\nwords_end:\n";
/// A Cortex-A8 erratum branch at `_start + 0xffe` to `_start + 0x800`.
const A8: &str = "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.text\n\t.balign 4096\n\
     \t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\tb.w 1f\n\
     \t.org 0x800\n2:\tmovs r0, #42\n\tmovs r7, #1\n\tsvc #0\n\
     \t.org 0xffa\n1:\tmov.w r1, #1\n\tb.w 2b\n";

#[test]
fn erratum_stubs_after_a_thumb_halfword_start_word_aligned() {
    let Some(t) = setup() else {
        return;
    };
    // The 2-byte Thumb section ends the output section on a halfword: the
    // ARM veneer and glue after it must still start on a word, and say they
    // are ARM code.
    t.write("vfa.s", VFP11_ARM);
    t.write("vft.s", VFP11_THUMB);
    t.write("v4.s", V4BX);
    t.write("v4t.s", VFP11_THUMB);
    for name in ["vfa", "vft", "v4t"] {
        t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
    }
    t.tool("as", &["--fix-v4bx", "v4.s", "-o", "v4.o"]);
    for (exe, flag, objs, site) in [
        (
            "vf",
            "--vfp11-denorm-fix=scalar",
            ["vfa.o", "vft.o"],
            "vmul",
        ),
        ("v4", "--fix-v4bx-interworking", ["v4.o", "v4t.o"], "_start"),
    ] {
        t.bald_ok(&["--no-fork", flag, "-o", exe, objs[0], objs[1]]);
        let mut site = t.symbol(exe, site).unwrap();
        if exe == "v4" {
            site += 4;
        }
        let stub = arm_branch_target(&t, exe, site);
        assert_eq!(stub % 4, 0, "{exe}: stub at {stub:#x}");
        // After Thumb code, the ARM stub needs its own `$a`.
        let symbols = t.readelf(&["-s"], exe);
        assert!(
            symbols.lines().any(|line| {
                let fields: Vec<&str> = line.split_whitespace().collect();
                fields.last() == Some(&"$a")
                    && fields.get(1).and_then(|v| u64::from_str_radix(v, 16).ok()) == Some(stub)
            }),
            "{exe}: no $a at {stub:#x}\n{symbols}"
        );
        assert_eq!(t.run(exe, &[]).1, Some(42), "{exe}");
    }
}

#[test]
fn erratum_fixes_patch_be8_code_in_its_final_byte_order() {
    let Some(t) = setup() else {
        return;
    };
    // BE32 objects: each site is read and rewritten big-endian before the
    // BE8 image's code turns little-endian; the stubs are little-endian.
    t.write("vfa.s", VFP11_ARM);
    t.write("vft.s", VFP11_THUMB);
    t.write("v4.s", V4BX);
    t.write("vd.s", VLDMDB);
    t.write("a8.s", A8);
    for name in ["vfa", "vft", "vd", "a8"] {
        t.tool(
            "as",
            &["-EB", &format!("{name}.s"), "-o", &format!("{name}.o")],
        );
    }
    t.tool("as", &["-EB", "--fix-v4bx", "v4.s", "-o", "v4.o"]);
    let bw = |site: u32| site & 0xd000_f800 == 0x9000_f000;
    for (exe, flags, objs, site) in [
        (
            "vf",
            &["--vfp11-denorm-fix=scalar"][..],
            &["vfa.o", "vft.o"][..],
            "vmul",
        ),
        ("v4", &["--fix-v4bx-interworking"], &["v4.o"], "_start"),
        ("vd", &["--fix-stm32l4xx-629360"], &["vd.o"], "vldm"),
        ("a8", &[], &["a8.o"], "_start"),
    ] {
        let mut args = vec!["--no-fork", "--be8", "-o", exe];
        args.extend_from_slice(flags);
        args.extend_from_slice(objs);
        t.bald_ok(&args);
        let site = t.symbol(exe, site).unwrap() & !1;
        match exe {
            "vf" => assert_eq!(arm_branch_target(&t, exe, site) % 4, 0),
            "v4" => assert_eq!(arm_branch_target(&t, exe, site + 4) % 4, 0),
            "vd" => assert!(bw(text_word(&t, exe, site)), "{exe}"),
            _ => {
                let code = t.view("objdump", &["-d"], exe);
                let line = code
                    .lines()
                    .find(|line| {
                        line.trim_start()
                            .starts_with(&format!("{:x}:", site + 0xffe))
                    })
                    .unwrap();
                assert!(!line.contains(&format!("{:x}", site + 0x800)), "{line}");
            }
        }
        if let Some(code) = run_be(&t, exe) {
            assert_eq!(code, Some(42), "{exe}");
        }
    }
}

#[test]
fn a_long_vldmdb_veneer_loads_each_register_from_its_own_word() {
    let Some(t) = setup() else {
        return;
    };
    // GNU ld's veneer loads s0-s7 from the highest words; the registers
    // must come from the words a single `vldmdb` reads.
    t.write("vd.s", VLDMDB);
    t.tool("as", &["vd.s", "-o", "vd.o"]);
    for flag in ["--fix-stm32l4xx-629360", "--fix-stm32l4xx-629360=all"] {
        t.bald_ok(&["--no-fork", flag, "-o", "vd", "vd.o"]);
        let site = t.symbol("vd", "vldm").unwrap() & !1;
        assert_eq!(
            text_word(&t, "vd", site) & 0xd000_f800,
            0x9000_f000,
            "{flag}"
        );
        assert_eq!(t.run("vd", &[]).1, Some(42), "{flag}");
    }
}

#[test]
fn folded_sections_get_no_erratum_stubs_of_their_own() {
    let Some(t) = setup() else {
        return;
    };
    // f1 and f2 are identical, each with a Cortex-A8 site; ICF keeps f1's.
    t.write(
        "icf.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.macro F name\n\
         \t.section .text.\\name,\"ax\",%progbits\n\t.balign 4096\n\t.globl \\name\n\
         \t.type \\name, %function\n\t.thumb_func\n\\name:\n\tb.w 1f\n2:\tmovs r0, #21\n\
         \tbx lr\n\t.org 0xffa\n1:\tmov.w r1, #1\n\tb.w 2b\n\t.endm\n\tF f1\n\tF f2\n\
         \t.section .text.s,\"ax\",%progbits\n\t.globl _start\n\t.type _start, %function\n\
         \t.thumb_func\n_start:\n\tbl f1\n\tmov r4, r0\n\tbl f2\n\tadd r0, r4\n\
         \tmovs r7, #1\n\tsvc #0\n",
    );
    t.tool("as", &["icf.s", "-o", "icf.o"]);
    t.bald_ok(&["--no-fork", "--icf=all", "-o", "icf", "icf.o"]);
    let f1 = t.symbol("icf", "f1").unwrap() & !1;
    // Each stub branches back after the site.
    let back = format!("b.w\t{:x} ", f1 + 0x1002);
    let code = t.view("objdump", &["-d"], "icf");
    assert_eq!(code.matches(&back).count(), 1, "{code}");
    assert_eq!(t.run("icf", &[]).1, Some(42));
}

#[test]
fn cortex_a8_scan_follows_calls_through_the_plt() {
    let Some(t) = setup() else {
        return;
    };
    // `bl g` sits on the erratum's halfword and `g` in its page, but in a
    // library the call goes to g's PLT entry, elsewhere: no stub, as in ld.
    t.write(
        "a8r.s",
        "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.section .text.a,\"ax\",%progbits\n\
         \t.balign 4096\n\t.globl _start\n\t.type _start, %function\n\t.thumb_func\n_start:\n\
         \tb.w 1f\n\t.org 0x800\n\t.globl g\n\t.type g, %function\n\t.thumb_func\n\
         g:\tmovs r0, #42\n\tmovs r7, #1\n\tsvc #0\n\t.org 0xff6\n1:\tmov.w r1, #1\n\
         \tmov.w r2, #1\n\tbl g\n\tnop\n",
    );
    t.tool("as", &["a8r.s", "-o", "a8r.o"]);
    for (flags, stub) in [(&["-shared"][..], false), (&[][..], true)] {
        let mut args = vec!["--no-fork", "-o", "a8r", "a8r.o"];
        args.extend_from_slice(flags);
        t.bald_ok(&args);
        let site = (t.symbol("a8r", "_start").unwrap() & !1) + 0xffe;
        let insn = text_word(&t, "a8r", site);
        // Calls to the ARM PLT use BLX; calls to Thumb code or a stub use BL.
        assert_eq!(insn & 0xc000_f800, 0xc000_f000, "{flags:?}: {insn:#x}");
        let target = thumb_call_target(insn, site);
        let plt = t.readelf(&["-SW"], "a8r").lines().find_map(|line| {
            let fields: Vec<&str> = line.split_once(']')?.1.split_whitespace().collect();
            (*fields.first()? == ".plt").then_some(())?;
            let start = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            Some(start..start + u64::from_str_radix(fields.get(4)?, 16).ok()?)
        });
        let direct = target == t.symbol("a8r", "g").unwrap() & !1
            || plt.is_some_and(|plt| plt.contains(&target));
        assert_eq!(!direct, stub, "{flags:?}: {insn:#x} to {target:#x}");
    }
}

/// Where the Thumb BL or BLX read by `text_word` at `at` goes.
fn thumb_call_target(word: u32, at: u64) -> u64 {
    let (first, second) = (word & 0xffff, word >> 16);
    let s = (first >> 10) & 1;
    let (i1, i2) = (!((second >> 13) & 1 ^ s) & 1, !((second >> 11) & 1 ^ s) & 1);
    let raw = s << 24 | i1 << 23 | i2 << 22 | (first & 0x3ff) << 12 | (second & 0x7ff) << 1;
    let pc = if second & 0x1000 == 0 {
        (at + 4) & !3
    } else {
        at + 4
    };
    pc.wrapping_add_signed(i64::from((raw << 7) as i32 >> 7))
}

#[test]
fn an_erratum_stub_out_of_branch_range_is_an_error() {
    let Some(t) = setup() else {
        return;
    };
    // The site's own section is longer than a `b.w` reaches, and the stub
    // goes after it: GNU ld crashes, and bald used to leave the site alone.
    t.write("far.s", &format!("{A8}\t.space 17 << 20\n"));
    t.tool("as", &["far.s", "-o", "far.o"]);
    let out = t.bald(&["--no-fork", "-o", "far", "far.o"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("out of branch range"),
        "{err}"
    );
}

/// A PC-relative reference, a call or a GOT-relative offset bound to an
/// absolute symbol cannot be carried out in a PIE or a shared library (it
/// would land at the load address plus the value): refused, as lld does. A
/// GOT load, a `--defsym` value and a position-dependent executable are fine.
#[test]
fn pc_relative_references_to_absolute_symbols_are_refused_in_pic_output() {
    let Some(t) = setup() else {
        return;
    };
    let source = |name: &str, body: &str| {
        t.write(
            &format!("{name}.s"),
            &format!(
                ".syntax unified\n.text\n.globl f\nf:\n{body}\nbx lr\n\
                 .globl abs1\n.hidden abs1\nabs1 = 0x5000\n"
            ),
        );
        t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
    };
    for (name, body, rtype) in [
        ("rel", ".word abs1 - .", "R_ARM_REL32"),
        ("movw", "movw r0, #:lower16:abs1 - .", "R_ARM_MOVW_PREL_NC"),
        ("call", "bl abs1", "R_ARM_CALL"),
        ("thumb", ".thumb\nbl abs1\n.arm", "R_ARM_THM_CALL"),
        ("gotoff", ".word abs1(GOTOFF)", "R_ARM_GOTOFF32"),
    ] {
        source(name, body);
        let object = format!("{name}.o");
        bald_test_support_elf::cross_cases::absolute_pic_refusal(&t, name, &object, rtype);
    }
    source("got", ".word abs1(GOT_PREL)");
    t.bald_ok(&["-pie", "-e", "f", "got.o", "-o", "got"]);
    t.write(
        "defsym.s",
        ".syntax unified\n.text\n.globl f\nf:\nmovw r0, #:lower16:dabs - .\nbl dabs\nbx lr\n",
    );
    t.tool("as", &["defsym.s", "-o", "defsym.o"]);
    t.bald_ok(&[
        "-pie",
        "-e",
        "f",
        "--defsym=dabs=0x5000",
        "defsym.o",
        "-o",
        "defsym",
    ]);
}

/// In a shared library a PC-relative reference or an offset from the GOT
/// cannot reach a symbol the loader may bind elsewhere: refused, as lld does,
/// for data and for the 16-bit Thumb branches, which are too short to reach
/// a PLT entry. Calls go through the PLT; -Bsymbolic, protected and hidden
/// symbols, and executables keep linking.
#[test]
fn pc_relative_references_to_preemptible_symbols_are_refused_in_shared_libraries() {
    let Some(t) = setup() else {
        return;
    };
    let assemble = |src: &Path| bald_test_support_elf::cross_cases::assemble(&t, src);
    let target = Target {
        header: ".syntax unified",
        ret: "bx lr",
        call: "bl fn",
        assemble: &assemble,
    };
    check_preemptible_references(
        t.dir.path(),
        &target,
        &[
            Reference {
                name: "rel32",
                body: ".word SYM - .",
                rtype: "R_ARM_REL32",
            },
            Reference {
                name: "movw",
                body: "movw r0, #:lower16:SYM - .\nmovt r0, #:upper16:SYM - .",
                rtype: "R_ARM_MOVW_PREL_NC",
            },
            Reference {
                name: "thumb-movw",
                body: ".thumb\nmovw r0, #:lower16:SYM - .\n.arm",
                rtype: "R_ARM_THM_MOVW_PREL_NC",
            },
            Reference {
                name: "gotoff",
                body: ".word SYM(GOTOFF)",
                rtype: "R_ARM_GOTOFF32",
            },
        ],
    );
    for (branch, rtype) in [("b.n", "R_ARM_THM_JUMP11"), ("beq.n", "R_ARM_THM_JUMP8")] {
        t.write(
            "branch.s",
            &format!(
                ".syntax unified\n.thumb\n.text\n.globl f\n.type f, %function\nf:\n\
                 {branch} tf\nbeq.w tf\n.section .text.tf, \"ax\"\n.globl tf\n\
                 .type tf, %function\ntf:\nbx lr\n"
            ),
        );
        t.tool("as", &["branch.s", "-o", "branch.o"]);
        let refused = t.bald(&["-shared", "branch.o", "-o", "branch.so"]);
        let stderr = String::from_utf8_lossy(&refused.stderr);
        assert!(
            !refused.status.success()
                && stderr.contains(&format!(
                    "{rtype} against `tf` cannot bind to a preemptible symbol"
                )),
            "{branch}: {stderr}"
        );
        t.bald_ok(&["-shared", "-Bsymbolic", "branch.o", "-o", "branch.so"]);
    }
}

#[test]
fn code_padding_is_zero_as_in_gnu_ld() {
    let Some(t) = setup() else {
        return;
    };
    // A 2-byte Thumb function, then ARM code aligned to 8: GNU ld pads with
    // zeros. An ARM no-op there sat after Thumb code, and in a relocatable
    // armeb object it was byte-reversed from the gap's start.
    t.write(
        "ta.s",
        "\t.syntax unified\n\t.text\n\t.thumb\n\t.globl ta\n\t.type ta,%function\nta:\tnop\n",
    );
    t.write(
        "ab.s",
        "\t.syntax unified\n\t.text\n\t.arm\n\t.p2align 3\n\t.globl ab\n\
         \t.type ab,%function\nab:\tbx lr\n",
    );
    for (suffix, endian, emulation) in [
        ("le", "-mlittle-endian", "armelf_linux_eabi"),
        ("be", "-mbig-endian", "armelfb_linux_eabi"),
    ] {
        let (ta, ab) = (format!("ta{suffix}.o"), format!("ab{suffix}.o"));
        t.tool("as", &[endian, "ta.s", "-o", &ta]);
        t.tool("as", &[endian, "ab.s", "-o", &ab]);
        let mut links = vec![(format!("r{suffix}"), vec!["-r"])];
        if suffix == "le" {
            links.push((format!("x{suffix}"), vec!["-e", "ta"]));
        }
        for (out, flags) in links {
            let mut args = vec!["--no-fork", "-m", emulation, "-o", &out, &ta, &ab];
            args.extend(flags);
            t.bald_ok(&args);
            let text = t.section(&out, ".text").unwrap().0;
            assert_eq!(text_word(&t, &out, text + 4), 0, "{out}: padding");
            assert_ne!(text_word(&t, &out, text + 8), 0, "{out}: ab");
        }
    }
}

/// `source` compiled by clang for the bare-metal `cpu` (`thumbv7m`), which
/// needs no sysroot, with unwind tables or not, or `None` (skipping)
/// without clang.
fn bare_object(dir: &Path, cpu: &str, name: &str, source: &str, unwind: bool) -> Option<PathBuf> {
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return None;
    }
    let target = format!("--target={cpu}-none-eabi");
    let tables = if unwind {
        "-funwind-tables"
    } else {
        "-fno-unwind-tables"
    };
    let flags = [&target, "-O2", "-ffreestanding", tables];
    let src = dir.join(format!("{name}.{cpu}.c"));
    Some(elf_tools::clang_object(&src, source, &flags))
}

/// The function each entry of the unwind table in output section `name`
/// describes, and whether it says CANTUNWIND.
fn exidx_entries(image: &Path, name: &str) -> Vec<(u64, bool)> {
    let headers = elf_tools::readelf_stdout(&["-S", "-W"], image);
    let (addr, offset, size) = headers
        .lines()
        .filter_map(|line| line.split_once(']'))
        .map(|(_, rest)| rest.split_whitespace().collect::<Vec<_>>())
        .find(|fields| fields[0] == name)
        .map(|fields| {
            let hex = |field: &str| usize::from_str_radix(field, 16).unwrap();
            (hex(fields[2]) as u64, hex(fields[3]), hex(fields[4]))
        })
        .unwrap_or_else(|| panic!("no {name}: {headers}"));
    let table = std::fs::read(image).unwrap()[offset..offset + size].to_vec();
    (table.as_chunks::<8>().0.iter().enumerate())
        .map(|(i, entry)| {
            let word = |at: usize| u32::from_le_bytes(entry[at..at + 4].try_into().unwrap());
            let offset = (((word(0) << 1) as i32) >> 1) as i64;
            let at = addr + i as u64 * 8;
            (at.wrapping_add_signed(offset) & 0xffff_ffff, word(4) == 1)
        })
        .collect()
}

/// A table the unwinder can binary-search: ascending, ending in CANTUNWIND
/// past the code, with an entry that can unwind each of `functions` where
/// the search lands, the last at or before it. That may be an earlier
/// function's: `--merge-exidx-entries` (ld's default) drops an entry equal
/// to the one before.
fn assert_searchable(image: &Path, name: &str, functions: &[&str]) {
    let entries = exidx_entries(image, name);
    assert!(
        entries.windows(2).all(|pair| pair[0].0 <= pair[1].0),
        "{name} unsorted: {entries:#x?}"
    );
    assert!(
        entries.last().unwrap().1,
        "{name} unterminated: {entries:#x?}"
    );
    for function in functions {
        let addr = sym_addr(image, function) & !1;
        let found = entries.iter().rev().find(|&&(at, _)| at <= addr);
        assert!(
            found.is_some_and(|&(_, cant)| !cant),
            "{function} at {addr:#x} found {found:#x?}: {entries:#x?}"
        );
    }
}

/// Where the first Thumb BL or B.W in `code` at `addr` goes.
fn thumb_branch_target(addr: u64, code: &[u8]) -> u64 {
    let halves: Vec<u64> = (code.as_chunks::<2>().0.iter())
        .map(|&half| u64::from(u16::from_le_bytes(half)))
        .collect();
    let at = (halves.windows(2))
        .position(|pair| pair[0] & 0xf800 == 0xf000 && pair[1] & 0x9000 == 0x9000)
        .expect("a BL or B.W");
    let (hi, lo) = (halves[at], halves[at + 1]);
    let s = (hi >> 10) & 1;
    let (i1, i2) = (1 ^ ((lo >> 13) & 1) ^ s, 1 ^ ((lo >> 11) & 1) ^ s);
    let imm = (s << 24) | (i1 << 23) | (i2 << 22) | ((hi & 0x3ff) << 12) | ((lo & 0x7ff) << 1);
    let site = addr + at as u64 * 2;
    site.wrapping_add(4)
        .wrapping_add_signed(((imm << 39) as i64) >> 39)
}

/// A Cortex-M core has no ARM state, so a thunk that switches to it faults:
/// a call too far for a branch goes through lld's Thumb-only thunks.
#[test]
fn cortex_m_range_thunks_stay_in_thumb_state() {
    let dir = tempfile::tempdir().unwrap();
    let source = "__attribute__((section(\".ramfunc\"),noinline)) int fast(int x){ return x*3; }\n\
                  int _start(void){ return fast(2); }\n";
    let script = dir.path().join("l.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x08000000 : { *(.text*) } .ramfunc 0x20000000 : { *(.ramfunc) } }\n",
    )
    .unwrap();
    let movw = |opcode: u64, imm: u64| {
        let hi = opcode | ((imm >> 11) & 1) << 10 | (imm >> 12) & 0xf;
        let lo = ((imm >> 8) & 7) << 12 | 0x0c00 | (imm & 0xff);
        [hi as u16, lo as u16].map(u16::to_le_bytes).concat()
    };
    for cpu in [
        "thumbv7m",
        "thumbv7em",
        "thumbv8m.main",
        "thumbv8m.base",
        "thumbv6m",
    ] {
        let Some(object) = bare_object(dir.path(), cpu, "far", source, false) else {
            return;
        };
        let image = dir.path().join(format!("{cpu}.elf"));
        elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&object]);
        let (start, fast) = (sym_addr(&image, "_start"), sym_addr(&image, "fast") | 1);
        assert_eq!(fast, 0x2000_0001, "{cpu}");
        let thunk = thumb_branch_target(start, &elf_tools::read_at_va(&image, start, 16));
        let expected = if cpu == "thumbv6m" {
            // push {r0, r1}; ldr r0, [pc, #4]; str r0, [sp, #4]; pop {r0, pc}
            [0xb403u16, 0x4801, 0x9001, 0xbd01]
                .map(u16::to_le_bytes)
                .concat()
                .into_iter()
                .chain((fast as u32).to_le_bytes())
                .collect()
        } else {
            // movw ip, #:lower16:fast; movt ip, #:upper16:fast; bx ip
            [
                movw(0xf240, fast & 0xffff),
                movw(0xf2c0, fast >> 16),
                vec![0x60, 0x47],
            ]
            .concat()
        };
        let code = elf_tools::read_at_va(&image, thunk, expected.len());
        assert_eq!(code, expected, "{cpu}: thunk at {thunk:#x}");
    }
}

/// Build attributes merge as GNU ld merges them: ARMv7-M with ARMv6-M code
/// is v7 (bald took the later-numbered v6S-M and gave v7-M code the slower
/// v6-M thunks), and A-profile code does not link with M-profile code
/// (bald took the first input's profile, and with it ARM-state thunks a
/// Cortex-M cannot run).
#[test]
fn architecture_profiles_merge_or_conflict_as_in_gnu_ld() {
    let dir = tempfile::tempdir().unwrap();
    let far = "__attribute__((section(\".ramfunc\"),noinline)) int fast(int x){ return x*3; }\n";
    let start = "int fast(int);\nint _start(void){ return fast(2); }\n";
    let script = dir.path().join("l.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x08000000 : { *(.text*) } .ramfunc 0x20000000 : { *(.ramfunc) } }\n",
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let objects = ["thumbv7m", "thumbv6m", "armv7a"].map(|cpu| {
        let (name, source) = if cpu == "thumbv7m" {
            ("start", start)
        } else {
            ("far", far)
        };
        bare_object(dir.path(), cpu, name, source, false)
    });
    let [Some(caller), Some(v6m), Some(v7a)] = objects else {
        return;
    };
    let (caller, v6m, v7a) = (caller.as_path(), v6m.as_path(), v7a.as_path());
    for (name, inputs) in [("first", [caller, v6m]), ("last", [v6m, caller])] {
        let image = dir.path().join(format!("{name}.elf"));
        elf_tools::bald_ok(&image, &["-T", script], &inputs);
        let start = sym_addr(&image, "_start") & !1;
        let thunk = thumb_branch_target(start, &elf_tools::read_at_va(&image, start, 16));
        // movw ip, #:lower16:fast, not v6-M's push {r0, r1}.
        let code = elf_tools::read_at_va(&image, thunk, 2);
        assert_eq!(code, [0x40, 0xf2], "{name}: thunk at {thunk:#x}");
    }
    for inputs in [[caller, v7a], [v7a, caller]] {
        let output = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-T", script, "-o"])
            .arg(dir.path().join("mixed.elf"))
            .args(inputs)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success(), "linked A and M code");
        assert!(
            stderr.contains("conflicting architecture profiles"),
            "{stderr}"
        );
    }
}

/// A thunk group sits on a word of the image, not just of its section:
/// a 2-aligned Thumb `.text` after a section of odd halfwords started at
/// 0x08000002, and the ARMv6-M thunk's `ldr r0, [pc, #4]` read its literal
/// from the wrong word. Aligning the section to a word preserves the
/// literal addressing, as LLD does with `.text` starting at 0x08000004.
#[test]
fn thunks_are_word_aligned_in_the_image() {
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let object = elf_tools::clang_object(
        &dir.path().join("al.s"),
        ".syntax unified\n.thumb\n\
         .section .text.a,\"ax\"\n.p2align 1\n.globl afn\n.thumb_func\nafn:\n nop\n\
         .section .text.start,\"ax\"\n.p2align 1\n.globl _start\n.type _start,%function\n\
         .thumb_func\n_start:\n bl far\n nop\n\
         .section .text.c,\"ax\"\n.p2align 1\n.globl far\n.type far,%function\n\
         .thumb_func\nfar:\n bx lr\n",
        &["--target=thumbv6m-none-eabi"],
    );
    let script = dir.path().join("al.ld");
    std::fs::write(
        &script,
        "SECTIONS { .a 0x08000000 : { *(.text.a) } .text : { *(.text.start) }\n\
         .far 0x20000000 : { *(.text.c) } }\n",
    )
    .unwrap();
    let image = dir.path().join("al.elf");
    elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&object]);
    let start = sym_addr(&image, "_start") & !1;
    assert_eq!(start, 0x0800_0004);
    let thunk = thumb_branch_target(start, &elf_tools::read_at_va(&image, start, 4));
    assert_eq!(thunk % 4, 0, "{thunk:#x}");
    // push {r0, r1}; ldr r0, [pc, #4]; str r0, [sp, #4]; pop {r0, pc}; far
    let expected: Vec<u8> = [0xb403u16, 0x4801, 0x9001, 0xbd01]
        .map(u16::to_le_bytes)
        .concat()
        .into_iter()
        .chain(0x2000_0001u32.to_le_bytes())
        .collect();
    assert_eq!(elf_tools::read_at_va(&image, thunk, 12), expected);
}

/// Thunks after a script's last input section go before its trailing
/// assignments, as GNU ld places its stubs: `_etext` ended ahead of them.
/// And a group between two input sections moves the second along, where
/// replaying the script put it back on top of the group.
#[test]
fn thunks_sit_among_a_scripts_input_sections() {
    let dir = tempfile::tempdir().unwrap();
    let source = "__attribute__((section(\".text.c\"),noinline)) int far(int x){ return x*3; }\n\
                  __attribute__((section(\".text.start\"))) int _start(void){ return far(2); }\n";
    let Some(object) = bare_object(dir.path(), "thumbv7m", "calls", source, false) else {
        return;
    };
    let filler = elf_tools::clang_object(
        &dir.path().join("filler.s"),
        ".section .text.b,\"ax\",%progbits\n.p2align 2\n.globl filler\nfiller:\n\
         .fill 5242880, 4, 0xdeadbeef\n",
        &["--target=thumbv7m-none-eabi"],
    );
    let link = |name: &str, script: &str, inputs: &[&Path]| {
        let path = dir.path().join(format!("{name}.ld"));
        std::fs::write(&path, script).unwrap();
        let image = dir.path().join(format!("{name}.elf"));
        elf_tools::bald_ok(&image, &["-T", path.to_str().unwrap()], inputs);
        let start = sym_addr(&image, "_start") & !1;
        let thunk = thumb_branch_target(start, &elf_tools::read_at_va(&image, start, 16));
        assert_eq!(
            elf_tools::read_at_va(&image, thunk + 8, 2),
            [0x60, 0x47],
            "{name}: no bx ip at {thunk:#x}"
        );
        (image, thunk)
    };
    let (image, thunk) = link(
        "trailing",
        "SECTIONS { .text 0x08000000 : { *(.text.start) . = ALIGN(16); _etext = .; }\n\
         .far 0x0a000000 : { *(.text.c) } }\n",
        &[&object],
    );
    assert!(thunk + 10 <= sym_addr(&image, "_etext"), "{thunk:#x}");
    let (image, thunk) = link(
        "between",
        "SECTIONS { .text 0x08000000 : { *(.text.start) *(.text.b) *(.text.c) _etext = .; } }\n",
        &[&object, &filler],
    );
    let filler = sym_addr(&image, "filler");
    assert!(thunk + 10 <= filler, "{thunk:#x} {filler:#x}");
    assert_eq!(
        elf_tools::read_at_va(&image, filler, 4),
        0xdead_beefu32.to_le_bytes()
    );
}

/// The unwind table is sized for exactly the entries it gets: it outgrew
/// its room ("internal error") when the tables of code a script puts
/// elsewhere were counted toward it as orphans, and when a thunk's
/// CANTUNWIND entry had none.
#[test]
fn unwind_tables_keep_room_for_what_they_hold() {
    let dir = tempfile::tempdir().unwrap();
    let source = "__attribute__((section(\".ramfunc\"),noinline)) int fast(int x){ return x*3; }\n\
                  int _start(void){ return fast(2); }\n\
                  void __aeabi_unwind_cpp_pr0(void){}\n";
    let scripts = [
        "MEMORY { FLASH : ORIGIN = 0x08000000, LENGTH = 64K \
         RAM : ORIGIN = 0x20000000, LENGTH = 20K }\n\
         SECTIONS { .text : { *(.text*) _etext = .; } > FLASH \
         .ramfunc : { *(.ramfunc) } > RAM AT> FLASH }\n",
        "SECTIONS { .text 0x08000000 : { *(.text*) } .ramfunc 0x08100000 : { *(.ramfunc) } }\n",
    ];
    for cpu in ["thumbv6m", "thumbv7m", "thumbv7em", "thumbv8m.main"] {
        let Some(object) = bare_object(dir.path(), cpu, "orphan", source, true) else {
            return;
        };
        for (i, script) in scripts.iter().enumerate() {
            let path = dir.path().join(format!("{i}.ld"));
            std::fs::write(&path, script).unwrap();
            let image = dir.path().join(format!("{cpu}.{i}.elf"));
            elf_tools::bald_ok(&image, &["-T", path.to_str().unwrap()], &[&object]);
            assert_searchable(&image, ".ARM.exidx", &["_start", "fast"]);
        }
    }
    // ARM code 128 MiB away: the thunk to it gets a CANTUNWIND entry.
    let source = "volatile int g;\n\
                  __attribute__((section(\".far\"),noinline)) void far(int x)\
                  { volatile int a[4]; a[x&3]=x; g=a[1]; }\n\
                  int _start(void){ far(3); return g; }\n\
                  void __aeabi_unwind_cpp_pr0(void){}\n";
    let object = bare_object(dir.path(), "armv7a", "veneer", source, true).unwrap();
    let script = dir.path().join("v.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x10000; .text : { *(.text*) } . = 0x8000000; .far : { *(.far) } }\n",
    )
    .unwrap();
    let image = dir.path().join("veneer.elf");
    elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&object]);
    assert_searchable(&image, ".ARM.exidx", &["_start", "far"]);
    let start = sym_addr(&image, "_start");
    assert!(
        (exidx_entries(&image, ".ARM.exidx").iter())
            .any(|&(at, cant)| cant && start < at && at < 0x800_0000),
        "{:#x?}",
        exidx_entries(&image, ".ARM.exidx")
    );
}

/// clang names the unwind index of a function in `section("farcode")`
/// `.ARM.exidxfarcode`, with no dot after the prefix: it joins
/// `.ARM.exidx`, as in lld and GNU ld (`*(.ARM.exidx*)`), since the unwinder
/// only searches that one table. Left as an orphan of its own, a throw
/// through the function called `std::terminate`.
#[test]
fn unwind_tables_of_undotted_sections_join_the_index() {
    let dir = tempfile::tempdir().unwrap();
    let source = "volatile int g; extern char __exidx_start[], __exidx_end[];\n\
                  __attribute__((section(\"farcode\"),noinline)) void far(int x)\
                  { volatile int a[4]; a[x&3]=x; g=a[1]; }\n\
                  int _start(void){ far(3); return g + (__exidx_end - __exidx_start); }\n\
                  void __aeabi_unwind_cpp_pr0(void){}\n";
    let Some(object) = bare_object(dir.path(), "armv7a", "undotted", source, true) else {
        return;
    };
    let sections = elf_tools::readelf_stdout(&["-S", "-W"], &object);
    assert!(sections.contains(".ARM.exidxfarcode"), "{sections}");
    for flags in [
        &["-static"][..],
        &["-static", "--section-start=farcode=0x400000"],
    ] {
        let image = dir.path().join("undotted.elf");
        elf_tools::bald_ok(&image, flags, &[&object]);
        let sections = elf_tools::readelf_stdout(&["-S", "-W"], &image);
        assert!(!sections.contains(".ARM.exidxfarcode"), "{sections}");
        assert_searchable(&image, ".ARM.exidx", &["_start", "far"]);
        let (start, end) = (
            sym_addr(&image, "__exidx_start"),
            sym_addr(&image, "__exidx_end"),
        );
        let entries = exidx_entries(&image, ".ARM.exidx");
        assert_eq!(end - start, entries.len() as u64 * 8, "{sections}");
    }
}

/// Where the conditional Thumb `b<cond>.w` at `addr` goes.
fn thumb_conditional_target(image: &Path, addr: u64) -> u64 {
    let code = elf_tools::read_at_va(image, addr, 4);
    let hi = u64::from(u16::from_le_bytes([code[0], code[1]]));
    let lo = u64::from(u16::from_le_bytes([code[2], code[3]]));
    assert!(
        hi & 0xf800 == 0xf000 && lo & 0xd000 == 0x8000,
        "{hi:#x} {lo:#x}"
    );
    let s = (hi >> 10) & 1;
    let (j1, j2) = ((lo >> 13) & 1, (lo >> 11) & 1);
    let imm = (s << 20) | (j2 << 19) | (j1 << 18) | ((hi & 0x3f) << 12) | ((lo & 0x7ff) << 1);
    (addr + 4).wrapping_add_signed(((imm << 43) as i64) >> 43)
}

/// A `b<cond>.w` (`R_ARM_THM_JUMP19`) reaches only 1 MiB, but one in range
/// needs no thunk group within that of it: a far `bl` at the start of a
/// 3 MiB section still reaches a thunk after the section, as in lld,
/// instead of failing for want of a boundary within 512 KiB. One out of
/// range still goes through a thunk.
#[test]
fn a_conditional_thumb_branch_in_range_keeps_bl_groups_apart() {
    let dir = tempfile::tempdir().unwrap();
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let assemble = |name: &str, text: &str| {
        let src = dir.path().join(format!("{name}.s"));
        let text = format!(".syntax unified\n{text}");
        elf_tools::clang_object(&src, &text, &["--target=armv7a-linux-gnueabi"])
    };
    let big = assemble(
        "big",
        ".text\n.arm\n.globl _start\n.type _start,%function\n_start:\nbl far_a\nblx tcond\n\
         mov r7,#1\nsvc 0\n.space 0x300000\n",
    );
    let small = assemble(
        "small",
        ".text\n.arm\n.globl _start\n.type _start,%function\n_start:\nblx tcond\nmov r7,#1\nsvc 0\n",
    );
    let cond = |name: &str, target: &str| {
        let text = format!(
            ".text\n.thumb\n.globl tcond\n.type tcond,%function\ntcond:\ncmp r0,#0\n\
             beq.w {target}\nbx lr\n.globl near_t\n.type near_t,%function\nnear_t:\nbx lr\n"
        );
        assemble(name, &text)
    };
    let (near, far_cond) = (cond("near", "near_t"), cond("farcond", "far_t"));
    let far = assemble(
        "far",
        ".section farcode,\"ax\",%progbits\n.arm\n.globl far_a\n.type far_a,%function\n\
         far_a:\nbx lr\n.thumb\n.globl far_t\n.type far_t,%function\nfar_t:\nbx lr\n",
    );
    let image = dir.path().join("big.elf");
    let flags = ["-static", "--section-start=farcode=0x4000000"];
    elf_tools::bald_ok(&image, &flags, &[&big, &near, &far]);
    let start = sym_addr(&image, "_start");
    let word = elf_tools::read_at_va(&image, start, 4);
    let word = u32::from_le_bytes(word.try_into().unwrap());
    assert_eq!(word >> 24, 0xeb, "bl: {word:#x}");
    let thunk = (start + 8).wrapping_add_signed(i64::from(((word << 8) as i32) >> 6));
    assert!(
        start + 0x30_0000 < thunk && thunk < 0x400_0000,
        "{thunk:#x}"
    );
    let tcond = sym_addr(&image, "tcond") & !1;
    let near_t = sym_addr(&image, "near_t") & !1;
    assert_eq!(thumb_conditional_target(&image, tcond + 2), near_t);

    let image = dir.path().join("far.elf");
    let flags = ["-static", "--section-start=farcode=0x400000"];
    elf_tools::bald_ok(&image, &flags, &[&small, &far_cond, &far]);
    let tcond = sym_addr(&image, "tcond") & !1;
    let target = thumb_conditional_target(&image, tcond + 2);
    assert!(target.abs_diff(tcond) < 1 << 20, "{target:#x}");
    assert_ne!(target, sym_addr(&image, "far_t") & !1);
}

/// STM32CubeIDE's scripts call the unwind table `.ARM`
/// (`.ARM : { *(.ARM.exidx*) }`): it is sorted, merged and terminated as
/// `.ARM.exidx` is, where its entries stayed in output-section order, and
/// without a warning that its inputs describe several output sections.
#[test]
fn an_unwind_table_of_another_name_is_completed() {
    let dir = tempfile::tempdir().unwrap();
    let a = "extern int g(int);\n\
             __attribute__((section(\".ramfunc\"),noinline)) int r1(int x){ return g(x)+1; }\n\
             int f1(int x){ return g(x)*2+r1(x); }\n\
             __attribute__((section(\".ramfunc\"),noinline)) int r2(int x)\
             { volatile int a[8]; a[x&7]=x; return g(a[1])+3; }\n\
             int f2(int x){ volatile int a[4]; a[x&3]=1; return g(a[2]); }\n";
    let pr = "int g(int x){ return x+5; }\nvoid _start(void){ f1(1); f2(2); for(;;); }\n\
              void __aeabi_unwind_cpp_pr0(void){} void __aeabi_unwind_cpp_pr1(void){}\n";
    let pr = format!("int f1(int); int f2(int);\n{pr}");
    let Some(a) = bare_object(dir.path(), "thumbv7m", "a", a, true) else {
        return;
    };
    let pr = bare_object(dir.path(), "thumbv7m", "pr", &pr, true).unwrap();
    let script = dir.path().join("l.ld");
    std::fs::write(
        &script,
        "MEMORY { FLASH : ORIGIN = 0x08000000, LENGTH = 1M RAM : ORIGIN = 0x20000000, LENGTH = 64K }\n\
         SECTIONS {\n\
         .ramfunc : { *(.ramfunc) } > RAM AT> FLASH\n\
         .text : { *(.text*) } > FLASH\n\
         .ARM : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; } > FLASH\n\
         .ARM.extab : { *(.ARM.extab*) } > FLASH\n}\n",
    )
    .unwrap();
    let image = dir.path().join("a.elf");
    let out = elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&a, &pr]);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(!stderr.contains("several output sections"), "{stderr}");
    assert_searchable(&image, ".ARM", &["_start", "f1", "f2", "g", "r1", "r2"]);
}

/// ARM code with unwind tables, `_start` calling `far`, which calls `far2`,
/// each in its own section, for a script to place.
const UNWOUND_CALLS: &str = ".syntax unified\n.arm\n\
    .section .text.start,\"ax\"\n.globl _start\n.type _start,%function\n_start:\n\
    .fnstart\npush {r4, lr}\n.save {r4, lr}\nbl far\npop {r4, pc}\n.fnend\n\
    .section .text.c,\"ax\"\n.globl far\n.type far,%function\nfar:\n\
    .fnstart\npush {r4, r5, lr}\n.save {r4, r5, lr}\nbl far2\npop {r4, r5, pc}\n.fnend\n\
    .section .text.d,\"ax\"\n.globl far2\n.type far2,%function\nfar2:\n\
    .fnstart\npush {r4, r5, r6, r7, lr}\n.save {r4, r5, r6, r7, lr}\n\
    pop {r4, r5, r6, r7, pc}\n.fnend\n\
    .section .text.p,\"ax\"\n.globl __aeabi_unwind_cpp_pr0\n\
    .type __aeabi_unwind_cpp_pr0,%function\n__aeabi_unwind_cpp_pr0:\n\
    .fnstart\npush {r4, r5, r6, r7, r8, lr}\n.save {r4, r5, r6, r7, r8, lr}\n\
    pop {r4, r5, r6, r7, r8, pc}\n.fnend\n";

/// Link [`UNWOUND_CALLS`] with each of `scripts`, which name the unwind
/// table `name` and bracket it with `__exidx_start` and `__exidx_end`, and
/// check the table as libgcc's bare-metal `__gnu_Unwind_Find_exidx` reads
/// it: every entry, the added CANTUNWIND after `far2` included, lies
/// between the two symbols.
fn assert_bracketed_tables(test: &str, scripts: &[(&str, &str)]) {
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let object = elf_tools::clang_object(
        &dir.path().join(format!("{test}.s")),
        UNWOUND_CALLS,
        &["--target=armv7a-none-eabi"],
    );
    for (i, (name, script)) in scripts.iter().enumerate() {
        let path = dir.path().join(format!("{test}{i}.ld"));
        std::fs::write(&path, script).unwrap();
        let image = dir.path().join(format!("{test}{i}.elf"));
        elf_tools::bald_ok(&image, &["-T", path.to_str().unwrap()], &[&object]);
        assert_searchable(&image, name, &["_start", "far", "far2"]);
        let entries = exidx_entries(&image, name);
        let terminator = sym_addr(&image, "far2") + 8;
        assert!(
            entries.contains(&(terminator, true)),
            "{script}: no CANTUNWIND at {terminator:#x}: {entries:#x?}"
        );
        let (start, end) = (
            sym_addr(&image, "__exidx_start"),
            sym_addr(&image, "__exidx_end"),
        );
        assert_eq!(end - start, entries.len() as u64 * 8, "{script}");
    }
}

/// A script placing the unwind table, `.ARM.exidx : { *(.ARM.exidx*) }` or
/// STM32's `.ARM`, gets the entries the link adds, as from GNU ld and
/// ld.lld: replaying the script body shrank the table back to its inputs'
/// entries, and the link failed with "internal error: .ARM.exidx outgrew
/// its reservation".
#[test]
fn a_scripted_unwind_table_keeps_room_for_added_entries() {
    let text =
        "SECTIONS { .text 0x08000000 : { *(.text.start) *(.text.p) *(.text.c) *(.text.d) }\n";
    let bracket = "{ __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; }";
    assert_bracketed_tables(
        "added",
        &[
            (".ARM.exidx", &format!("{text}.ARM.exidx : {bracket} }}\n")),
            (".ARM", &format!("{text}.ARM : {bracket} }}\n")),
        ],
    );
}

/// A thunk's CANTUNWIND entry lies before what a script assigns after the
/// unwind table, as in GNU ld and ld.lld: the table grew past
/// `__exidx_end`, so libgcc's bare-metal unwinder, which searches
/// [`__exidx_start`, `__exidx_end`), missed its last entry.
#[test]
fn a_thunks_unwind_entry_lies_within_the_scripts_bounds() {
    assert_bracketed_tables(
        "thunk",
        &[(
            ".ARM",
            "SECTIONS { .text 0x08000000 : { *(.text.start) *(.text.p) }\n\
             .ARM : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; }\n\
             .far 0x0a000000 : { *(.text.c) *(.text.d) } }\n",
        )],
    );
}

/// A range thunk after code no input describes needs no unwind entry of its
/// own: GNU ld's walk drops its CANTUNWIND after the one that code gets, and
/// its table holds no more. bald reserved an entry for every thunk group
/// and filled the room by repeating the last entry, so the table between
/// `__exidx_start` and `__exidx_end` ran one entry longer than ld.bfd's
/// and ld.lld's.
#[test]
fn a_thunk_after_undescribed_code_takes_no_unwind_room() {
    let ld = "arm-linux-gnueabihf-ld";
    if !elf_tools::available("clang") || !elf_tools::available(ld) {
        eprintln!("skipping: no clang or {ld}");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    // `_start` is described, `plain` (which calls `far` just beyond an
    // ARM-state `bl`'s 32 MiB reach) is not.
    let source = ".syntax unified\n.arm\n\
        .section .text.start,\"ax\"\n.globl _start\n.type _start,%function\n_start:\n\
        .fnstart\npush {r4, lr}\n.save {r4, lr}\nbl plain\npop {r4, pc}\n.fnend\n\
        .section .text.plain,\"ax\"\n.globl plain\n.type plain,%function\nplain:\n\
        push {lr}\nbl far\npop {pc}\n\
        .section .text.c,\"ax\"\n.globl far\n.type far,%function\nfar:\n\
        .fnstart\npush {r4, r5, lr}\n.save {r4, r5, lr}\npop {r4, r5, pc}\n.fnend\n\
        .section .text.p,\"ax\"\n.globl __aeabi_unwind_cpp_pr0\n\
        .type __aeabi_unwind_cpp_pr0,%function\n__aeabi_unwind_cpp_pr0:\nbx lr\n";
    let object = elf_tools::clang_object(
        &dir.path().join("plain.s"),
        source,
        &["--target=armv7a-none-eabi"],
    );
    let script = dir.path().join("plain.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x08000000 : { *(.text.start) *(.text.p) *(.text.plain) }\n\
         .ARM : { __exidx_start = .; *(.ARM.exidx*) __exidx_end = .; }\n\
         .after : { LONG(0x11223344) }\n.far 0x0a000020 : { *(.text.c) } }\n",
    )
    .unwrap();
    let image = dir.path().join("plain.elf");
    elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&object]);
    let gnu = dir.path().join("plain-gnu.elf");
    let out = Command::new(ld)
        .arg("-T")
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(&gnu)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    // `plain` reaches `far` only through a thunk.
    let site = sym_addr(&image, "plain") + 4;
    let word = u32::from_le_bytes(elf_tools::read_at_va(&image, site, 4).try_into().unwrap());
    let to = (site + 8).wrapping_add_signed(i64::from(((word << 8) as i32) >> 6));
    assert_ne!(
        to,
        sym_addr(&image, "far"),
        "no thunk for the call at {site:#x}"
    );
    let span = |image: &Path| sym_addr(image, "__exidx_end") - sym_addr(image, "__exidx_start");
    assert_searchable(&image, ".ARM", &["_start", "far"]);
    assert_eq!(
        span(&image),
        span(&gnu),
        "{:#x?}",
        exidx_entries(&image, ".ARM")
    );
}

/// Thumb sections are only 2-byte aligned, so every input boundary in
/// reach may sit off a word: the thunk group then starts at the next word
/// after two bytes of padding, as GNU ld's and lld's stubs do, where bald
/// refused the link. A branch out of every boundary's reach is still an
/// error, which names the architecture.
#[test]
fn thunks_open_at_boundaries_off_a_word() {
    let Some(t) = setup() else {
        return;
    };
    t.write(
        "th.s",
        ".syntax unified\n.thumb\n\
         .section .text.a,\"ax\"\n.globl _start\n.type _start,%function\n.thumb_func\n\
         _start:\n bl b1\n bl b2\n mov r0, r4\n movs r7, #1\n svc 0\n\
         .section .text.big1,\"ax\"\n.space 0x900000\n\
         .section .text.mid,\"ax\"\n.type mid,%function\n.thumb_func\n\
         mid:\n movs r4, #0\n bx lr\n\
         .section .text.big2,\"ax\"\n.space 0x900000\n\
         .section .text.b,\"ax\"\n.globl b1\n.type b1,%function\n.thumb_func\n\
         b1:\n push {lr}\n bl mid\n adds r4, #40\n pop {pc}\n\
         .globl b2\n.type b2,%function\n.thumb_func\nb2:\n adds r4, #2\n bx lr\n",
    );
    t.tool("as", &["th.s", "-o", "th.o"]);
    t.write(
        "th.ld",
        "ENTRY(_start)\nMEMORY { ROM (rx) : ORIGIN = 0x10000, LENGTH = 64M }\n\
         SECTIONS {\n  .text : { *(.text.a) *(.text.big1) *(.text.mid) *(.text.big2) \
         *(.text.b) . = ALIGN(0x1000); _etext = .; } > ROM\n  .rodata : { LONG(7) } > ROM\n}\n",
    );
    for (exe, args) in [("plain", &[][..]), ("scripted", &["-T", "th.ld"][..])] {
        let args = [&["--no-fork", "-o", exe, "th.o"][..], args].concat();
        t.bald_ok(&args);
        assert_eq!(t.run(exe, &[]).1, Some(42), "{exe}");
    }
    t.write(
        "far.s",
        ".syntax unified\n.thumb\n.text\n.globl _start\n.thumb_func\n\
         _start:\n bl far\n .space 17 << 20\n.globl far\n.thumb_func\nfar:\n bx lr\n",
    );
    t.tool("as", &["far.s", "-o", "far.o"]);
    let out = t.bald(&["--no-fork", "-o", "far", "far.o"]);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && err.contains("ARM branch at"),
        "{err}"
    );
}

/// An ARM-state `bl` reaches ±32 MiB, twice as far as a Thumb one: bald
/// planned every branch by the Thumb reach and sent a `bl` just under 32
/// MiB through a thunk where GNU ld and lld branch directly. At the edge
/// (32 MiB + 4 ahead) the call is still direct; 4 bytes more needs a thunk.
#[test]
fn arm_state_calls_reach_thirty_two_megabytes() {
    let Some(t) = setup() else {
        return;
    };
    for (name, gap, direct) in [("edge", 0x1ff_fff8, true), ("beyond", 0x200_0000, false)] {
        t.write(
            &format!("{name}.s"),
            &format!(
                ".syntax unified\n.arm\n\
                 .section .text.start,\"ax\"\n.globl _start\n.type _start,%function\n\
                 _start:\n bl plain\n mov r7, #1\n svc 0\n\
                 .section .text.plain,\"ax\"\n.globl plain\n.type plain,%function\n\
                 plain:\n push {{lr}}\n bl far\n pop {{pc}}\n\
                 .section .text.big,\"ax\"\n.space {gap:#x}\n\
                 .section .text.c,\"ax\"\n.globl far\n.type far,%function\n\
                 far:\n mov r0, #42\n bx lr\n"
            ),
        );
        t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
        t.write(
            "big.ld",
            "SECTIONS { .text 0x10000 : { *(.text.start) *(.text.plain) *(.text.big) \
             *(.text.c) } }\n",
        );
        t.bald_ok(&[
            "--no-fork",
            "-T",
            "big.ld",
            "-o",
            name,
            &format!("{name}.o"),
        ]);
        assert_eq!(t.run(name, &[]).1, Some(42), "{name}");
        let plain = t.symbol(name, "plain").unwrap();
        let far = t.symbol(name, "far").unwrap();
        let word = text_word(&t, name, plain + 4);
        let to = (plain + 4 + 8).wrapping_add_signed(i64::from(((word << 8) as i32) >> 6));
        assert_eq!(
            to == far,
            direct,
            "{name}: bl at {:#x} goes to {to:#x}",
            plain + 4
        );
    }
}

/// A thunk jumps to the symbol plus the branch's addend, so the branch
/// enters it at its start: `bl far+8` used to land 8 bytes into the thunk
/// (its literal, from ARM; its ARM half, from Thumb).
#[test]
fn thunked_branches_with_addends_enter_their_thunks() {
    let dir = tempfile::tempdir().unwrap();
    let source = "\t.syntax unified\n\t.arch armv7-a\n\t.text\n\t.globl _start\n\
                  \t.type _start, %function\n_start:\n\tbl far+8\n\tb far+4\n\
                  \t.thumb\n\t.type tcall, %function\n\t.thumb_func\n\
                  tcall:\n\tbl far+8\n\tb.w far+4\n\tbx lr\n\
                  \t.section .far,\"ax\",%progbits\n\t.arm\n\t.globl far\n\
                  \t.type far, %function\nfar:\n\tnop\n\tnop\n\tnop\n\tbx lr\n";
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let src = dir.path().join("addend.s");
    let object = elf_tools::clang_object(&src, source, &["--target=armv7a-none-eabi"]);
    let script = dir.path().join("l.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text 0x10000 : { *(.text) } .far 0x8000000 : { *(.far) } }\n",
    )
    .unwrap();
    let image = dir.path().join("addend.elf");
    elf_tools::bald_ok(&image, &["-T", script.to_str().unwrap()], &[&object]);
    let far = sym_addr(&image, "far");
    let word =
        |addr: u64| u32::from_le_bytes(elf_tools::read_at_va(&image, addr, 4).try_into().unwrap());
    // The Interworking thunk: `bx pc; nop` (Thumb), then `ldr ip, [pc];
    // add pc, ip, pc` and `.word target - (thunk + 16)`.
    let thunk_target =
        |thunk: u64| (thunk + 16).wrapping_add_signed(i64::from(word(thunk + 12) as i32));
    let start = sym_addr(&image, "_start");
    for (site, offset) in [(start, 8), (start + 4, 4)] {
        let insn = word(site);
        let entry = (site + 8).wrapping_add_signed(i64::from(((insn << 8) as i32) >> 6));
        assert_eq!(
            word(entry),
            0xe59f_c000,
            "ARM branch at {site:#x} enters {entry:#x}"
        );
        assert_eq!(
            thunk_target(entry - 4) & 0xffff_ffff,
            far + offset,
            "{site:#x}"
        );
    }
    let tcall = sym_addr(&image, "tcall") & !1;
    for (site, offset) in [(tcall, 8), (tcall + 4, 4)] {
        let entry = thumb_branch_target(site, &elf_tools::read_at_va(&image, site, 4));
        assert_eq!(
            word(entry) & 0xffff,
            0x4778,
            "Thumb branch at {site:#x} enters {entry:#x}"
        );
        assert_eq!(thunk_target(entry) & 0xffff_ffff, far + offset, "{site:#x}");
    }
}

/// A conditional Thumb branch to an undefined weak symbol nothing binds
/// falls through, as a call to one does (it went to address 0).
#[test]
fn conditional_thumb_branch_to_an_unbound_weak_symbol_falls_through() {
    if !elf_tools::available("clang") {
        eprintln!("skipping: no clang");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let source = "\t.syntax unified\n\t.arch armv7-a\n\t.thumb\n\t.weak wk\n\t.text\n\
                  \t.globl _start\n\t.type _start, %function\n\t.thumb_func\n\
                  _start:\n\tbeq.w wk\n\tbx lr\n";
    let src = dir.path().join("weak.s");
    let object = elf_tools::clang_object(&src, source, &["--target=armv7a-none-eabi"]);
    let image = dir.path().join("weak.elf");
    elf_tools::bald_ok(&image, &[], &[&object]);
    let start = sym_addr(&image, "_start") & !1;
    // nop.w
    assert_eq!(
        elf_tools::read_at_va(&image, start, 4),
        [0xaf, 0xf3, 0x00, 0x80]
    );
}

/// `-r` gathers every file's unwind table that describes one output section
/// into one `.ARM.exidx`, in the order of the code it describes, as ld.lld
/// does: a final link keeps one table per output section it describes.
#[test]
fn relocatable_unwind_tables_merge_in_code_order() {
    let dir = tempfile::tempdir().unwrap();
    let sources = [
        (
            "u1",
            "extern int ext(int*);\nint fa(int x){ int v[4]={x}; return ext(v)+1; }\n",
        ),
        (
            "u2",
            "extern int ext(int*);\nint fb(int x){ int v[30]={x}; return ext(v)*2; }\n",
        ),
    ];
    let mut objects = Vec::new();
    for (name, source) in sources {
        let Some(object) = bare_object(dir.path(), "armv7a", name, source, true) else {
            return;
        };
        objects.push(object);
    }
    let objects: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    let script = dir.path().join("rev.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text : { *u2.armv7a.o(.text) *u1.armv7a.o(.text) } }\n",
    )
    .unwrap();
    for (name, args) in [
        ("plain.o", &["-r"][..]),
        ("reversed.o", &["-r", "-T", script.to_str().unwrap()]),
    ] {
        let partial = dir.path().join(name);
        elf_tools::bald_ok(&partial, args, &objects);
        let headers = elf_tools::readelf_stdout(&["-SW"], &partial);
        assert_eq!(
            headers.matches(" .ARM.exidx ").count(),
            1,
            "{name}: {headers}"
        );
        // Each entry's PREL31 addend is its function's offset in `.text`.
        let addends: Vec<u64> = (exidx_entries(&partial, ".ARM.exidx").iter().enumerate())
            .map(|(i, &(at, _))| at.wrapping_sub(i as u64 * 8) & 0x7fff_ffff)
            .collect();
        assert_eq!(addends.len(), 2, "{name}: {addends:x?}");
        assert!(addends[0] < addends[1], "{name}: {addends:x?}");
    }
}

#[test]
fn growing_thumb_islands_do_not_overwrite_next_section() {
    if !elf_tools::available("clang") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("phase.s");
    let object = elf_tools::clang_object(
        &src,
        ".arch armv7-a\n.syntax unified\n.thumb\n.text\n.p2align 2\n.globl _start\n.thumb_func\n_start: nop\n.section s0,\"ax\",%progbits\n.p2align 1\n.thumb_func\nf0: bl far\nbx lr\n.section s1,\"ax\",%progbits\n.p2align 1\n.thumb_func\nf1: bl far\nbx lr\n.section sz,\"ax\",%progbits\n.globl fz\n.thumb_func\nfz: movs r0,#42\nbx lr\n.section .far,\"ax\",%progbits\n.thumb_func\nfar: bx lr\n",
        &["--target=armv7a-none-eabi"],
    );
    let image = dir.path().join("phase");
    elf_tools::bald_ok(
        &image,
        &[
            "--section-start=.far=0x100000",
            "--section-start=.text=0x8000000",
            "-static",
        ],
        &[&object],
    );
    let address = sym_addr(&image, "fz") & !1;
    assert_eq!(
        elf_tools::read_at_va(&image, address, 4),
        [0x2a, 0x20, 0x70, 0x47]
    );
}
