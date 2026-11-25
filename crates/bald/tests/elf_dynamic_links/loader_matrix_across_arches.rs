#![cfg(target_os = "linux")]
//! Audit 34, DYNRUNARCH (round 12, strict criteria): the LOADERSEM
//! multi-library loader matrix (lazy and `-z now` PLT binding with every
//! import called twice, `LD_BIND_NOW`, RELRO, canonical PLT entries and
//! function-pointer equality between executable and libraries, copy
//! relocations with aliases and over-aligned data, protected symbols,
//! IFUNCs in executables and libraries with and without other PLT entries,
//! GD/IE/TLS-descriptor thread-locals in `dlopen`ed libraries,
//! constructor/destructor order across libraries and `dlclose`,
//! `LD_PRELOAD` interposition and `-Bsymbolic`, weak references resolved by
//! a later library, `dlvsym`, C++ exceptions thrown from a library) and a
//! randomized multi-library generator, on ARM (armhf), i386, RISC-V 64,
//! ppc64le, ppc64 (ELFv1), s390x, LoongArch64, sparc64, m68k and SH-4.
//! Programs were built by the targets' GCC 13/14 cross compilers, linked by
//! GNU ld 2.44, LLD 23.1.1 and both bald personalities, and run under
//! qemu-user with glibc 2.39 cross sysroots. Each test here is a minimized
//! divergence that needs no sysroot: it shows the dynamic records that
//! decide what the loader binds.

use bald_test_support_base::bald_executable;
use std::path::PathBuf;
use std::process::{Command, Output};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

struct Case {
    _tmp: tempfile::TempDir,
    dir: PathBuf,
}

impl Case {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path().to_path_buf();
        for name in ["ld", "ld.lld"] {
            std::os::unix::fs::symlink(bald_executable(), dir.join(name)).unwrap();
        }
        Self { _tmp: tmp, dir }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    fn tool(&self, tool: &str, args: &[&str]) {
        let out = Command::new(tool).args(args).current_dir(&self.dir).output().unwrap();
        assert!(out.status.success(), "{tool} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    /// Assemble `source` for `triple` with LLVM MC into `name`.o.
    fn asm(&self, triple: &str, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.s")), source).unwrap();
        let obj = format!("{name}.o");
        self.tool("llvm-mc", &["-filetype=obj", "-triple", triple, &format!("{name}.s"), "-o", &obj]);
        obj
    }

    /// Build `name`.o from an ELF YAML description.
    fn yaml(&self, name: &str, source: &str) -> String {
        std::fs::write(self.path(&format!("{name}.yaml")), source).unwrap();
        let obj = format!("{name}.o");
        self.tool("yaml2obj", &[&format!("{name}.yaml"), "-o", &obj]);
        obj
    }

    /// bald run as `flavor` (`ld` or `ld.lld`).
    fn run(&self, flavor: &str, args: &[&str]) -> Output {
        Command::new(self.path(flavor)).args(args).current_dir(&self.dir).env("BALD_CACHE", "0").output().unwrap()
    }

    fn link(&self, flavor: &str, args: &[&str]) {
        let out = self.run(flavor, args);
        assert!(out.status.success(), "{flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
    }

    fn dynamic_relocations(&self, image: &str) -> String {
        let out = Command::new("llvm-readelf").args(["-rW"]).arg(self.path(image)).output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8(out.stdout).unwrap()
    }
}

/// A ppc64le (ELFv2) library exporting the IFUNC `f` (resolver `rb`) and
/// calling it through GCC's `-fno-plt` inline PLT sequence:
/// `addis 12,2,0` (`R_PPC64_PLT16_HA f`), `ld 12,0(12)`
/// (`R_PPC64_PLT16_LO_DS f`), `mtctr 12` (`R_PPC64_PLTSEQ f`), `bctrl`
/// (`R_PPC64_PLTCALL f`). Built with yaml2obj because LLVM MC 18 has no
/// `.reloc` names for these types (GNU as 2.44 assembles GCC's output to
/// exactly this object); the test sets `e_flags` to 2 (ELFv2) afterwards,
/// as yaml2obj 18 has no name for it.
const PPC64LE_INLINE_PLT_IFUNC: &str = "\
--- !ELF
FileHeader:
  Class:           ELFCLASS64
  Data:            ELFDATA2LSB
  Type:            ET_REL
  Machine:         EM_PPC64
Sections:
  - Name:            .text
    Type:            SHT_PROGBITS
    Flags:           [ SHF_ALLOC, SHF_EXECINSTR ]
    AddressAlign:    0x4
    Content:         000060382000804E0000823D00008CE9A603897D2104804E180041E82000804E
  - Name:            .rela.text
    Type:            SHT_RELA
    Flags:           [ SHF_INFO_LINK ]
    Link:            .symtab
    AddressAlign:    0x8
    Info:            .text
    Relocations:
      - Offset:          0x8
        Symbol:          f
        Type:            0x1F
      - Offset:          0xC
        Symbol:          f
        Type:            0x3C
      - Offset:          0x10
        Symbol:          f
        Type:            0x77
      - Offset:          0x14
        Symbol:          f
        Type:            0x78
Symbols:
  - Name:            rb
    Type:            STT_FUNC
    Section:         .text
    Size:            0x8
  - Name:            f
    Type:            STT_GNU_IFUNC
    Section:         .text
    Binding:         STB_GLOBAL
    Size:            0x8
  - Name:            callf
    Type:            STT_FUNC
    Section:         .text
    Binding:         STB_GLOBAL
    Value:           0x8
    Size:            0x18
...
";

/// Severity: wrong-output (run time: wrong function bound). Category A.
///
/// Reference rule: `-Bsymbolic-functions` (and `--dynamic-list-data`) bind
/// only `STT_FUNC` symbols locally; an exported `STT_GNU_IFUNC` stays
/// preemptible. GNU ld 2.44 (`elf64-ppc.c`) gives a ppc64le library's
/// inline-PLT call (`R_PPC64_PLT16_HA`/`PLT16_LO_DS`, GCC `-fno-plt`) to
/// its own exported IFUNC a `.plt` slot with a symbolic
/// `R_PPC64_JMP_SLOT f`, exactly as for an ordinary `bl f` call (which
/// bald also gets right); LLD 23 cannot link the sequence and keeps IFUNCs
/// preemptible under `-Bsymbolic-functions` too.
///
/// Repro (run under qemu-ppc64le, glibc 2.39): `libla.so` and `liblb.so`
/// each define `int f(void) __attribute__((ifunc(...)))` returning 1 and
/// 2; `liblb.so` (GCC 13 `-O1 -fPIC -fno-plt`, linked
/// `-shared -Bsymbolic-functions`) has `int callf(void) { return f()*10 +
/// pf(); }` with `int (*volatile pf)(void) = f;`; the executable links
/// `-lla -llb` and prints `callf()`. GNU ld 2.44: `12` (the call is
/// interposed by `libla.so`'s `f`, the data word is local). bald's GNU
/// mode: `22`, because the slot gets a symbol-less `R_PPC64_IRELATIVE`
/// running the library's own resolver. Without `-fno-plt`, or on ELFv1,
/// x86-64, AArch64 and RISC-V, bald matches GNU ld 2.44.
///
/// Offending code: `crates/bald-layout-dyn-scan/src/ifunc_binding.rs`
/// `local_ifuncs` (and the `GF_INTERPOSABLE` handling after it in
/// `crates/bald-layout-dyn-scan/src/lib.rs` `scan_pre`): the IFUNC is
/// made local, and the inline-PLT relocations then use a local `.iplt`
/// slot where `R_PPC64_REL24` calls keep the symbolic `JMP_SLOT`.
#[test]
fn a34_dynrunarch_01_ppc64le_bsymbolic_functions_inline_plt_ifunc_call_stays_preemptible() {
    if !have("yaml2obj") || !have("llvm-readelf") {
        eprintln!("skipping: yaml2obj/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let obj = case.yaml("lib", PPC64LE_INLINE_PLT_IFUNC);
    let mut bytes = std::fs::read(case.path(&obj)).unwrap();
    bytes[48] = 2; // e_flags: ELFv2
    std::fs::write(case.path(&obj), bytes).unwrap();
    for flag in ["-Bsymbolic-functions", "--dynamic-list-data"] {
        case.link("ld", &["-shared", flag, "-o", "gnu.so", &obj]);
        let gnu = case.dynamic_relocations("gnu.so");
        let symbolic = gnu.lines().any(|line| line.contains("R_PPC64_JMP_SLOT") && line.contains(" f + 0"));
        assert!(
            symbolic && !gnu.contains("R_PPC64_IRELATIVE"),
            "GNU-mode -shared {flag}: the inline-PLT call to the exported IFUNC `f` was bound locally \
             (R_PPC64_IRELATIVE instead of GNU ld 2.44's R_PPC64_JMP_SLOT f), so another library's `f` \
             no longer interposes it:\n{gnu}"
        );
    }
}

/// A ppc64 ELFv1 library exporting the IFUNC `f` (descriptor `rb`), calling
/// it (`bl f; nop`) and storing its address in the data word `pf`.
const PPC64_ELFV1_IFUNC_DATA_WORD: &str = "\
\t.abiversion 1
\t.section \".opd\",\"aw\"
\t.p2align 3
rb:
\t.quad\t.L.rb,.TOC.@tocbase,0
\t.text
\t.p2align 2
\t.type\trb, @function
.L.rb:
\tli 3,0
\tblr
\t.size\trb,.-.L.rb
\t.globl\tf
\t.type\tf, @gnu_indirect_function
\t.set\tf,rb
\t.globl\tcallf
\t.section \".opd\",\"aw\"
\t.p2align 3
callf:
\t.quad\t.L.callf,.TOC.@tocbase,0
\t.text
\t.type\tcallf, @function
.L.callf:
\tbl f
\tnop
\tblr
\t.size\tcallf,.-.L.callf
\t.data
\t.p2align 3
\t.globl\tpf
\t.type\tpf, @object
\t.size\tpf, 8
pf:
\t.quad\tf
";

/// Severity: wrong-output (run time: wrong function bound). Category A.
///
/// Reference rule: GNU ld 2.44 (`elf64-ppc.c`) links a ppc64 ELFv1 library
/// with `-Bsymbolic-functions` (or `--dynamic-list-data`) so that a data
/// word naming the library's exported IFUNC `f` is bound locally
/// (`R_PPC64_IRELATIVE` running the library's resolver) while calls keep
/// the symbolic `R_PPC64_JMP_SLOT f`; bald's GNU mode does the same on
/// ELFv2 (ppc64le). LLD 23 does not support ELFv1.
///
/// Repro (run under qemu-ppc64, glibc 2.39): as in A34-DYNRUNARCH-01 but
/// ELFv1 without `-fno-plt`: `libla.so`'s `f` returns 1, `liblb.so`'s
/// returns 2, `liblb.so` (`-shared -Bsymbolic-functions`) returns
/// `f()*10 + pf()` with `int (*volatile pf)(void) = f;`. GNU ld 2.44: `12`.
/// bald's GNU mode: `11`, because the data word gets `R_PPC64_ADDR64 f`
/// and the loader binds it to `libla.so`'s `f` (also seen as different
/// `&f` answers in the randomized multi-library runs).
///
/// Offending code: `crates/bald-layout-dyn-scan/src/ifunc_binding.rs`
/// `local_ifuncs`: any `ImportKind::PltCall` drops the IFUNC from the local
/// set except on ARM and ELFv2 (`e_flags & 3 == 2`), so on ELFv1 the
/// call makes every reference, data words included, preemptible.
#[test]
fn a34_dynrunarch_02_ppc64_elfv1_bsymbolic_functions_ifunc_data_word_binds_locally() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("powerpc64-linux-gnu", "lib", PPC64_ELFV1_IFUNC_DATA_WORD);
    for flag in ["-Bsymbolic-functions", "--dynamic-list-data"] {
        case.link("ld", &["-shared", flag, "-o", "gnu.so", &obj]);
        let gnu = case.dynamic_relocations("gnu.so");
        let word = gnu.lines().any(|line| line.contains("R_PPC64_ADDR64") && line.contains(" f + 0"));
        assert!(
            !word && gnu.contains("R_PPC64_IRELATIVE") && gnu.contains("R_PPC64_JMP_SLOT"),
            "GNU-mode ELFv1 -shared {flag}: the data word naming the exported IFUNC `f` got a symbolic \
             R_PPC64_ADDR64 (GNU ld 2.44 writes R_PPC64_IRELATIVE and keeps only the call's JMP_SLOT \
             symbolic), so `pf` binds to another library's `f`:\n{gnu}"
        );
    }
}

/// A LoongArch64 library exporting the IFUNC `f` (resolver `rb`), calling it
/// through its GOT slot (GCC `-fno-plt`: `pcalau12i`/`ld.d` with
/// `%got_pc_hi20`/`%got_pc_lo12`, then `jr`) and storing its address in the
/// data word `pf`.
const LOONGARCH_GOT_IFUNC: &str = "\
\t.text
\t.p2align 2
\t.type\trb, @function
rb:
\tmove\t$a0, $zero
\tret
\t.size\trb, .-rb
\t.globl\tf
\t.type\tf, @gnu_indirect_function
\t.set\tf, rb
\t.globl\tcallf
\t.type\tcallf, @function
callf:
\tpcalau12i\t$t0, %got_pc_hi20(f)
\tld.d\t$t0, $t0, %got_pc_lo12(f)
\tjr\t$t0
\t.size\tcallf, .-callf
\t.data
\t.p2align 3
\t.globl\tpf
\t.type\tpf, @object
\t.size\tpf, 8
pf:
\t.dword\tf
";

/// Severity: wrong-output (run time: wrong function bound). Category A.
///
/// Reference rule: `-Bsymbolic-functions` / `--dynamic-list-data` bind only
/// `STT_FUNC` symbols locally. GNU ld 2.44 (`elfnn-loongarch.c`) keeps a
/// LoongArch64 library's exported IFUNC preemptible for GOT and data-word
/// references: the GOT slot and the word carry symbolic `R_LARCH_64 f` /
/// `R_LARCH_JUMP_SLOT f` records; LLD 23 (and bald's ld.lld mode) keep it
/// preemptible as well.
///
/// Repro (run under qemu-loongarch64, glibc 2.39): `libla.so` and
/// `liblb.so` each define `int f(void) __attribute__((ifunc(...)))`
/// returning 1 and 2; `liblb.so` (GCC 14 `-O1 -fPIC -fno-plt`, linked
/// `-shared -Bsymbolic-functions`) returns `f()*10 + pf()` with
/// `int (*volatile pf)(void) = f;`; the executable links `-lla -llb`.
/// GNU ld 2.44 and LLD 23: `11` (both references interposed by `libla.so`).
/// bald's GNU mode: `22`: the GOT slot and `pf` get `R_LARCH_RELATIVE`
/// records to a local `.iplt` entry (with an `R_LARCH_IRELATIVE` slot), so
/// the library never sees the interposing definition. bald's s390x path
/// already keeps such IFUNCs preemptible.
///
/// Offending code: `crates/bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (the IFUNC exemption lists only `EM_S390`)
/// as used by `crates/bald-layout-dyn-scan/src/ifunc_binding.rs`
/// `local_ifuncs`.
#[test]
fn a34_dynrunarch_03_loongarch_bsymbolic_functions_got_ifunc_stays_preemptible() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    let obj = case.asm("loongarch64-linux-gnu", "lib", LOONGARCH_GOT_IFUNC);
    // bald's ld.lld mode agrees with LLD 23 and GNU ld 2.44.
    case.link("ld.lld", &["-shared", "-Bsymbolic-functions", "-o", "lld.so", &obj]);
    let lld = case.dynamic_relocations("lld.so");
    assert!(lld.lines().any(|line| line.contains(" f + 0")) && !lld.contains("R_LARCH_IRELATIVE"), "{lld}");
    for flag in ["-Bsymbolic-functions", "--dynamic-list-data"] {
        case.link("ld", &["-shared", flag, "-o", "gnu.so", &obj]);
        let gnu = case.dynamic_relocations("gnu.so");
        let symbolic = gnu.lines().any(|line| line.contains("R_LARCH_64") && line.contains(" f + 0"));
        assert!(
            symbolic && !gnu.contains("R_LARCH_IRELATIVE"),
            "GNU-mode LoongArch -shared {flag}: the GOT slot and data word of the exported IFUNC `f` were \
             bound to a local .iplt entry (GNU ld 2.44 writes symbolic R_LARCH_64 f), so another library's \
             `f` no longer interposes them:\n{gnu}"
        );
    }
}

/// A sparc64 library exporting the protected IFUNC `g` (resolver `res`) and
/// returning `&g` loaded from its GOT slot (`%got22`/`%got10`).
const SPARC64_PROTECTED_IFUNC_GOT: &str = "\
\t.text
\t.align 4
\t.type\tres, #function
res:
\tretl
\t mov\t0, %o0
\t.size\tres, .-res
\t.global\tg
\t.protected\tg
\t.type\tg, #gnu_indirect_function
\tg = res
\t.align 4
\t.global\tlib_addr
\t.type\tlib_addr, #function
lib_addr:
\tsethi\t%got22(g), %o0
\tor\t%o0, %got10(g), %o0
\tldx\t[%l7 + %o0], %o0
\tretl
\t nop
\t.size\tlib_addr, .-lib_addr
";

/// The LoongArch64 counterpart: `&g` loaded from the GOT slot
/// (`%got_pc_hi20`/`%got_pc_lo12`).
const LOONGARCH_PROTECTED_IFUNC_GOT: &str = "\
\t.text
\t.p2align 2
\t.type\tres, @function
res:
\tmove\t$a0, $zero
\tret
\t.size\tres, .-res
\t.globl\tg
\t.protected\tg
\t.type\tg, @gnu_indirect_function
\t.set\tg, res
\t.globl\tlib_addr
\t.type\tlib_addr, @function
lib_addr:
\tpcalau12i\t$a0, %got_pc_hi20(g)
\tld.d\t$a0, $a0, %got_pc_lo12(g)
\tret
\t.size\tlib_addr, .-lib_addr
";

/// Severity: wrong-output (run time: crash). Category A.
///
/// Reference rule: a GOT slot that holds the address of an IFUNC needs a
/// dynamic relocation, since the address is only known once the resolver
/// has run (and a library's link-time addresses move with its load base).
/// GNU ld 2.44 gives a library's GOT slot of its protected IFUNC `g` a
/// symbolic record (`R_SPARC_GLOB_DAT g` in `elfxx-sparc.c`,
/// `R_LARCH_64 g` in `elfnn-loongarch.c`), which glibc resolves by running
/// the resolver; bald's GNU mode does write records for hidden
/// (`R_*_RELATIVE` to the `.iplt` entry) and default-visibility IFUNCs, and
/// bald's ld.lld mode for protected ones too.
///
/// Repro (qemu-sparc64 / qemu-loongarch64, glibc 2.39): GCC 13/14
/// `-O1 -fPIC -shared` library with `static int impl(void){return 7;}`, a
/// resolver returning it,
/// `__attribute__((visibility("protected"), ifunc("res"))) int g(void);`
/// and `int lib_call(void){ int (*volatile p)(void) = g; return p(); }`;
/// the executable prints `lib_call()`. GNU ld 2.44: `7`, and `&g` is the
/// same address in the executable and the library. bald's GNU mode: the
/// slot has no dynamic relocation, so it holds the unrelocated link-time
/// address of the `.iplt` entry (`0x700` on sparc64 in a library loaded at
/// `0x40000b04000`, `0x5f0` on LoongArch64): the library's `&g` differs
/// from the executable's and calling it segfaults (exit 139). ARM, i386,
/// s390x, ppc64le, AArch64, RISC-V and x86-64 handle the same library.
///
/// Offending code: not isolated further; the GNU-mode choice of the
/// dynamic record for a GOT slot of a non-preemptible exported IFUNC on the
/// targets whose GOT slots for IFUNCs are symbolic in GNU ld (GOT slots
/// are planned in `crates/bald-layout-dyn-got`, records written by
/// `crates/bald-output-dyn-relocs`): a hidden IFUNC, or a default one under
/// `-Bsymbolic`, gets `R_*_RELATIVE` to its `.iplt` entry, a default one a
/// symbolic record, a protected one nothing.
#[test]
fn a34_dynrunarch_04_protected_ifunc_got_slot_is_relocated() {
    if !have("llvm-mc") || !have("llvm-readelf") {
        eprintln!("skipping: llvm-mc/llvm-readelf not found");
        return;
    }
    let case = Case::new();
    for (triple, source, symbolic) in [
        ("sparc64-linux-gnu", SPARC64_PROTECTED_IFUNC_GOT, "R_SPARC_GLOB_DAT"),
        ("loongarch64-linux-gnu", LOONGARCH_PROTECTED_IFUNC_GOT, "R_LARCH_64"),
    ] {
        let obj = case.asm(triple, triple, source);
        // bald's ld.lld mode relocates the slot.
        case.link("ld.lld", &["-shared", "-o", "lld.so", &obj]);
        let lld = case.dynamic_relocations("lld.so");
        assert!(lld.contains("_RELATIVE") || lld.contains(" g + 0"), "{triple}: {lld}");
        case.link("ld", &["-shared", "-o", "gnu.so", &obj]);
        let gnu = case.dynamic_relocations("gnu.so");
        let relocated = gnu.lines().any(|line| {
            line.contains(symbolic) && line.contains(" g + 0")
                || line.contains("_RELATIVE ") && !line.contains("IRELATIVE")
        });
        assert!(
            relocated,
            "GNU-mode {triple} -shared: the GOT slot of the protected IFUNC `g` has no dynamic relocation \
             (GNU ld 2.44 writes {symbolic} g), so the library reads an unrelocated .iplt address and \
             calling `&g` crashes:\n{gnu}"
        );
    }
}

/// Severity: crash (panic). Category B.
///
/// Reference rule: GNU ld 2.44 links any valid input set; a linker must not
/// abort on it. Here the input is a ppc64 ELFv1 (big-endian) object with
/// 40,000 functions (`.opd` descriptors, so its `.rela.opd`/`.symtab`
/// exceed 1 MiB) and an archive, as in GCC 13's own
/// `gcc -shared big.o` (which adds `-lgcc`); GNU ld 2.44 links it every time.
///
/// Repro: `ld -shared big.o lib.a` (1,000 archive members). bald panics with
/// `shrink_last: not the latest allocation` (crates/bald-arena-core) in
/// nearly every link (one in four with 150 members, one in two for the GCC
/// link), on any output. `bald_input_be64::transcode` (crates/bald-input-be64/src/lib.rs)
/// allocates the little-endian image from the thread's arena, swaps it, runs
/// `bald_input_ppc64_opd::prepare_for` and then hands the unused growth room
/// back with `shrink_last`, assuming "nothing has been allocated from this
/// thread's arena since `out`". But `swap_image` swaps sections of 1 MiB or
/// more with rayon `par_chunks_mut` (crates/bald-elf-byteorder
/// `swap_records`/`swap_words`), and a worker that waits there runs other
/// queued input-parsing jobs (here: the archive members' transcodes) on the
/// same thread, which allocate from the same arena. The test links up to 20
/// times and fails on the first panic (a correct linker never panics; on
/// a 4-core machine 19 of 20 links hit the race).
#[test]
fn a34_dynrunarch_05_big_endian_ppc64_transcode_survives_parallel_swap() {
    if !have("llvm-mc") || !have("llvm-ar") {
        eprintln!("skipping: llvm-mc/llvm-ar not found");
        return;
    }
    let case = Case::new();
    let mut big = String::from("\t.abiversion 1\n");
    for i in 0..40_000 {
        big.push_str(&format!(
            "\t.section \".opd\",\"aw\"\n\t.p2align 3\n\t.globl f{i}\nf{i}:\n\t.quad .L.f{i},.TOC.@tocbase,0\n\
             \t.text\n.L.f{i}:\n\tli 3,{}\n\tblr\n",
            i % 97
        ));
    }
    let big = case.asm("powerpc64-linux-gnu", "big", &big);
    let mut member = String::from("\t.text\n");
    for j in 0..60 {
        member.push_str(&format!("\t.globl g{j}\ng{j}:\tblr\n"));
    }
    member.push_str("\t.data\n");
    for j in 0..60 {
        member.push_str(&format!("\t.quad g{j}\n"));
    }
    let member = case.asm("powerpc64-linux-gnu", "member", &member);
    let mut ar = vec!["qcs".to_string(), "lib.a".to_string()];
    ar.extend(std::iter::repeat_n(member, 1000));
    let ar: Vec<&str> = ar.iter().map(String::as_str).collect();
    case.tool("llvm-ar", &ar);
    for attempt in 0..20 {
        let out = format!("out{attempt}.so");
        let run = case.run("ld", &["-shared", "-o", &out, &big, "lib.a"]);
        let stderr = String::from_utf8_lossy(&run.stderr);
        assert!(
            !stderr.contains("panicked"),
            "attempt {attempt}: bald panicked transcoding the big-endian ppc64 inputs \
             (GNU ld 2.44 links them):\n{}",
            stderr.lines().take(4).collect::<Vec<_>>().join("\n")
        );
        assert!(run.status.success(), "attempt {attempt}: {stderr}");
    }
}
