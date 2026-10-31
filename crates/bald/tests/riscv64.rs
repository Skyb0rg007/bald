//! riscv64 ELF backend tests.
//!
//! Correctness is established two ways. Structurally and semantically, as in
//! the aarch64 tests: the output is a valid RISC-V ELF the LLVM binutils
//! parse, and each relocation's resolved result is decoded back out of the
//! linked image and checked against the target symbol's address (llvm-nm),
//! so a wrong offset or field encoding fails the test. And, where the host
//! has a riscv64 cross toolchain and qemu, by running the linked program:
//! `glibc_programs_run_under_qemu` links real glibc — thousands of relaxed
//! calls, thread-locals and gp-relative accesses — and checks what it
//! prints.

use bald_test_support_elf::elf_fixtures::IFUNC_DEF_SRC;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::cross::{Cross, gnu_and_qemu, link_glibc, run_glibc};
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::{read_at_va, readelf, readelf_stdout, sym_addr};
use bald_test_support_base::fs::make_file_link;
use bald_test_support_elf::elf_debug::{RELR_SHIFT_ASM, relr_places};

/// The riscv64 GNU cross compiler and a qemu to run its output.
fn cross() -> Option<(&'static str, &'static str)> {
    gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    )
}

fn tools() -> bool {
    static OK: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *OK.get_or_init(|| {
        // A clang executable can be present without the RISC-V backend (the
        // native LLVM-MinGW distribution is one such build). Probe the exact
        // target instead of mistaking process creation for target support.
        let Ok(probe) = tempfile::tempdir() else {
            return false;
        };
        let clang = Command::new("clang")
            .args(["-target", "riscv64-linux-gnu", "-c", "-x", "c", "-", "-o"])
            .arg(probe.path().join("probe.o"))
            .stdin(std::process::Stdio::null())
            .output()
            .is_ok_and(|output| output.status.success());
        let available = |tool: &str| {
            Command::new(tool)
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success())
        };
        clang && available("llvm-objdump") && available("llvm-nm") && available(readelf())
    })
}

struct R {
    dir: tempfile::TempDir,
}

impl R {
    fn new() -> Self {
        R {
            dir: tempfile::tempdir().unwrap(),
        }
    }
    fn path(&self, n: &str) -> PathBuf {
        self.dir.path().join(n)
    }
    /// Write `src` and compile it to an object for riscv64 with `flags`.
    fn clang(&self, name: &str, src: &str, flags: &[&str]) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args(["-target", "riscv64-linux-gnu"])
            .args(flags)
            .arg("-c")
            .arg(&s)
            .arg("-o")
            .arg(&o)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "clang: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        o
    }
    /// Compile a rv64gc object. `model` is the code model (medlow/medany).
    fn cc(&self, name: &str, src: &str, model: &str) -> PathBuf {
        let model = format!("-mcmodel={model}");
        self.clang(
            name,
            src,
            &[
                "-march=rv64gc",
                &model,
                "-O1",
                "-fno-pic",
                FREESTANDING[0],
                FREESTANDING[1],
            ],
        )
    }
    fn cc_abi(&self, name: &str, src: &str, march: &str, abi: &str) -> PathBuf {
        let (march, abi) = (format!("-march={march}"), format!("-mabi={abi}"));
        self.clang(name, src, &[&march, &abi, FREESTANDING[0], FREESTANDING[1]])
    }
    /// Run bald with `args` and `objs`, writing `out`.
    fn bald(&self, out: &str, args: &[&str], objs: &[&Path]) -> (PathBuf, Output) {
        let exe = self.path(out);
        let o = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(&exe)
            .args(args)
            .args(objs)
            .output()
            .unwrap();
        (exe, o)
    }
    fn bald_ok(&self, out: &str, args: &[&str], objs: &[&Path]) -> PathBuf {
        let (exe, o) = self.bald(out, args, objs);
        assert!(
            o.status.success(),
            "bald {args:?} -o {out}:\n{}",
            String::from_utf8_lossy(&o.stderr)
        );
        exe
    }
    fn link(&self, out: &str, entry: &str, objs: &[&Path]) -> (PathBuf, Output) {
        self.link_with(out, entry, objs, &[])
    }
    fn link_with(
        &self,
        out: &str,
        entry: &str,
        objs: &[&Path],
        flags: &[&str],
    ) -> (PathBuf, Output) {
        self.bald(out, &[&["-e", entry], flags].concat(), objs)
    }
    fn link_ok(&self, out: &str, entry: &str, objs: &[&Path], flags: &[&str]) -> PathBuf {
        self.bald_ok(out, &[&["-e", entry], flags].concat(), objs)
    }
    /// A shared library linked by ld.lld, the reference.
    fn lld_shared(&self, out: &str, obj: &Path) -> PathBuf {
        let so = self.path(out);
        assert!(
            reference_lld(Flavor::LdLld)
                .args(["-m", "elf64lriscv", "-shared", "-o"])
                .arg(&so)
                .arg(obj)
                .args(["-soname", out])
                .output()
                .unwrap()
                .status
                .success()
        );
        so
    }
    /// A directory whose `ld` is bald, for a compiler driver's `-B`.
    fn bald_dir(&self, name: &str) -> PathBuf {
        let dir = self.path(name);
        std::fs::create_dir_all(&dir).unwrap();
        make_file_link(env!("CARGO_BIN_EXE_bald"), dir.join("ld")).unwrap();
        dir
    }
}

const FREESTANDING: [&str; 2] = ["-ffreestanding", "-fno-asynchronous-unwind-tables"];

#[test]
fn uleb_relocations_preserve_reserved_width_and_reject_malformed_fields() {
    if !tools() {
        eprintln!("skip: RISC-V LLVM tools unavailable");
        return;
    }
    let t = R::new();
    for (name, field, error) in [
        ("padded", ".byte 0x80,0x80,0x80,0x80,0", None),
        ("truncated", ".byte 0x80", Some("truncated value")),
        ("long", ".fill 10,1,0x80", Some("value is too long")),
        (
            "overflow",
            ".fill 9,1,0x80\n.byte 2",
            Some("value overflows u64"),
        ),
    ] {
        // Put the field last so decoding cannot consume unrelated data after
        // a missing terminator. The SET/SUB pair should resolve to 129.
        let source = format!(
            ".text\n.globl _start\n_start: ret\n\
             .data\nstart: .space 129\nend:\n\
             .globl uleb_field\nuleb_field:\n\
             .reloc uleb_field, R_RISCV_SET_ULEB128, end\n\
             .reloc uleb_field, R_RISCV_SUB_ULEB128, start\n{field}\n"
        );
        let object = t.cc(&format!("{name}.s"), &source, "medlow");
        let (image, linked) = t.link(&format!("{name}.elf"), "_start", &[&object]);
        let stderr = String::from_utf8_lossy(&linked.stderr);
        if let Some(error) = error {
            assert!(!linked.status.success(), "{name} was accepted");
            assert!(stderr.contains("RISC-V ULEB128 relocation"), "{stderr}");
            assert!(stderr.contains(error), "{stderr}");
        } else {
            assert!(linked.status.success(), "{stderr}");
            let address = sym_addr(&image, "uleb_field");
            assert_eq!(read_at_va(&image, address, 5), [0x81, 0x81, 0x80, 0x80, 0]);
        }
    }
}

#[test]
fn elf_flags_and_arch_attributes_merge_for_final_and_partial_links() {
    if !tools() {
        eprintln!("skip: RISC-V LLVM tools unavailable");
        return;
    }
    let t = R::new();
    let base = t.cc_abi(
        "base.c",
        "void _start(void) { for (;;) {} }",
        "rv64imafd",
        "lp64d",
    );
    let zba = t.cc_abi(
        "zba.c",
        "int zba(void) { return 1; }",
        "rv64gc_zba",
        "lp64d",
    );
    let zbb = t.cc_abi(
        "zbb.c",
        "int zbb(void) { return 2; }",
        "rv64gc_zbb",
        "lp64d",
    );

    for (name, flags) in [("final", &[][..]), ("partial.o", &["-r"][..])] {
        let output = t.link_ok(name, "_start", &[&base, &zba, &zbb], flags);
        let header = readelf_stdout(&["-h", "-W"], &output);
        assert!(header.contains("RVC"), "{header}");
        assert!(header.contains("double-float ABI"), "{header}");

        let attributes = Command::new(readelf())
            .arg("-A")
            .arg(&output)
            .output()
            .unwrap();
        assert!(attributes.status.success());
        let attributes = String::from_utf8_lossy(&attributes.stdout);
        assert!(attributes.contains("zba"), "{attributes}");
        assert!(attributes.contains("zbb"), "{attributes}");
    }
}

#[test]
fn incompatible_riscv_float_abis_are_rejected() {
    if !tools() {
        eprintln!("skip: RISC-V LLVM tools unavailable");
        return;
    }
    let t = R::new();
    let hard = t.cc_abi("hard.c", "void _start(void) {}", "rv64gc", "lp64d");
    let soft = t.cc_abi("soft.c", "int soft(void) { return 1; }", "rv64gc", "lp64");
    let (_, link) = t.link("bad", "_start", &[&hard, &soft]);
    assert!(!link.status.success());
    assert!(
        String::from_utf8_lossy(&link.stderr).contains("incompatible RISC-V floating-point ABIs"),
        "{}",
        String::from_utf8_lossy(&link.stderr)
    );
}

fn insn_at(exe: &Path, va: u64) -> u32 {
    u32::from_le_bytes(read_at_va(exe, va, 4).try_into().unwrap())
}
fn sext(v: u32, bits: u32) -> i64 {
    let s = 64 - bits;
    ((v as i64) << s) >> s
}
/// U-type high part (lui/auipc): the 20-bit immediate sits in bits 31:12 and
/// is sign-extended (rv64) before use.
fn hi_part(insn: u32) -> i64 {
    (insn & 0xffff_f000) as i32 as i64
}
/// I-type low part (addi/jalr/load): sign-extended 12-bit at bits 31:20.
fn lo_i(insn: u32) -> i64 {
    sext(insn >> 20, 12)
}
/// S-type low part (store): the same 12 bits, split either side of the
/// register fields.
fn lo_s(insn: u32) -> i64 {
    sext(((insn >> 25) << 5) | ((insn >> 7) & 0x1f), 12)
}

/// Disassembly of one function, from its label to the next *function* label.
/// Interior local labels (`<.L…>`, e.g. loop heads) are kept — riscv codegen
/// emits them mid-function, so stopping at the first blank line would truncate.
fn objdump(exe: &Path, sym: &str) -> String {
    let text = bald_test_support_base::elf_tools::objdump_text(exe);
    let Some(start) = text.find(&format!("<{sym}>:")) else {
        return String::new();
    };
    let rest = &text[start..];
    let mut acc = String::new();
    for (i, line) in rest.lines().enumerate() {
        if i > 0 && line.contains(">:") && !line.contains("<.L") {
            break;
        }
        acc.push_str(line);
        acc.push('\n');
    }
    acc
}

// Two objects: `use` references data (tbl), calls an external function (add3),
// stores a function pointer (fnptr), and loops (a branch). Exercises HI20/LO12
// or PCREL pairs, CALL_PLT (auipc+jalr), R_RISCV_64, and BRANCH.
const RA: &str = r#"
extern int add3(int);
static long tbl[4] = {10,20,30,40};
int (*fnptr)(int) = add3;
int use(int x){ long acc=0; for(int i=0;i<4;i++) acc+=tbl[i]+x; return add3((int)acc)+fnptr(x); }
void _start(void){ int r=use(5);
    register long a7 asm("a7")=93, a0 asm("a0")=r; asm volatile("ecall"::"r"(a7),"r"(a0)); }
"#;
const RB: &str = "int add3(int x){ return x+3; }\n";

#[test]
fn static_executable_is_valid_riscv64_elf() {
    if !tools() {
        eprintln!("skipping: llvm/clang tools not available");
        return;
    }
    let t = R::new();
    let o = t.cc("m.c", RA, "medlow");
    let b = t.cc("mb.c", RB, "medlow");
    let exe = t.link_ok("m.elf", "_start", &[&o, &b], &[]);

    let text = readelf_stdout(&["-h", "-l", "-W"], &exe);
    assert!(text.contains("RISC-V"), "not RISC-V:\n{text}");
    assert!(text.contains("EXEC"), "not ET_EXEC:\n{text}");
    assert!(text.contains("LOAD"), "no LOAD segments:\n{text}");
    // The float-ABI / RVC header flags are carried over from the inputs.
    assert!(
        text.contains("0x5") || text.to_lowercase().contains("double-float"),
        "e_flags not propagated:\n{text}"
    );
    assert!(
        !text.contains("Error") && !text.contains("Warning"),
        "readelf complained:\n{text}"
    );
    // objdump parses the whole image (would fail if .riscv.attributes were the
    // invalid concatenation of both inputs).
    let od = Command::new("llvm-objdump")
        .arg("-d")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        od.status.success() && String::from_utf8_lossy(&od.stderr).is_empty(),
        "objdump failed: {}",
        String::from_utf8_lossy(&od.stderr)
    );
}

#[test]
fn medlow_relocations_resolve() {
    // medlow: absolute addresses via lui(%hi)+addi(%lo); calls via CALL_PLT
    // (auipc+jalr); the function pointer via R_RISCV_64.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = t.cc("a.c", RA, "medlow");
    let b = t.cc("b.c", RB, "medlow");
    let exe = t.link_ok("a.elf", "_start", &[&o, &b], &[]);

    let dis = objdump(&exe, "use");
    // CALL_PLT: llvm-objdump resolves the jalr's target from the auipc+jalr
    // bytes and names add3.
    assert!(
        dis.lines().any(|l| l.contains("<add3>")),
        "CALL_PLT did not resolve to add3:\n{dis}"
    );

    // HI20 + LO12 to tbl. The compiler may fold the LO12 into a load (when it
    // is 0) and the loop also derives an end pointer from the same base
    // register, so a "first addi after the lui" heuristic can pick the wrong
    // instruction. Verify robustly: the lui's HI20 must select tbl's page (with
    // the standard +0x800 rounding for a sign-extended LO12), and some later
    // I-type instruction must combine that page with an LO12 that reaches tbl.
    let lui_addr = dis
        .lines()
        .find_map(|l| l.contains("\tlui\t").then(|| line_addr(l)))
        .flatten()
        .expect("no lui in use()");
    let hi = hi_part(insn_at(&exe, lui_addr));
    let tbl = sym_addr(&exe, "tbl") as i64;
    assert_eq!(hi, (tbl + 0x800) & !0xfff, "HI20 mis-resolved tbl page");
    let reaches_tbl = dis
        .lines()
        .filter_map(|l| line_addr(l).filter(|&a| a > lui_addr))
        .any(|a| hi + lo_i(insn_at(&exe, a)) == tbl);
    assert!(
        reaches_tbl,
        "no HI20/LO12 pair resolves to tbl (hi={hi:#x}, tbl={tbl:#x})"
    );

    // R_RISCV_64: fnptr's 8 stored bytes equal add3's address.
    let bytes = read_at_va(&exe, sym_addr(&exe, "fnptr"), 8);
    assert_eq!(
        u64::from_le_bytes(bytes.try_into().unwrap()),
        sym_addr(&exe, "add3"),
        "R_RISCV_64 fnptr != add3"
    );
}

#[test]
fn medany_pcrel_pair_resolves() {
    // medany: position-independent absolute addressing via auipc(%pcrel_hi) +
    // addi/load(%pcrel_lo). The low part's symbol is a label at the auipc, so
    // resolving it requires finding the paired high relocation.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = t.cc("pa.c", RA, "medany");
    let b = t.cc("pb.c", RB, "medany");
    let exe = t.link_ok("p.elf", "_start", &[&o, &b], &[]);

    let dis = objdump(&exe, "use");
    // The first auipc/addi pair addresses tbl: target = auipc_pc + hi + lo.
    let auipc_line = dis
        .lines()
        .find(|l| l.contains("\tauipc\t"))
        .expect("no auipc in use()");
    let auipc_addr = line_addr(auipc_line).expect("auipc line has no address");
    // Destination register of the auipc, e.g. "auipc\ta2, 0x1" -> "a2".
    let reg = auipc_line
        .split("\tauipc\t")
        .nth(1)
        .unwrap()
        .split(',')
        .next()
        .unwrap()
        .trim()
        .to_string();
    let hi = hi_part(insn_at(&exe, auipc_addr));
    // The %pcrel_lo12 addi pairs with the auipc by register, not by adjacency:
    // the scheduler may put other (possibly 2-byte compressed) instructions
    // between them.
    let addi_addr = dis
        .lines()
        .filter(|l| line_addr(l).is_some_and(|a| a > auipc_addr))
        .find_map(|l| {
            let rest = l.split("\taddi\t").nth(1)?;
            let mut parts = rest.split(',');
            let dst = parts.next()?.trim();
            let src = parts.next()?.trim();
            (dst == reg && src == reg).then(|| line_addr(l)).flatten()
        })
        .expect("no addi paired with the auipc's register");
    let lo = lo_i(insn_at(&exe, addi_addr));
    assert_eq!(
        (auipc_addr as i64 + hi + lo) as u64,
        sym_addr(&exe, "tbl"),
        "PCREL_HI20/LO12 mis-resolved tbl"
    );

    // The call still resolves to add3.
    assert!(
        dis.lines().any(|l| l.contains("<add3>")),
        "call did not resolve to add3:\n{dis}"
    );
}

/// The instruction address at the start of an llvm-objdump line ("  1234: ..").
fn line_addr(l: &str) -> Option<u64> {
    let t = l.trim_start();
    let colon = t.find(':')?;
    u64::from_str_radix(&t[..colon], 16).ok()
}

/// Compile with an explicit TLS model.
fn cc_tls(t: &R, name: &str, src: &str, model: &str, pic: &str) -> PathBuf {
    let model = format!("-ftls-model={model}");
    t.clang(
        name,
        src,
        &[
            "-march=rv64gc",
            pic,
            &model,
            "-O1",
            FREESTANDING[0],
            FREESTANDING[1],
        ],
    )
}

const TLS_SRC: &str = r"
static __thread int a = 11;
static __thread long b = 2200;
int get_a(void){ return a; }
long get_b(void){ return b; }
void _start(void){ a+=get_a(); b+=(int)get_b(); for(;;); }
";

#[test]
fn tls_local_exec_resolves() {
    // Static thread-locals use local-exec, which the assembler writes as
    // lui(%tprel_hi) / add tp / access(%tprel_lo). Every variable within
    // 2 KB of the thread pointer — which on riscv, where tp points at the
    // start of the block, is every variable in a small module — relaxes to a
    // single access off tp, and that is what GNU ld emits too. So the check
    // is that the first two instructions are gone, the access names tp (x4)
    // as its base, and its low part is the symbol's block offset.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = cc_tls(&t, "le.c", TLS_SRC, "local-exec", "-fno-pic");
    let exe = t.link_ok("le.elf", "_start", &[&o], &[]);

    for (func, sym) in [("get_a", "a"), ("get_b", "b")] {
        let dis = objdump(&exe, func);
        assert!(
            !dis.contains("\tlui\t"),
            "TLS-LE in {func} did not relax:\n{dis}"
        );
        let ld = dis
            .lines()
            .find_map(|l| {
                (l.contains("\tlw\t") || l.contains("\tld\t"))
                    .then(|| line_addr(l))
                    .flatten()
            })
            .expect("load in TLS-LE");
        let insn = insn_at(&exe, ld);
        assert_eq!((insn >> 15) & 0x1f, 4, "relaxed TLS access is not off tp");
        assert_eq!(
            lo_i(insn) as u64,
            sym_addr(&exe, sym),
            "wrong TP offset for {sym}"
        );
    }
}

/// The unrelaxed form is still reachable and still correct: a thread-local
/// more than 2 KB from the thread pointer keeps its lui/add/access triple,
/// and the two halves must add up to the block offset. The distance comes
/// from a padding variable in an earlier object, since the block is laid out
/// in link order.
#[test]
fn tls_local_exec_far_variable_keeps_the_pair() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let pad = r"
__thread char pad[8192] = { 1 };
";
    let src = r"
extern __thread char pad[8192];
__thread int far = 7;
int get_far(void){ return far; }
void _start(void){ pad[0]=1; far+=get_far(); for(;;); }
";
    let t = R::new();
    let p = cc_tls(&t, "lepad.c", pad, "local-exec", "-fno-pic");
    let o = cc_tls(&t, "lefar.c", src, "local-exec", "-fno-pic");
    let exe = t.link_ok("lefar.elf", "_start", &[&p, &o], &[]);
    let off = sym_addr(&exe, "far");
    assert!(off >= 2048, "test did not put `far` out of tp range: {off}");
    let dis = objdump(&exe, "get_far");
    let lui = dis
        .lines()
        .find_map(|l| l.contains("\tlui\t").then(|| line_addr(l)).flatten())
        .unwrap_or_else(|| panic!("no lui in far TLS-LE:\n{dis}"));
    let ld = dis
        .lines()
        .find_map(|l| l.contains("\tlw\t").then(|| line_addr(l)).flatten())
        .expect("load in far TLS-LE");
    let tprel = hi_part(insn_at(&exe, lui)) + lo_i(insn_at(&exe, ld));
    assert_eq!(tprel as u64, off, "wrong TP offset");
}

/// A symbol within 2 KB of `__global_pointer$` is reached from gp alone: the
/// `lui`/`auipc` that computed its page goes away and the access names x3.
/// Shortened `R_RISCV_ALIGN` padding is rewritten as whole NOPs. The kept
/// prefix of the input's run starts with a `c.nop`, so copying it verbatim
/// would end inside a four-byte `nop`.
#[test]
fn shortened_align_padding_is_whole_nops() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = t.clang(
        "pad.s",
        ".globl _start\n_start:\n call far\n .balign 32\n li a0, 42\n li a7, 93\n ecall\n\
         far: ret\n",
        &["-march=rv64gc"],
    );
    let exe = t.link_ok("pad.elf", "_start", &[&o], &[]);
    let dis = objdump(&exe, "_start");
    assert!(dis.contains("\tjal\t"), "call did not relax:\n{dis}");
    let padding: Vec<&str> = dis
        .lines()
        .skip_while(|line| !line.contains("\tjal\t"))
        .skip(1)
        .take_while(|line| !line.contains("li\ta0"))
        .collect();
    assert!(
        !padding.is_empty() && padding.iter().all(|line| line.contains("\tnop")),
        "padding is not whole NOPs:\n{dis}"
    );
}

/// A function's `st_size` shrinks with the calls relaxed inside it, as GNU
/// ld's does: global, hidden (made local) and local definitions alike, and
/// whether or not the link records a relink cache.
#[test]
fn relaxed_functions_symbol_sizes_shrink() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = t.clang(
        "sizes.s",
        ".globl _start, f, h\n.hidden h\n.p2align 1\n\
         _start:\n call f\n call h\n call l\n li a7, 93\n ecall\n.size _start, .-_start\n\
         .type f,@function\nf:\n call far\n call far\n ret\n.size f, .-f\n\
         .type h,@function\nh:\n call far\n call far\n ret\n.size h, .-h\n\
         .type l,@function\nl:\n call far\n call far\n ret\n.size l, .-l\n\
         far: ret\n",
        &["-march=rv64gc"],
    );
    let sizes = |exe: &Path| -> Vec<(String, u64, u64)> {
        let syms = readelf_stdout(&["-sW"], exe);
        ["f", "h", "l", "far"]
            .iter()
            .map(|name| {
                let fields: Vec<&str> = syms
                    .lines()
                    .map(|line| line.split_whitespace().collect::<Vec<_>>())
                    .find(|fields| fields.len() == 8 && fields[7] == *name)
                    .unwrap_or_else(|| panic!("no symbol {name}:\n{syms}"));
                (
                    name.to_string(),
                    u64::from_str_radix(fields[1], 16).unwrap(),
                    fields[2].parse().unwrap(),
                )
            })
            .collect()
    };
    let plain = t.link_ok("sizes.elf", "_start", &[&o], &[]);
    let recorded = t.link_ok("sizes-inc.elf", "_start", &[&o], &["--incremental"]);
    let dis = objdump(&plain, "f");
    assert!(dis.contains("\tjal\t"), "calls did not relax:\n{dis}");
    for exe in [&plain, &recorded] {
        let sizes = sizes(exe);
        for pair in sizes.windows(2) {
            let ((name, addr, size), (_, next, _)) = (&pair[0], &pair[1]);
            assert_eq!(
                *size,
                next - addr,
                "{name} keeps its unrelaxed size in {}: {sizes:?}",
                exe.display()
            );
        }
    }
}

/// A relaxed global's `.dynsym` size shrinks as its `.symtab` one does: GNU
/// ld gives both the size after relaxation, where bald's `.dynsym` kept the
/// input size.
#[test]
fn a_relaxed_exports_dynamic_symbol_size_shrinks() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = t.clang(
        "rs.c",
        "static int __attribute__((noinline)) h(int x){return x*7;}\n\
         int glob(int x){ return h(x)+h(x+1)+h(x+2); }\n",
        &["-march=rv64gc", "-O2", "-fPIC"],
    );
    let size = |so: &Path, table: &str| -> u64 {
        let syms = readelf_stdout(&[table, "-W"], so);
        syms.lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|fields| fields.len() == 8 && fields[7] == "glob")
            .unwrap_or_else(|| panic!("no glob in {table}:\n{syms}"))[2]
            .parse()
            .unwrap()
    };
    let input = size(&o, "-s");
    let so = t.bald_ok("rs.so", &["-shared"], &[&o]);
    let (dynamic, symtab) = (size(&so, "--dyn-syms"), size(&so, "-s"));
    assert!(
        symtab < input,
        "nothing relaxed in glob: {input} -> {symtab}"
    );
    assert_eq!(dynamic, symtab, ".dynsym keeps the unrelaxed size");
    let gnu = t.path("rs-gnu.so");
    if Command::new("riscv64-linux-gnu-ld")
        .arg("-shared")
        .arg("-o")
        .arg(&gnu)
        .arg(&o)
        .output()
        .is_ok_and(|out| out.status.success())
    {
        assert_eq!(dynamic, size(&gnu, "--dyn-syms"), "against GNU ld");
    }
}

/// The relaxation is conditional on the link defining `__global_pointer$` —
/// nothing else puts a value in that register — so the same source linked
/// without a reference to it must keep the full pair.
#[test]
fn gp_relative_relaxation_uses_the_global_pointer() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let data = r"
int g1 = 1;
int g2;
int get1(void){ return g1; }
void set2(int v){ g2 = v; }
";
    let with_gp = r#"
int get1(void); void set2(int);
void _start(void){
    __asm__ volatile(".option push\n.option norelax\n"
                     "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                     "   addi gp, gp, %%pcrel_lo(1b)\n"
                     ".option pop" ::: "gp");
    set2(get1());
    for(;;);
}
"#;
    let without_gp = r"
int get1(void); void set2(int);
void _start(void){ set2(get1()); for(;;); }
";
    for (name, main_src, want_gp) in [("gpyes", with_gp, true), ("gpno", without_gp, false)] {
        let t = R::new();
        let d = t.cc(&format!("{name}d.c"), data, "medany");
        let m = t.cc(&format!("{name}m.c"), main_src, "medany");
        let exe = t.link_ok(&format!("{name}.elf"), "_start", &[&d, &m], &[]);
        for func in ["get1", "set2"] {
            let dis = objdump(&exe, func);
            let access = dis
                .lines()
                .find_map(|l| {
                    (l.contains("\tlw\t") || l.contains("\tsw\t"))
                        .then(|| line_addr(l))
                        .flatten()
                })
                .unwrap_or_else(|| panic!("no access in {func}:\n{dis}"));
            let base = (insn_at(&exe, access) >> 15) & 0x1f;
            if want_gp {
                assert!(
                    !dis.contains("\tauipc\t"),
                    "{func} did not relax to gp:\n{dis}"
                );
                assert_eq!(base, 3, "{func} access is not off gp:\n{dis}");
                // gp is `__global_pointer$`, and the offset must land on the
                // variable it came from.
                let sym = if func == "get1" { "g1" } else { "g2" };
                let insn = insn_at(&exe, access);
                let lo = if func == "get1" {
                    lo_i(insn)
                } else {
                    lo_s(insn)
                };
                let target = (sym_addr(&exe, "__global_pointer$") as i64 + lo) as u64;
                assert_eq!(target, sym_addr(&exe, sym), "gp offset misses {sym}");
            } else {
                assert!(
                    dis.contains("\tauipc\t"),
                    "{func} relaxed to gp with no __global_pointer$:\n{dis}"
                );
                assert_ne!(base, 3, "{func} names gp with no definition:\n{dis}");
            }
        }
    }
}

/// A script that assigns `__global_pointer$` itself (GNU ld's riscv
/// scripts do) decides what the startup code loads into gp, so the
/// relaxed accesses are measured from that value, not from bald's own.
#[test]
fn gp_relaxation_follows_a_scripts_global_pointer() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let d = t.cc(
        "sgd.c",
        "int g1 = 1;\nint get1(void){ return g1; }\n",
        "medany",
    );
    let m = t.cc(
        "sgm.c",
        r#"
int get1(void);
void _start(void){
    __asm__ volatile(".option push\n.option norelax\n"
                     "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                     "   addi gp, gp, %%pcrel_lo(1b)\n"
                     ".option pop" ::: "gp");
    get1();
    for(;;);
}
"#,
        "medany",
    );
    // (script, must relax): bald's own anchor would be 0x700 past the
    // script's value in the first, past `.bss` in the second.
    for (i, (script, relax)) in [
        (
            "SECTIONS { . = 0x10000; .text : { *(.text*) } . = 0x400000;\n\
             .data : { *(.sdata*) *(.data*) } .bss : { *(.sbss*) *(.bss*) }\n\
             __global_pointer$ = ADDR(.data) + 0x100; }\n",
            false,
        ),
        (
            "SECTIONS { . = 0x10000; .text : { *(.text*) } . = 0x400000;\n\
             .small : { *(.sdata*) *(.data*) }\n\
             .bss : { *(.sbss*) *(.bss*) . += 0x4000; }\n\
             __global_pointer$ = ADDR(.small) + 0x800; }\n",
            true,
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let path = t.path(&format!("gp{i}.ld"));
        std::fs::write(&path, script).unwrap();
        let exe = t.link_ok(
            &format!("sgp{i}.elf"),
            "_start",
            &[&d, &m],
            &["-T", path.to_str().unwrap()],
        );
        let gp = sym_addr(&exe, "__global_pointer$");
        let dis = objdump(&exe, "get1");
        let access = dis
            .lines()
            .find_map(|l| l.contains("\tlw\t").then(|| line_addr(l)).flatten())
            .unwrap_or_else(|| panic!("no access in get1:\n{dis}"));
        let insn = insn_at(&exe, access);
        let relaxed = (insn >> 15) & 0x1f == 3;
        assert!(relaxed || !relax, "get1 did not relax to gp:\n{dis}");
        if relaxed {
            assert_eq!(
                (gp as i64 + lo_i(insn)) as u64,
                sym_addr(&exe, "g1"),
                "{script}:\n{dis}"
            );
        }
    }
}

#[test]
fn tls_initial_exec_got_slot() {
    // Initial-exec loads the TP-relative offset from a GOT slot
    // (TLS_GOT_HI20 + PCREL_LO12 load). For a module-local thread-local in an
    // executable it is a link-time constant: decode the auipc/ld pair, read
    // the slot, confirm it equals the symbol's block offset.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = cc_tls(&t, "ie.c", TLS_SRC, "initial-exec", "-fpic");
    let exe = t.link_ok("ie.elf", "_start", &[&o], &[]);

    let dis = objdump(&exe, "get_a");
    let auipc = dis
        .lines()
        .find_map(|l| l.contains("\tauipc\t").then(|| line_addr(l)))
        .flatten()
        .expect("auipc in TLS-IE");
    let ld = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tld\t") && line_addr(l).is_some_and(|a| a == auipc + 4))
                .then(|| line_addr(l))
                .flatten()
        })
        .expect("ld after auipc");
    let slot_va = (auipc as i64 + hi_part(insn_at(&exe, auipc)) + lo_i(insn_at(&exe, ld))) as u64;
    let slot = u64::from_le_bytes(read_at_va(&exe, slot_va, 8).try_into().unwrap());
    assert_eq!(
        slot,
        sym_addr(&exe, "a"),
        "GOT TP-offset slot != a's block offset"
    );
}

#[test]
fn tls_global_dynamic_kept_in_shared_library() {
    // General-dynamic (clang's default -fpic model): a 16-byte tls_index GOT
    // entry the loader fills via R_RISCV_TLS_DTPMOD64, plus a call to
    // __tls_get_addr. bald does not rewrite riscv general-dynamic TLS, so a
    // shared object keeps the sequence. Verify the DTPMOD64 records and the
    // __tls_get_addr import.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = cc_tls(&t, "gd.c", TLS_SRC, "global-dynamic", "-fpic");
    let so = t.bald_ok("gd.so", &["-shared", "-soname", "gd.so"], &[&o]);

    let rtext = readelf_stdout(&["-rW"], &so);
    assert_eq!(
        rtext.matches("R_RISCV_TLS_DTPMOD64").count(),
        2,
        "expected two tls_index modules:\n{rtext}"
    );
    let d = Command::new("llvm-nm").arg("-D").arg(&so).output().unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("__tls_get_addr"),
        "no __tls_get_addr import"
    );
}

// Definition and uses must live in SEPARATE translation units: within one TU
// the ifunc alias and its resolver share an address and the assembler folds
// every reference to the section symbol, so the STT_GNU_IFUNC symbol never
// reaches a relocation and no linker can know an IPLT is wanted (ld.lld
// produces the same empty result bald does). See the matching note in
// tests/aarch64/tls_ifunc.rs.

const IFUNC_USE_SRC: &str = r#"
int myfn(int);
int caller(int x){ return myfn(x); }
int (*fp)(int) = myfn;
void _start(void){ int r = caller(5);
    register long a7 asm("a7")=93, a0 asm("a0")=r; asm volatile("ecall"::"r"(a7),"r"(a0)); }
"#;

#[test]
fn ifunc_iplt_and_irelative() {
    // An STT_GNU_IFUNC reference resolves to a canonical .iplt stub whose
    // .igot slot the resolver fills via R_RISCV_IRELATIVE. Verify the addend
    // is the resolver and &myfn is the stub.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let def = t.cc("ifdef.c", IFUNC_DEF_SRC, "medlow");
    let usr = t.cc("ifuse.c", IFUNC_USE_SRC, "medlow");
    let exe = t.link_ok("if.elf", "_start", &[&def, &usr], &[]);

    let rtext = readelf_stdout(&["-rW"], &exe);
    let irel = rtext
        .lines()
        .find(|l| l.contains("R_RISCV_IRELATIVE"))
        .expect("no IRELATIVE");
    let addend = u64::from_str_radix(irel.split_whitespace().last().unwrap(), 16).unwrap();
    assert_eq!(
        addend,
        sym_addr(&exe, "resolve"),
        "IRELATIVE addend != resolver"
    );

    // &myfn (the ifunc's address) is its canonical .iplt stub, the one
    // stub at the start of .iplt. The IFUNC's own .symtab record names its
    // resolver, as GNU ld's does.
    let stub_addr = readelf_stdout(&["-SW"], &exe)
        .lines()
        .find_map(|l| {
            let words: Vec<&str> = l.split_whitespace().collect();
            let at = words.iter().position(|&w| w == ".iplt")?;
            u64::from_str_radix(words.get(at + 2)?, 16).ok()
        })
        .expect("no .iplt section");
    let fp = u64::from_le_bytes(
        read_at_va(&exe, sym_addr(&exe, "fp"), 8)
            .try_into()
            .unwrap(),
    );
    assert_eq!(fp, stub_addr, "fp does not hold the canonical ifunc stub");
    assert_eq!(
        sym_addr(&exe, "myfn"),
        sym_addr(&exe, "resolve"),
        "the IFUNC's record does not name its resolver"
    );
    // The stub decodes as auipc/ld/jalr loading the .igot slot the IRELATIVE
    // fills.
    let stub = objdump(&exe, ".iplt");
    assert!(
        stub.contains("auipc\tt3") && stub.contains("jalr\tt1"),
        "malformed .iplt stub:\n{stub}"
    );
}

/// Compile a -fpic rv64gc object (GOT-relative + CALL_PLT).
fn cc_pic(t: &R, name: &str, src: &str) -> PathBuf {
    t.clang(
        name,
        src,
        &[
            "-march=rv64gc",
            "-O1",
            "-fpic",
            FREESTANDING[0],
            FREESTANDING[1],
        ],
    )
}

#[test]
fn pie_emits_relative_relocs() {
    // A PIE (ET_DYN, base 0) bakes link-time addresses into R_RISCV_64 data
    // pointers; the loader slides them via R_RISCV_RELATIVE records whose
    // addend is the link-time address. Verify the type and that the addends
    // include the pointed-to symbols.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let a = cc_pic(
        &t,
        "pa.c",
        r"
extern int target(int);
int (*gptr)(int) = target;
static long arr[4] = {1,2,3,4};
long *arrptr = arr;
int call_it(int x){ return gptr(x) + (int)*arrptr; }
",
    );
    let b = cc_pic(
        &t,
        "pb.c",
        "int call_it(int);\nint target(int x){ return x+1; }\nvoid _start(void){ int r=call_it(5);\n register long a7 asm(\"a7\")=93,a0 asm(\"a0\")=r; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
    );
    let exe = t.link_ok("pie.elf", "_start", &[&a, &b], &["-pie"]);

    assert!(
        readelf_stdout(&["-h"], &exe).contains("DYN"),
        "PIE must be ET_DYN"
    );
    let rtext = readelf_stdout(&["-rW"], &exe);
    assert!(
        rtext.contains("R_RISCV_RELATIVE"),
        "no RELATIVE records:\n{rtext}"
    );
    let addends: Vec<u64> = rtext
        .lines()
        .filter(|l| l.contains("R_RISCV_RELATIVE"))
        .filter_map(|l| u64::from_str_radix(l.split_whitespace().last().unwrap(), 16).ok())
        .collect();
    assert!(
        addends.contains(&sym_addr(&exe, "target")),
        "no RELATIVE addend for target: {addends:?}"
    );
    assert!(
        addends.contains(&sym_addr(&exe, "arr")),
        "no RELATIVE addend for arr: {addends:?}"
    );
}

/// `.relr.dyn` sized from a layout without it needs another word once its
/// size shifts `.mya` but not 1024-aligned `.myb`: the relaxing layout grows
/// it and lays out again rather than writing past it.
#[test]
fn relr_resizes_when_its_growth_changes_the_encoding() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let obj = t.clang("shift.s", RELR_SHIFT_ASM, &[]);
    let flags = ["-pie", "-z", "norelro", "-z", "noseparate-code"];
    let exe = t.link_ok(
        "shift",
        "f",
        &[&obj],
        &[&flags[..], &["-z", "pack-relative-relocs"]].concat(),
    );
    let (a, b) = (sym_addr(&exe, "a"), sym_addr(&exe, "b"));
    assert_eq!(relr_places(&exe), [a, b, b + 8]);
}

#[test]
fn dynamic_link_against_shared_library() {
    // Link a rv64 PIE against a shared library: a call to an imported function
    // routes through a PLT entry (JUMP_SLOT), and a read of imported data goes
    // through a GOT slot filled by a symbolic R_RISCV_64. Validate the PLT
    // encoding, the relocations, and that the call/GOT-load target the right
    // slots.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    // Build the DSO with lld (bald building rv64 .so is exercised separately).
    let libo = cc_pic(
        &t,
        "lib.c",
        "int foo(int x){ return x*7; }\nint foo_data = 123;\n",
    );
    let so = t.lld_shared("libfoo.so", &libo);
    let cli = cc_pic(
        &t,
        "client.c",
        "extern int foo(int);\nextern int foo_data;\nint run(int x){ return foo(x) + foo_data; }\nvoid _start(void){ int r=run(3); register long a7 asm(\"a7\")=93,a0 asm(\"a0\")=r; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
    );
    let exe = t.link_ok("client.elf", "_start", &[&cli, &so], &["-pie"]);

    assert!(
        readelf_stdout(&["-dW"], &exe).contains("libfoo.so"),
        "no DT_NEEDED"
    );

    let rtext = readelf_stdout(&["-rW"], &exe);
    assert!(
        rtext.contains("R_RISCV_JUMP_SLOT") && rtext.contains("foo"),
        "no JUMP_SLOT:\n{rtext}"
    );
    assert!(
        rtext.contains("R_RISCV_64") && rtext.contains("foo_data"),
        "no symbolic GOT reloc:\n{rtext}"
    );

    // PLT0 begins with `auipc t2, …` and ends with `jr t3`.
    let plt = objdump(&exe, ".plt");
    assert!(
        plt.contains("auipc\tt2") && plt.contains("jr\tt3"),
        "malformed PLT0:\n{plt}"
    );

    // run() calls foo through its PLT entry — relaxation turns the auipc+jalr
    // into a single `jal` to the stub, so accept either form. The symbolizer
    // names the target `<.plt+0x10>` or, in newer llvm-objdump, `<foo@plt>`.
    let run = objdump(&exe, "run");
    assert!(
        run.lines()
            .any(|l| (l.contains("jal\t") || l.contains("jalr"))
                && (l.contains("<.plt") || l.contains("@plt>"))),
        "run does not call foo@plt:\n{run}"
    );

    // A PIE's call-only import gets an ordinary PLT entry: its dynamic
    // symbol's value stays 0, as GNU ld and lld leave it, so a library
    // binding foo locally (-Bsymbolic) agrees with everyone on its address.
    assert_eq!(
        jump_slot_value(&rtext),
        0,
        "PIE call-only foo published:\n{rtext}"
    );

    // GNU ld's RISC-V backend publishes a non-PIE executable's every PLT
    // entry, a call-only one too: the value is foo's entry, inside .plt
    // (past PLT0).
    let exe = t.link_ok("client-nopie.elf", "_start", &[&cli, &so], &[]);
    let rtext = readelf_stdout(&["-rW"], &exe);
    let js_val = jump_slot_value(&rtext);
    let stext = readelf_stdout(&["-SW"], &exe);
    let pline = stext
        .lines()
        .find(|l| l.split_whitespace().any(|c| c == ".plt") && l.contains("PROGBITS"))
        .expect("no .plt section");
    let pcols: Vec<&str> = pline.split_whitespace().collect();
    let ppos = pcols.iter().position(|c| *c == "PROGBITS").unwrap();
    let plt_addr = u64::from_str_radix(pcols[ppos + 1], 16).unwrap();
    let plt_size = u64::from_str_radix(pcols[ppos + 3], 16).unwrap();
    assert!(
        js_val >= plt_addr + 32 && js_val < plt_addr + plt_size,
        "JUMP_SLOT value {js_val:#x} not a PLT entry in [{plt_addr:#x}+32, +{plt_size:#x})"
    );
}

/// The symbol value `readelf -r` shows for the first JUMP_SLOT.
fn jump_slot_value(rtext: &str) -> u64 {
    rtext
        .lines()
        .find(|l| l.contains("JUMP_SLOT"))
        .map(|l| u64::from_str_radix(l.split_whitespace().nth(3).unwrap(), 16).unwrap())
        .unwrap()
}

/// A shared library exports an IFUNC as STT_GNU_IFUNC at its resolver even
/// when relaxing the call before it moved the resolver: compared with its
/// unrelaxed input address, it looked like a `.iplt` stub, and the program
/// called the resolver as the function.
#[test]
fn a_relaxed_shared_librarys_ifunc_stays_an_ifunc() {
    let Some((gcc, qemu)) = cross() else {
        eprintln!("skipping: no riscv64 cross toolchain or qemu");
        return;
    };
    let t = R::new();
    let driver = t.bald_dir("driver");
    let gcc_ok = |out: &str, flags: &[&str], src: &str, bald: bool, libs: &[&Path]| {
        let (c, exe) = (t.path(&format!("{out}.c")), t.path(out));
        std::fs::write(&c, src).unwrap();
        let mut cmd = Command::new(gcc);
        if bald {
            cmd.arg(format!("-B{}", driver.display()));
        }
        output_ok(cmd.args(flags).arg(&c).args(libs).arg("-o").arg(&exe), out);
        exe
    };
    let ext = gcc_ok(
        "libext.so",
        &["-shared", "-fPIC"],
        "int ext(int x) { return x + 1; }\n",
        false,
        &[],
    );
    let lib = r#"
extern int ext(int);
int get(int x) { return ext(x); }
static unsigned ifb(unsigned x) { return x * 3u; }
static void *res(void) { return ifb; }
unsigned ifn(unsigned x) __attribute__((ifunc("res")));
"#;
    let so = gcc_ok("libifn.so", &["-shared", "-fPIC", "-O2"], lib, true, &[]);
    let syms = readelf_stdout(&["--dyn-syms", "-W"], &so);
    let ifn = syms.lines().find(|l| l.ends_with(" ifn")).unwrap_or("");
    assert!(ifn.contains(" IFUNC "), "ifn is not an IFUNC:\n{syms}");
    let main = "#include <stdio.h>\nunsigned ifn(unsigned);\nint main(void) { printf(\"ifn=%u\\n\", ifn(7u)); }\n";
    let exe = gcc_ok("ifn", &["-no-pie", "-O2"], main, false, &[&so, &ext]);
    run_glibc(gcc, qemu, &exe, true, "ifn=21");
}

#[test]
fn shared_library_output() {
    // bald builds a rv64 shared object: ET_DYN with a SONAME and its
    // default-visibility globals exported in the dynamic symbol table.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let o = cc_pic(
        &t,
        "mylib.c",
        "static int counter = 10;\nint bump(int d){ counter += d; return counter; }\nint get_counter(void){ return counter; }\n",
    );
    let so = t.bald_ok("mylib.so", &["-shared", "-soname", "mylib.so"], &[&o]);

    bald_test_support_elf::elf_metadata::assert_dso_exports(
        &so,
        "mylib.so",
        &["bump", "get_counter"],
    );
}

#[test]
fn non_pic_reference_to_an_import_gets_a_plt_entry_and_a_copy() {
    // Non-PIC code builds an imported symbol's address with lui/addi, and the
    // linker owes it one out of the executable's own image: a canonical PLT
    // for a function, a copy relocation for data, as GNU ld emits.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let libo = cc_pic(
        &t,
        "lib.c",
        "int f(void){ return 5; }\nint shared_data = 7;\n",
    );
    let so = t.lld_shared("libimp.so", &libo);
    let cli = t.cc(
        "client.c",
        "extern int f(void);\nextern int shared_data;\nvoid *taken;\n\
         void _start(void){ taken = (void*)&f; shared_data = 9;\n\
         register long a7 asm(\"a7\")=93, a0 asm(\"a0\")=0; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
        "medlow",
    );
    let exe = t.link_ok("client.elf", "_start", &[&cli, &so], &["--no-pie"]);
    let relocs = readelf_stdout(&["-rW"], &exe);
    assert!(
        relocs.contains("R_RISCV_COPY") && relocs.contains("shared_data"),
        "a non-PIC write to imported data needs a copy relocation:\n{relocs}"
    );
    let dynsyms = readelf_stdout(&["--dyn-syms", "-W"], &exe);
    let canonical = dynsyms.lines().any(|line| {
        let f: Vec<&str> = line.split_whitespace().collect();
        f.len() >= 8 && f[7] == "f" && !f[1].trim_start_matches('0').is_empty()
    });
    assert!(
        canonical,
        "an address-taken import needs a canonical PLT the library can find:\n{dynsyms}"
    );
}

#[test]
fn dynamic_tls_index_carries_the_dtv_bias() {
    // RISC-V stores in-block TLS offsets biased by 0x800 — the psABI's
    // TLS_DTV_OFFSET, which __tls_get_addr adds back — so a variable at the
    // start of the block has a tls_index offset of -0x800, as GNU ld writes.
    // The pair only exists in a dynamic link: build one through the cross
    // driver with bald as its ld.
    let cc = "riscv64-linux-gnu-gcc";
    if Command::new(cc).arg("--version").output().is_err() {
        eprintln!("skipping: no riscv64 cross toolchain");
        return;
    }
    let t = R::new();
    let src = t.path("gd.c");
    std::fs::write(
        &src,
        "#include <pthread.h>\n\
         __attribute__((tls_model(\"global-dynamic\"))) __thread int v = 7;\n\
         static void *w(void *p) { v += (long)p; return (void *)(long)v; }\n\
         int main(void) { pthread_t th; void *r;\n\
           pthread_create(&th, 0, w, (void *)1L); pthread_join(th, &r);\n\
           return (long)r == 8 ? 0 : 1; }\n",
    )
    .unwrap();
    let driver = t.bald_dir("driver");
    let exe = t.path("gd.elf");
    let out = Command::new(cc)
        .arg(format!("-B{}", driver.display()))
        .args(["-O1", "-no-pie", "-fno-pie", "-o"])
        .arg(&exe)
        .arg(&src)
        .arg("-lpthread")
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = readelf_stdout(&["-x", ".got", "-W"], &exe);
    assert!(
        text.contains("00f8ffff ffffffff") || text.contains("00f8ffffffffffff"),
        "tls_index offset half is missing the 0x800 DTV bias:\n{text}"
    );
}

/// Link real programs against the riscv64 glibc and run them.
///
/// This is the test that says relaxation is right rather than merely
/// plausible: a static glibc link relaxes thousands of calls to `jal`,
/// rewrites every in-range thread-local access to name `tp`, and turns the
/// small-data accesses inside malloc and stdio into gp-relative ones. Any of
/// those going wrong is a crash, not a wrong-looking instruction — and both
/// of these programs exercise the C library hard enough to find it. The
/// dynamic one adds the loader's view: PLT, GOT, and TLS resolved at run
/// time rather than at link time.
#[test]
fn glibc_programs_run_under_qemu() {
    let Some((gcc, qemu)) = cross() else {
        eprintln!("skipping: no riscv64 cross toolchain or qemu");
        return;
    };
    let t = R::new();
    let src = r#"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static __thread int counter = 41;
static __thread char scratch[64];
int main(int argc, char **argv) {
    counter += argc;
    strcpy(scratch, "tls");
    char *heap = malloc(4096);
    memset(heap, 'x', 4095);
    heap[4095] = 0;
    printf("ok counter=%d %s %zu %s\n", counter, scratch, strlen(heap), argv[0] ? "argv" : "none");
    free(heap);
    return 0;
}
"#;
    let c = t.path("qemu.c");
    std::fs::write(&c, src).unwrap();
    let o = t.path("qemu.o");
    bald_test_support_base::cross::compile_object(gcc, &c, &o, &["-O2"]);
    let want = "ok counter=42 tls 4095 argv";

    // Static first: everything is decided at link time, so a mis-relaxed
    // instruction has nowhere to hide.
    let exe = t.path("qemu_static");
    link_glibc(gcc, &o, &exe, None);
    run_glibc(gcc, qemu, &exe, false, want);

    // The relaxed instructions must be the ones GNU ld produces, not merely
    // instructions that happen to work: same number of `jal`s (call
    // relaxation) and the same number of tp-relative accesses (local-exec
    // relaxation) as ld's link of the same objects.
    let ld_exe = t.path("qemu_static_ld");
    let ld = Command::new(gcc)
        .args(["-static", "-O2"])
        .arg(&c)
        .arg("-o")
        .arg(&ld_exe)
        .output()
        .unwrap();
    if ld.status.success() {
        // The GNU cross objdump, not llvm-objdump: the LLVM one takes over
        // a minute on a statically linked glibc here.
        let count = |p: &Path, pat: &str| -> usize {
            let out = Command::new("riscv64-linux-gnu-objdump")
                .arg("-d")
                .arg(p)
                .output();
            let Ok(out) = out else { return 0 };
            String::from_utf8_lossy(&out.stdout)
                .lines()
                .filter(|l| l.contains(pat))
                .count()
        };
        for pat in ["(tp)", "\tjal\t"] {
            let (a, b) = (count(&exe, pat), count(&ld_exe, pat));
            if a == 0 && b == 0 {
                continue; // no llvm-objdump on this host
            }
            assert!(
                a as f64 >= b as f64 * 0.98,
                "bald relaxed fewer `{pat}` than ld: {a} vs {b}"
            );
        }
    }

    // Then dynamic, where the loader resolves what the link left open.
    let dyn_exe = t.path("qemu_dynamic");
    link_glibc(gcc, &o, &dyn_exe, Some("/lib/ld-linux-riscv64-lp64d.so.1"));
    run_glibc(gcc, qemu, &dyn_exe, true, want);
}

/// `--no-relax` and `--no-relax-gp` are switches, not decoration: GNU ld
/// takes both, and a build that passes them is asking for the unrelaxed
/// instructions — usually because something else (a debugger script, a
/// patchable call site, a bootloader that relocates code) depends on the
/// sequence it wrote. Each must leave the pairs it names alone and nothing
/// else.
#[test]
fn no_relax_switches_turn_relaxation_off() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let data = r"
int g1 = 1;
int get1(void){ return g1; }
";
    let main = r#"
int get1(void);
void _start(void){
    __asm__ volatile(".option push\n.option norelax\n"
                     "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                     "   addi gp, gp, %%pcrel_lo(1b)\n"
                     ".option pop" ::: "gp");
    get1();
    for(;;);
}
"#;
    let t = R::new();
    let d = t.cc("nrd.c", data, "medany");
    let m = t.cc("nrm.c", main, "medany");
    for (flags, want_gp, want_jal) in [
        (&[][..], true, true),
        (&["--no-relax-gp"][..], false, true),
        (&["--no-relax"][..], false, false),
    ] {
        let name = format!("nr{}.elf", flags.len() + usize::from(want_gp));
        let exe = t.link_ok(&name, "_start", &[&d, &m], flags);
        let get1 = objdump(&exe, "get1");
        assert_eq!(
            !get1.contains("\tauipc\t"),
            want_gp,
            "gp relaxation with {flags:?} is wrong:\n{get1}"
        );
        // The call to get1 is the other relaxation: `jal` when it fired,
        // `auipc`+`jalr` when it did not.
        let start = objdump(&exe, "_start");
        assert_eq!(
            !start.contains("\tjalr\t"),
            want_jal,
            "call relaxation with {flags:?} is wrong:\n{start}"
        );
    }
}

/// A shared library must not relax anything to gp. The register is loaded
/// once, by the executable's startup code, from *its* `__global_pointer$` —
/// a library that named gp would be reading another module's small-data
/// window. (A PIE is a different case: its own startup sets gp, and its data
/// moves with it, so relaxation there is sound and `glibc_programs_run_under
/// _qemu` links one.)
#[test]
fn a_shared_library_never_relaxes_to_gp() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // Hidden, so the library binds it itself: a non-PIC access to a
    // preemptible g1 is refused in a shared library, as lld and mold do.
    let src = r#"
__attribute__((visibility("hidden"))) int g1 = 1;
__asm__(".globl __global_pointer$\n.hidden __global_pointer$\n"
        ".set __global_pointer$, g1 + 0x800\n");
int get1(void){ return g1; }
void setup(void){
    __asm__ volatile(".option push\n.option norelax\n"
                     "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                     "   addi gp, gp, %%pcrel_lo(1b)\n"
                     ".option pop" ::: "gp");
}
"#;
    let t = R::new();
    let o = t.cc("sogp.c", src, "medany");
    let so = t.bald_ok("sogp.so", &["-shared"], &[&o]);
    let reference = t.lld_shared("reference-gp.so", &o);
    let reference_dis = objdump(&reference, "get1");
    assert!(reference_dis.contains("\tauipc\t"), "{reference_dis}");
    assert!(!reference_dis.contains("(gp)"), "{reference_dis}");
    let dis = objdump(&so, "get1");
    assert!(
        dis.contains("\tauipc\t"),
        "shared library relaxed an access to gp:\n{dis}"
    );
    for line in dis.lines() {
        assert!(
            !line.contains("(gp)"),
            "shared library access reads from gp:\n{dis}"
        );
    }
}

/// `--emit-relocs` has to describe the image relaxation actually produced.
/// Every surviving record points at the instruction it belongs to (offsets
/// move as bytes are deleted), a relaxed call says `R_RISCV_JAL` rather than
/// the `CALL_PLT` that described the pair it used to be, and a record whose
/// instruction is gone — or whose base register changed to gp, which no
/// relocation type spells — is left out. GNU ld writes R_RISCV_NONE over
/// those instead; either way the reader is not told to apply something the
/// image cannot take. A `%tprel_lo` rebased onto tp keeps its record: its
/// immediate is still that, as GNU ld (its TPREL_I/TPREL_S) and lld say.
#[test]
fn emit_relocs_describes_the_relaxed_image() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // Two objects, so the calls are cross-TU and the assembler emits the
    // `auipc`+`jalr` pair (a call it can see the target of becomes a
    // compressed jump, with nothing to relax).
    let lib = r"
__thread int t = 1;
int g = 2;
int get_t(void){ return t; }
int get_g(void){ return g; }
";
    let main = r#"
int get_t(void); int get_g(void);
void _start(void){
    __asm__ volatile(".option push\n.option norelax\n"
                     "1: auipc gp, %%pcrel_hi(__global_pointer$)\n"
                     "   addi gp, gp, %%pcrel_lo(1b)\n"
                     ".option pop" ::: "gp");
    get_t(); get_g(); for(;;);
}
"#;
    let t = R::new();
    let l = cc_tls(&t, "erlib.c", lib, "local-exec", "-fno-pic");
    let m = cc_tls(&t, "ermain.c", main, "local-exec", "-fno-pic");
    let exe = t.link_ok("er.elf", "_start", &[&m, &l], &["--emit-relocs"]);

    // Every record must land on an instruction boundary inside a section
    // that exists, and no record may name a type whose instruction shape is
    // no longer there.
    let dump = readelf_stdout(&["-r", "-W"], &exe);
    let calls = dump.matches("R_RISCV_CALL").count();
    assert_eq!(calls, 0, "a relaxed call kept its pair relocation:\n{dump}");
    assert!(
        dump.contains("R_RISCV_JAL"),
        "no relaxed call was described as a jal:\n{dump}"
    );
    // The tp-relative access relaxed: its high part is gone, and its low
    // part's record describes an access off tp (x4).
    assert!(
        !dump.contains("R_RISCV_TPREL_HI20") && !dump.contains("R_RISCV_TPREL_ADD"),
        "a deleted high part survived relaxation in --emit-relocs:\n{dump}"
    );
    let lows: Vec<&str> = dump
        .lines()
        .filter(|l| l.contains("R_RISCV_TPREL_LO12"))
        .collect();
    assert!(
        !lows.is_empty(),
        "the rebased %tprel_lo lost its record:\n{dump}"
    );
    for line in lows {
        let at = u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
        let insn = insn_at(&exe, at);
        assert_eq!(
            (insn >> 15) & 0x1f,
            4,
            "record at {at:#x} is not off tp: {insn:#010x}"
        );
    }
    // And the JAL records point at real `jal` instructions.
    for line in dump.lines().filter(|l| l.contains("R_RISCV_JAL")) {
        let at = u64::from_str_radix(line.split_whitespace().next().unwrap(), 16).unwrap();
        let insn = insn_at(&exe, at);
        assert_eq!(
            insn & 0x7f,
            0x6f,
            "record at {at:#x} is not a jal: {insn:#010x}"
        );
    }
}

#[test]
fn large_local_symbol_tables_preserve_relaxed_aliases_and_backtracks() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let mut source = String::from(
        ".option norvc\n.text\n.globl _start,after,callee\n_start:\ncall callee\nafter:\nret\ncallee:\nret\n.data\ndatum:\n.quad 42\n",
    );
    for index in 0..4100 {
        let target = ["after", "_start", "datum"][index % 3];
        source.push_str(&format!(
            ".local alias_{index}\n.set alias_{index}, {target}\n"
        ));
    }
    let object = t.cc("local-aliases.s", &source, "medany");
    for emit_relocs in [false, true] {
        let mut previous = None;
        for threads in ["--threads=1", "--threads=8"] {
            let mut flags = vec![threads];
            if emit_relocs {
                flags.push("--emit-relocs");
            }
            let exe = t.link_ok("aliases.elf", "_start", &[&object], &flags);
            let start = sym_addr(&exe, "_start");
            let after = sym_addr(&exe, "after");
            let datum = sym_addr(&exe, "datum");
            assert_eq!(after - start, 4, "the call must actually relax");
            for index in [0, 1, 2, 3, 4095, 4096, 4097, 4099] {
                assert_eq!(
                    sym_addr(&exe, &format!("alias_{index}")),
                    [after, start, datum][index % 3]
                );
            }
            let bytes = std::fs::read(&exe).unwrap();
            if let Some(previous) = previous {
                assert_eq!(bytes, previous);
            }
            previous = Some(bytes);
        }
    }
}

/// Relaxation plans once, on the unrelaxed layout: a gp-relative target out
/// of reach there stays unrelaxed even though shrinking the code before it
/// would have brought it in, and the link is still correct and
/// deterministic.
#[test]
fn gp_relaxation_is_planned_once_on_the_unrelaxed_layout() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let Some((_, qemu)) = cross() else {
        eprintln!("skipping: RISC-V execution tools unavailable");
        return;
    };
    let t = R::new();
    let mut source = String::from(
        r#"
.option norvc
.section .sdata,"aw"
.quad 42
.section .text.start,"ax"
.globl _start
_start:
.option push
.option norelax
1: auipc gp, %pcrel_hi(__global_pointer$)
addi gp, gp, %pcrel_lo(1b)
.option pop
call shrink
call check
li a7, 93
ecall
.section .text.shrink,"ax"
.globl shrink, shrink_end
shrink:
mv s0,ra
"#,
    );
    for _ in 0..600 {
        source.push_str("call leaf\n");
    }
    source.push_str(
        "mv ra,s0\nret\nshrink_end:\nleaf: ret\n.section .text.check,\"ax\"\n.globl check, check_end\ncheck:\n",
    );
    for i in 0..3 {
        source.push_str(&format!(
            ".Lfar{i}: auipc a{i}, %pcrel_hi(far_datum)\nld a{i}, %pcrel_lo(.Lfar{i})(a{i})\n"
        ));
    }
    source.push_str("add a0,a0,a1\nadd a0,a0,a2\nret\ncheck_end:\n.section .rodata,\"a\"\n.globl far_datum\nfar_datum: .quad 7\n");
    let object = t.cc("gp-retry.s", &source, "medany");
    let script = t.path("gp-retry.ld");
    std::fs::write(
        &script,
        r"
SECTIONS {
  . = 0x10000;
  .sdata : { *(.sdata) }
  .text : { *(.text.start) *(.text.shrink) *(.text.check) }
  .rodata : { *(.rodata) }
}
",
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let original = t.link_ok(
        "unrelaxed.elf",
        "_start",
        &[&object],
        &["--threads=1", "--no-relax", "-T", script],
    );
    assert!(sym_addr(&original, "far_datum") - sym_addr(&original, "__global_pointer$") > 2048);
    let mut previous = None;
    for threads in ["--threads=1", "--threads=8"] {
        let image = t.link_ok(
            "relaxed.elf",
            "_start",
            &[&object],
            &[threads, "-T", script],
        );
        assert!(sym_addr(&image, "far_datum") - sym_addr(&image, "__global_pointer$") < 2048);
        assert_eq!(
            sym_addr(&image, "shrink_end") - sym_addr(&image, "shrink"),
            2412
        );
        assert_eq!(
            sym_addr(&image, "check_end") - sym_addr(&image, "check"),
            36,
            "a target out of reach on the unrelaxed layout is not replanned"
        );
        assert_eq!(
            Command::new(qemu).arg(&image).status().unwrap().code(),
            Some(21)
        );
        let bytes = std::fs::read(&image).unwrap();
        if let Some(previous) = previous {
            assert_eq!(bytes, previous);
        }
        previous = Some(bytes);
    }
}

/// A shared library calls its own preemptible exports through their PLT
/// entries, so call relaxation must measure the distance to the PLT entry,
/// not to the definition: with 2 MiB of code between the call and the PLT,
/// and none between the call and the definition, a `jal` to the definition's
/// distance would land beyond its reach.
#[test]
fn shared_library_call_relaxation_measures_the_plt_entry() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let source = ".option norvc\n\
        .section .text.filler,\"ax\",@progbits\n.space 2*1024*1024\n\
        .section .text.caller,\"ax\",@progbits\n.globl caller\n.type caller,@function\n\
        caller:\ncall callee\nret\n\
        .section .text.callee,\"ax\",@progbits\n.globl callee\n.type callee,@function\n\
        callee:\nli a0,7\nret\n";
    let object = t.cc("plt-call.s", source, "medany");
    let image = t.link_ok("libcall.so", "0", &[&object], &["-shared"]);
    let sections = readelf_sections(&image);
    let (plt_start, plt_end) = sections[".plt"];
    let caller = sym_addr(&image, "caller");
    let insn = u32::from_le_bytes(read_at_va(&image, caller, 4).try_into().unwrap());
    // Relaxed or not, the call must reach the PLT entry.
    if insn & 0x7f == 0x6f {
        let imm = ((insn >> 31) & 1) << 20
            | ((insn >> 12) & 0xff) << 12
            | ((insn >> 20) & 1) << 11
            | ((insn >> 21) & 0x3ff) << 1;
        let target = caller.wrapping_add_signed(((imm << 11) as i32 >> 11) as i64);
        assert!(
            (plt_start..plt_end).contains(&target),
            "the relaxed call lands at {target:#x}, outside .plt {plt_start:#x}..{plt_end:#x}"
        );
    } else {
        assert_eq!(
            insn & 0x7f,
            0x17,
            "caller starts with neither jal nor auipc"
        );
    }
}

fn readelf_sections(image: &Path) -> std::collections::HashMap<String, (u64, u64)> {
    readelf_stdout(&["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let line = line.split_once(']')?.1;
            let fields: Vec<&str> = line.split_whitespace().collect();
            let addr = u64::from_str_radix(fields.get(2)?, 16).ok()?;
            let size = u64::from_str_radix(fields.get(4)?, 16).ok()?;
            Some((fields.first()?.to_string(), (addr, addr + size)))
        })
        .collect()
}

/// Relaxation plans once, as mold does. A call whose target is just beyond
/// `jal` reach on the unrelaxed layout stays `auipc`+`jalr`, even though the
/// 600 relaxed calls between the two bring the target into reach in the
/// final layout; every call that is in reach relaxes; and the program runs.
#[test]
fn relaxation_is_planned_once_on_the_unrelaxed_layout() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let Some((_, qemu)) = cross() else {
        eprintln!("skipping: RISC-V execution tools unavailable");
        return;
    };
    let t = R::new();
    let mut source = String::from(
        ".option norvc\n.text\n.globl _start, far_call, far_call_end, calls_end, far\n\
         _start:\nmv s0,zero\nfar_call:\ncall far\nfar_call_end:\n",
    );
    // The far call's target lies 4 bytes past `jal` reach while the 600
    // calls between the two still take 8 bytes each.
    for _ in 0..600 {
        source.push_str("call leaf\n");
    }
    source.push_str("calls_end:\nmv a0,s0\nli a7,93\necall\nleaf:\naddi s0,s0,1\nret\n");
    source.push_str(&format!(
        ".space {}\nfar:\nli s0,5\nret\n",
        (1 << 20) + 4 - (8 + 600 * 8 + 12 + 8)
    ));
    let object = t.cc("once.s", &source, "medany");
    let mut previous = None;
    for threads in ["--threads=1", "--threads=8"] {
        let image = t.link_ok("once.elf", "_start", &[&object], &[threads]);
        assert_eq!(
            sym_addr(&image, "calls_end") - sym_addr(&image, "far_call_end"),
            600 * 4,
            "every call in reach relaxes"
        );
        assert_eq!(
            sym_addr(&image, "far_call_end") - sym_addr(&image, "far_call"),
            8,
            "a call out of reach on the unrelaxed layout is not replanned"
        );
        assert!(sym_addr(&image, "far") - sym_addr(&image, "far_call") < 1 << 20);
        assert_eq!(
            Command::new(qemu).arg(&image).status().unwrap().code(),
            Some((5 + 600) & 0xff)
        );
        let bytes = std::fs::read(&image).unwrap();
        if let Some(previous) = previous {
            assert_eq!(bytes, previous);
        }
        previous = Some(bytes);
    }
}

/// A backward call is measured with both ends on the unrelaxed layout. The
/// 600 relaxed calls before its target move the call and the target back
/// alike, so a call 4 bytes out of `jal` reach stays out of reach: taking
/// the call's post-deletion position against the target's unrelaxed one
/// would have relaxed it to a `jal` that cannot be encoded.
#[test]
fn backward_call_is_measured_on_the_unrelaxed_layout() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let Some((_, qemu)) = cross() else {
        eprintln!("skipping: RISC-V execution tools unavailable");
        return;
    };
    let t = R::new();
    let mut source =
        String::from(".option norvc\n.text\n.globl _start, back, back_end\n_start:\nli s0,0\n");
    for _ in 0..600 {
        source.push_str("call leaf\n");
    }
    source.push_str(&format!(
        "call back\ntarget:\naddi s0,s0,5\nmv a0,s0\nli a7,93\necall\n\
         leaf:\naddi s0,s0,1\nret\n.space {}\nback:\ncall target\nback_end:\n",
        (1 << 20) + 4 - 24
    ));
    let object = t.cc("back.s", &source, "medany");
    let image = t.link_ok("back.elf", "_start", &[&object], &[]);
    assert_eq!(sym_addr(&image, "back_end") - sym_addr(&image, "back"), 8);
    assert_eq!(
        Command::new(qemu).arg(&image).status().unwrap().code(),
        Some((600 + 5) & 0xff)
    );
}

/// The single plan holds back what a distance can drift by, but a script can
/// move code by more: here an `ALIGN(1 MiB)` inside `.text` keeps the far
/// target where it was while 8,000 bytes of relaxed calls pull the caller
/// away from it. The writer must refuse the `jal` it can no longer encode
/// rather than write one that lands elsewhere; `--no-relax` links.
#[test]
fn relaxed_call_pushed_out_of_reach_by_a_script_is_refused() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let mut source =
        String::from(".option norvc\n.section .text.a,\"ax\"\n.globl _start\n_start:\nnop\n");
    for _ in 0..2000 {
        source.push_str("call leaf\n");
    }
    // Enough after the far call that `.text.a` still ends past the 1 MiB
    // boundary once relaxed, so `far` stays on the next one.
    source.push_str("call far\nli a7,93\necall\nleaf:\nret\n.space 16384\n");
    source.push_str(".section .text.b,\"ax\"\nfar:\nret\n");
    let object = t.cc("pushed.s", &source, "medany");
    // The far call sits 4 + 2000 * 8 bytes into `.text.a`, 4,112 bytes
    // inside `jal` reach of the second 1 MiB boundary.
    let start = 0x20_0000 - ((1 << 20) - 4096 - 16) - (4 + 2000 * 8);
    let script = t.path("pushed.ld");
    std::fs::write(
        &script,
        format!(
            "SECTIONS {{ . = {start:#x}; .text : {{ *(.text.a) . = ALIGN(0x100000); *(.text.b) }} }}\n"
        ),
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let (_, output) = t.link_with("pushed.elf", "_start", &[&object], &["-T", script]);
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        stderr.contains("cannot reach its target in the final layout"),
        "{stderr}"
    );
    let _ = t.link_ok(
        "pushed-norelax.elf",
        "_start",
        &[&object],
        &["-T", script, "--no-relax"],
    );
}

#[test]
fn icf_and_relaxation_share_folded_symbol_offsets() {
    if !tools() {
        return;
    }
    let t = R::new();
    let mut source = String::from(".option norvc\n");
    for name in ["a", "b"] {
        source.push_str(&format!(".section .text.{name},\"ax\",@progbits\n.globl {name},{name}_after\n{name}:\naddi sp,sp,-16\nsd ra,8(sp)\ncall leaf\n{name}_after:\naddi a0,a0,1\nld ra,8(sp)\naddi sp,sp,16\nret\n"));
    }
    source.push_str(".section .text.leaf,\"ax\",@progbits\nleaf: li a0,41\nret\n.section .text.start,\"ax\",@progbits\n.globl _start\n_start: call b\nli a7,93\necall\n");
    let object = t.cc("fold-relax.s", &source, "medlow");
    for relax in [true, false] {
        // --emit-relocs keeps folded symbols in .symtab, so b's values stay observable.
        let mut flags = vec!["--icf=all", "--emit-relocs"];
        if !relax {
            flags.push("--no-relax");
        }
        let image = t.link_ok(
            if relax { "relaxed" } else { "unrelaxed" },
            "_start",
            &[&object],
            &flags,
        );
        assert_eq!(sym_addr(&image, "a"), sym_addr(&image, "b"));
        assert_eq!(sym_addr(&image, "a_after"), sym_addr(&image, "b_after"));
        assert_eq!(
            sym_addr(&image, "a_after") - sym_addr(&image, "a"),
            if relax { 12 } else { 16 }
        );
        for qemu in ["qemu-riscv64-static", "qemu-riscv64"] {
            if let Ok(status) = Command::new(qemu).arg(&image).status() {
                assert_eq!(status.code(), Some(42));
                break;
            }
        }
    }
}

/// Relaxation decides per file whether a symbol's `lui` can go, from every
/// part of the file that touches it. A cold section ICF folds into another
/// file's copy runs that copy's low part: here the kept copy's file keeps
/// its `lui` (a `norelax` access elsewhere), so the folded file deleting its
/// own would leave the shared `lw` reading a dead register. Folded and kept
/// sections keep their parts unrelaxed instead.
#[test]
fn icf_folded_low_parts_keep_their_high_parts() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let flags = ["-march=rv64gc"];
    let main = t.clang(
        "icm.s",
        ".option relax\n.text\n.globl _start\n_start:\n.option push\n.option norelax\n\
         1: auipc gp, %pcrel_hi(__global_pointer$)\naddi gp, gp, %pcrel_lo(1b)\n.option pop\n\
         li a5, 0\ncall f2\nli a7, 93\necall\ncall f1\ncall g1\n",
        &flags,
    );
    let kept = t.clang(
        "ic1.s",
        ".option relax\n.text\n.globl f1\nf1:\nlui a5, %hi(X)\nj f1cold\n.globl g1\ng1:\n\
         .option push\n.option norelax\nlui a4, %hi(X)\nlw a0, %lo(X)(a4)\n.option pop\nret\n\
         .section .text.f1cold,\"ax\",@progbits\nf1cold:\nlw a0, %lo(X)(a5)\nret\n\
         .section .sdata,\"aw\",@progbits\n.globl X\nX: .word 42\n",
        &flags,
    );
    let folded = t.clang(
        "ic2.s",
        ".option relax\n.text\n.globl f2\nf2:\nlui a5, %hi(X)\nj f2cold\n\
         .section .text.f2cold,\"ax\",@progbits\nf2cold:\nlw a0, %lo(X)(a5)\nret\n",
        &flags,
    );
    let image = t.bald_ok(
        "icf-relax",
        &["-m", "elf64lriscv", "-static", "--icf=all"],
        &[&main, &kept, &folded],
    );
    let dis = objdump(&image, "f2");
    assert!(
        dis.contains("lui"),
        "f2 lost the lui its folded cold part needs:\n{dis}"
    );
    for qemu in ["qemu-riscv64-static", "qemu-riscv64"] {
        if let Ok(status) = Command::new(qemu).arg(&image).status() {
            assert_eq!(status.code(), Some(42));
            break;
        }
    }
}

/// TLS descriptors (`-mtls-dialect=desc`): a shared library keeps the
/// descriptor for the loader, and an executable relaxes each sequence to
/// local-exec — both the one-instruction form for a near variable and the
/// lui/addi form for one past 2 KiB of tp — and still computes the right
/// addresses.
#[test]
fn tls_descriptors_are_kept_in_libraries_and_relaxed_in_executables() {
    let Some((gcc, qemu)) = cross() else {
        eprintln!("skipping: no riscv64 cross toolchain or qemu");
        return;
    };
    if !tools() {
        eprintln!("skipping: llvm/clang tools not available");
        return;
    }
    let t = R::new();
    let source = t.path("tlsdesc.c");
    std::fs::write(
        &source,
        r#"
#include <stdio.h>
__thread int near_tv = 5;
__thread char pad[4096] = {1};
__thread int far_tv = 9;
int main(void) {
    printf("%d %d %d\n", near_tv, far_tv, pad[0]);
    return near_tv + far_tv == 14 ? 0 : 1;
}
"#,
    )
    .unwrap();
    let object = t.path("tlsdesc.o");
    let compiled = Command::new("clang")
        .args([
            "--target=riscv64-linux-gnu",
            "-march=rv64gc",
            "-O1",
            "-fPIC",
            "-mtls-dialect=desc",
            "-c",
        ])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    if !compiled.status.success() {
        eprintln!("skipping: clang cannot emit RISC-V TLS descriptors");
        return;
    }
    let bdir = t.bald_dir("bdir");
    for mode in ["-static", "-pie"] {
        let exe = t.path(&format!("tlsdesc{mode}"));
        let link = Command::new(gcc)
            .arg(format!("-B{}", bdir.display()))
            .arg(mode)
            .arg("-o")
            .arg(&exe)
            .arg(&object)
            .output()
            .unwrap();
        assert!(
            link.status.success(),
            "{mode}: {}",
            String::from_utf8_lossy(&link.stderr)
        );
        let run = Command::new(qemu)
            .env("QEMU_LD_PREFIX", "/usr/riscv64-linux-gnu")
            .arg(&exe)
            .output()
            .unwrap();
        assert_eq!(run.status.code(), Some(0), "{mode}: {run:?}");
        assert_eq!(String::from_utf8_lossy(&run.stdout), "5 9 1\n");
    }
    let library = t.path("libtlsdesc.so");
    let link = Command::new(gcc)
        .arg(format!("-B{}", bdir.display()))
        .arg("-shared")
        .arg("-o")
        .arg(&library)
        .arg(&object)
        .output()
        .unwrap();
    assert!(link.status.success());
    let text = readelf_stdout(&["-rW"], &library);
    // Older readelf names type 12 only by number.
    assert!(
        text.lines().any(|line| {
            line.contains("R_RISCV_TLSDESC")
                || line
                    .split_whitespace()
                    .nth(1)
                    .is_some_and(|info| info.ends_with("0000000c"))
        }),
        "{text}"
    );
}

#[test]
fn alignment_padding_refuses_malformed_runs() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    for target in ["riscv32-linux-gnu", "riscv64-linux-gnu"] {
        for (name, directives) in [
            ("negative", ".reloc 0,R_RISCV_ALIGN,-4"),
            ("large", ".reloc 0,R_RISCV_ALIGN,0x7ffffffe"),
            ("past-end", ".reloc 8,R_RISCV_ALIGN,30"),
            ("bad-offset", ".reloc 100,R_RISCV_ALIGN,0"),
            ("odd-padding", ".reloc 0,R_RISCV_ALIGN,3"),
            ("odd-offset", ".reloc 1,R_RISCV_ALIGN,2"),
            ("short", ".reloc 2,R_RISCV_ALIGN,4"),
            (
                "overlap",
                ".reloc 0,R_RISCV_ALIGN,14\n.reloc 2,R_RISCV_ALIGN,6",
            ),
        ] {
            let stem = format!("{target}-{name}");
            let source = format!(
                ".option norelax\n.text\n.p2align 4\n.globl _start\n_start:\n\
                 {directives}\n.rept 8\n nop\n.endr\n"
            );
            let object = t.clang(&format!("{stem}.s"), &source, &["-target", target]);
            let (partial, produced) = t.bald(&format!("{stem}.partial"), &["-r"], &[&object]);
            if !produced.status.success() {
                let error = String::from_utf8_lossy(&produced.stderr);
                assert!(
                    name == "bad-offset" && error.contains("relocation offset"),
                    "{error}"
                );
            }
            for (stage, input) in [("direct", &object), ("partial", &partial)] {
                if stage == "partial" && !produced.status.success() {
                    continue;
                }
                let (_, result) = t.bald(
                    &format!("{stem}.{stage}.out"),
                    &["--relax", "-e", "_start"],
                    &[input],
                );
                let error = String::from_utf8_lossy(&result.stderr);
                assert!(
                    !result.status.success()
                        && (error.contains("R_RISCV_ALIGN")
                            || name == "bad-offset" && error.contains("relocation offset"))
                        && !error.contains("panicked"),
                    "{stem}.{stage}: {error}"
                );
            }
        }
        // Debug padding is not visited by the executable-section planner.
        // A deletion elsewhere still makes the writer interpret ALIGN.
        let object = t.clang(
            &format!("{target}-debug-padding.s"),
            ".text\n.globl _start\n_start:\n call leaf\nleaf: ret\n\
             .section .debug_pad,\"\",@progbits\n\
             .reloc 0,R_RISCV_ALIGN,-4\n.space 16\n",
            &["-target", target],
        );
        let partial = t.bald_ok(&format!("{target}-debug.partial"), &["-r"], &[&object]);
        for input in [&object, &partial] {
            let (_, result) = t.bald("debug.elf", &["--relax", "-e", "_start"], &[input]);
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(
                !result.status.success()
                    && error.contains("R_RISCV_ALIGN")
                    && !error.contains("panicked"),
                "{target}: {error}"
            );
        }
    }
}

#[test]
fn branch_displacements_preserve_halfword_alignment() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    for target in ["riscv32-linux-gnu", "riscv64-linux-gnu"] {
        for (name, rtype, instruction) in [
            ("branch", "R_RISCV_BRANCH", ".4byte 0x00050063"),
            ("jal", "R_RISCV_JAL", ".4byte 0x0000006f"),
            ("cb", "R_RISCV_RVC_BRANCH", ".2byte 0xc101"),
            ("cj", "R_RISCV_RVC_JUMP", ".2byte 0xa001"),
        ] {
            // Target offsets and relocation addends can each introduce an odd
            // displacement. A partial link must retain the check for its consumer.
            for (offset, addend) in [(3, 0), (2, 1), (2, -1), (2, 0)] {
                let stem = format!("{target}-{name}-{offset}-{addend}");
                let source = format!(
                    ".option norelax\n.text\n.globl _start\n_start:\n\
                     .reloc _start,{rtype},target+({addend})\n{instruction}\n\
                     .globl target\n.set target,_start+{offset}\n"
                );
                let object = t.clang(&format!("{stem}.s"), &source, &["-target", target]);
                let partial = t.bald_ok(&format!("{stem}.partial"), &["-r"], &[&object]);
                for (stage, input) in [("direct", &object), ("partial", &partial)] {
                    let (_, result) = t.bald(
                        &format!("{stem}.{stage}.out"),
                        &["--no-relax", "-e", "_start"],
                        &[input],
                    );
                    if addend == 0 && offset == 2 {
                        assert!(
                            result.status.success(),
                            "{stem}.{stage}: {}",
                            String::from_utf8_lossy(&result.stderr)
                        );
                    } else {
                        let error = String::from_utf8_lossy(&result.stderr);
                        assert!(
                            !result.status.success() && error.contains("not 2-byte aligned"),
                            "{stem}.{stage}: {error}"
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn thirty_two_bit_fields_refuse_values_that_do_not_fit() {
    // Instruction fields must reach their targets. R_RISCV_32 data words
    // deliberately truncate in both GNU ld and LLD (F1486).
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let far = |name: &str, body: &str| {
        let src = format!(
            ".option norelax\n .text\n .globl _start\n_start:\n{body}\n ret\n \
             .section .fartext,\"ax\"\nfarf: ret\n .section .fardata,\"aw\"\nfarv: .word 1\n"
        );
        t.cc(name, &src, "medany")
    };
    let place = [
        "--section-start=.fartext=0x300000000",
        "--section-start=.fardata=0x380000000",
    ];
    let near = [
        "--section-start=.fartext=0x7fff0000",
        "--section-start=.fardata=0x7fff8000",
    ];
    for (name, body, rtype) in [
        ("call.s", " call farf", 19),
        ("lla.s", " lla t0, farv", 23),
        ("pcrel.s", " .reloc ., R_RISCV_32_PCREL, farv\n .word 0", 57),
    ] {
        let object = far(name, body);
        let (_, out) = t.link_with(&format!("{name}.far"), "_start", &[&object], &place);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success()
                && stderr.contains(&format!("riscv relocation {rtype} against `far"))
                && stderr.contains("is out of range"),
            "{name}: {stderr}"
        );
        t.link_ok(&format!("{name}.near"), "_start", &[&object], &near);
    }

    let object = far("word.s", " .data\n .globl word\nword: .word farv");
    let lld = t.path("ld.lld");
    make_file_link(env!("CARGO_BIN_EXE_bald"), &lld).unwrap();
    for (name, mut linker) in [
        ("gnu", Command::new(env!("CARGO_BIN_EXE_bald"))),
        ("lld", Command::new(&lld)),
        ("reference", reference_lld(Flavor::LdLld)),
    ] {
        let image = t.path(&format!("word-{name}"));
        output_ok(
            linker.args(place).arg(&object).arg("-o").arg(&image),
            "link truncating R_RISCV_32",
        );
        assert_eq!(
            read_at_va(&image, sym_addr(&image, "word"), 4),
            (sym_addr(&image, "farv") as u32).to_le_bytes()
        );
    }

    // Debug data keeps truncating, as GNU ld, lld and mold do: a DWARF32
    // R_RISCV_32 naming code above 4 GiB must not fail the link.
    let object = far(
        "debug.s",
        " .section .debug_info,\"\",@progbits\n .word farf",
    );
    t.link_ok("debug.far", "_start", &[&object], &place);

    // lui's %hi of 0x7ffff800 rounds up to 0x80000, which RV64 sign-extends
    // to -2 GiB; 0x7ffff7ff is the last address a lui/addi pair reaches.
    let object = t.cc(
        "lui.s",
        " .text\n .globl _start\n_start:\n lui t0, %hi(absym)\n addi t0, t0, %lo(absym)\n ret\n",
        "medlow",
    );
    let (_, out) = t.link_with(
        "lui.far",
        "_start",
        &[&object],
        &["--defsym=absym=0x7ffff800"],
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        !out.status.success() && stderr.contains("does not fit a 32-bit %hi/%lo pair"),
        "{stderr}"
    );
    for (value, expected) in [
        ("absym=0x7ffff7ff", 0x7fff_f7ff),
        ("absym=0xffffffff80000000", -0x8000_0000),
    ] {
        let exe = t.link_ok(
            "lui.near",
            "_start",
            &[&object],
            &[&format!("--defsym={value}")],
        );
        let (lui, addi) = (
            insn_at(&exe, sym_addr(&exe, "_start")),
            insn_at(&exe, sym_addr(&exe, "_start") + 4),
        );
        assert_eq!(
            sext(lui & 0xffff_f000, 32) + lo_i(addi),
            expected,
            "{value}"
        );
    }
}

#[test]
fn position_independent_outputs_refuse_what_no_dynamic_relocation_can_fix() {
    // No dynamic relocation fills a lui/addi pair or a 32-bit word, an
    // auipc cannot reach a fixed address from a moving image, and
    // local-exec TLS offsets exist only in the executable: ld.lld, GNU ld
    // and mold refuse these in a PIE or a shared library. Each object links
    // as a position-dependent executable.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    // Defined apart, or the assembler folds the fixed value in.
    let ext = t.cc(
        "ext.s",
        " .data\n .globl ext\next: .long 0\n .globl abs1\n abs1 = 0x5000\n",
        "medany",
    );
    for (name, src, mode, error) in [
        (
            "hi.s",
            " lui a0, %hi(var)\n lw a0, %lo(var)(a0)\n ret\n .data\nvar: .long 0\n",
            "-pie",
            "R_RISCV_HI20 against `var` cannot be used in a position-independent output",
        ),
        (
            "hi-shared.s",
            " lui a0, %hi(ext)\n lw a0, %lo(ext)(a0)\n ret\n",
            "-shared",
            "R_RISCV_HI20 against `ext` cannot be used",
        ),
        (
            "word.s",
            " ret\n .data\n .globl var\nvar: .long 0\n .word var\n",
            "-pie",
            "R_RISCV_32 against `var` cannot be used in a position-independent output",
        ),
        (
            "tprel.s",
            " lui a0, %tprel_hi(tv)\n add a0, a0, tp, %tprel_add(tv)\n lw a0, %tprel_lo(tv)(a0)\n ret\n .section .tdata,\"awT\",@progbits\n .globl tv\ntv: .long 3\n",
            "-shared",
            "R_RISCV_TPREL_HI20 against `tv` cannot be used in a shared library",
        ),
        (
            "abs.s",
            " lla a0, abs1\n ret\n",
            "-pie",
            "R_RISCV_PCREL_HI20 cannot refer to absolute symbol `abs1`",
        ),
    ] {
        let src = format!(".option norelax\n .text\n .globl f\nf:\n{src}");
        let object = t.cc(name, &src, "medany");
        let (_, out) = t.bald(&format!("{name}.out"), &[mode], &[&object, &ext]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(error),
            "{name} {mode}: {stderr}"
        );
        t.link_ok(&format!("{name}.exe"), "f", &[&object, &ext], &[]);
    }

    // GNU binds this direct PC-relative reference locally (F1608);
    // LLD still requires a non-preemptible definition.
    let object = t.cc(
        "preempt.s",
        ".option norelax\n.text\n.globl f\nf: lla a0,var\nret\n.data\n.globl var\nvar: .long 0\n",
        "medany",
    );
    t.bald_ok("preempt-gnu.so", &["-shared"], &[&object]);
    let lld = t.path("ld.lld");
    make_file_link(env!("CARGO_BIN_EXE_bald"), &lld).unwrap();
    let output = Command::new(&lld)
        .arg("-shared")
        .arg(&object)
        .arg("-o")
        .arg(t.path("preempt-lld.so"))
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("cannot bind to a preemptible symbol"),
        "{output:?}"
    );

    // What a PIC image can carry out: a fixed value in a 32-bit word or
    // through the GOT, and auipc to a symbol the library binds itself.
    let fine = t.cc(
        "fine.s",
        " .text\n .globl f\nf:\n .option pic\n la a0, abs1\n .option nopic\n lla a1, hid\n ret\n .data\n .globl hid\n .hidden hid\nhid: .long 0\n .word abs1\n",
        "medany",
    );
    for mode in ["-pie", "-shared"] {
        let image = t.bald_ok(&format!("fine{mode}"), &[mode, "-e", "f"], &[&fine, &ext]);
        let relocs = readelf_stdout(&["-rW"], &image);
        assert!(
            !relocs
                .lines()
                .any(|l| l.contains("RELATIVE") && l.ends_with("5000")),
            "abs1's GOT slot must not move with the image:\n{relocs}"
        );
    }
}

/// An undefined weak symbol is 0, more than 2 GiB from code linked at
/// 0x90000000. As GNU ld does in a position-dependent image, its `lla`'s
/// `auipc` becomes `lui` (so the pair yields 0) and its `call` becomes
/// `jalr ra, 0(zero)`, instead of a range error.
#[test]
fn undefined_weak_references_from_high_code_resolve_to_zero() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let object = t.cc(
        "weak.s",
        ".weak wf, wv\n.globl _start\n.text\n_start:\nlla a0, wv\nbeqz a0, 1f\n\
         call wf\n1: li a7, 93\necall\n",
        "medany",
    );
    for relax in ["--relax", "--no-relax"] {
        let image = t.link_ok(
            "weak.elf",
            "_start",
            &[&object],
            &["-static", "-Ttext=0x90000000", relax],
        );
        let code = String::from_utf8_lossy(
            &Command::new("llvm-objdump")
                .arg("-d")
                .arg(&image)
                .output()
                .unwrap()
                .stdout,
        )
        .into_owned();
        assert!(code.contains("lui\ta0, 0x0"), "{code}");
        // LLVM 22 prints RISC-V raw instructions as words rather than bytes.
        assert!(
            code.lines().any(|line| {
                line.contains("jalr\tzero")
                    && (line.contains("e7 00 00 00") || line.contains("000000e7"))
            }),
            "{code}"
        );
        // The `lla` yields 0, so the program skips the call and exits 0.
        if let Some((_, qemu)) = cross() {
            let status = Command::new(qemu).arg(&image).status().unwrap();
            assert_eq!(status.code(), Some(0), "{status:?}");
        }
    }
}

/// `R_RISCV_ALIGN` padding is not optional: `--no-relax` only turns off the
/// optional relaxations, and GNU ld and lld still delete the NOPs a
/// relaxed call before the padding no longer needs. Both widths, with code
/// placed so the shrunken call would misalign `al64` if the padding stayed.
#[test]
fn no_relax_still_shrinks_alignment_padding() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let src = ".option relax\n.text\n.globl _start\n_start:\nlla a0, al64\n\
               andi a0, a0, 63\nli a7, 93\necall\nnop\n.p2align 6\n.globl al64\n\
               al64: ret\n";
    for (march, abi) in [("rv64gc", "lp64"), ("rv32gc", "ilp32")] {
        let t = R::new();
        let object = t.cc_abi("align.s", src, march, abi);
        for relax in ["--relax", "--no-relax"] {
            let image = t.link_ok("align.elf", "_start", &[&object], &["-static", relax]);
            let at = sym_addr(&image, "al64");
            assert_eq!(at % 64, 0, "{march} {relax}: al64 at {at:#x}");
            if march == "rv64gc"
                && let Some((_, qemu)) = cross()
            {
                let status = Command::new(qemu).arg(&image).status().unwrap();
                assert_eq!(status.code(), Some(0), "{march} {relax}: {status:?}");
            }
        }
        // A relocatable link still relaxes nothing: the padding and its
        // relocation stay for the final link.
        let partial = t.bald_ok("align.r.o", &["-r", "--no-relax"], &[&object]);
        assert!(readelf_stdout(&["-r"], &partial).contains("R_RISCV_ALIGN"));
    }
}

/// `f@plt - .` (R_RISCV_PLT32) and `s@gotpcrel` (R_RISCV_GOT32_PCREL) data
/// words, as ld.lld links them: the program decodes both and exits 0 when
/// the first reaches `f_far` and the second a GOT slot holding `s1`.
#[test]
fn plt32_and_got32_pcrel_words_resolve() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let object = t.cc_abi(
        "words.s",
        ".text\n.globl _start\n_start:\nlla a0, pt\nlw a1, 0(a0)\nadd a1, a1, a0\n\
         lla a2, f_far\nsub a3, a1, a2\nlw a4, 4(a0)\naddi a5, a0, 4\nadd a4, a4, a5\n\
         ld a4, 0(a4)\nlla a5, s1\nsub a4, a4, a5\nor a0, a3, a4\nli a7, 93\necall\n\
         .globl f_far\nf_far: ret\n.data\n.globl pt\npt: .reloc ., R_RISCV_PLT32, f_far\n.word 0\n\
         .reloc ., R_RISCV_GOT32_PCREL, s1\n.word 0\n.globl s1\ns1: .quad 5\n",
        "rv64gc",
        "lp64",
    );
    for flags in [&["-static"][..], &["-pie"][..]] {
        let image = t.link_ok("words.elf", "_start", &[&object], flags);
        let pt = sym_addr(&image, "pt");
        let word = |at: u64| i32::from_le_bytes(read_at_va(&image, at, 4).try_into().unwrap());
        let plt = pt.wrapping_add_signed(word(pt).into());
        assert_eq!(plt, sym_addr(&image, "f_far"), "{flags:?}");
        let slot = (pt + 4).wrapping_add_signed(word(pt + 4).into());
        if flags == ["-static"] {
            let held = u64::from_le_bytes(read_at_va(&image, slot, 8).try_into().unwrap());
            assert_eq!(held, sym_addr(&image, "s1"), "slot {slot:#x}");
        }
        if flags == ["-static"]
            && let Some((_, qemu)) = cross()
        {
            let status = Command::new(qemu).arg(&image).status().unwrap();
            assert_eq!(status.code(), Some(0), "{status:?}");
        }
    }
}

/// A `lui` (or `lui`/`add tp`) can feed a low part in another section: a
/// hot/cold split jumps to the cold part with the register still live. The
/// high part may only go if every low part for the symbol, in any of the
/// file's sections, is rewritten with it — as GNU ld relaxes them all, or,
/// when one of them cannot be relaxed, none.
#[test]
fn split_low_parts_relax_with_their_high_part_or_not_at_all() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    for (name, cold_relax, relaxed) in [("split", "", true), ("pinned", ".option norelax", false)] {
        let t = R::new();
        let source = format!(
            r#"
.option relax
.section .sdata,"aw",@progbits
.globl var
.p2align 2
var: .word 41
.section .tbss,"awT",@nobits
.p2align 2
.globl tv
tv: .zero 4
.section .text.hot,"ax",@progbits
.globl _start
_start:
.option push
.option norelax
1: auipc gp, %pcrel_hi(__global_pointer$)
addi gp, gp, %pcrel_lo(1b)
.option pop
lui a5, %hi(var)
lw a0, %lo(var)(a5)
lui a4, %tprel_hi(tv)
add a4, a4, tp, %tprel_add(tv)
lw a2, %tprel_lo(tv)(a4)
j cold
.section .text.unlikely,"ax",@progbits
.globl cold
cold:
{cold_relax}
lw a1, %lo(var)(a5)
lw a3, %tprel_lo(tv)(a4)
li a7, 93
ecall
"#
        );
        let o = t.clang(&format!("{name}.s"), &source, &["-march=rv64gc"]);
        let exe = t.link_ok(&format!("{name}.elf"), "_start", &[&o], &[]);
        let hot = objdump(&exe, "_start");
        let cold = sym_addr(&exe, "cold");
        let (var_access, tls_access) = (insn_at(&exe, cold), insn_at(&exe, cold + 4));
        let base = |insn: u32| (insn >> 15) & 0x1f;
        assert_eq!(hot.contains("\tlui\t"), !relaxed, "{name}:\n{hot}");
        if relaxed {
            let gp = sym_addr(&exe, "__global_pointer$") as i64;
            assert_eq!(base(var_access), 3, "{name}: cold access is not off gp");
            assert_eq!((gp + lo_i(var_access)) as u64, sym_addr(&exe, "var"));
            assert_eq!(base(tls_access), 4, "{name}: cold access is not off tp");
            assert_eq!(lo_i(tls_access) as u64, sym_addr(&exe, "tv"));
        } else {
            assert_eq!(base(var_access), 15, "{name}: cold access lost a5");
            assert_eq!(base(tls_access), 14, "{name}: cold access lost a4");
            assert!(hot.contains("\tadd\ta4, a4, tp"), "{name}:\n{hot}");
        }
    }
}

/// An object without `Tag_RISCV_stack_align` imposes no stack alignment, as
/// in GNU ld and lld: it links beside one asking for 8 (RVE) or 32, and a
/// `-r` of tagless objects writes no tag. Explicit values must still agree.
#[test]
fn a_missing_stack_alignment_attribute_imposes_none() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let object = |name: &str, attribute: &str| {
        let source = format!("{attribute}\n.text\n.globl {name}\n{name}: ret\n");
        t.clang(&format!("{name}.s"), &source, &["-march=rv64gc"])
    };
    let plain = object("plain", "");
    let eight = object("eight", ".attribute stack_align, 8");
    let wide = object("wide", ".attribute stack_align, 32");
    let sixteen = object("sixteen", ".attribute stack_align, 16");
    // GNU readelf prints `Tag_RISCV_stack_align: 8-bytes`, llvm-readelf
    // `Description: Stack alignment is 8-bytes`.
    let stack_align = |image: &Path| {
        readelf_stdout(&["-A"], image)
            .lines()
            .find(|line| line.contains("stack_align: ") || line.contains("Stack alignment is "))
            .map(str::to_owned)
    };
    for (name, other, want) in [("eight", &eight, "8-bytes"), ("wide", &wide, "32-bytes")] {
        let exe = t.link_ok(name, "plain", &[&plain, other], &[]);
        let found = stack_align(&exe);
        assert!(
            found.as_ref().is_some_and(|line| line.contains(want)),
            "{name}: {found:?}"
        );
    }
    let partial = t.link_ok("partial.o", "plain", &[&plain], &["-r"]);
    assert_eq!(stack_align(&partial), None);
    let (_, conflict) = t.link("conflict", "plain", &[&eight, &sixteen]);
    assert!(!conflict.status.success(), "8 and 16 were accepted");
}

/// Each LOAD's permissions, in order, as `readelf -lW` prints them.
fn load_flags(t: &Cross, name: &str) -> Vec<String> {
    t.readelf(&["-l"], name)
        .lines()
        .filter(|line| line.trim_start().starts_with("LOAD"))
        .map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            fields[6..fields.len() - 1].concat()
        })
        .collect()
}

/// binutils turns `-z separate-code` on by default only for x86 Linux
/// (ld/configure.tgt), so GNU ld for riscv64 maps the headers, code and
/// read-only data with one R+X LOAD and the data with an RW one. bald's GNU
/// personality follows that per-target default, and `-z separate-code`
/// still separates them as GNU ld does; every image runs.
#[test]
fn default_separate_code_follows_gnu_ld_per_target() {
    let Some(t) = Cross::glibc(
        "riscv64-linux-gnu-",
        &["qemu-riscv64-static", "qemu-riscv64"],
        "/usr/riscv64-linux-gnu",
        false,
        "skipping: no riscv64 cross toolchain, sysroot or qemu",
    ) else {
        return;
    };
    t.write(
        "m.c",
        "#include <stdio.h>\nstatic const char msg[] = \"ro\";\nint rw = 41;\n\
         int main(void) { printf(\"%s %d\\n\", msg, rw + 1); return 0; }\n",
    );
    t.cc(&["-O1", "-c", "m.c", "-o", "m.o"]);
    for (extra, want) in [
        (&["-static"][..], &["RE", "RW"][..]),
        (
            &["-static", "-Wl,-z,separate-code"],
            &["R", "RE", "R", "RW"],
        ),
        (&["-static", "-Wl,-z,noseparate-code"], &["RE", "RW"]),
        (&[], &["RE", "RW"]),
    ] {
        t.gnu(&[&["m.o", "-o", "gnu"], extra].concat());
        t.cc(&[&["m.o", "-o", "bald"], extra].concat());
        assert_eq!(load_flags(&t, "gnu"), want, "GNU ld {extra:?}");
        assert_eq!(load_flags(&t, "bald"), want, "bald {extra:?}");
        t.expect("bald", "ro 42\n");
    }
}

#[test]
fn numeric_defsym_does_not_freeze_relaxed_alias() {
    if !tools() {
        return;
    }
    let t = R::new();
    let object = t.cc("alias.s", ".text\n.globl _start,w_target\n_start: call foo\ncall foo\ncall ds_fn\nli a7,93\necall\nfoo: ret\nw_target: li a0,42\nret\n", "medany");
    let image = t.link_ok(
        "alias",
        "_start",
        &[&object],
        &["--defsym=ds_abs=0x1234", "--defsym=ds_fn=w_target"],
    );
    assert_eq!(sym_addr(&image, "ds_fn"), sym_addr(&image, "w_target"));
}

#[test]
fn gnu_symbolic_functions_binds_got_only_ifunc() {
    if !tools() {
        return;
    }
    let t = R::new();
    let object = t.clang("ifunc_got.s", ".text\n.globl get,ifn\n.type ifn,@gnu_indirect_function\nifn: ret\nget: auipc a0,%got_pcrel_hi(ifn)\nld a0,%pcrel_lo(get)(a0)\nret\n", &["-fPIC"]);
    let image = t.bald_ok(
        "ifunc_got.so",
        &["-shared", "-Bsymbolic-functions"],
        &[&object],
    );
    let relocs = readelf_stdout(&["-rW"], &image);
    assert!(relocs.contains("R_RISCV_IRELATIVE"), "{relocs}");
    assert!(
        !relocs
            .lines()
            .any(|line| line.contains("R_RISCV_64") && line.contains("ifn")),
        "{relocs}"
    );
}
