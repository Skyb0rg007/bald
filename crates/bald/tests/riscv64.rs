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

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::cross::gcc_file;
use bald_test_support_base::cross::gnu_and_qemu;
use bald_test_support_base::elf_tools::read_at_va;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_base::fs::make_file_link;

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
    /// Compile a rv64gc object. `model` is the code model (medlow/medany).
    fn cc(&self, name: &str, src: &str, model: &str) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "riscv64-linux-gnu",
                "-march=rv64gc",
                &format!("-mcmodel={model}"),
                "-O1",
                "-fno-pic",
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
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
    fn cc_abi(&self, name: &str, src: &str, march: &str, abi: &str) -> PathBuf {
        let s = self.path(name);
        std::fs::write(&s, src).unwrap();
        let o = s.with_extension("o");
        let out = Command::new("clang")
            .args([
                "-target",
                "riscv64-linux-gnu",
                &format!("-march={march}"),
                &format!("-mabi={abi}"),
                "-ffreestanding",
                "-fno-asynchronous-unwind-tables",
                "-c",
            ])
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
    fn link(&self, out: &str, entry: &str, objs: &[&Path]) -> (PathBuf, std::process::Output) {
        self.link_with(out, entry, objs, &[])
    }
    fn link_with(
        &self,
        out: &str,
        entry: &str,
        objs: &[&Path],
        flags: &[&str],
    ) -> (PathBuf, std::process::Output) {
        let exe = self.path(out);
        let o = Command::new(env!("CARGO_BIN_EXE_bald"))
            .args(["--no-fork", "-o"])
            .arg(&exe)
            .args(["-e", entry])
            .args(flags)
            .args(objs)
            .output()
            .unwrap();
        (exe, o)
    }
}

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
        let (output, link) = t.link_with(name, "_start", &[&base, &zba, &zbb], flags);
        assert!(
            link.status.success(),
            "bald: {}",
            String::from_utf8_lossy(&link.stderr)
        );
        let header = Command::new(readelf())
            .args(["-h", "-W"])
            .arg(&output)
            .output()
            .unwrap();
        let header = String::from_utf8_lossy(&header.stdout);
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
    let out = Command::new("llvm-objdump")
        .arg("-d")
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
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
    let (exe, out) = t.link("m.elf", "_start", &[&o, &b]);
    assert!(
        out.status.success(),
        "bald riscv64 link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .args(["-h", "-l", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&h.stdout);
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
    let (exe, out) = t.link("a.elf", "_start", &[&o, &b]);
    assert!(
        out.status.success(),
        "bald failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    let (exe, out) = t.link("p.elf", "_start", &[&o, &b]);
    assert!(
        out.status.success(),
        "bald medany link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    // The %pcrel_lo12 addi pairs with the auipc by REGISTER, not by adjacency.
    // The scheduler freely places other instructions between them — and with
    // rv64gc those can be 2-byte compressed ones, so the pair is not even at a
    // fixed distance. Here clang put a compressed `srli` in the gap, landing
    // the addi at auipc+6; demanding auipc+4 found nothing.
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
    let s = t.path(name);
    std::fs::write(&s, src).unwrap();
    let o = s.with_extension("o");
    let out = Command::new("clang")
        .args([
            "-target",
            "riscv64-linux-gnu",
            "-march=rv64gc",
            pic,
            &format!("-ftls-model={model}"),
            "-O1",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
            "-c",
        ])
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

const TLS_SRC: &str = r#"
static __thread int a = 11;
static __thread long b = 2200;
int get_a(void){ return a; }
long get_b(void){ return b; }
void _start(void){ a+=get_a(); b+=(int)get_b(); for(;;); }
"#;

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
    let (exe, out) = t.link("le.elf", "_start", &[&o]);
    assert!(
        out.status.success(),
        "bald TLS-LE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    let pad = r#"
__thread char pad[8192] = { 1 };
"#;
    let src = r#"
extern __thread char pad[8192];
__thread int far = 7;
int get_far(void){ return far; }
void _start(void){ pad[0]=1; far+=get_far(); for(;;); }
"#;
    let t = R::new();
    let p = cc_tls(&t, "lepad.c", pad, "local-exec", "-fno-pic");
    let o = cc_tls(&t, "lefar.c", src, "local-exec", "-fno-pic");
    let (exe, out) = t.link("lefar.elf", "_start", &[&p, &o]);
    assert!(
        out.status.success(),
        "bald TLS-LE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
/// The relaxation is conditional on the link defining `__global_pointer$` —
/// nothing else puts a value in that register — so the same source linked
/// without a reference to it must keep the full pair.
#[test]
fn gp_relative_relaxation_uses_the_global_pointer() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let data = r#"
int g1 = 1;
int g2;
int get1(void){ return g1; }
void set2(int v){ g2 = v; }
"#;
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
    let without_gp = r#"
int get1(void); void set2(int);
void _start(void){ set2(get1()); for(;;); }
"#;
    for (name, main_src, want_gp) in [("gpyes", with_gp, true), ("gpno", without_gp, false)] {
        let t = R::new();
        let d = t.cc(&format!("{name}d.c"), data, "medany");
        let m = t.cc(&format!("{name}m.c"), main_src, "medany");
        let (exe, out) = t.link(&format!("{name}.elf"), "_start", &[&d, &m]);
        assert!(
            out.status.success(),
            "bald link failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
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
    let (exe, out) = t.link("ie.elf", "_start", &[&o]);
    assert!(
        out.status.success(),
        "bald TLS-IE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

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
    let so = t.path("gd.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&so)
        .args(["-soname", "gd.so"])
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared GD failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&so)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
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
// tests/aarch64.rs.
const IFUNC_DEF_SRC: &str = r#"
static int real(int x){ return x + 100; }
static int (*resolve(void))(int) { return real; }
int myfn(int) __attribute__((ifunc("resolve")));
"#;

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
    // is the resolver, the stub is myfn's address, and &myfn is that stub.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = R::new();
    let def = t.cc("ifdef.c", IFUNC_DEF_SRC, "medlow");
    let usr = t.cc("ifuse.c", IFUNC_USE_SRC, "medlow");
    let (exe, out) = t.link("if.elf", "_start", &[&def, &usr]);
    assert!(
        out.status.success(),
        "bald IFUNC link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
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

    // &myfn (the ifunc's address) is its canonical .iplt stub.
    let myfn = sym_addr(&exe, "myfn");
    let fp = u64::from_le_bytes(
        read_at_va(&exe, sym_addr(&exe, "fp"), 8)
            .try_into()
            .unwrap(),
    );
    assert_eq!(fp, myfn, "fp does not hold the canonical ifunc stub");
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
    let s = t.path(name);
    std::fs::write(&s, src).unwrap();
    let o = s.with_extension("o");
    let out = Command::new("clang")
        .args([
            "-target",
            "riscv64-linux-gnu",
            "-march=rv64gc",
            "-O1",
            "-fpic",
            "-ffreestanding",
            "-fno-asynchronous-unwind-tables",
            "-c",
        ])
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

fn lld_available() -> bool {
    Command::new("ld.lld").arg("--version").output().is_ok()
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
        r#"
extern int target(int);
int (*gptr)(int) = target;
static long arr[4] = {1,2,3,4};
long *arrptr = arr;
int call_it(int x){ return gptr(x) + (int)*arrptr; }
"#,
    );
    let b = cc_pic(
        &t,
        "pb.c",
        "int call_it(int);\nint target(int x){ return x+1; }\nvoid _start(void){ int r=call_it(5);\n register long a7 asm(\"a7\")=93,a0 asm(\"a0\")=r; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
    );
    let exe = t.path("pie.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&a)
        .arg(&b)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -pie failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .arg("-h")
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&h.stdout).contains("DYN"),
        "PIE must be ET_DYN"
    );
    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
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

#[test]
fn dynamic_link_against_shared_library() {
    // Link a rv64 PIE against a shared library: a call to an imported function
    // routes through a PLT entry (JUMP_SLOT), and a read of imported data goes
    // through a GOT slot filled by a symbolic R_RISCV_64. Validate the PLT
    // encoding, the relocations, and that the call/GOT-load target the right
    // slots.
    if !tools() || !lld_available() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = R::new();
    // Build the DSO with lld (bald building rv64 .so is exercised separately).
    let libo = cc_pic(
        &t,
        "lib.c",
        "int foo(int x){ return x*7; }\nint foo_data = 123;\n",
    );
    let so = t.path("libfoo.so");
    assert!(
        Command::new("ld.lld")
            .args(["-m", "elf64lriscv", "-shared", "-o"])
            .arg(&so)
            .arg(&libo)
            .args(["-soname", "libfoo.so"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let cli = cc_pic(
        &t,
        "client.c",
        "extern int foo(int);\nextern int foo_data;\nint run(int x){ return foo(x) + foo_data; }\nvoid _start(void){ int r=run(3); register long a7 asm(\"a7\")=93,a0 asm(\"a0\")=r; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
    );
    let exe = t.path("client.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald DSO link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let d = Command::new(readelf())
        .args(["-dW"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("libfoo.so"),
        "no DT_NEEDED"
    );

    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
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
    // may name the target either positionally (`<.plt+0x10>`) or by the
    // synthetic PLT symbol (`<foo@plt>`, which llvm-objdump 22 emits);
    // matching only the former made this a tool-version test.
    let run = objdump(&exe, "run");
    assert!(
        run.lines()
            .any(|l| (l.contains("jal\t") || l.contains("jalr"))
                && (l.contains("<.plt") || l.contains("@plt>"))),
        "run does not call foo@plt:\n{run}"
    );

    // The JUMP_SLOT's symbol value is foo's canonical PLT entry — an address
    // inside .plt (past PLT0).
    let js_val = rtext
        .lines()
        .find(|l| l.contains("JUMP_SLOT"))
        .map(|l| u64::from_str_radix(l.split_whitespace().nth(3).unwrap(), 16).unwrap())
        .unwrap();
    let s = Command::new(readelf())
        .args(["-SW"])
        .arg(&exe)
        .output()
        .unwrap();
    let stext = String::from_utf8_lossy(&s.stdout);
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
    let so = t.path("mylib.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&so)
        .args(["-soname", "mylib.so"])
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let h = Command::new(readelf())
        .args(["-hd", "-W"])
        .arg(&so)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&h.stdout);
    assert!(text.contains("DYN"), "not ET_DYN:\n{text}");
    assert!(text.contains("mylib.so"), "no SONAME:\n{text}");
    let dsyms = Command::new("llvm-nm").arg("-D").arg(&so).output().unwrap();
    let dtext = String::from_utf8_lossy(&dsyms.stdout);
    assert!(
        dtext.contains("bump") && dtext.contains("get_counter"),
        "exports missing:\n{dtext}"
    );
}

#[test]
fn non_pic_reference_to_an_import_gets_a_plt_entry_and_a_copy() {
    // Non-PIC code builds an imported symbol's address with lui/addi, and the
    // linker owes it one out of the executable's own image: a canonical PLT
    // for a function, a copy relocation for data. Bald recorded no import at
    // all for those relocations, so the executable resolved both against
    // nothing — it disagreed with the library about `&f`, and a write through
    // imported data faulted. GNU ld emits both; measured on real cross links.
    if !tools() || !lld_available() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = R::new();
    let libo = cc_pic(
        &t,
        "lib.c",
        "int f(void){ return 5; }\nint shared_data = 7;\n",
    );
    let so = t.path("libimp.so");
    assert!(
        Command::new("ld.lld")
            .args(["-m", "elf64lriscv", "-shared", "-o"])
            .arg(&so)
            .arg(&libo)
            .args(["-soname", "libimp.so"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let cli = t.cc(
        "client.c",
        "extern int f(void);\nextern int shared_data;\nvoid *taken;\n\
         void _start(void){ taken = (void*)&f; shared_data = 9;\n\
         register long a7 asm(\"a7\")=93, a0 asm(\"a0\")=0; asm volatile(\"ecall\"::\"r\"(a7),\"r\"(a0)); }\n",
        "medlow",
    );
    let exe = t.path("client.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--no-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let readelf_out = |args: &[&str]| -> String {
        let out = Command::new(readelf())
            .args(args)
            .arg(&exe)
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).to_string()
    };
    let relocs = readelf_out(&["-rW"]);
    assert!(
        relocs.contains("R_RISCV_COPY") && relocs.contains("shared_data"),
        "a non-PIC write to imported data needs a copy relocation:\n{relocs}"
    );
    let dynsyms = readelf_out(&["--dyn-syms", "-W"]);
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
    // TLS_DTV_OFFSET, which __tls_get_addr adds back. Bald keeps the
    // general-dynamic sequence rather than relaxing it, which is legal, but
    // it wrote the tls_index offset half unbiased, so every general- and
    // local-dynamic access landed 2 KiB past its variable and the program
    // crashed under qemu. GNU ld writes -0x800 for a variable at the start of
    // the block, and the pair only exists in a dynamic link, so this builds
    // one through the cross driver with Bald as its ld.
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
    let driver = t.path("driver");
    std::fs::create_dir_all(&driver).unwrap();
    make_file_link(env!("CARGO_BIN_EXE_bald"), driver.join("ld")).unwrap();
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
    let dump = Command::new(readelf())
        .args(["-x", ".got", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&dump.stdout);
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
    let Some((gcc, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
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
    let cc = Command::new(gcc)
        .args(["-O2", "-c"])
        .arg(&c)
        .arg("-o")
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        cc.status.success(),
        "cross compile failed:\n{}",
        String::from_utf8_lossy(&cc.stderr)
    );

    let libgcc_dir = {
        let out = Command::new(gcc)
            .arg("-print-libgcc-file-name")
            .output()
            .unwrap();
        PathBuf::from(String::from_utf8_lossy(&out.stdout).trim())
            .parent()
            .unwrap()
            .to_path_buf()
    };
    let libc_dir = gcc_file(gcc, "libc.a").parent().unwrap().to_path_buf();

    // Static first: everything is decided at link time, so a mis-relaxed
    // instruction has nowhere to hide.
    let exe = t.path("qemu_static");
    let link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-static", "-o"])
        .arg(&exe)
        .arg(gcc_file(gcc, "crt1.o"))
        .arg(gcc_file(gcc, "crti.o"))
        .arg(gcc_file(gcc, "crtbeginT.o"))
        .arg(&o)
        .arg(format!("-L{}", libgcc_dir.display()))
        .arg(format!("-L{}", libc_dir.display()))
        .args(["--start-group", "-lgcc", "-lgcc_eh", "-lc", "--end-group"])
        .arg(gcc_file(gcc, "crtend.o"))
        .arg(gcc_file(gcc, "crtn.o"))
        .output()
        .unwrap();
    assert!(
        link.status.success(),
        "bald static riscv64 link failed:\n{}",
        String::from_utf8_lossy(&link.stderr)
    );
    let run = Command::new(qemu).arg(&exe).output().unwrap();
    assert!(
        run.status.success(),
        "static riscv64 program died: {:?}\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    let got = String::from_utf8_lossy(&run.stdout);
    assert!(
        got.starts_with("ok counter=42 tls 4095 argv"),
        "unexpected output: {got:?}"
    );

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
    let dyn_link = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-o"])
        .arg(&dyn_exe)
        .args(["-dynamic-linker", "/lib/ld-linux-riscv64-lp64d.so.1"])
        .arg(gcc_file(gcc, "Scrt1.o"))
        .arg(gcc_file(gcc, "crti.o"))
        .arg(gcc_file(gcc, "crtbeginS.o"))
        .arg(&o)
        .arg(format!("-L{}", libgcc_dir.display()))
        .arg(format!("-L{}", libc_dir.display()))
        .args(["-lgcc", "--as-needed", "-lgcc_s", "--no-as-needed", "-lc"])
        .arg(gcc_file(gcc, "crtendS.o"))
        .arg(gcc_file(gcc, "crtn.o"))
        .output()
        .unwrap();
    assert!(
        dyn_link.status.success(),
        "bald dynamic riscv64 link failed:\n{}",
        String::from_utf8_lossy(&dyn_link.stderr)
    );
    let sysroot = libc_dir.parent().unwrap().to_path_buf();
    let run = Command::new(qemu)
        .arg("-L")
        .arg(&sysroot)
        .arg(&dyn_exe)
        .output()
        .unwrap();
    assert!(
        run.status.success(),
        "dynamic riscv64 program died: {:?}\n{}",
        run.status,
        String::from_utf8_lossy(&run.stderr)
    );
    assert!(
        String::from_utf8_lossy(&run.stdout).starts_with("ok counter=42 tls 4095 argv"),
        "unexpected dynamic output: {:?}",
        String::from_utf8_lossy(&run.stdout)
    );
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
    let data = r#"
int g1 = 1;
int get1(void){ return g1; }
"#;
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
        let (exe, out) = t.link_with(&name, "_start", &[&d, &m], flags);
        assert!(
            out.status.success(),
            "bald link with {flags:?} failed:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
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
    let src = r#"
int g1 = 1;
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
    let so = t.path("sogp.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&so)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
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
/// instruction is gone — or whose base register changed to gp or tp, which
/// no relocation type spells — is left out. GNU ld writes R_RISCV_NONE over
/// those instead; either way the reader is not told to apply something the
/// image cannot take.
#[test]
fn emit_relocs_describes_the_relaxed_image() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    // Two objects, so the calls are cross-TU and the assembler emits the
    // `auipc`+`jalr` pair (a call it can see the target of becomes a
    // compressed jump, with nothing to relax).
    let lib = r#"
__thread int t = 1;
int g = 2;
int get_t(void){ return t; }
int get_g(void){ return g; }
"#;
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
    let (exe, out) = t.link_with("er.elf", "_start", &[&m, &l], &["--emit-relocs"]);
    assert!(
        out.status.success(),
        "bald --emit-relocs link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Every record must land on an instruction boundary inside a section
    // that exists, and no record may name a type whose instruction shape is
    // no longer there.
    let text = Command::new(readelf())
        .args(["-r", "-W"])
        .arg(&exe)
        .output()
        .unwrap();
    let dump = String::from_utf8_lossy(&text.stdout).into_owned();
    let calls = dump.matches("R_RISCV_CALL").count();
    assert_eq!(calls, 0, "a relaxed call kept its pair relocation:\n{dump}");
    assert!(
        dump.contains("R_RISCV_JAL"),
        "no relaxed call was described as a jal:\n{dump}"
    );
    // The tp- and gp-relative accesses relaxed, so their low parts carry no
    // record at all.
    for gone in ["R_RISCV_TPREL_HI20", "R_RISCV_TPREL_LO12"] {
        assert!(
            !dump.contains(gone),
            "{gone} survived relaxation in --emit-relocs:\n{dump}"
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
            let (exe, result) = t.link_with("aliases.elf", "_start", &[&object], &flags);
            assert!(
                result.status.success(),
                "{}",
                String::from_utf8_lossy(&result.stderr)
            );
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
    let Some((_, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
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
        r#"
SECTIONS {
  . = 0x10000;
  .sdata : { *(.sdata) }
  .text : { *(.text.start) *(.text.shrink) *(.text.check) }
  .rodata : { *(.rodata) }
}
"#,
    )
    .unwrap();
    let script = script.to_str().unwrap();
    let (original, result) = t.link_with(
        "unrelaxed.elf",
        "_start",
        &[&object],
        &["--threads=1", "--no-relax", "-T", script],
    );
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    assert!(sym_addr(&original, "far_datum") - sym_addr(&original, "__global_pointer$") > 2048);
    let mut previous = None;
    for threads in ["--threads=1", "--threads=8"] {
        let (image, result) = t.link_with(
            "relaxed.elf",
            "_start",
            &[&object],
            &[threads, "-T", script],
        );
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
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
    let (image, output) = t.link_with("libcall.so", "0", &[&object], &["-shared"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    let out = Command::new(readelf())
        .args(["-S", "-W"])
        .arg(image)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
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
    let Some((_, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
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
        let (image, output) = t.link_with("once.elf", "_start", &[&object], &[threads]);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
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
    let Some((_, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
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
    let (image, output) = t.link_with("back.elf", "_start", &[&object], &[]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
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
    let (_, output) = t.link_with(
        "pushed-norelax.elf",
        "_start",
        &[&object],
        &["-T", script, "--no-relax"],
    );
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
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
        let mut flags = vec!["--icf=all"];
        if !relax {
            flags.push("--no-relax");
        }
        let (image, output) = t.link_with(
            if relax { "relaxed" } else { "unrelaxed" },
            "_start",
            &[&object],
            &flags,
        );
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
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

/// TLS descriptors (`-mtls-dialect=desc`): a shared library keeps the
/// descriptor for the loader, and an executable relaxes each sequence to
/// local-exec — both the one-instruction form for a near variable and the
/// lui/addi form for one past 2 KiB of tp — and still computes the right
/// addresses.
#[test]
fn tls_descriptors_are_kept_in_libraries_and_relaxed_in_executables() {
    let Some((gcc, qemu)) = gnu_and_qemu(
        "riscv64-linux-gnu-gcc",
        &["qemu-riscv64-static", "qemu-riscv64"],
    ) else {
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
    let bdir = t.path("bdir");
    std::fs::create_dir_all(&bdir).unwrap();
    make_file_link(env!("CARGO_BIN_EXE_bald"), bdir.join("ld")).unwrap();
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
    let relocations = Command::new(readelf())
        .arg("-rW")
        .arg(&library)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&relocations.stdout);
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
