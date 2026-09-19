//! AArch64 ELF TLS and indirect-function tests.

use bald_test_support_base::elf_tools::read_at_va;
use bald_test_support_base::elf_tools::readelf;
use bald_test_support_base::elf_tools::sym_addr;
use bald_test_support_elf::aarch64::*;
use std::{
    path::{Path, PathBuf},
    process::Command,
};

/// Compile with an explicit TLS model (initial-exec forces the GOT sequence
/// even for module-local thread-locals).
fn cc_tls(t: &A, name: &str, src: &str, model: &str, pic: &str) -> PathBuf {
    let s = t.path(name);
    std::fs::write(&s, src).unwrap();
    let o = s.with_extension("o");
    let out = Command::new("clang")
        .args([
            "-target",
            "aarch64-linux-gnu",
            "-O1",
            pic,
            &format!("-ftls-model={model}"),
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

/// Sum the ADD immediates in `get_<name>` — the local-exec sequence is
/// `mrs; add x,x,#hi,lsl#12; add x,x,#lo` so the total is the symbol's
/// thread-pointer-relative offset.
fn tls_le_offset(exe: &Path, func: &str) -> u64 {
    let dis = objdump(exe, func);
    let mut total = 0u64;
    for l in dis.lines() {
        if l.contains("\tadd\t") && l.contains("#0x") {
            let tok = l
                .split("#0x")
                .nth(1)
                .unwrap()
                .split_whitespace()
                .next()
                .unwrap();
            let imm = u64::from_str_radix(tok.trim_end_matches(','), 16).unwrap();
            total += if l.contains("lsl #12") {
                imm << 12
            } else {
                imm
            };
        }
    }
    total
}

#[test]
fn tls_local_exec_resolves() {
    // Static (non-PIC) thread-locals use local-exec: the TP-relative offset
    // is a link-time constant patched into ADD immediates. aarch64 is TLS
    // variant 1 — TP points 16 bytes (the TCB) below the block, so a variable
    // at block offset k lands at TP+16+k. llvm-nm reports TLS symbol values as
    // their block offset, so the decoded ADD total must equal 16 + that.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = t.cc(
        "le.c",
        r#"
static __thread int a = 11;
static __thread long b = 2200;
int get_a(void){ return a; }
long get_b(void){ return b; }
void _start(void){ a += get_a(); b += (int)get_b(); for(;;); }
"#,
    );
    let (exe, out) = t.link_bald("le.elf", "_start", &[&o]);
    assert!(
        out.status.success(),
        "bald TLS-LE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert_eq!(
        tls_le_offset(&exe, "get_a"),
        16 + sym_addr(&exe, "a"),
        "wrong TP offset for a"
    );
    assert_eq!(
        tls_le_offset(&exe, "get_b"),
        16 + sym_addr(&exe, "b"),
        "wrong TP offset for b"
    );
}

#[test]
fn tls_initial_exec_got_slot() {
    // Initial-exec loads the TP-relative offset from a GOT slot (TLSIE
    // ADR_GOTTPREL_PAGE21 + LD64_GOTTPREL_LO12_NC). For a module-local
    // thread-local in an executable the slot is a link-time constant: decode
    // the ADRP+LDR pair, read the slot, and confirm it equals 16 + the block
    // offset (the same TP-relative value local-exec would compute).
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let user = cc_tls(
        &t,
        "ieu.c",
        r#"
extern __thread int tv;
int get_tv(void){ return tv; }
void _start(void){ tv += get_tv(); for(;;); }
"#,
        "initial-exec",
        "-fno-pic",
    );
    let def = t.cc("ied.c", "__thread int tv = 42;\n");
    let (exe, out) = t.link_bald("ie.elf", "_start", &[&user, &def]);
    assert!(
        out.status.success(),
        "bald TLS-IE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dis = objdump(&exe, "get_tv");
    let page = dis
        .lines()
        .find_map(|l| {
            l.contains("\tadrp\t")
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit(", ")
                            .next()
                            .unwrap()
                            .trim()
                            .trim_start_matches("0x"),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("adrp");
    let ldr_off = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tldr\t") && l.contains("#0x"))
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit("#0x").next().unwrap().trim_end_matches(']').trim(),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("ldr #imm");
    let slot = u64::from_le_bytes(read_at_va(&exe, page + ldr_off, 8).try_into().unwrap());
    assert_eq!(
        slot,
        16 + sym_addr(&exe, "tv"),
        "GOTTPREL slot != TP offset of tv"
    );
}

#[test]
fn tls_imported_from_shared_library() {
    // An initial-exec reference to a thread-local defined in a shared object
    // cannot be resolved at link time: the loader fills the GOT slot via a
    // symbolic R_AARCH64_TLS_TPREL64 dynamic relocation. Verify the reloc and
    // the DT_NEEDED. (The DSO is built with lld; bald linking the client.)
    if !tools() || Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = A::new();
    let libo = cc_tls(
        &t,
        "slib.c",
        "__thread int tv = 5;\nint read_tv(void){ return tv; }\n",
        "initial-exec",
        "-fpic",
    );
    let so = t.path("libtls.so");
    assert!(
        Command::new("ld.lld")
            .args(["-m", "aarch64linux", "-shared", "-o"])
            .arg(&so)
            .arg(&libo)
            .args(["-soname", "libtls.so"])
            .output()
            .unwrap()
            .status
            .success()
    );

    let cli = cc_tls(
        &t,
        "sc.c",
        "extern __thread int tv;\nint getit(void){ return tv; }\nvoid _start(void){ tv += getit(); for(;;); }\n",
        "initial-exec",
        "-fpic",
    );
    let exe = t.path("tc.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald imported-TLS link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    assert!(
        rtext.contains("R_AARCH64_TLS_TPREL64") && rtext.contains("tv"),
        "no symbolic TPREL64 for tv:\n{rtext}"
    );
    let d = Command::new(readelf())
        .args(["-dW"])
        .arg(&exe)
        .output()
        .unwrap();
    assert!(
        String::from_utf8_lossy(&d.stdout).contains("libtls.so"),
        "no DT_NEEDED"
    );
}

/// Compile with clang's default -fpic TLS (aarch64 dialect is TLSDESC).
fn cc_tlsdesc(t: &A, name: &str, src: &str) -> PathBuf {
    let s = t.path(name);
    std::fs::write(&s, src).unwrap();
    let o = s.with_extension("o");
    let out = Command::new("clang")
        .args([
            "-target",
            "aarch64-linux-gnu",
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

#[test]
fn tls_general_dynamic_relaxes_to_local_exec() {
    // In an executable, a TLSDESC reference to a module-local thread-local
    // relaxes to local-exec: the ADRP/LDR/ADD/BLR descriptor sequence becomes
    // `movz x0,#hi; movk x0,#lo; nop; nop`, materializing the constant TP
    // offset. Decode the movz/movk pair and confirm it equals 16 + the block
    // offset (the same TP-relative value the LE tests validate).
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let o = cc_tlsdesc(
        &t,
        "gdl.c",
        r#"
static __thread int lv = 7;
int get_lv(void){ return lv; }
void _start(void){ lv += get_lv(); for(;;); }
"#,
    );
    let (exe, out) = t.link_bald("gdl.elf", "_start", &[&o]);
    assert!(
        out.status.success(),
        "bald TLSDESC-LE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dis = objdump(&exe, "get_lv");
    assert!(
        dis.contains("movz") && dis.contains("movk"),
        "not relaxed to LE:\n{dis}"
    );
    let movz = dis.lines().find(|l| l.contains("movz")).unwrap();
    let movk = dis.lines().find(|l| l.contains("movk")).unwrap();
    let hi = u64::from_str_radix(
        movz.split("#0x")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .trim_end_matches(','),
        16,
    )
    .unwrap();
    let lo = u64::from_str_radix(
        movk.split("#0x")
            .nth(1)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .trim_end_matches(','),
        16,
    )
    .unwrap();
    assert_eq!(
        (hi << 16) | lo,
        16 + sym_addr(&exe, "lv"),
        "relaxed TP offset wrong for lv"
    );
}

#[test]
fn tls_general_dynamic_relaxes_to_initial_exec() {
    // A TLSDESC reference to a thread-local imported from a shared object
    // relaxes to initial-exec: the descriptor sequence becomes an ADRP/LDR of
    // the symbol's TP offset from a GOT slot the loader fills via
    // R_AARCH64_TLS_TPREL64. Verify the ADD/CALL slots became nops and the
    // dynamic relocation is present.
    if !tools() || Command::new("ld.lld").arg("--version").output().is_err() {
        eprintln!("skipping: tools/lld unavailable");
        return;
    }
    let t = A::new();
    let libo = cc_tlsdesc(
        &t,
        "gdlib.c",
        "__thread int ev = 9;\nint touch(void){ return ev; }\n",
    );
    let so = t.path("libev.so");
    assert!(
        Command::new("ld.lld")
            .args(["-m", "aarch64linux", "-shared", "-o"])
            .arg(&so)
            .arg(&libo)
            .args(["-soname", "libev.so"])
            .output()
            .unwrap()
            .status
            .success()
    );
    let cli = cc_tlsdesc(
        &t,
        "gduse.c",
        "extern __thread int ev;\nint get_ev(void){ return ev; }\nvoid _start(void){ for(;;); }\n",
    );
    let exe = t.path("gdie.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .arg(&cli)
        .arg(&so)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald TLSDESC-IE link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let dis = objdump(&exe, "get_ev");
    // Descriptor's ADD and CALL relax to nops; the sequence loads via GOT.
    assert_eq!(
        dis.matches("nop").count(),
        2,
        "expected 2 nops in IE relax:\n{dis}"
    );
    assert!(
        dis.contains("adrp") && dis.contains("mrs"),
        "not an IE sequence:\n{dis}"
    );
    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    assert!(
        rtext.contains("R_AARCH64_TLS_TPREL64") && rtext.contains("ev"),
        "no TPREL64 for imported ev:\n{rtext}"
    );
}

#[test]
fn tls_general_dynamic_kept_in_shared_library() {
    // A shared object keeps the TLSDESC sequence: each thread-local gets a
    // 16-byte descriptor resolved by R_AARCH64_TLSDESC — module-local ones
    // carry their block offset as the addend, imported ones bind to a dynsym
    // symbol. Verify both forms and that the descriptor sequence survives.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    // The setters are load-bearing: a `static __thread` that is never written
    // is provably the same value in every thread, and clang folds the read to
    // a constant (`get_lv` became `mov w0, #7; ret`), leaving no TLSDESC
    // sequence for the linker to keep. Exported writers make the value
    // unknowable, so the access stays. They must stay `static` — a global
    // thread-local in a -shared build is preemptible and would get a symbolic
    // descriptor rather than the module-local block offset asserted below.
    let o = cc_tlsdesc(
        &t,
        "gdso.c",
        r#"
static __thread long pad = 1;
static __thread int lv = 7;
extern __thread int ev;
long get_pad(void){ return pad; }
int get_lv(void){ return lv; }
int get_ev(void){ return ev; }
void set_pad(long x){ pad = x; }
void set_lv(int x){ lv = x; }
"#,
    );
    let so = t.path("gd.so");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-shared", "-o"])
        .arg(&so)
        .arg(&o)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald -shared TLSDESC failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // The kept descriptor sequence: adrp/ldr/add/blr.
    let dis = objdump(&so, "get_lv");
    assert!(
        dis.contains("adrp") && dis.contains("blr"),
        "descriptor sequence not kept:\n{dis}"
    );

    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&so)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    let descs: Vec<&str> = rtext
        .lines()
        .filter(|l| l.contains("R_AARCH64_TLSDESC"))
        .collect();
    // pad (offset 0) and lv (offset 8) are module-local: sym 0, addend = block
    // offset. ev is imported: a symbolic descriptor bound to ev.
    let addends: Vec<u64> = descs
        .iter()
        .filter_map(|l| u64::from_str_radix(l.split_whitespace().last().unwrap(), 16).ok())
        .collect();
    assert!(
        addends.contains(&0) && addends.contains(&8),
        "local descriptor addends wrong:\n{rtext}"
    );
    assert!(
        descs.iter().any(|l| l.contains("ev")),
        "no symbolic descriptor for imported ev:\n{rtext}"
    );
}

// The IFUNC definition and its uses must live in SEPARATE translation units.
//
// With both in one TU, the ifunc alias `myfn` and its resolver share an
// address, and the assembler folds every reference to the section symbol
// (`.text + 24`) — the STT_GNU_IFUNC symbol never appears in a relocation, so
// no linker can know an IPLT is wanted. Measured on this input: clang 17 and
// clang 22 both fold it, and `ld.lld` then produces exactly what bald does —
// no .iplt, no .igot, no IRELATIVE. The single-TU fixture was testing the
// compiler, not the linker, and only passed where an older toolchain happened
// to emit the symbol relocation. Across TUs the reference must go through
// `myfn`, which is also how real IFUNC users (glibc) are built.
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
    register long x8 asm("x8")=93; register long x0 asm("x0")=r;
    asm volatile("svc #0"::"r"(x8),"r"(x0)); }
"#;

/// Assert the input actually carries an IFUNC-symbol relocation before
/// concluding anything about the linker's output from its absence.
fn assert_reloc_names_ifunc(obj: &Path) {
    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(obj)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&r.stdout);
    assert!(
        text.lines().any(|l| l.contains("myfn")),
        "compiler folded the ifunc reference; the object never names myfn:\n{text}"
    );
}

#[test]
fn ifunc_static_iplt_and_irelative() {
    // An STT_GNU_IFUNC reference resolves to a canonical .iplt stub whose
    // .igot slot the resolver fills at startup via R_AARCH64_IRELATIVE (in
    // .rela.iplt for a static link). Verify: myfn's address is the stub, the
    // stub's ADRP+LDR targets the .igot slot the IRELATIVE record fills, the
    // IRELATIVE addend is the resolver's address, and a call routes through
    // the stub.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let def = t.cc("ifdef.c", IFUNC_DEF_SRC);
    let usr = t.cc("ifuse.c", IFUNC_USE_SRC);
    assert_reloc_names_ifunc(&usr);
    let (exe, out) = t.link_bald("if.elf", "_start", &[&def, &usr]);
    assert!(
        out.status.success(),
        "bald IFUNC link failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let myfn = sym_addr(&exe, "myfn");
    let resolve = sym_addr(&exe, "resolve");
    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    let irel = rtext
        .lines()
        .find(|l| l.contains("R_AARCH64_IRELATIVE"))
        .expect("no IRELATIVE record");
    let cols: Vec<&str> = irel.split_whitespace().collect();
    let slot_va = u64::from_str_radix(cols[0], 16).unwrap();
    let addend = u64::from_str_radix(cols.last().unwrap(), 16).unwrap();
    assert_eq!(
        addend, resolve,
        "IRELATIVE addend is not the resolver address"
    );

    // The .iplt stub at myfn: decode ADRP page + LDR offset, confirm it loads
    // from the .igot slot the IRELATIVE fills.
    let dis = objdump(&exe, ".iplt");
    let page = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tadrp\t") && l.contains("0x"))
                .then(|| {
                    u64::from_str_radix(
                        l.split("0x")
                            .nth(1)
                            .unwrap()
                            .split_whitespace()
                            .next()
                            .unwrap(),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("adrp in .iplt");
    let ldr_off = dis
        .lines()
        .find_map(|l| {
            (l.contains("\tldr\t") && l.contains("#0x"))
                .then(|| {
                    u64::from_str_radix(
                        l.rsplit("#0x").next().unwrap().trim_end_matches(']').trim(),
                        16,
                    )
                    .ok()
                })
                .flatten()
        })
        .expect("ldr in .iplt");
    assert_eq!(
        page + ldr_off,
        slot_va,
        "iplt stub loads from a slot other than its IRELATIVE"
    );

    // fp = &myfn bakes the canonical stub address (pointer equality).
    let fp = u64::from_le_bytes(
        read_at_va(&exe, sym_addr(&exe, "fp"), 8)
            .try_into()
            .unwrap(),
    );
    assert_eq!(
        fp, myfn,
        "fp does not hold the canonical ifunc stub address"
    );
}

#[test]
fn ifunc_pie_emits_dynamic_irelative() {
    // In a PIE the IRELATIVE record moves to .rela.dyn (ld.so processes it).
    // Verify ET_DYN and that the IRELATIVE addend is the (base-relative)
    // resolver address.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let def = t.cc("ifpdef.c", IFUNC_DEF_SRC);
    let usr = t.cc("ifpuse.c", IFUNC_USE_SRC);
    assert_reloc_names_ifunc(&usr);
    let exe = t.path("ifp.elf");
    let out = Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "-pie", "-e", "_start", "-o"])
        .arg(&exe)
        .args([&def, &usr])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "bald PIE IFUNC failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(
        String::from_utf8_lossy(
            &Command::new(readelf())
                .arg("-h")
                .arg(&exe)
                .output()
                .unwrap()
                .stdout
        )
        .contains("DYN"),
        "PIE must be ET_DYN"
    );
    let r = Command::new(readelf())
        .args(["-rW"])
        .arg(&exe)
        .output()
        .unwrap();
    let rtext = String::from_utf8_lossy(&r.stdout);
    let irel = rtext
        .lines()
        .find(|l| l.contains("R_AARCH64_IRELATIVE"))
        .expect("no IRELATIVE");
    let addend = u64::from_str_radix(irel.split_whitespace().last().unwrap(), 16).unwrap();
    assert_eq!(
        addend,
        sym_addr(&exe, "resolve"),
        "IRELATIVE addend != resolver"
    );
}
