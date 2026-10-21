//! AArch64 ELF TLS and indirect-function tests.

use bald_test_support_base::elf_tools::{
    AARCH64_PIC, bald_ok, clang_object, read_at_va, readelf_stdout, sym_addr,
};
use bald_test_support_elf::aarch64::{A, objdump, tools};
use bald_test_support_elf::elf_fixtures::IFUNC_DEF_SRC;
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};

/// Compile with an explicit TLS model (initial-exec forces the GOT sequence
/// even for module-local thread-locals).
fn cc_tls(t: &A, name: &str, src: &str, model: &str, pic: &str) -> PathBuf {
    let model = format!("-ftls-model={model}");
    let flags = [
        "-target",
        "aarch64-linux-gnu",
        "-O1",
        pic,
        &model,
        "-ffreestanding",
        "-fno-asynchronous-unwind-tables",
    ];
    clang_object(&t.path(name), src, &flags)
}

/// A shared library linked by ld.lld, the reference.
fn lld_shared(t: &A, obj: &Path, soname: &str) -> PathBuf {
    let so = t.path(soname);
    assert!(
        reference_lld(Flavor::LdLld)
            .args(["-m", "aarch64linux", "-shared", "-o"])
            .arg(&so)
            .arg(obj)
            .args(["-soname", soname])
            .output()
            .unwrap()
            .status
            .success()
    );
    so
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
        r"
static __thread int a = 11;
static __thread long b = 2200;
int get_a(void){ return a; }
long get_b(void){ return b; }
void _start(void){ a += get_a(); b += (int)get_b(); for(;;); }
",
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
        r"
extern __thread int tv;
int get_tv(void){ return tv; }
void _start(void){ tv += get_tv(); for(;;); }
",
        "initial-exec",
        "-fno-pic",
    );
    let def = t.cc("ied.c", "__thread int tv = 42;\n");
    let exe = t.path("ie.elf");
    let out = bald_ok(&exe, &["--no-relax", "-e", "_start"], &[&user, &def]);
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
    if !tools() {
        eprintln!("skipping: tools unavailable");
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
    let so = lld_shared(&t, &libo, "libtls.so");

    let cli = cc_tls(
        &t,
        "sc.c",
        "extern __thread int tv;\nint getit(void){ return tv; }\nvoid _start(void){ tv += getit(); for(;;); }\n",
        "initial-exec",
        "-fpic",
    );
    let exe = t.path("tc.elf");
    bald_ok(&exe, &["-pie", "-e", "_start"], &[&cli, &so]);

    let rtext = readelf_stdout(&["-rW"], &exe);
    assert!(
        rtext.contains("R_AARCH64_TLS_TPREL64") && rtext.contains("tv"),
        "no symbolic TPREL64 for tv:\n{rtext}"
    );
    assert!(
        readelf_stdout(&["-dW"], &exe).contains("libtls.so"),
        "no DT_NEEDED"
    );
}

/// Compile with clang's default -fpic TLS (aarch64 dialect is TLSDESC).
fn cc_tlsdesc(t: &A, name: &str, src: &str) -> PathBuf {
    clang_object(&t.path(name), src, AARCH64_PIC)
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
        r"
static __thread int lv = 7;
int get_lv(void){ return lv; }
void _start(void){ lv += get_lv(); for(;;); }
",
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
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let libo = cc_tlsdesc(
        &t,
        "gdlib.c",
        "__thread int ev = 9;\nint touch(void){ return ev; }\n",
    );
    let so = lld_shared(&t, &libo, "libev.so");
    let cli = cc_tlsdesc(
        &t,
        "gduse.c",
        "extern __thread int ev;\nint get_ev(void){ return ev; }\nvoid _start(void){ for(;;); }\n",
    );
    let exe = t.path("gdie.elf");
    bald_ok(&exe, &["-pie", "-e", "_start"], &[&cli, &so]);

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
    let rtext = readelf_stdout(&["-rW"], &exe);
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
    // The setters keep clang from folding reads of a never-written `static
    // __thread` to a constant; the variables stay `static` so they get
    // module-local descriptors rather than symbolic ones.
    let o = cc_tlsdesc(
        &t,
        "gdso.c",
        r"
static __thread long pad = 1;
static __thread int lv = 7;
extern __thread int ev;
long get_pad(void){ return pad; }
int get_lv(void){ return lv; }
int get_ev(void){ return ev; }
void set_pad(long x){ pad = x; }
void set_lv(int x){ lv = x; }
",
    );
    let so = t.path("gd.so");
    bald_ok(&so, &["-shared"], &[&o]);

    // The kept descriptor sequence: adrp/ldr/add/blr.
    let dis = objdump(&so, "get_lv");
    assert!(
        dis.contains("adrp") && dis.contains("blr"),
        "descriptor sequence not kept:\n{dis}"
    );

    let rtext = readelf_stdout(&["-rW"], &so);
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

// The IFUNC definition and its uses live in separate translation units: in
// one, the assembler folds every reference to `myfn` into its section symbol,
// so no relocation names the STT_GNU_IFUNC symbol and no linker can know an
// IPLT is wanted.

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
    let text = readelf_stdout(&["-rW"], obj);
    assert!(
        text.lines().any(|l| l.contains("myfn")),
        "compiler folded the ifunc reference; the object never names myfn:\n{text}"
    );
}

#[test]
fn ifunc_static_iplt_and_irelative() {
    // An STT_GNU_IFUNC reference resolves to a canonical .iplt stub whose
    // .igot slot the resolver fills at startup via R_AARCH64_IRELATIVE (in
    // .rela.iplt for a static link). Verify: &myfn is the stub's address, the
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
    let rtext = readelf_stdout(&["-rW"], &exe);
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

    // fp = &myfn bakes the canonical stub address (pointer equality): the
    // one stub starts .iplt. The IFUNC's own .symtab record names its
    // resolver, as GNU ld's does.
    let sections = readelf_stdout(&["-SW"], &exe);
    let stub = sections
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
    assert_eq!(
        fp, stub,
        "fp does not hold the canonical ifunc stub address"
    );
    assert_eq!(
        myfn, resolve,
        "the IFUNC's record does not name its resolver"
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
    bald_ok(&exe, &["-pie", "-e", "_start"], &[&def, &usr]);

    assert!(
        readelf_stdout(&["-h"], &exe).contains("DYN"),
        "PIE must be ET_DYN"
    );
    let rtext = readelf_stdout(&["-rW"], &exe);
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

#[test]
fn tls_local_exec_movw_and_load_store_forms_resolve() {
    // GCC's -mtls-size=32 and 48 build the TP offset with MOVZ/MOVK
    // (TLSLE_MOVW_TPREL_G*), and an access can take its low 12 bits in
    // the load/store itself (TLSLE_LDST*_TPREL_LO12). The checked MOVW
    // forms are signed: the assembler writes MOVN, which a non-negative
    // offset turns into MOVZ. Offsets an instruction cannot hold are refused.
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = A::new();
    let tls = "\n .section .tbss,\"awT\",@nobits\n .p2align 3\n .globl small, big\n\
               small: .zero 8\n .zero 0x12340\nbig: .zero 8\n";
    let object = t.cc(
        "lemovw.s",
        &format!(
            " .text\n .globl _start\n_start:\n\
             movz x0, #:tprel_g2:big\n movk x0, #:tprel_g1_nc:big\n\
             movk x0, #:tprel_g0_nc:big\n\
             movz x2, #:tprel_g1:big\n movk x2, #:tprel_g0_nc:big\n\
             movz x3, #:tprel_g0:small\n\
             ldr w4, [x1, #:tprel_lo12:small]\n ldr x5, [x1, #:tprel_lo12_nc:small]\n\
             ldrh w6, [x1, #:tprel_lo12_nc:small]\n ret\n{tls}"
        ),
    );
    let (exe, out) = t.link_bald("lemovw.elf", "_start", &[&object]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let insn = |index: u64| {
        let at = sym_addr(&exe, "_start") + 4 * index;
        u32::from_le_bytes(read_at_va(&exe, at, 4).try_into().unwrap())
    };
    let wide = |index: u64| {
        let insn = insn(index);
        u64::from((insn >> 5) & 0xffff) << (16 * ((insn >> 21) & 3))
    };
    let (small, big) = (16 + sym_addr(&exe, "small"), 16 + sym_addr(&exe, "big"));
    assert!(big >= 1 << 16, "test did not put `big` out of G0 range");
    assert_eq!(wide(0) | wide(1) | wide(2), big);
    assert_eq!(wide(3) | wide(4), big);
    assert_eq!(wide(5), small);
    for index in [0, 3, 5] {
        assert_ne!(insn(index) & (1 << 30), 0, "{index} is not a MOVZ");
    }
    for (index, scale) in [(6, 2), (7, 3), (8, 1)] {
        assert_eq!(u64::from((insn(index) >> 10) & 0xfff) << scale, small);
    }

    for (name, access, error) in [
        ("g0", "movz x0, #:tprel_g0:big", "out of range for MOVW"),
        (
            "ldst",
            "ldr w0, [x1, #:tprel_lo12:big]",
            "out of 12-bit range",
        ),
    ] {
        let object = t.cc(
            &format!("le{name}.s"),
            &format!(" .text\n .globl _start\n_start: {access}\n ret\n{tls}"),
        );
        let (_, out) = t.link_bald(&format!("le{name}.elf"), "_start", &[&object]);
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !out.status.success() && stderr.contains(error),
            "{name}: {stderr}"
        );
    }
}
