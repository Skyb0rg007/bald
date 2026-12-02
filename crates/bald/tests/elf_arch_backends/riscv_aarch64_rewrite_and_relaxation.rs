//! Cross-target backlog regressions. LLVM supplies objects; GNU binutils
//! and QEMU add rewrite/runtime checks when installed.
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_base::fs::make_file_link;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct T {
    dir: tempfile::TempDir,
    target: &'static str,
}
impl T {
    fn new(target: &'static str) -> Option<Self> {
        if !available("clang") || !available("llvm-objdump") {
            return None;
        }
        let t = Self { dir: tempfile::tempdir().unwrap(), target };
        let probe = Command::new("clang")
            .args(["-target", target, "-x", "assembler", "-c", "-", "-o"])
            .arg(t.path("probe.o"))
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        probe.status.success().then_some(t)
    }
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn asm(&self, name: &str, src: &str) -> PathBuf {
        clang_object(&self.path(name), src, &["-target", self.target])
    }
    fn link(&self, mode: &str, name: &str, args: &[&str], files: &[&Path]) -> Output {
        let driver = self.path(if mode == "ld" { "ld.bfd" } else { mode });
        if !driver.exists() {
            make_file_link(bald_test_support_base::bald_bfd_executable(), &driver).unwrap();
        }
        let mut command = Command::new(driver);
        let args = bald_test_support_lld::take_elf_flavor(&mut command, args);
        command
            .args(["--no-fork", "--threads=1"])
            .args(args)
            .arg("-o")
            .arg(self.path(name))
            .args(files)
            .env("BALD_CACHE", "0")
            .output()
            .unwrap()
    }
    fn ok(&self, name: &str, args: &[&str], files: &[&Path]) -> PathBuf {
        let out = self.link("ld", name, args, files);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        self.path(name)
    }
    fn ok_lld(&self, name: &str, args: &[&str], files: &[&Path]) -> PathBuf {
        let out = self.link("ld.lld", name, args, files);
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        self.path(name)
    }
    fn word(&self, exe: &Path, symbol: &str, delta: u64) -> u32 {
        u32::from_le_bytes(read_at_va(exe, sym_addr(exe, symbol) + delta, 4).try_into().unwrap())
    }
    fn run(&self, qemu: &str, exe: &Path, code: i32) {
        if available(qemu) {
            assert_eq!(Command::new(qemu).arg(exe).status().unwrap().code(), Some(code));
        }
    }
}

#[test]
fn riscv_attributes_segment_survives_binutils_rewrites() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let obj = t.asm("start.s", ".globl _start\n_start: li a0,42; li a7,93; ecall\n");
    let has_attributes = |headers: &str| {
        headers.lines().any(|line| {
            matches!(line.split_whitespace().next(), Some("RISCV_ATTRIBUT" | "RISCV_ATTRIBUTES" | "ATTRIBUTES"))
        })
    };
    for flags in [&[][..], &["-pie"][..]] {
        let exe = t.ok("exe", flags, &[&obj]);
        let headers = readelf_stdout(&["-Wl"], &exe);
        assert!(has_attributes(&headers), "{headers}");
        for tool in ["riscv64-linux-gnu-strip", "riscv64-linux-gnu-objcopy"] {
            if available(tool) {
                let copied = t.path("rewritten");
                let mut rewrite = Command::new(tool);
                rewrite.arg("--strip-all");
                if tool.ends_with("strip") {
                    rewrite.arg("-o").arg(&copied).arg(&exe);
                } else {
                    rewrite.arg(&exe).arg(&copied);
                }
                output_ok(&mut rewrite, "binutils rewrite");
                t.run("qemu-riscv64", &copied, 42);
            }
        }
    }
    let partial = t.ok("partial.o", &["-r"], &[&obj]);
    assert!(!has_attributes(&readelf_stdout(&["-Wl"], &partial)));
}

#[test]
fn future_riscv_attributes_do_not_confuse_values_with_tags() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let obj = t.asm(
        "attrs.s",
        ".attribute stack_align,16\n.attribute 40,5\n.attribute 41,\"future\"\n.globl _start\n_start: ret\n",
    );
    for args in [&[][..], &["-r"][..]] {
        let exe = t.ok("exe", args, &[&obj]);
        let attrs = readelf_stdout(&["-A"], &exe);
        assert!(attrs.contains("16-bytes"), "{attrs}");
        assert!(attrs.contains("rv64"), "{attrs}");
    }
}

#[test]
fn both_personalities_reject_riscv_float_abi_mismatches() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let hard = t.asm("hard.s", ".globl _start\n_start: ret\n");
    let soft = t.asm("soft.s", ".globl soft\nsoft: ret\n");
    let mut bytes = std::fs::read(&soft).unwrap();
    bytes[48..52].copy_from_slice(&0u32.to_le_bytes());
    std::fs::write(&soft, bytes).unwrap();
    for mode in ["ld", "ld.lld"] {
        for args in [&[][..], &["-r"][..]] {
            let out = t.link(mode, "bad", args, &[&hard, &soft]);
            assert!(!out.status.success());
            assert!(String::from_utf8_lossy(&out.stderr).contains("floating-point ABI"));
        }
    }
}

#[test]
fn riscv_tail_compression_and_map_use_final_sizes() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let start = t.asm("start.s", ".option rvc\n.globl _start\n_start: tail body\n");
    let body = t.asm("body.s", ".option rvc\n.globl body\nbody: li a0,42; li a7,93; ecall\n");
    let map = t.path("out.map");
    let exe = t.ok("exe", &["-Map", map.to_str().unwrap()], &[&start, &body]);
    let address = sym_addr(&exe, "_start");
    let insn = u16::from_le_bytes(read_at_va(&exe, address, 2).try_into().unwrap());
    assert_eq!(insn & 0xe003, 0xa001, "tail must be c.j");
    let text = std::fs::read_to_string(map).unwrap();
    let line = text.lines().find(|l| l.split_whitespace().next() == Some(".text") && l.ends_with("start.o")).unwrap();
    assert_eq!(line.split_whitespace().nth(2), Some("0x2"), "{line}");
    t.run("qemu-riscv64", &exe, 42);
    let retained = t.ok("retained", &["--emit-relocs"], &[&start, &body]);
    assert!(readelf_stdout(&["-Wr"], &retained).contains("R_RISCV_RVC_JUMP"));
    let unrelaxed = t.ok("plain", &["--no-relax"], &[&start, &body]);
    assert_eq!(t.word(&unrelaxed, "_start", 0) & 0x7f, 0x17);
}

#[test]
fn riscv_non_rvc_tail_keeps_full_width_jump() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let obj = t.asm("start.s", ".option norvc\n.globl _start\n_start: tail body\nbody: ret\n");
    // ELF flags are the linker's advertised compressed-instruction contract.
    let mut data = std::fs::read(&obj).unwrap();
    data[48] &= !1;
    std::fs::write(&obj, data).unwrap();
    let exe = t.ok("exe", &[], &[&obj]);
    assert_eq!(t.word(&exe, "_start", 0) & 0x7f, 0x6f);
}

#[test]
fn riscv_pcrel_falls_back_to_absolute_lui_out_of_range() {
    let Some(t) = T::new("riscv64-linux-gnu") else {
        return;
    };
    let obj =
        t.asm("start.s", ".globl _start\n_start:\n.Lhi: auipc a0,%pcrel_hi(target)\naddi a0,a0,%pcrel_lo(.Lhi)\nret\n");
    let exe = t.ok("exe", &["-Ttext=0x90000000", "--defsym=target=0x12345"], &[&obj]);
    assert_eq!(t.word(&exe, "_start", 0) & 0x7f, 0x37);
    assert_eq!(t.word(&exe, "_start", 0) & 0xfffff000, 0x12000);
    assert_eq!(t.word(&exe, "_start", 4) >> 20, 0x345);
}

const IE: &str = ".globl _start\n_start:\nadrp x0,:gottprel:x\nldr x0,[x0,#:gottprel_lo12:x]\nret\n.section .tdata,\"awT\",@progbits\n.type x,@tls_object\nx: .word 42\n";
#[test]
fn aarch64_ie_relaxes_only_a_local_standard_pair() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    let obj = t.asm("start.s", IE);
    let exe = t.ok_lld("exe", &[], &[&obj]);
    assert_eq!(t.word(&exe, "_start", 0), 0xd2a00000);
    assert_eq!(t.word(&exe, "_start", 4), 0xf2800200); // TCB is 16 bytes.
    // Both GNU and LLD keep the input IE relocations with --emit-relocs,
    // even though the executable instructions use the fixed LE offset.
    for (mode, personality) in [("ld", "ld.bfd"), ("ld.lld", "ld.lld")] {
        let output = t.link(mode, "retained", &["-flavor", personality, "--emit-relocs"], &[&obj]);
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
        let retained = t.path("retained");
        assert_eq!(t.word(&retained, "_start", 0), t.word(&exe, "_start", 0));
        assert_eq!(t.word(&retained, "_start", 4), t.word(&exe, "_start", 4));
        let relocs = readelf_stdout(&["-Wr"], &retained);
        let records: Vec<_> = relocs
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .filter(|fields| fields.get(2).is_some_and(|kind| kind.starts_with("R_AARCH64_")))
            .collect();
        assert_eq!(records.len(), 2, "{relocs}");
        for (record, offset, kind) in [
            (&records[0], 0, "R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21"),
            (&records[1], 4, "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC"),
        ] {
            assert_eq!(u64::from_str_radix(record[0], 16).unwrap(), sym_addr(&retained, "_start") + offset);
            assert_eq!(record[2], kind);
            assert_eq!(record[4], "x");
        }
    }
    let plain = t.ok_lld("plain", &["--no-relax"], &[&obj]);
    assert_eq!(t.word(&plain, "_start", 4), t.word(&exe, "_start", 4));
    let shared = t.ok_lld("shared", &["-shared"], &[&obj]);
    assert_eq!(t.word(&shared, "_start", 4) & 0xffc00000, 0xf9400000);
    let wide = t.asm(
        "wide.s",
        &format!(
            "{}.section .tbss,\"awT\",@nobits\n.zero 0x100000000\nx: .zero 4\n",
            IE.split(".section").next().unwrap()
        ),
    );
    let wide = t.ok_lld("wide", &[], &[&wide]);
    assert_eq!(t.word(&wide, "_start", 4) & 0xffc00000, 0xf9400000);
    let broken = t.asm("broken.s", &IE.replace("ldr x0,[x0", "ldr x1,[x0"));
    let exe = t.ok_lld("broken", &[], &[&broken]);
    assert_eq!(t.word(&exe, "_start", 0) & 0x9f00_001f, 0x9000_0000);
    assert_eq!(t.word(&exe, "_start", 4), 0xd280_0201);
}

#[test]
fn aarch64_gnu_shared_le_fields_match_fixed_tls_offsets() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    let obj = t.asm(
        "le.s",
        ".globl f\nf: movz x0,#:tprel_g1:x\nmovk x0,#:tprel_g0_nc:x\nret\n.section .tbss,\"awT\",@nobits\nx: .zero 4\n",
    );
    let exe = t.ok("shared", &["-shared"], &[&obj]);
    assert_eq!(t.word(&exe, "f", 4), 0xf2800200);
    assert!(!t.link("ld.lld", "bad", &["-shared"], &[&obj]).status.success());
}

#[test]
fn ignored_strong_aarch64_calls_keep_zero_target_while_weak_calls_nop() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    for weak in [false, true] {
        let declaration = if weak { ".weak missing\n" } else { ".globl missing\n" };
        let obj = t.asm("call.s", &format!("{declaration}.globl _start\n_start: bl missing\nret\n"));
        let exe = t.ok("exe", &["--unresolved-symbols=ignore-all"], &[&obj]);
        let insn = t.word(&exe, "_start", 0);
        if weak {
            assert_eq!(insn, 0xd503201f);
        } else {
            assert_eq!(insn & 0xfc000000, 0x94000000);
            let delta = ((insn << 6) as i32 >> 4) as i64;
            assert_eq!((sym_addr(&exe, "_start") as i64).wrapping_add(delta), 0);
        }
    }
}

#[test]
fn aarch64_literal_got_load_reaches_slot_after_reserved_word() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    let obj = t.asm("got.s", ".comm src,1,8\n.globl _start\n_start: nop\nldr x0,:got:src\n");
    let exe = t.ok("exe", &["-Ttext=0x100004", "--section-start=.got=0x0"], &[&obj]);
    assert_eq!(t.word(&exe, "_start", 4), 0x58800000); // loads .got + 8.
}

#[test]
fn lld_explicit_interpreter_and_high_image_base_are_both_preserved() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    let obj = t.asm("start.s", ".globl _start\n_start: ret\n");
    let result =
        t.link("ld.lld", "exe", &["--image-base=0xffffffff80000000", "--dynamic-linker=/lib/test-loader"], &[&obj]);
    assert!(result.status.success(), "{}", String::from_utf8_lossy(&result.stderr));
    let exe = t.path("exe");
    assert!(sym_addr(&exe, "_start") >= 0xffffffff80000000);
    assert!(readelf_stdout(&["-Wl"], &exe).contains("/lib/test-loader"));
}

#[test]
fn loongarch_pinned_got_load_rebases_without_deleting_bytes() {
    let Some(t) = T::new("loongarch64-linux-gnu") else {
        return;
    };
    // The relaxable GOT load clang -O1 -fPIC -mrelax emits, written out:
    // LLVM 18 ignores -mrelax on LoongArch and emits no R_LARCH_RELAX.
    let obj = t.asm(
        "got.s",
        ".globl _start\n_start:\n.reloc ., R_LARCH_GOT_PC_HI20, foo\n\
         .reloc ., R_LARCH_RELAX\npcalau12i $a0, 0\n\
         .reloc ., R_LARCH_GOT_PC_LO12, foo\n.reloc ., R_LARCH_RELAX\n\
         ld.d $a0, $a0, 0\nld.w $a0, $a0, 0\nret\n",
    );
    let data = t.asm("data.s", ".data\n.globl foo\nfoo: .word 42\n");
    let exe = t.ok("exe", &["-Ttext=0x1000000", "-Tdata=0x2000000"], &[&obj, &data]);
    assert_eq!(t.word(&exe, "_start", 4) & 0xffc00000, 0x02c00000); // addi.d
    // --emit-relocs deliberately keeps LoongArch instructions unrelaxed.
    let retained = t.ok("retained", &["--emit-relocs", "-Ttext=0x1000000", "-Tdata=0x2000000"], &[&obj, &data]);
    assert_eq!(t.word(&retained, "_start", 4) & 0xffc00000, 0x28c00000);
    let far =
        t.ok("far-data", &["-Ttext=0x1000000", "-Tdata=0x400000000", "--section-start=.got=0x10000"], &[&obj, &data]);
    assert_eq!(t.word(&far, "_start", 4) & 0xffc00000, 0x28c00000);
    let plain = t.ok("plain", &["--no-relax", "-Ttext=0x1000000", "-Tdata=0x2000000"], &[&obj, &data]);
    assert_eq!(t.word(&plain, "_start", 4) & 0xffc00000, 0x28c00000); // ld.d
}

#[test]
fn loongarch_allocated_and_debug_words_keep_the_low_address_bits() {
    let Some(t) = T::new("loongarch64-linux-gnu") else {
        return;
    };
    let obj = t.asm("word.s", ".globl _start\n_start: jr $ra\n.data\n.globl p\np: .long target\n");
    let image = t.ok_lld("high", &["--defsym=target=0x100000007"], &[&obj]);
    assert_eq!(t.word(&image, "p", 0), 7);
    // A signed 32-bit address/sentinel is representable too, as on RISC-V.
    for (value, bits) in [("-1", u32::MAX), ("-0x80000000", 0x80000000), ("0xffffffff", u32::MAX)] {
        let flag = format!("--defsym=target={value}");
        let valid = t.ok_lld("representable", &[&flag], &[&obj]);
        assert_eq!(t.word(&valid, "p", 0), bits);
    }
    let debug = t.asm("debug.s", ".globl _start\n_start: jr $ra\n.section .debug_info\n.long target\n");
    t.ok_lld("debug", &["--defsym=target=0x100000007"], &[&debug]);
}

#[test]
fn far_aarch64_pie_veneer_executes_beyond_four_gib() {
    let Some(t) = T::new("aarch64-linux-gnu") else {
        return;
    };
    for padding in ["", "nop\n"] {
        let obj = t.asm("far.s", &format!(".globl _start\n_start: bl far\nmov x8,#93\nsvc #0\n{padding}.section .far,\"ax\"\n.globl far\nfar: mov x0,#42\nret\n"));
        let exe = t.ok("exe", &["-pie", "--section-start=.far=0x400000000"], &[&obj]);
        let start = sym_addr(&exe, "_start");
        let call = t.word(&exe, "_start", 0);
        let stub = start.wrapping_add_signed(i64::from((call as i32) << 6 >> 4));
        let load = u32::from_le_bytes(read_at_va(&exe, stub, 4).try_into().unwrap());
        assert_eq!(load & 0xff00_001f, 0x5800_0010);
        let literal = stub.wrapping_add_signed(i64::from((load as i32) << 8 >> 13) * 4);
        assert_eq!(literal & 7, 0, "veneer literal must be naturally aligned");
        let delta = u64::from_le_bytes(read_at_va(&exe, literal, 8).try_into().unwrap());
        assert_eq!(stub.wrapping_add(4).wrapping_add(delta), sym_addr(&exe, "far"));
        t.run("qemu-aarch64", &exe, 42);
    }
}

#[test]
fn loongarch_copy_addresses_truncate_in_a_word_and_remain_wide_in_a_quad() {
    let Some(t) = T::new("loongarch64-linux-gnu") else {
        return;
    };
    let definition = t.asm("definition.s", ".data\n.globl v\n.type v,@object\n.size v,4\nv: .word 7\n");
    let library = t.ok_lld("lib.so", &["-shared"], &[&definition]);
    let user = t.asm("user.s", ".globl _start\n_start: jr $ra\n.data\n.globl p\np: .long v\n.quad v\n");
    let high = t.ok_lld("high", &["--image-base=0x120000000"], &[&user, &library]);
    let address = sym_addr(&high, "v");
    assert_eq!(t.word(&high, "p", 0), address as u32);
    let wide = u64::from_le_bytes(read_at_va(&high, sym_addr(&high, "p") + 4, 8).try_into().unwrap());
    assert_eq!(wide, address);
    let low = t.ok_lld("low", &["--image-base=0x10000"], &[&user, &library]);
    assert!(readelf_stdout(&["-Wr"], &low).contains("R_LARCH_COPY"));
    assert_eq!(u64::from(t.word(&low, "p", 0)), sym_addr(&low, "v"));
}

/// `.p2align 4,,8` under +relax: R_LARCH_ALIGN's upper addend bits bound
/// the padding. Past the bound none is kept (as in lld and GNU ld); within
/// it the padding aligns as usual.
#[test]
fn loongarch_align_with_a_maximum_skip() {
    let Some(t) = T::new("loongarch64-linux-gnu") else {
        return;
    };
    if !available("llvm-mc") {
        return;
    }
    for (nops, text_size) in [(1, 0xc), (2, 0x18)] {
        let source = t.path(&format!("align{nops}.s"));
        let object = source.with_extension("o");
        let body = " nop\n".repeat(nops);
        std::fs::write(&source, format!(".globl _start\n_start:\n{body} .p2align 4,,8\n li.w $a0, 5\n ret\n")).unwrap();
        output_ok(
            Command::new("llvm-mc")
                .args(["-triple=loongarch64", "-mattr=+relax", "-filetype=obj", "-o"])
                .arg(&object)
                .arg(&source),
            "llvm-mc",
        );
        let exe = t.ok(&format!("align{nops}"), &["-static"], &[&object]);
        let start = sym_addr(&exe, "_start");
        // `li.w $a0, 5` is `ori $a0, $zero, 5`.
        let li = if nops == 1 { 4 } else { 16 };
        assert_eq!(t.word(&exe, "_start", li), 0x0380_1404, "{nops} nops");
        assert_eq!((start + li).is_multiple_of(16), nops == 2, "{nops} nops");
        let sections = readelf_stdout(&["-SW"], &exe);
        let text = sections.lines().find(|l| l.contains(" .text ")).unwrap();
        assert!(text.contains(&format!(" {text_size:06x} ")), "{text}");
    }
}
