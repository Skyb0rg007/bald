//! Field values and range checks of RISC-V 32 `R_RISCV_64`, s390x GOT- and
//! PLT-relative offsets, x86 `R_X86_64_PC16`/`R_386_PC16` and AArch64
//! `R_AARCH64_GOTPCREL32`, compared with LLD and GNU ld 2.44.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

fn section_address(t: &AsmLinks, name: &str) -> u64 {
    let headers = t.readelf("-SW");
    let line = headers.lines().find(|line| line.split_whitespace().any(|field| field == name)).unwrap();
    let fields: Vec<&str> = line.split_once(']').unwrap().1.split_whitespace().collect();
    u64::from_str_radix(fields[2], 16).unwrap()
}

/// objcopy extracts the full eight-byte field and its neighbour.
#[test]
fn rv32_r_riscv_64_fills_eight_bytes_only_in_static_links() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], false) else { return };
    let obj = t.obj_for(
        "rv",
        "riscv32-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: ret\n.data\n.dword _start+7\n.dword 0x1122334455667788\n",
    );
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &[&obj]);
        let address = t.symbols()["_start"] + 7;
        let data = t.dump(".data");
        let words = [&data[..8], &data[8..16]].map(|word| u64::from_le_bytes(word.try_into().unwrap()));
        assert_eq!(words, [address, 0x1122334455667788], "{}", linker.display());
        for option in ["-pie", "-shared"] {
            let output = t.link(&linker, &[&obj, option]);
            assert_eq!(output.status.code(), Some(1), "{} {option}", linker.display());
            assert!(String::from_utf8_lossy(&output.stderr).contains("R_RISCV_64"), "{}", linker.display());
        }
    }
}

/// LLVM accepts only some symbolic s390 relocation names, so the object's
/// known `R_390_GOTOFF16` (27) is rewritten in its ELF64 big-endian RELA.
fn retype_s390_relocation(t: &AsmLinks, name: &str, relocation: u32) {
    let path = t.path(name);
    let mut data = std::fs::read(&path).unwrap();
    let be32 = |data: &[u8], at: usize| u32::from_be_bytes(data[at..at + 4].try_into().unwrap());
    let be64 = |data: &[u8], at: usize| u64::from_be_bytes(data[at..at + 8].try_into().unwrap()) as usize;
    let shoff = be64(&data, 40);
    let (shsize, count) = (u16::from_be_bytes([data[58], data[59]]), u16::from_be_bytes([data[60], data[61]]));
    for index in 0..usize::from(count) {
        let header = shoff + index * usize::from(shsize);
        if be32(&data, header + 4) == 4 {
            let (offset, size) = (be64(&data, header + 24), be64(&data, header + 32));
            for entry in (offset..offset + size).step_by(24) {
                if be32(&data, entry + 12) == 27 {
                    data[entry + 12..entry + 16].copy_from_slice(&relocation.to_be_bytes());
                }
            }
        }
    }
    std::fs::write(path, data).unwrap();
}

#[test]
fn s390x_got_and_plt_offsets_are_unsigned_fields() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], false) else { return };
    t.write("s.ld", "SECTIONS { . = 0x10000; .got : { *(.got) } .data : { *(.data) } .text : { *(.text) } }");
    for (kind, bits, relocation) in [("GOTOFF", 16, 27), ("GOTOFF", 32, 13), ("PLTOFF", 16, 34), ("PLTOFF", 32, 35)] {
        let directive = if bits == 16 { ".short" } else { ".long" };
        let obj = t.obj_for(
            "s390",
            "s390x-linux-gnu",
            &[],
            &format!(
                ".text\n.globl _start\n_start: br %r14\n.section .got,\"aw\",@progbits\n.quad 0\n.data\n.globl field\n\
                 field: {directive} 0\n.reloc field,R_390_GOTOFF16,target\n.quad _GLOBAL_OFFSET_TABLE_\n"
            ),
        );
        retype_s390_relocation(&t, &obj, relocation);
        let mask = (1u64 << bits) - 1;
        for linker in t.lld_pair(Flavor::LdLld) {
            let case = format!("{kind}{bits} {}", linker.display());
            let mut got = 0;
            for target in [0x10000 + mask, 0x10000] {
                t.link_ok(&linker, &[&obj, "-T", "s.ld", &format!("--defsym=target={target}")]);
                got = t.symbols()["_GLOBAL_OFFSET_TABLE_"];
                let field = t.dump(".data")[..bits / 8].iter().fold(0, |value, &byte| value << 8 | u64::from(byte));
                assert_eq!(field, target.wrapping_sub(got) & mask, "{case} {target:#x}");
            }
            for delta in [1i64 << bits, -(1i64 << (bits - 1)) - 1] {
                let target = got.wrapping_add_signed(delta);
                assert!(
                    !t.link(&linker, &[&obj, "-T", "s.ld", &format!("--defsym=target={target}")]).status.success(),
                    "{case} {delta}"
                );
            }
        }
    }
}

#[test]
fn pc16_jumps_wrap_where_the_references_wrap() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy"], true) else { return };
    t.write("s.ld", "SECTIONS { . = 0x100000; .text : { *(.text) } . = 0x110000; .far : { *(.far) } }");
    for target in ["i386-linux-gnu", "x86_64-linux-gnu"] {
        let i386 = target.starts_with("i386");
        let obj = t.obj_for(
            "pc16",
            target,
            &[],
            ".code16\n.text\n.globl _start\n_start: jmp target\n.section .far,\"ax\",@progbits\n.globl target\ntarget: nop\n.section .note.GNU-stack,\"\",@progbits\n",
        );
        let emulation: &[&str] = if i386 { &["-m", "elf_i386"] } else { &[] };
        let [gnu, lld] = t.pairs();
        let wrapping: Vec<_> = if i386 { [gnu, lld].concat() } else { gnu.to_vec() };
        for linker in wrapping {
            t.link_ok(&linker, &[emulation, &[&obj, "-T", "s.ld"]].concat());
            assert_eq!(t.dump(".text"), [0xe9, 0xfd, 0xff], "{target} {}", linker.display());
        }
        if !i386 {
            for linker in t.lld_pair(Flavor::LdLld) {
                assert!(!t.link(&linker, &[&obj, "-T", "s.ld"]).status.success(), "{}", linker.display());
            }
        }
    }
}

/// Shared, preemptible targets still allocate an address slot and carry its
/// dynamic relocation; the field addend remains local.
#[test]
fn aarch64_gotpcrel32_addresses_the_slot_on_big_endian_and_shared_links() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objcopy", "readelf"], false) else { return };
    let obj = t.obj_for(
        "gotpc",
        "aarch64_be-linux-gnu",
        &[],
        ".text\n.globl _start\n_start: ret\n.data\n.globl field\nfield: .word 0\n.reloc field,R_AARCH64_GOTPCREL32,_start\n",
    );
    let shared = t.obj_for(
        "gotpc_shared",
        "aarch64-linux-gnu",
        &[],
        ".text\n.globl exported\nexported: ret\n.data\n.globl field\nfield: .word 0\n.reloc field,R_AARCH64_GOTPCREL32,exported+12\n",
    );
    let field = |t: &AsmLinks, big: bool| {
        let bytes: [u8; 4] = t.dump(".data")[..4].try_into().unwrap();
        i64::from(if big { i32::from_be_bytes(bytes) } else { i32::from_le_bytes(bytes) })
    };
    for linker in t.lld_pair(Flavor::LdLld) {
        t.link_ok(&linker, &[&obj]);
        let symbols = t.symbols();
        let slot =
            t.dump(".got").chunks(8).position(|slot| slot == symbols["_start"].to_be_bytes()).unwrap() as u64 * 8;
        let expected = (section_address(&t, ".got") + slot).wrapping_sub(symbols["field"]) as i64;
        assert_eq!(field(&t, true), expected, "{}", linker.display());
        t.link_ok(&linker, &["-shared", &shared]);
        let relocations = t.readelf("-rW");
        let row = relocations.lines().find(|line| line.contains("R_AARCH64_GLOB_DAT") && line.contains(" exported"));
        let slot = u64::from_str_radix(row.unwrap().split_whitespace().next().unwrap(), 16).unwrap();
        assert_eq!(field(&t, false), (slot + 12).wrapping_sub(t.symbols()["field"]) as i64, "{}", linker.display());
        for addend in ["+4294967296", "-4294967296"] {
            let overflow = t.obj_for(
                "gotpc_overflow",
                "aarch64-linux-gnu",
                &[],
                &format!(".text\n.globl _start\n_start: ret\n.data\nfield: .word 0\n.reloc field,R_AARCH64_GOTPCREL32,_start{addend}\n"),
            );
            assert!(!t.link(&linker, &[&overflow]).status.success(), "{} {addend}", linker.display());
        }
    }
}
