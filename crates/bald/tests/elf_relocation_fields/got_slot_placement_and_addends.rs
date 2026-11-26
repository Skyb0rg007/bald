//! Static GOT slots wherever options or scripts move `.got`, GOT-relative
//! data addends, and the slot forms absolute, local, TLS and preemptible
//! targets take, against LLD.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::{Image, PT_TLS};
use bald_test_support_host_tools::elf_symbols::{PT_GNU_RELRO, STT_SECTION, STT_TLS};
use bald_test_support_host_tools::have;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Command;

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["clang", "llvm-readelf", "qemu-aarch64-static", "qemu-riscv64-static"]) {
        eprintln!("skipping: needs clang, llvm-readelf and qemu-user on an x86-64 Linux ELF host");
        return false;
    }
    true
}

fn drivers(t: &AsmLinks) -> [PathBuf; 2] {
    [reference_lld_path(Flavor::LdLld), t.bald("ld.lld")]
}

/// The exit status of `program`, under qemu-user for a foreign `arch`.
fn exit_code(t: &AsmLinks, arch: &str, program: &str) -> Option<i32> {
    let mut command = if arch == "x86_64" {
        Command::new(t.path(program))
    } else {
        let mut command = Command::new(format!("qemu-{arch}-static"));
        command.arg(t.path(program));
        command
    };
    command.output().unwrap().status.code()
}

/// The address the 32-bit PC-relative word at `place` reaches.
fn reached(image: &Image, place: u64) -> u64 {
    let delta = i32::from_le_bytes(image.bytes_at(place, 4).try_into().unwrap());
    place.wrapping_add_signed(i64::from(delta))
}

fn quad(value: u64) -> [u8; 8] {
    value.to_le_bytes()
}

#[test]
fn moved_static_got_slots_and_addends_execute() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    t.write(
        "got.ld",
        "MEMORY { code (rx) : ORIGIN = 0x400000, LENGTH = 0x10000\n\
         ram (rw) : ORIGIN = 0x480000, LENGTH = 0x10000 }\n\
         SECTIONS { .text : { *(.text) } >code\n.got : { *(.got) } >ram\n.data : { *(.data) } >ram }",
    );
    let placements: [&[&str]; 3] = [
        &[],
        &["--section-start=.text=0x500000", "--section-start=.data=0x700000", "--section-start=.got=0x580000"],
        &["-T", "got.ld"],
    ];
    for arch in ["x86_64", "aarch64", "riscv64"] {
        let reserved = if arch == "riscv64" { 8 } else { 0 };
        for value in [42, 57] {
            let body = match arch {
                "x86_64" => {
                    "mov target@GOTPCREL(%rip),%rax; mov (%rax),%edi; mov $60,%eax; syscall\n\
                     .data\n.globl offset,negative\noffset:.long target@GOTPCREL+8\nnegative:.long target@GOTPCREL-8\n"
                }
                "aarch64" => {
                    "adrp x1,:got:target; ldr x1,[x1,:got_lo12:target]; ldr x0,[x1]; \
                     ldr x2,:got:target; cmp x1,x2; b.ne fail; \
                     adrp x3,offset; add x3,x3,:lo12:offset; ldrsw x2,[x3]; add x2,x2,x3; sub x2,x2,#8; \
                     ldr x2,[x2]; cmp x1,x2; b.ne fail; mov x8,#93; svc #0\n\
                     fail:mov x0,#99; mov x8,#93; svc #0\n\
                     .data\n.globl offset,negative\noffset:.word 0\n.reloc offset,R_AARCH64_GOTPCREL32,target+8\n\
                     negative:.word 0\n.reloc negative,R_AARCH64_GOTPCREL32,target-8\n"
                }
                _ => {
                    ".option norelax\n1:auipc a0,%got_pcrel_hi(target); ld a0,%pcrel_lo(1b)(a0); ld a0,0(a0); li a7,93; ecall\n"
                }
            };
            let obj = t.obj_for(
                &format!("got-{arch}"),
                &format!("{arch}-linux-gnu"),
                &[],
                &format!(
                    ".text\n.globl _start\n_start:\n{body}.data\n.globl target\n.p2align 3\ntarget:.quad {value}\n"
                ),
            );
            for placement in placements {
                for driver in drivers(&t) {
                    let case = format!("{arch} {value} {placement:?} {}", driver.display());
                    t.link_to_ok(&driver, "out", &[&["--no-relax"], placement, &[&obj]].concat(), false);
                    let image = Image::read(&t.path("out"));
                    let got = image.expect(".got");
                    let slots = [&[0; 8][..reserved], &quad(image.symbol("target"))].concat();
                    assert_eq!(image.contents(got), slots, "{case}");
                    assert_eq!(exit_code(&t, arch, "out"), Some(value), "{case}");
                    if arch != "riscv64" {
                        for (name, addend) in [("offset", 8), ("negative", -8)] {
                            let slot = got.addr.wrapping_add_signed(addend);
                            assert_eq!(reached(&image, image.symbol(name)), slot, "{case} {name}");
                        }
                    }
                }
            }
            for _ in 0..2 {
                let warm = format!("warm-{arch}");
                t.link_to_ok(&t.bald("ld.lld"), &warm, &["--incremental", "--stats", "--no-relax", &obj], true);
                let image = Image::read(&t.path(&warm));
                let got = image.expect(".got");
                let slots = image.contents(got);
                assert_eq!(slots[reserved..reserved + 8], quad(image.symbol("target")), "{arch} {value}");
                // Incremental links reserve zero-filled RELRO patch room
                // after the live slots (bald-layout-unloaded::protected_room).
                assert!(slots[reserved + 8..].iter().all(|byte| *byte == 0), "{arch} {value}");
                let relro: Vec<_> = image.segments.iter().filter(|segment| segment.kind == PT_GNU_RELRO).collect();
                // Freestanding static outputs have no loader.
                if !relro.is_empty() {
                    assert!(
                        relro.iter().any(|p| p.vaddr <= got.addr && got.addr + got.size <= p.vaddr + p.memsz),
                        "{arch} {value}: incremental GOT slots and patch room remain in RELRO"
                    );
                }
                assert_eq!(exit_code(&t, arch, &warm), Some(value), "{arch} {value}");
            }
        }
    }
}

fn relocation_kinds(t: &AsmLinks, file: &str) -> Vec<String> {
    let out = output_ok(Command::new("llvm-readelf").arg("-rW").arg(t.path(file)), "llvm-readelf");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines()
        .filter(|line| line.contains(" R_AARCH64_"))
        .map(|line| line.split_whitespace().nth(2).unwrap().to_owned())
        .collect()
}

#[test]
fn absolute_local_tls_and_preemptible_address_slots() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for declaration in [
        ".globl target\n.data\ntarget:.quad 42\n",
        ".local target\n.data\ntarget:.quad 42\n",
        ".globl target\n.set target,0x12345678\n",
        ".globl target\n.section .tdata,\"awT\",@progbits\n.type target,@tls_object\ntarget:.quad 42\n",
    ] {
        let separate = declaration.contains(".set target");
        let obj = t.obj_for(
            "got-forms",
            "aarch64-linux-gnu",
            &[],
            &format!(
                ".text\n.globl get\nget:.inst 0x90000000\n.reloc get,R_AARCH64_ADR_GOT_PAGE,target\n\
                 .inst 0xf9400000\n.reloc get+4,R_AARCH64_LD64_GOT_LO12_NC,target\nret\n\
                 .data\n.globl positive,negative\npositive:.word 0\n\
                 .reloc positive,R_AARCH64_GOTPCREL32,target+8\nnegative:.word 0\n\
                 .reloc negative,R_AARCH64_GOTPCREL32,target-8\n{}",
                if separate { "" } else { declaration }
            ),
        );
        let mut inputs = vec![obj.clone()];
        if separate {
            inputs.push(t.obj_for("absolute", "aarch64-linux-gnu", &[], declaration));
        }
        // An explicit .reloc can fold a local label to its section plus
        // input offset. GOT(S)+A then addresses the section's GOT slot plus
        // that offset, not a separate slot containing the label's address.
        let source = Image::read(&t.path(&obj));
        let records = source.rela_entries(".rela.data");
        let (info, symbol, positive_addend) = records[0];
        let target = source.symbol_record("target");
        let section_offset = if symbol.kind == STT_SECTION {
            assert_eq!((symbol.shndx, symbol.value), (target.shndx, 0), "{declaration}");
            target.value
        } else {
            0
        };
        assert_eq!(positive_addend, section_offset + 8, "{declaration}");
        assert_eq!((records[1].0, records[1].2), (info, section_offset.wrapping_sub(8)), "{declaration}");
        for flags in [&[][..], &["-shared"], &["-shared", "-Bsymbolic"]] {
            let outcomes = drivers(&t).map(|driver| {
                let args: Vec<&str> =
                    [&["--no-relax"], flags, &inputs.iter().map(String::as_str).collect::<Vec<_>>()[..]].concat();
                if !t.link(&driver, &args).status.success() {
                    return None;
                }
                let case = format!("{declaration} {flags:?} {}", driver.display());
                let image = Image::read(&t.path("out"));
                let got = image.expect(".got");
                let values = image.contents(got);
                assert_eq!(values.len(), 8, "{case}");
                for (name, addend) in [("positive", 8), ("negative", -8)] {
                    let slot = got.addr.wrapping_add(section_offset).wrapping_add_signed(addend);
                    assert_eq!(reached(&image, image.symbol(name)), slot, "{case} {name}");
                }
                let address = u64::from_le_bytes(values.try_into().unwrap());
                if address != 0 {
                    // Normalize layout-dependent addresses while preserving
                    // absolute symbol and TLS-block coordinate identities.
                    let symbol = image.symbol_record("target");
                    let mut expected = symbol.value - section_offset;
                    if symbol.kind == STT_TLS {
                        expected += image.segments.iter().find(|segment| segment.kind == PT_TLS).unwrap().vaddr;
                    }
                    assert_eq!(address, expected, "{case}");
                }
                Some(relocation_kinds(&t, "out"))
            });
            assert_eq!(outcomes[0], outcomes[1], "{declaration} {flags:?}");
        }
    }
}

#[test]
fn named_local_got_load_executes() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for value in [42, 57] {
        let obj = t.obj_for(
            "local-got",
            "aarch64-linux-gnu",
            &[],
            &format!(
                ".text\n.globl _start\n_start:adrp x1,:got:target; ldr x1,[x1,:got_lo12:target]; \
                 ldr x0,[x1]; mov x8,#93; svc #0\n.data\n.quad 0\n.local target\ntarget:.quad {value}\n"
            ),
        );
        let target = Image::read(&t.path(&obj)).symbol_record("target");
        assert_eq!((target.value, target.size, target.kind, target.bind), (8, 0, 0, 0));
        // Instruction fixups keep the named local, unlike explicit .reloc.
        let out = output_ok(Command::new("llvm-readelf").arg("-rW").arg(t.path(&obj)), "llvm-readelf");
        assert_eq!(String::from_utf8_lossy(&out.stdout).matches(" target + 0").count(), 2);
        for flags in [
            &[][..],
            &["--section-start=.text=0x500000", "--section-start=.data=0x700000", "--section-start=.got=0x580000"],
        ] {
            for driver in drivers(&t) {
                t.link_to_ok(&driver, "out", &[&["--no-relax"], flags, &[&obj]].concat(), false);
                let image = Image::read(&t.path("out"));
                assert_eq!(image.contents(image.expect(".got")), quad(image.symbol("target")), "{value} {flags:?}");
                assert_eq!(exit_code(&t, "aarch64", "out"), Some(value), "{value} {flags:?} {}", driver.display());
            }
        }
    }
}
