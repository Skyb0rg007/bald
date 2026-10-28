use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_elf_abi::Elf32RangeError;
use bald_elf_types::Arch;
use bald_input_types::{DynamicSymbolId, GlobalId};
use bald_layout_merge_types::OutputSection;
use bald_layout_types::DynsymMap;
use bald_output_plt::{PltSymbols, write_plt_loongarch, write_plt_ppc32, write_plt_riscv64};

const ARCHES: [Arch; 5] = [
    Arch::Riscv32,
    Arch::Riscv64,
    Arch::LoongArch32,
    Arch::LoongArch64,
    Arch::Ppc32,
];

fn section(offset: u64, addr: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: Box::default(),
        flags: 0,
        sh_type: 1,
        script_command: None,
        align: 1,
        size: 128,
        entsize: 0,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(offset),
        rank: 0,
        inputs: bald_output_section_bits::HostedInputs::NONE,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn write(arch: Arch, base: u64, count: usize) -> Result<Vec<u8>, Elf32RangeError> {
    let plt = section(16, base);
    let got = section(160, base + 0x8000);
    let rela = section(256, base + 0x9000);
    let globals = [GlobalId::from_u32(3), GlobalId::from_u32(1)];
    let mut map = DynsymMap::default();
    map.insert(globals[0], DynamicSymbolId::from_u32(7));
    map.insert(globals[1], DynamicSymbolId::from_u32(5));
    let symbols = PltSymbols {
        symbols: &globals[..count],
        dynsym_map: &map,
    };
    let mut out = vec![0xa5; 352];
    match arch {
        Arch::Riscv32 | Arch::Riscv64 => {
            write_plt_riscv64(&mut out, arch, symbols, &plt, &got, &rela)?;
        }
        Arch::LoongArch32 | Arch::LoongArch64 => {
            write_plt_loongarch(&mut out, arch, symbols, &plt, &got, &rela)?;
        }
        Arch::Ppc32 => write_plt_ppc32(&mut out, symbols, &plt, &got, &rela, 0x1234)?,
        _ => unreachable!(),
    }
    Ok(out)
}

#[test]
#[expect(clippy::wildcard_enum_match_arm)]
fn lazy_slots_and_relocations_follow_symbol_order_at_each_width() {
    for arch in ARCHES {
        let base = if arch.is_32bit() {
            0x2000
        } else {
            0x1_0000_2000
        };
        let out = write(arch, base, 2).unwrap();
        let (word, reserved, jump_slot) = match arch {
            Arch::Riscv32 | Arch::LoongArch32 => (4, 2, 5),
            Arch::Riscv64 | Arch::LoongArch64 => (8, 2, 5),
            Arch::Ppc32 => (4, 3, 21),
            _ => unreachable!(),
        };
        for (i, symbol) in [7u64, 5].into_iter().enumerate() {
            let slot = (reserved + i) * word;
            assert_eq!(
                &out[160 + slot..160 + slot + word],
                &base.to_le_bytes()[..word]
            );
            let mut expected = Vec::new();
            let address = base + 0x8000 + slot as u64;
            if word == 4 {
                expected.extend_from_slice(&(address as u32).to_le_bytes());
                expected.extend_from_slice(&((symbol as u32) << 8 | jump_slot).to_le_bytes());
                expected.extend_from_slice(&0u32.to_le_bytes());
            } else {
                expected.extend_from_slice(&address.to_le_bytes());
                expected.extend_from_slice(&(symbol << 32 | u64::from(jump_slot)).to_le_bytes());
                expected.extend_from_slice(&0u64.to_le_bytes());
            }
            let at = 256 + i * expected.len();
            assert_eq!(&out[at..at + expected.len()], expected);
        }
        // The loader owns reserved slots; PPC32's first holds _DYNAMIC.
        let start = 160 + usize::from(arch == Arch::Ppc32) * word;
        assert!(out[start..160 + reserved * word].iter().all(|&b| b == 0xa5));
        assert!(out[..16].iter().all(|&b| b == 0xa5));
    }
}

#[test]
fn empty_plt_leaves_slots_and_relocations_untouched() {
    for arch in ARCHES {
        let out = write(arch, 0x2000, 0).unwrap();
        let start = 160 + usize::from(arch == Arch::Ppc32) * 4;
        assert!(out[start..].iter().all(|&b| b == 0xa5));
    }
}

#[test]
fn elf32_relocation_addresses_are_checked() {
    for arch in [Arch::Riscv32, Arch::LoongArch32, Arch::Ppc32] {
        assert!(write(arch, u64::from(u32::MAX) - 0x4000, 2).is_err());
    }
}

#[test]
fn i386_ibt_bound_and_lazy_paths_preserve_argument_registers() {
    let plt = section(16, 0x2000);
    let got = section(160, 0x8000);
    let rel = section(256, 0x9000);
    let globals = [GlobalId::from_u32(3), GlobalId::from_u32(1)];
    let mut map = DynsymMap::default();
    map.insert(globals[0], DynamicSymbolId::from_u32(7));
    map.insert(globals[1], DynamicSymbolId::from_u32(5));
    for pic in [false, true] {
        let mut bytes = vec![0; 352];
        bald_output_plt::write_plt_i386(
            &mut bytes,
            PltSymbols {
                symbols: &globals,
                dynsym_map: &map,
            },
            &plt,
            &got,
            &rel,
            pic,
            true,
        )
        .unwrap();
        // PLT0 pushes GOT[1] directly, without a scratch argument register.
        assert_eq!(&bytes[16..18], &[0xff, if pic { 0xb3 } else { 0x35 }]);
        for i in 0..2 {
            let entry = 32 + i * 32;
            assert_eq!(&bytes[entry..entry + 4], &[0xf3, 0x0f, 0x1e, 0xfb]);
            assert_eq!(
                &bytes[entry + 4..entry + 6],
                &[0xff, if pic { 0xa3 } else { 0x25 }]
            );
            let lazy = u32::from_le_bytes(bytes[172 + i * 4..176 + i * 4].try_into().unwrap());
            assert_eq!(lazy, 0x2000 + 16 + i as u32 * 32 + 10);
            assert_eq!(&bytes[entry + 10..entry + 14], &[0xf3, 0x0f, 0x1e, 0xfb]);
            assert_eq!(bytes[entry + 14], 0x68); // push relocation offset
            assert_eq!(
                u32::from_le_bytes(bytes[entry + 15..entry + 19].try_into().unwrap()),
                i as u32 * 8
            );
            assert_eq!(bytes[entry + 19], 0xe9); // direct jump PLT0
            let disp = i32::from_le_bytes(bytes[entry + 20..entry + 24].try_into().unwrap());
            assert_eq!(entry as i64 + 24 + i64::from(disp), 16);
        }
    }
}
