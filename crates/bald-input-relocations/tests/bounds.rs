use bald_elf_abi::{Rela, Shdr};
use bald_elf_types::{
    EM_LOONGARCH, EM_RISCV, SHF_ALLOC, SHT_CREL, SHT_PROGBITS, SHT_RELA, SHT_SYMTAB,
};
use bald_input_relocations::parse;
use bald_input_storage::LinkStorage;

fn leb(bytes: &mut Vec<u8>, mut value: u64, signed: bool) {
    loop {
        let byte = (value & 127) as u8;
        value = if signed {
            ((value as i64) >> 7) as u64
        } else {
            value >> 7
        };
        let done = if signed {
            (value == 0 && byte & 64 == 0) || (value == u64::MAX && byte & 64 != 0)
        } else {
            value == 0
        };
        bytes.push(byte | if done { 0 } else { 128 });
        if done {
            break;
        }
    }
}

fn checked(rows: &[Rela], compact: bool, machine: u16, symbols: usize) -> Result<(), String> {
    let mut bytes = vec![0; 32];
    bytes[18..20].copy_from_slice(&machine.to_le_bytes());
    if compact {
        leb(&mut bytes, (rows.len() as u64) << 3 | 4, false);
        let (mut offset, mut symbol) = (0u64, 0u32);
        for row in rows {
            let delta = row.r_offset.wrapping_sub(offset);
            bytes.push(((delta & 15) << 3) as u8 | 1 | if delta >= 16 { 128 } else { 0 });
            if delta >= 16 {
                leb(&mut bytes, delta >> 4, false);
            }
            leb(
                &mut bytes,
                row.sym().wrapping_sub(symbol) as i32 as i64 as u64,
                true,
            );
            (offset, symbol) = (row.r_offset, row.sym());
        }
    } else {
        bytes.extend_from_slice(bytemuck::cast_slice(rows));
    }
    let mut sections: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed(); 4];
    sections[1].sh_type = SHT_PROGBITS;
    sections[1].sh_flags = SHF_ALLOC;
    sections[1].sh_size = 8;
    sections[2].sh_type = SHT_SYMTAB;
    sections[3].sh_type = if compact { SHT_CREL } else { SHT_RELA };
    sections[3].sh_link = 2;
    sections[3].sh_info = 1;
    sections[3].sh_entsize = size_of::<Rela>() as u64;
    sections[3].sh_offset = 32;
    sections[3].sh_size = (bytes.len() - 32) as u64;
    let storage = LinkStorage::new();
    parse(
        &storage,
        "bounds.o",
        &bytes,
        &sections,
        (symbols, Some(&sections[2])),
        1,
    )
    .map(|_| ())
    .map_err(|error| error.to_string())
}

#[test]
fn every_record_is_checked_at_vector_boundaries_in_both_representations() {
    for count in [0, 1, 3, 4, 7, 8, 15, 16, 17, 64, 65, 513] {
        for compact in [false, true] {
            for machine in [62, EM_RISCV, EM_LOONGARCH] {
                let mut rows = vec![
                    Rela {
                        r_offset: 8,
                        r_info: 0,
                        r_addend: 0
                    };
                    count
                ];
                assert!(checked(&rows, compact, machine, 1).is_ok());
                for index in 0..count {
                    for offset in [9, u64::MAX] {
                        rows[index].r_offset = offset;
                        assert!(
                            checked(&rows, compact, machine, 1)
                                .unwrap_err()
                                .contains("relocation offset"),
                            "count={count}, compact={compact}, machine={machine}, index={index}"
                        );
                    }
                    rows[index].r_offset = 8;
                    for symbol in [1, u32::MAX] {
                        rows[index].r_info = u64::from(symbol) << 32;
                        assert!(
                            checked(&rows, compact, machine, 1)
                                .unwrap_err()
                                .contains("relocation references symbol")
                        );
                    }
                    rows[index].r_info = 0;
                }
                assert_eq!(checked(&rows, compact, machine, 0).is_ok(), count == 0);
            }
        }
    }
}

#[test]
fn native_bounds_failures_keep_record_order_and_offset_before_symbol() {
    let valid = Rela {
        r_offset: 8,
        r_info: 0,
        r_addend: 0,
    };
    let symbol = Rela {
        r_info: 1 << 32,
        ..valid
    };
    let offset = Rela {
        r_offset: 9,
        ..valid
    };
    for machine in [62, EM_RISCV, EM_LOONGARCH] {
        assert!(
            checked(&[valid, symbol, offset], false, machine, 1)
                .unwrap_err()
                .contains("symbol 1")
        );
        assert!(
            checked(&[valid, offset, symbol], false, machine, 1)
                .unwrap_err()
                .contains("offset 0x9")
        );
        let both = Rela {
            r_info: symbol.r_info,
            ..offset
        };
        assert!(
            checked(&[valid, both], false, machine, 1)
                .unwrap_err()
                .contains("offset 0x9")
        );
    }
}
