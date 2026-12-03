use bald_binary_read::endian::{ByteOrder, Le};
use bald_macho_ids::InputSectionId;
use bald_macho_input::{MachoObject, MachoSection, parse_bytes};
use bald_macho_live::compute;
use bald_macho_types::{
    CPU_TYPE_ARM64, MH_MAGIC_64, MH_OBJECT, N_EXT, N_PEXT, N_SECT, N_UNDF, Nlist64, RelocationInfo,
};

fn parsed<'a>(data: &'a [u8], name: &str) -> MachoObject<'a> {
    let mut object = parse_bytes(name.into(), data).unwrap();
    object.strtab_off = 32;
    object.strtab_len = 17;
    object.sections = vec![MachoSection {
        alignment_offset: 0,
        input_section: InputSectionId::from_usize_unchecked(0),
        segname: bald_macho_section_name::SectionName::literal("__DATA"),
        sectname: bald_macho_section_name::SectionName::literal("__data"),
        addr: 0,
        size: 8,
        offset: 0,
        align_pow2: 3,
        flags: 0,
        relocs: vec![],
        rewritten: None,
    }];
    object
}

#[test]
fn exported_common_does_not_consume_the_hidden_winners_live_reference() {
    let mut data = [0u8; 64];
    Le::put_at::<u32>(&mut data, 0, MH_MAGIC_64);
    Le::put_at(&mut data, 4, CPU_TYPE_ARM64);
    Le::put_at::<u32>(&mut data, 12, MH_OBJECT);
    data[32..49].copy_from_slice(b"\0counter\0pointer\0");
    for referenced in [false, true] {
        for hidden in [false, true] {
            for reversed in [false, true] {
                let mut common = parsed(&data, "common.o");
                common.symbols = vec![
                    Nlist64 { n_strx: 1, n_type: N_EXT | N_UNDF, n_sect: 0, n_desc: 0, n_value: 4 },
                    Nlist64 { n_strx: 9, n_type: N_EXT | N_SECT, n_sect: 1, n_desc: 0, n_value: 0 },
                ];
                common.sym_sect = vec![InputSectionId::from_usize_unchecked(0); 2];
                if referenced {
                    common.sections[0].relocs.push(RelocationInfo { r_address: 0, r_info: 1 << 27 });
                }
                let mut winner = parsed(&data, "winner.o");
                winner.symbols = vec![Nlist64 {
                    n_strx: 1,
                    n_type: N_EXT | N_SECT | if hidden { N_PEXT } else { 0 },
                    n_sect: 1,
                    n_desc: 0,
                    n_value: 0,
                }];
                winner.sym_sect = vec![InputSectionId::from_usize_unchecked(0)];
                let objects = if reversed { [winner, common] } else { [common, winner] };
                let live = compute(&objects, &[], true);
                assert!(live.sections[usize::from(reversed)][0]);
                assert_eq!(
                    live.sections[usize::from(!reversed)][0],
                    referenced || !hidden,
                    "referenced={referenced} hidden={hidden} reversed={reversed}"
                );
            }
        }
    }
}
