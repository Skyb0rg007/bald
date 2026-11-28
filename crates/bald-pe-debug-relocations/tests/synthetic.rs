use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_debug_relocations::{Context, relocate};
use bald_pe_names::names::NameMap;
use bald_pe_write_plan::{Def, NO_RVA, OutSec, Placement, RelocTarget};
use bald_pe_write_types::OutputSectionId;

fn word(bytes: &[u8], at: usize) -> u32 {
    Le::get_at::<u32>(bytes, at)
}

fn fixture(machine: u16, kinds: [u16; 3]) -> Vec<u8> {
    let mut bytes = vec![0; 122];
    Le::put_at::<u16>(&mut bytes, 0, machine);
    Le::put_at(&mut bytes, 2, 1u16);
    Le::put_at(&mut bytes, 8, 100u32);
    Le::put_at(&mut bytes, 12, 1u32);
    bytes[20..28].copy_from_slice(b".debug$S");
    Le::put_at(&mut bytes, 36, 10u32);
    Le::put_at(&mut bytes, 40, 60u32);
    Le::put_at(&mut bytes, 44, 70u32);
    Le::put_at(&mut bytes, 52, 3u16);
    Le::put_at::<u32>(&mut bytes, 56, 0x42000040u32);
    for (i, (offset, kind)) in [0u32, 4, 6].into_iter().zip(kinds).enumerate() {
        let at = 70 + i * 10;
        Le::put_at::<u32>(&mut bytes, at, offset);
        Le::put_at::<u16>(&mut bytes, at + 8, kind);
    }
    bytes[100..106].copy_from_slice(b"target");
    bytes[116] = 2;
    Le::put_at(&mut bytes, 118, 4u32);
    bytes
}

#[test]
fn section_secrel_and_image_relative_fields_share_effective_target_coordinates() {
    // Real COFF relocation numbers: SECREL, SECTION, image-relative address.
    for (machine, kinds) in [(0x8664, [0xb, 0xa, 3]), (0x14c, [0xb, 0xa, 7]), (0xaa64, [8, 0xd, 2])] {
        let bytes = fixture(machine, kinds);
        let object = CoffObject::parse("debug.obj", &bytes).unwrap();
        let definitions = NameMap::<Def>::from_groups(&[], |_, _| {});
        let outputs = [OutSec {
            name: b".merged".to_vec(),
            chars: 0x40000040,
            align: 16,
            size: 256,
            rva: 0x3000,
            file_off: 512,
            has_raw: true,
            initialized_size: None,
        }];
        let placements = [vec![Placement::default()]];
        let local_rvas = [vec![NO_RVA]];
        let image_base = 0x140000000;
        for target in [
            RelocTarget { unresolved: false, absolute: false, rva: 0x3010, out: Some(OutputSectionId::from_u32(0)) },
            RelocTarget { unresolved: false, absolute: false, rva: 0x3020, out: None }, // IAT
            RelocTarget { unresolved: false, absolute: false, rva: 0x3030, out: None }, // thunk
            RelocTarget { unresolved: false, absolute: true, rva: 42, out: None },
            RelocTarget { unresolved: false, absolute: false, rva: 0, out: None }, // header
        ] {
            let fallback = |_, _| Some(target);
            let context = Context {
                placements: &placements,
                definitions: &definitions,
                local_rvas: &local_rvas,
                output_sections: &outputs,
                image_base,
                fallback: &fallback,
                pe_section_numbers: &[3],
            };
            let mut fields = [0u8; 10];
            Le::put_at(&mut fields, 0, 7u32);
            Le::put_at(&mut fields, 4, 2u16);
            fields[6..].copy_from_slice(&7u32.to_le_bytes());
            relocate(&object, 0, &mut fields, 0, &context).unwrap();
            let mapped = !target.absolute && target.rva >= 0x3000;
            assert_eq!(word(&fields, 0), if mapped { (target.rva - 0x3000) as u32 + 7 } else { 7 });
            assert_eq!(Le::get_at::<u16>(&fields, 4), if mapped { 5 } else { 6 });
            assert_eq!(
                word(&fields, 6),
                if target.absolute {
                    target.rva.wrapping_sub(image_base).wrapping_add(7) as u32
                } else {
                    (target.rva + 7) as u32
                }
            );
        }
    }
}
