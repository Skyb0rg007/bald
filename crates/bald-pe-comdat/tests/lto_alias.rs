use bald_coff::CoffObject;
use bald_pe_comdat::{Comdat, lto_roles, select_comdats};

fn object(probe: bool, selection: u8) -> Vec<u8> {
    let public = b"public_vftable";
    let fallback = b".weak.public_vftable.default.function";
    let count = if probe { 5 } else { 3 };
    let mut bytes = vec![0u8; 84 + count * 18 + 4];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[2..4].copy_from_slice(&1u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&84u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&(count as u32).to_le_bytes());
    bytes[20..26].copy_from_slice(b".rdata");
    bytes[36..40].copy_from_slice(&24u32.to_le_bytes());
    bytes[40..44].copy_from_slice(&60u32.to_le_bytes());
    bytes[56..60].copy_from_slice(&0x40501040u32.to_le_bytes());
    bytes[84..90].copy_from_slice(b".rdata");
    bytes[96..98].copy_from_slice(&1i16.to_le_bytes());
    bytes[100..102].copy_from_slice(&[3, 1]);
    bytes[102..106].copy_from_slice(&24u32.to_le_bytes());
    bytes[114..116].copy_from_slice(&1u16.to_le_bytes());
    bytes[116] = selection;
    bytes[124..128].copy_from_slice(&4u32.to_le_bytes());
    if probe {
        bytes[136..138].copy_from_slice(&[105, 1]);
        bytes[138..142].copy_from_slice(&4u32.to_le_bytes());
        bytes[142..146].copy_from_slice(&3u32.to_le_bytes());
        bytes[160..164].copy_from_slice(&(public.len() as u32 + 5).to_le_bytes());
        bytes[164..168].copy_from_slice(&8u32.to_le_bytes());
        bytes[168..170].copy_from_slice(&1i16.to_le_bytes());
        bytes[172] = 2;
    } else {
        bytes[128..132].copy_from_slice(&8u32.to_le_bytes());
        bytes[132..134].copy_from_slice(&1i16.to_le_bytes());
        bytes[136] = 2;
    }
    let strings = 84 + count * 18;
    bytes.extend_from_slice(public);
    bytes.push(0);
    if probe {
        bytes.extend_from_slice(fallback);
        bytes.push(0);
    }
    let size = (bytes.len() - strings) as u32;
    bytes[strings..strings + 4].copy_from_slice(&size.to_le_bytes());
    bytes
}

#[test]
fn alias_probes_share_the_native_group_but_ordinary_weak_fallbacks_do_not() {
    for selection in [1, 6] {
        let native = object(false, 6);
        let probe = object(true, selection);
        let objects = [CoffObject::parse("native", &native).unwrap(), CoffObject::parse("probe", &probe).unwrap()];
        let roles = lto_roles(&objects, &[1]).unwrap();
        let Some(Comdat::Leader { key, .. }) = roles[1][0] else { panic!("probe leader") };
        if selection == 6 {
            assert_eq!(key, b"public_vftable");
            assert_eq!(select_comdats(&objects, &roles, false, None).unwrap(), [vec![true], vec![false]]);
        } else {
            assert_eq!(key, b".weak.public_vftable.default.function");
        }
    }
}
