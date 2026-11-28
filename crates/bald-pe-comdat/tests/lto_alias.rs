use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_pe_comdat::{Comdat, lto_roles, select_comdats};

fn object(probe: bool, selection: u8) -> Vec<u8> {
    let public = b"public_vftable";
    let fallback = b".weak.public_vftable.default.function";
    let count = if probe { 5 } else { 3 };
    let mut bytes = vec![0u8; 84 + count * 18 + 4];
    Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
    Le::put_at(&mut bytes, 2, 1u16);
    Le::put_at(&mut bytes, 8, 84u32);
    Le::put_at(&mut bytes, 12, count as u32);
    bytes[20..26].copy_from_slice(b".rdata");
    Le::put_at(&mut bytes, 36, 24u32);
    Le::put_at(&mut bytes, 40, 60u32);
    Le::put_at::<u32>(&mut bytes, 56, 0x40501040u32);
    bytes[84..90].copy_from_slice(b".rdata");
    Le::put_at(&mut bytes, 96, 1i16);
    bytes[100..102].copy_from_slice(&[3, 1]);
    Le::put_at(&mut bytes, 102, 24u32);
    Le::put_at(&mut bytes, 114, 1u16);
    bytes[116] = selection;
    Le::put_at(&mut bytes, 124, 4u32);
    if probe {
        bytes[136..138].copy_from_slice(&[105, 1]);
        Le::put_at(&mut bytes, 138, 4u32);
        Le::put_at(&mut bytes, 142, 3u32);
        Le::put_at::<u32>(&mut bytes, 160, public.len() as u32 + 5);
        Le::put_at(&mut bytes, 164, 8u32);
        Le::put_at(&mut bytes, 168, 1i16);
        bytes[172] = 2;
    } else {
        Le::put_at(&mut bytes, 128, 8u32);
        Le::put_at(&mut bytes, 132, 1i16);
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
    Le::put_at::<u32>(&mut bytes, strings, size);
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
