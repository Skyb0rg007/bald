use bald_binary_read::endian::{ByteOrder, Le};
mod support;

use bald_coff_archive::{Archive, Member};
use bald_coff_types::IMAGE_FILE_MACHINE_AMD64;
use bald_pe_implib::{GnuExtras, gnu_import_library};
use bald_pe_write_types::ExportSymbol;
use std::collections::BTreeMap;

fn symbol(name: &str, ordinal: u16) -> ExportSymbol {
    ExportSymbol { explicit_ordinal: true, ..support::export(name, None, ordinal) }
}

#[test]
fn gnu_hints_index_named_exports_including_private_but_excluding_noname() {
    let mut private = symbol("a", 9);
    private.private = true;
    let mut ordinal = symbol("b", 17);
    ordinal.noname = true;
    let named = symbol("c", 40);
    for exports in [vec![named.clone(), ordinal.clone(), private.clone()], vec![private, ordinal, named]] {
        let bytes = gnu_import_library(IMAGE_FILE_MACHINE_AMD64, b"hints.dll", &exports, GnuExtras::default()).unwrap();
        let archive = Archive::parse(&bytes).unwrap();
        let mut hints = BTreeMap::new();
        for (_, member) in &archive.members {
            let Member::Coff(object) = member else { continue };
            let count = Le::get_at::<u16>(object, 2) as usize;
            for header in object[20..20 + count * 40].as_chunks::<40>().0 {
                if &header[..8] != b".idata$6" {
                    continue;
                }
                let offset = Le::get_at::<u32>(header, 20) as usize;
                let hint = Le::get_at::<u16>(object, offset);
                let name = &object[offset + 2..];
                let name = &name[..name.iter().position(|&byte| byte == 0).unwrap()];
                hints.insert(name.to_vec(), hint);
            }
        }
        assert_eq!(hints, BTreeMap::from([(b"b".to_vec(), 0), (b"c".to_vec(), 1)]));
    }
}
