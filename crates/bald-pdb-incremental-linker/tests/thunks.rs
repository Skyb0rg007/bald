use bald_pdb_incremental_edits::modules::add_modules;
use bald_pdb_incremental_linker::{LinkerEdits, NewThunk, append_thunks, import_stream, modules::existing_thunks};
use bald_pdb_model::ImportThunk;
use bald_pdb_msf::msf::Reader;
use bald_pdb_msf_write::write::build_msf;
use std::collections::BTreeMap;

fn module(dbi: &mut Vec<u8>, name: &str, stream: u16) {
    let at = dbi.len();
    dbi.resize(at + 64, 0);
    dbi[at + 34..at + 36].copy_from_slice(&stream.to_le_bytes());
    dbi[at + 36..at + 40].copy_from_slice(&4u32.to_le_bytes());
    dbi.extend_from_slice(name.as_bytes());
    dbi.extend_from_slice(b"\0library.lib\0");
    dbi.resize(dbi.len().next_multiple_of(4), 0);
}

fn thunk(i: usize) -> ImportThunk {
    ImportThunk { name: format!("thunk_{i}").into_bytes(), section: 1, offset: (i * 16) as u32, size: 6 }
}

/// Thunks join the first `Import:` module whose name matches ignoring ASCII
/// case; the rest group the same way into new modules, in first-seen order.
#[test]
fn thunks_join_existing_modules_or_group_into_new_ones_by_ascii_case() {
    let image = build_msf(&[]).unwrap();
    let reader = Reader::new(&image).unwrap();
    for objects in [0, 128] {
        let mut dbi = vec![0; 64];
        for i in 0..objects {
            module(&mut dbi, &format!("object_{i}.obj"), u16::MAX);
        }
        let mut streams = BTreeMap::new();
        let size_at = dbi.len() + 36;
        for (i, name) in
            ["IMPORT:MODULE_0000.DLL", "Import:module_0000.dll", "Import:ä.dll", "Import:Ä.dll"].iter().enumerate()
        {
            module(&mut dbi, name, (i + 1) as u16);
            streams.insert(i + 1, vec![4, 0, 0, 0, 0xde, 0xad, i as u8, 0xef]);
        }
        let size = (dbi.len() - 64) as u32;
        dbi[24..28].copy_from_slice(&size.to_le_bytes());
        let original = streams.clone();
        let dlls = ["module_0000.dll", "ä.dll", "Ä.dll", "New.dll", "NEW.DLL", "MODULE_0000.DLL", "other.dll"];
        let edits = LinkerEdits {
            machine: 0x8664,
            thunks: dlls
                .iter()
                .enumerate()
                .map(|(i, dll)| NewThunk {
                    dll: (*dll).into(),
                    library: format!("library_{i}.lib"),
                    thunk: thunk(i),
                    characteristics: 0x6000_0020 | i as u32,
                })
                .collect(),
            ..LinkerEdits::default()
        };
        let new = existing_thunks(&reader, &mut dbi, &edits, &mut streams).unwrap();
        let appended = |stream: usize, dll: &str, thunks: &[usize]| {
            let thunks: Vec<_> = thunks.iter().map(|&i| thunk(i)).collect();
            append_thunks(&original[&stream], 4, 0x8664, dll, &thunks).unwrap()
        };
        let (first, first_size) = appended(1, "MODULE_0000.DLL", &[0, 5]);
        assert_eq!(streams[&1], first);
        assert_eq!(streams[&2], original[&2]);
        assert_eq!(streams[&3], appended(3, "ä.dll", &[1]).0);
        assert_eq!(streams[&4], appended(4, "Ä.dll", &[2]).0);
        assert_eq!(dbi[size_at..size_at + 4], first_size.to_le_bytes());

        assert!(!new.is_empty());
        let records = new.records(5).unwrap();
        assert_eq!(
            records,
            [
                (("New.dll", "library_3.lib"), u16::MAX, 0),
                (("Import:New.dll", "library_3.lib"), 5, 0),
                (("other.dll", "library_6.lib"), u16::MAX, 0),
                (("Import:other.dll", "library_6.lib"), 6, 0),
            ]
        );
        add_modules(&mut dbi, &records).unwrap();
        new.write(&mut dbi, &mut streams, 5, &edits).unwrap();
        assert_eq!(streams[&5], import_stream(0x8664, "New.dll", &[thunk(3), thunk(4)]).unwrap().0);
        assert_eq!(streams[&6], import_stream(0x8664, "other.dll", &[thunk(6)]).unwrap().0);
    }
}

#[test]
fn no_thunks_change_nothing() {
    let image = build_msf(&[]).unwrap();
    let reader = Reader::new(&image).unwrap();
    let mut dbi = vec![0; 64];
    let mut streams = BTreeMap::new();
    let new = existing_thunks(&reader, &mut dbi, &LinkerEdits::default(), &mut streams).unwrap();
    assert!(new.is_empty() && streams.is_empty() && dbi == [0; 64]);
}
