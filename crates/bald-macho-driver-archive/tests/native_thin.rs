#![cfg(unix)]
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use bald_macho_driver_archive::load_archive;
use bald_macho_load_types::LoadedInput;
use std::ffi::OsString;
use std::os::unix::ffi::OsStringExt;

fn object(value: u64) -> Vec<u8> {
    let mut bytes = Vec::new();
    for word in [
        0xfeedfacfu32,
        0x0100000c,
        0,
        1,
        1,
        24,
        0,
        0,
        2,
        24,
        56,
        1,
        72,
        9,
    ] {
        bytes.extend_from_slice(&word.to_le_bytes());
    }
    bytes.extend_from_slice(&1u32.to_le_bytes());
    bytes.extend_from_slice(&[3, 0, 0, 0]);
    bytes.extend_from_slice(&value.to_le_bytes());
    bytes.extend_from_slice(b"\0_answer\0");
    bytes
}

#[test]
fn thin_members_use_the_native_archive_parent_instead_of_its_display_name() {
    let root = std::env::temp_dir().join(format!("bald-macho-native-thin-{}", std::process::id()));
    let real = root.join(OsString::from_vec(b"d\xff".to_vec()));
    let decoy = root.join("d\u{fffd}");
    std::fs::create_dir_all(&real).unwrap();
    std::fs::create_dir_all(&decoy).unwrap();
    std::fs::write(real.join("m.o"), object(7)).unwrap();
    std::fs::write(decoy.join("m.o"), object(99)).unwrap();
    let path = real.join("libt.a");
    let mut data = b"!<thin>\n".to_vec();
    data.extend_from_slice(
        format!(
            "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
            "m.o/",
            0,
            0,
            0,
            "100644",
            object(7).len()
        )
        .as_bytes(),
    );
    for whole in [false, true] {
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        let data = storage.retain(data.clone());
        let result =
            load_archive(&context, &path, data, whole, false, &Default::default()).unwrap();
        let object = match result {
            LoadedInput::Archive(members) => {
                members.into_iter().next().unwrap().materialize().unwrap()
            }
            LoadedInput::WholeArchive(mut members) => members.remove(0),
            LoadedInput::Object(_)
            | LoadedInput::Dylib(..)
            | LoadedInput::ObjcArchive(..)
            | LoadedInput::Bitcode(..)
            | LoadedInput::ArchiveBitcode { .. } => panic!("unexpected archive classification"),
        };
        assert_eq!(object.symbols[0].n_value, 7);
    }
    std::fs::remove_dir_all(root).unwrap();
}
