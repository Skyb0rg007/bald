use bald_input_archive::parse_archive_at_path_with_stats;
use bald_input_load::InputContext;
use bald_input_storage::LinkStorage;
use std::path::Path;

fn member(archive: &mut Vec<u8>, name: &str, bytes: &[u8]) {
    archive.extend_from_slice(format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n", 0, 0, 0, 0, bytes.len()).as_bytes());
    archive.extend_from_slice(bytes);
    if !bytes.len().is_multiple_of(2) {
        archive.push(b'\n');
    }
}

#[test]
fn first_linker_member_owns_the_gnu_index() {
    for wide in [false, true] {
        let mut index = Vec::new();
        let width = if wide { 8 } else { 4 };
        let index_size = width * 2 + 8;
        let offset = 8 + 60 + index_size + 60 + 22;
        let mut second = [1u32.to_le_bytes(), (offset as u32).to_le_bytes(), 1u32.to_le_bytes()].concat();
        second.extend_from_slice(&1u16.to_le_bytes());
        second.extend_from_slice(b"payload\0");
        for value in [1u64, offset as u64] {
            if wide {
                index.extend_from_slice(&value.to_be_bytes());
            } else {
                index.extend_from_slice(&(value as u32).to_be_bytes());
            }
        }
        index.extend_from_slice(b"payload\0");
        let mut archive = b"!<arch>\n".to_vec();
        member(&mut archive, if wide { "/SYM64/" } else { "/" }, &index);
        member(&mut archive, "/", &second);
        member(&mut archive, "data/", b"data");
        let mut malformed = b"!<arch>\n".to_vec();
        member(&mut malformed, "/", &[0xff; 4]);
        member(&mut malformed, "/", &index);
        let storage = LinkStorage::new();
        let context = InputContext::new(&storage, Default::default(), false, false, None);
        let expanded =
            parse_archive_at_path_with_stats(&context, "input.a", Path::new("input.a"), &archive, false, 0, true)
                .unwrap();
        assert_eq!(expanded.members.len(), 1);
        assert_eq!(expanded.index.unwrap().names(offset), [b"payload".as_slice()]);

        // A later member cannot mask malformed syntax in the first index.
        assert!(
            parse_archive_at_path_with_stats(&context, "bad.a", Path::new("bad.a"), &malformed, false, 0, true,)
                .is_err()
        );
    }
}
