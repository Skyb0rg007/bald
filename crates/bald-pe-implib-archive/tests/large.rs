use bald_pe_implib_archive::write;

#[test]
fn large_export_archives_keep_a_complete_big_endian_index() {
    for count in [65534, 65535, 65536] {
        let members = vec![vec![0x42, 0x43]; count];
        let symbols = vec![(b"first".to_vec(), 0), (b"last".to_vec(), count - 1)];
        let archive = write(b"exports.dll", &members, &symbols).unwrap();
        assert_eq!(&archive[..8], b"!<arch>\n");
        assert_eq!(&archive[8..24], b"/               ");
        let index = 8 + 60;
        assert_eq!(
            u32::from_be_bytes(archive[index..index + 4].try_into().unwrap()),
            2
        );
        for slot in [index + 4, index + 8] {
            let target = u32::from_be_bytes(archive[slot..slot + 4].try_into().unwrap()) as usize;
            assert_eq!(&archive[target..target + 12], b"exports.dll/");
            assert_eq!(&archive[target + 60..target + 62], b"BC");
        }
    }
}
