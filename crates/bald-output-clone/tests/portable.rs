use std::io::{Seek, SeekFrom, Write};

#[test]
fn portable_patches_preserve_untouched_bytes_and_the_callers_cursor() {
    let mut file = tempfile::tempfile().unwrap();
    file.write_all(&[1; 64]).unwrap();
    file.seek(SeekFrom::Start(7)).unwrap();
    let dirty = bald_output_clone::write_pages_portable(
        &file,
        [(8, &[2; 8][..]), (24, &[3; 8][..])].into_iter(),
        32,
        &[4; 5],
    )
    .unwrap();
    assert_eq!(file.stream_position().unwrap(), 7);
    assert_eq!(file.metadata().unwrap().len(), 37);
    assert_eq!(dirty, vec![8..16, 24..32, 32..37]);
    file.rewind().unwrap();
    use std::io::Read;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(&bytes[..8], &[1; 8]);
    assert_eq!(&bytes[8..16], &[2; 8]);
    assert_eq!(&bytes[16..24], &[1; 8]);
    assert_eq!(&bytes[24..32], &[3; 8]);
    assert_eq!(&bytes[32..], &[4; 5]);
}
