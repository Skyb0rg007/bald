use bald_output_io::{OutputMode, OutputTransaction, write_fresh_file};

#[test]
fn fresh_image_preserves_live_input_mapping_and_rollback() {
    let nonce = std::time::SystemTime::UNIX_EPOCH
        .elapsed()
        .unwrap()
        .as_nanos();
    let directory =
        std::env::temp_dir().join(format!("bald-fresh-image-{}-{nonce}", std::process::id()));
    std::fs::create_dir(&directory).unwrap();
    let path = directory.join("image.exe");
    let original = vec![7; 65536];
    std::fs::write(&path, &original).unwrap();
    let input = std::fs::File::open(&path).unwrap();
    // SAFETY: the writer must create a new inode, leaving this mapping's
    // backing file unchanged until it is dropped below.
    let mapping = unsafe { memmap2::Mmap::map(&input) }.unwrap();
    let transaction = OutputTransaction::default();
    let image = vec![42; 32768];
    write_fresh_file(&path, &image, &transaction, OutputMode::Regular).unwrap();
    assert_eq!(&*mapping, original);
    // Until published, the path still names the previous file.
    assert_eq!(std::fs::read(&path).unwrap(), original);
    transaction.publish().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), image);
    transaction.rollback().unwrap();
    assert_eq!(std::fs::read(&path).unwrap(), original);
    assert_eq!(&*mapping, original);
    drop(mapping);
    drop(input);
    std::fs::remove_dir_all(directory).unwrap();
}
