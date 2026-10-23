#[test]
fn worker_scans_publish_dependency_metadata_to_the_link_owner() {
    let storage = bald_input_storage::LinkStorage::new();
    assert!(!storage.has_dependent_libraries());
    let worker = storage.clone();
    std::thread::spawn(move || worker.note_dependent_libraries())
        .join()
        .unwrap();
    assert!(storage.has_dependent_libraries());
}
