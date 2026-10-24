//! F163 also applies to predecessors queued for post-commit deletion.
use bald_output_io::{OutputTransaction, write_artifact};

#[test]
fn cleanup_leaves_replaced_predecessors_alone() {
    for replace in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let output = directory.path().join("output");
        std::fs::write(&output, b"old").unwrap();
        let transaction = OutputTransaction::default();
        write_artifact(&output, b"new", &transaction).unwrap();
        transaction.commit().unwrap();
        let backup = std::fs::read_dir(directory.path())
            .unwrap()
            .map(|e| e.unwrap().path())
            .find(|p| p != &output)
            .unwrap();
        if replace {
            std::fs::rename(&backup, directory.path().join("saved")).unwrap();
            std::fs::write(&backup, b"unrelated").unwrap();
        }
        let pending = transaction.take_superseded();
        assert_eq!(pending.is_empty(), replace);
        if replace {
            assert_eq!(std::fs::read(&backup).unwrap(), b"unrelated");
        } else {
            assert_eq!(pending, [backup]);
        }
        assert!(transaction.take_superseded().is_empty());
        assert_eq!(std::fs::read(&output).unwrap(), b"new");
    }
}
