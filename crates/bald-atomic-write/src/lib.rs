//! Publish complete files through a temporary file in the destination directory.
#![forbid(unsafe_code)]

use std::fs::File;
use std::io::{self, Write};
use std::path::Path;

/// Replace `path` with `bytes`, leaving the previous destination on failure.
/// Parent directories must already exist.
pub fn replace(path: &Path, bytes: &[u8]) -> io::Result<()> {
    replace_with(path, |file| file.write_all(bytes))
}

/// Publish a streamed file only after its writer succeeds. Temporary files
/// are removed on write or rename errors; directory creation and error policy
/// belong to the caller.
pub fn replace_with(
    path: &Path,
    write: impl FnOnce(&mut File) -> io::Result<()>,
) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let mut file = tempfile::NamedTempFile::new_in(parent)?;
    write(file.as_file_mut())?;
    file.persist(path).map_err(|error| error.error)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{replace, replace_with};
    use std::io::{self, Write};

    #[test]
    fn publishes_only_after_the_writer_succeeds() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snapshot");
        std::fs::write(&path, b"previous").unwrap();
        replace_with(&path, |file| {
            file.write_all(b"next")?;
            assert_eq!(std::fs::read(&path).unwrap(), b"previous");
            Ok(())
        })
        .unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"next");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_writes_preserve_the_destination_and_remove_temporary_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snapshot");
        std::fs::write(&path, b"previous").unwrap();
        let error = replace_with(&path, |file| {
            file.write_all(b"partial")?;
            Err(io::Error::other("encoding failed"))
        })
        .unwrap_err();
        assert_eq!(error.to_string(), "encoding failed");
        assert_eq!(std::fs::read(&path).unwrap(), b"previous");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn failed_publication_removes_the_temporary_file() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("snapshot");
        std::fs::create_dir(&path).unwrap();
        assert!(replace(&path, b"next").is_err());
        assert!(path.is_dir());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn missing_parent_does_not_run_the_writer_or_create_directories() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("missing/snapshot");
        let result = replace_with(&path, |_| panic!("parent must exist before encoding"));
        assert!(result.is_err());
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0);
    }
}
