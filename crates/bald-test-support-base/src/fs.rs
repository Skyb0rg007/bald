use std::path::Path;

/// Give one file another name without copying its contents.
pub fn make_file_link(original: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link)
    }
    #[cfg(windows)]
    {
        // File symlinks require an optional Windows privilege, and a hard
        // link cannot cross volumes: a checkout on D: with %TEMP% on C:
        // places Bald and the test directories on different volumes.
        const ERROR_NOT_SAME_DEVICE: i32 = 17;
        match std::fs::hard_link(original.as_ref(), link.as_ref()) {
            Err(error) if error.raw_os_error() == Some(ERROR_NOT_SAME_DEVICE) => {
                std::fs::copy(original, link).map(drop)
            }
            result => result,
        }
    }
}

pub fn write_if_changed(path: &std::path::Path, text: &str) -> std::io::Result<()> {
    if std::fs::read_to_string(path).ok().as_deref() != Some(text) {
        std::fs::write(path, text)?;
    }
    Ok(())
}
