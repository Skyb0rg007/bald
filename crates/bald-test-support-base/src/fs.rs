use std::path::Path;

/// Give one file another name without copying its contents.
pub fn make_file_link(original: impl AsRef<Path>, link: impl AsRef<Path>) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        std::os::unix::fs::symlink(original, link)
    }
    #[cfg(windows)]
    {
        // File symlinks require an optional Windows privilege.
        std::fs::hard_link(original, link)
    }
}
