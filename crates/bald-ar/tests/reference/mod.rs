// Original two-pass implementation from 976d8e4eb.
pub fn long_name_end(entry: &[u8], fallback: u8) -> Option<usize> {
    // NUL cannot be part of a filename. Limit the GNU search to the
    // current Microsoft entry instead of finding a terminator in a later one.
    let end = if fallback == 0 {
        entry
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(entry.len())
    } else {
        entry.len()
    };
    entry[..end]
        .windows(2)
        .position(|word| word == b"/\n")
        .or_else(|| entry.iter().position(|&byte| byte == fallback))
}
