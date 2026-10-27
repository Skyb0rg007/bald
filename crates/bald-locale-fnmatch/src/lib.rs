//! Cold POSIX locale matching shared by symbols and filenames.
#[cfg(unix)]
mod api;
#[cfg(unix)]
mod cache;
#[cfg(all(test, unix, target_env = "gnu"))]
mod tests;

#[cfg(unix)]
fn terminated<'a>(bytes: &[u8], stack: &'a mut [u8], heap: &'a mut Vec<u8>) -> &'a [u8] {
    if bytes.len() < stack.len() {
        stack[..bytes.len()].copy_from_slice(bytes);
        &stack[..bytes.len() + 1]
    } else {
        heap.extend_from_slice(bytes);
        heap.push(0);
        heap
    }
}
#[cfg(unix)]
pub fn matches(pattern: &[u8], name: &[u8], flags: i32) -> anyhow::Result<bool> {
    matches_policy(pattern, name, flags, cache::Policy::Filenames)
}
/// GNU ld initializes CTYPE only; symbol ranges keep C collation.
#[cfg(unix)]
pub fn matches_symbols(pattern: &[u8], name: &[u8]) -> anyhow::Result<bool> {
    matches_policy(pattern, name, 0, cache::Policy::Symbols)
}
#[cfg(unix)]
fn matches_policy(
    pattern: &[u8],
    name: &[u8],
    flags: i32,
    policy: cache::Policy,
) -> anyhow::Result<bool> {
    anyhow::ensure!(
        !pattern.contains(&0) && !name.contains(&0),
        "pattern or name contains NUL"
    );
    let (mut pstack, mut nstack) = ([0; 256], [0; 1024]);
    let (mut pheap, mut nheap) = (Vec::new(), Vec::new());
    let pattern = terminated(pattern, &mut pstack, &mut pheap);
    let name = terminated(name, &mut nstack, &mut nheap);
    cache::matches(pattern, name, flags, policy)
}
