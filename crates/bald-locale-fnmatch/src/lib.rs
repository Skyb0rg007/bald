//! Cold POSIX bracket-grammar matching, always in the C locale: a pattern
//! matches the same bytes whatever locale the environment names.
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
    anyhow::ensure!(!pattern.contains(&0) && !name.contains(&0), "pattern or name contains NUL");
    let (mut pstack, mut nstack) = ([0; 256], [0; 1024]);
    let (mut pheap, mut nheap) = (Vec::new(), Vec::new());
    let pattern = terminated(pattern, &mut pstack, &mut pheap);
    let name = terminated(name, &mut nstack, &mut nheap);
    cache::matches(pattern, name, flags)
}
