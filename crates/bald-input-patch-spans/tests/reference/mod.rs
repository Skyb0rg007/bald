// Frozen merge from f128a5bbd.
use bald_input_patch_spans::PatchWindow;
pub fn merged_windows(sorted: Vec<(usize, usize)>) -> Vec<PatchWindow> {
    let mut windows: Vec<PatchWindow> = Vec::with_capacity(sorted.len());
    for (start, end) in sorted {
        match windows.last_mut() {
            Some(last) if start <= last.end => last.end = last.end.max(end),
            _ => windows.push(PatchWindow { start, end }),
        }
    }
    windows
}
