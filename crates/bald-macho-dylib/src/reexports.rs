use crate::MachoDylib;
use std::ops::Range;

/// Follow only root-reachable documents; unrelated inline stubs neither
/// publish symbols nor force their external dependencies to be opened.
pub(crate) fn resolve(
    dylib: &mut MachoDylib,
    child_edges: &mut [String],
    child_ranges: &[Range<usize>],
) {
    if !dylib.inlined.is_empty() {
        let mut pending = std::mem::take(&mut dylib.reexported);
        let mut cursor = 0;
        while cursor < pending.len() {
            let name = &pending[cursor];
            if *name != dylib.install_name {
                if let Some(index) = dylib
                    .inlined
                    .iter()
                    .position(|library| library.install_name == *name)
                {
                    if !dylib.inlined[index].reexported {
                        dylib.inlined[index].reexported = true;
                        if let Some(range) = child_ranges.get(index) {
                            pending
                                .extend(child_edges[range.clone()].iter_mut().map(std::mem::take));
                        }
                    }
                } else if !dylib.reexported.contains(name) {
                    dylib.reexported.push(std::mem::take(&mut pending[cursor]));
                }
            }
            cursor += 1;
        }
    }
    dylib.reexported.retain(|name| *name != dylib.install_name);
}
