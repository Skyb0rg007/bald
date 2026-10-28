use crate::MachoDylib;
use std::ops::Range;

/// Follow root-reachable documents; unrelated documents cannot publish symbols
/// or require their external dependencies to be opened.
pub(crate) fn resolve(dylib: &mut MachoDylib, edges: &mut [String], ranges: &[Range<usize>]) {
    if !dylib.inlined.is_empty() {
        let pending = std::mem::take(&mut dylib.reexported);
        let (kept, external) = bald_macho_tbd_policy::graph::reachable(
            &dylib.install_name,
            dylib.inlined.len(),
            |name| {
                dylib
                    .inlined
                    .iter()
                    .position(|library| library.install_name == name)
            },
            edges,
            ranges,
            pending,
        );
        for index in kept {
            dylib.inlined[index].reexported = true;
        }
        dylib.reexported = external;
    }
    dylib.reexported.retain(|name| *name != dylib.install_name);
}
