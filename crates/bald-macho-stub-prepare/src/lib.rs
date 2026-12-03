//! A parsed stub made ready to link against: its `$ld$` directives
//! applied, and the libraries it inlines either dropped, left to an outside
//! search, or split out into dylibs of their own.

use bald_macho_dylib::MachoDylib;
use bald_macho_dylib_directives as directives;
use rustc_hash::FxHashSet;

/// Apply directives after recording public locations, and process every stub's
/// inline documents with the same external-search precedence.
pub fn prepare(
    dylib: &mut MachoDylib,
    target: directives::Target,
    public: &impl Fn(&str) -> bool,
    external: &impl Fn(&str) -> bool,
) -> (Vec<MachoDylib>, FxHashSet<Vec<u8>>, usize) {
    let locations: Vec<_> =
        dylib.inlined.iter().map(|lib| (lib.install_name.clone(), public(&lib.install_name))).collect();
    let (mut implicit, hidden) = directives::apply_with_hidden(dylib, target);
    let redirected = implicit.len();
    if let Some(first) = dylib.inlined.first() {
        dylib.own_exports = first.exports.start;
    }
    let strong =
        if dylib.inlined.is_empty() { FxHashSet::default() } else { strong_own_exports(dylib, &dylib.weak_exports) };
    for (inlined, (original, public)) in std::mem::take(&mut dylib.inlined).into_iter().zip(locations).rev() {
        let external = inlined.reexported && external(&original);
        if !inlined.reexported || external {
            dylib.exports.drain(inlined.exports);
            dylib.weak_exports.drain(inlined.weak_exports);
            if external {
                dylib.reexported.push(original);
            }
        } else if !inlined.allowable_clients && public {
            implicit.push(split_inlined(dylib, inlined));
        }
    }
    if !strong.is_empty() {
        dylib.weak_exports.retain(|name| !strong.contains(name.as_slice()));
    }
    (implicit, hidden, redirected)
}

/// Move a library a stub inlines out of the stub, into a dylib of its own.
fn split_inlined(stub: &mut MachoDylib, inlined: bald_macho_dylib::Inlined) -> MachoDylib {
    let exports: Vec<Vec<u8>> = stub.exports.drain(inlined.exports).collect();
    MachoDylib {
        app_extension_unsafe: stub.app_extension_unsafe,
        warnings: Vec::new(),
        dead_strippable: false,
        thread_local_exports: stub.thread_local_exports.iter().filter(|name| exports.contains(name)).cloned().collect(),
        install_name: inlined.install_name,
        own_exports: exports.len(),
        exports,
        weak_exports: stub.weak_exports.drain(inlined.weak_exports).collect(),
        reexported: Vec::new(),
        compatibility_version: inlined.compatibility_version,
        current_version: inlined.current_version,
        inlined: Vec::new(),
        allowable_clients: Vec::new(),
    }
}

/// Own strong exports outrank weak copies reexported by this library.
pub fn strong_own_exports(dylib: &MachoDylib, candidates: &[Vec<u8>]) -> FxHashSet<Vec<u8>> {
    if candidates.is_empty() {
        return FxHashSet::default();
    }
    let own = dylib.inlined.first().map_or(dylib.own_exports, |lib| lib.exports.start).min(dylib.exports.len());
    let weak_end = dylib.inlined.first().map_or(dylib.weak_exports.len(), |lib| lib.weak_exports.start);
    let weak: FxHashSet<&[u8]> = dylib.weak_exports[..weak_end].iter().map(Vec::as_slice).collect();
    let candidates: FxHashSet<&[u8]> = candidates.iter().map(Vec::as_slice).collect();
    dylib.exports[..own]
        .iter()
        .filter(|name| candidates.contains(name.as_slice()) && !weak.contains(name.as_slice()))
        .cloned()
        .collect()
}
