//! Narrowing parsed dylibs to the exports a link may bind.
use bald_macho_dylib::MachoDylib;
use rustc_hash::FxHashSet;

/// Bound the temporary index by the smaller side of the intersection.
pub fn retain_candidates<'a>(dylibs: &mut [MachoDylib], needed: impl Iterator<Item = &'a [u8]> + Clone) {
    let offered = dylibs.iter().map(|dylib| dylib.exports.len()).sum::<usize>();
    if offered <= 4 && retain_small_candidates(dylibs, needed.clone(), offered) {
        return;
    }
    let requested = needed.clone().count();
    let mut keep = FxHashSet::with_capacity_and_hasher(offered.min(requested), Default::default());
    if requested <= offered {
        keep.extend(needed);
    } else {
        let mut exports = FxHashSet::with_capacity_and_hasher(offered, Default::default());
        exports.extend(dylibs.iter().flat_map(|dylib| dylib.exports.iter().map(Vec::as_slice)));
        keep.extend(needed.filter(|name| exports.contains(*name)));
    }
    for dylib in dylibs {
        let own = dylib.own_exports;
        dylib.own_exports = dylib.exports.iter().take(own).filter(|name| keep.contains(name.as_slice())).count();
        dylib.exports.retain(|name| keep.contains(name.as_slice()));
        dylib.weak_exports.retain(|name| keep.contains(name.as_slice()));
    }
}

/// The common tiny-library probe needs no temporary hash tables.
fn retain_small_candidates<'a>(
    dylibs: &mut [MachoDylib],
    needed: impl Iterator<Item = &'a [u8]>,
    offered: usize,
) -> bool {
    let mut keep = [None; 4];
    let mut kept = 0;
    {
        let mut names = [&[][..]; 4];
        for (slot, name) in names.iter_mut().zip(dylibs.iter().flat_map(|d| &d.exports)) {
            *slot = name.as_slice();
        }
        // The normal parser keeps weak names among exports. Preserve the
        // general intersection's behavior even for a row that does not.
        if offered != 0
            && dylibs.iter().flat_map(|d| &d.weak_exports).any(|name| !names[..offered].contains(&name.as_slice()))
        {
            return false;
        }
        if offered != 0 {
            // Ignore the usual leading mangling punctuation. This is only
            // a rejection filter; collisions still compare complete names.
            let bit = |name: &[u8]| 1u64 << u32::from(name.get(1).copied().unwrap_or(0) & 63);
            let mask = names[..offered].iter().fold(0, |mask, name| mask | bit(name));
            needed.for_each(|name| {
                if mask & bit(name) != 0 && names[..offered].contains(&name) && !keep[..kept].contains(&Some(name)) {
                    keep[kept] = Some(name);
                    kept += 1;
                }
            });
        }
    }
    for dylib in dylibs {
        let wanted = |name: &Vec<u8>| keep[..kept].contains(&Some(name.as_slice()));
        dylib.own_exports = dylib.exports.iter().take(dylib.own_exports).filter(|name| wanted(name)).count();
        dylib.exports.retain(wanted);
        dylib.weak_exports.retain(wanted);
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stub(exports: &[&[u8]]) -> MachoDylib {
        MachoDylib {
            app_extension_unsafe: false,
            warnings: Vec::new(),
            dead_strippable: false,
            thread_local_exports: Vec::new(),
            install_name: "/usr/lib/libstub.dylib".into(),
            exports: exports.iter().map(|name| name.to_vec()).collect(),
            weak_exports: Vec::new(),
            reexported: Vec::new(),
            compatibility_version: 0x1_0000,
            current_version: 0x1_0000,
            own_exports: exports.len(),
            inlined: Vec::new(),
            allowable_clients: Vec::new(),
        }
    }

    #[test]
    fn candidate_intersection_preserves_weak_and_reexport_ownership_on_both_index_routes() {
        for padding in [false, true] {
            let mut library = stub(&[b"_own", b"_weak", b"_reexport", b"_own"]);
            library.own_exports = 2;
            library.weak_exports = vec![b"_weak".to_vec(), b"_unused_weak".to_vec()];
            let mut needed = vec![b"_weak".as_slice(), b"_reexport"];
            if padding {
                needed.extend([b"_missing1".as_slice(), b"_missing2", b"_missing3", b"_weak"]);
            }
            retain_candidates(std::slice::from_mut(&mut library), needed.iter().copied());
            assert_eq!(library.exports, [b"_weak".to_vec(), b"_reexport".to_vec()]);
            assert_eq!(library.weak_exports, [b"_weak".to_vec()]);
            assert_eq!(library.own_exports, 1);
        }
    }

    #[test]
    fn tiny_candidates_preserve_duplicates_weak_names_and_byte_collisions() {
        let exports: &[&[u8]] = &[b"", b"_a", b"_a", b"\xff\0"];
        for (needed, expected, own, weak) in [
            (vec![], vec![], 0, vec![]),
            (vec![b"_a".as_slice(), b"_a", b"_missing"], vec![b"_a".as_slice(), b"_a"], 1, vec![b"_a".as_slice()]),
            (vec![b"".as_slice(), b"\xff\0"], vec![b"".as_slice(), b"\xff\0"], 1, vec![b"\xff\0".as_slice()]),
            (vec![b"\x80\0".as_slice()], vec![], 0, vec![]),
        ] {
            let mut library = stub(exports);
            library.own_exports = 2;
            library.weak_exports = vec![b"_a".to_vec(), b"\xff\0".to_vec()];
            assert!(retain_small_candidates(std::slice::from_mut(&mut library), needed.into_iter(), 4));
            assert_eq!(library.exports.iter().map(Vec::as_slice).collect::<Vec<_>>(), expected);
            assert_eq!(library.own_exports, own);
            assert_eq!(library.weak_exports.iter().map(Vec::as_slice).collect::<Vec<_>>(), weak);
        }
    }

    #[test]
    fn tiny_candidates_decline_orphan_weak_rows_and_skip_empty_demand_scans() {
        for needed in [vec![b"_orphan".as_slice()], vec![b"_orphan".as_slice(), b"_missing1", b"_missing2"]] {
            let mut library = stub(&[b"_a", b"_b"]);
            library.weak_exports = vec![b"_orphan".to_vec()];
            assert!(!retain_small_candidates(std::slice::from_mut(&mut library), needed.iter().copied(), 2));
            assert_eq!(library.exports.len(), 2);
            retain_candidates(std::slice::from_mut(&mut library), needed.iter().copied());
            assert!(library.exports.is_empty());
            assert_eq!(library.weak_exports, if needed.len() <= 2 { vec![b"_orphan".to_vec()] } else { vec![] });
        }
        let mut library = stub(&[]);
        library.weak_exports = vec![b"_orphan".to_vec()];
        let unvisited = std::iter::from_fn(|| -> Option<&[u8]> { panic!("empty exporters must not scan demand") });
        assert!(retain_small_candidates(std::slice::from_mut(&mut library), unvisited, 0));
        assert!(library.weak_exports.is_empty());
        assert_eq!(library.own_exports, 0);
    }
}
