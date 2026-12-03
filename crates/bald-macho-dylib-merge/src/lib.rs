use bald_macho_dylib::MachoDylib;
use rustc_hash::FxHashSet;

pub fn merge(into: &mut MachoDylib, other: MachoDylib) {
    into.app_extension_unsafe |= other.app_extension_unsafe;
    into.warnings.extend(other.warnings.iter().cloned());
    let own = into.own_exports.min(into.exports.len());
    let incoming_own = other.own_exports.min(other.exports.len());
    // A library reached twice, as Foundation is by name and through
    // libswiftFoundation, adds nothing to itself: skip building the sets.
    // With weak exports a merge reorders them, so it takes the long way.
    if own == incoming_own
        && into.weak_exports.is_empty()
        && other.weak_exports.is_empty()
        && other.thread_local_exports.is_empty()
        && into.exports == other.exports
    {
        into.own_exports = own;
        return;
    }
    let (keep, remove) = {
        let existing: FxHashSet<&[u8]> = into.exports.iter().map(Vec::as_slice).collect();
        let existing_own: FxHashSet<&[u8]> = into.exports[..own].iter().map(Vec::as_slice).collect();
        let mut added_own = FxHashSet::default();
        let mut added_reexports = FxHashSet::default();
        let keep: Vec<bool> = other
            .exports
            .iter()
            .enumerate()
            .map(|(i, name)| {
                if i < incoming_own {
                    !existing_own.contains(name.as_slice()) && added_own.insert(name.as_slice())
                } else {
                    !existing.contains(name.as_slice())
                        && !added_own.contains(name.as_slice())
                        && added_reexports.insert(name.as_slice())
                }
            })
            .collect();
        let remove: Vec<bool> =
            into.exports.iter().enumerate().map(|(i, name)| i >= own && added_own.contains(name.as_slice())).collect();
        let old_weak: FxHashSet<Vec<u8>> = into.weak_exports.iter().cloned().collect();
        let weak: FxHashSet<&[u8]> = other.weak_exports.iter().map(Vec::as_slice).collect();
        let strong: FxHashSet<&[u8]> =
            other.exports.iter().map(Vec::as_slice).filter(|name| !weak.contains(name)).collect();
        let tls: FxHashSet<&[u8]> = other.thread_local_exports.iter().map(Vec::as_slice).collect();
        into.weak_exports.retain(|name| !strong.contains(name.as_slice()));
        into.thread_local_exports.retain(|name| {
            !old_weak.contains(name) || !strong.contains(name.as_slice()) || tls.contains(name.as_slice())
        });
        let additional_weak: Vec<_> = other
            .weak_exports
            .iter()
            .filter(|name| !existing.contains(name.as_slice()) || into.weak_exports.contains(name))
            .cloned()
            .collect();
        into.weak_exports.extend(additional_weak);
        into.thread_local_exports.extend(
            other
                .thread_local_exports
                .iter()
                .filter(|name| {
                    !existing.contains(name.as_slice())
                        || (old_weak.contains(*name) && strong.contains(name.as_slice()))
                })
                .cloned(),
        );
        (keep, remove)
    };
    let mut index = 0;
    into.exports.retain(|_| {
        let keep = !remove[index];
        index += 1;
        keep
    });
    let mut added_own = Vec::new();
    let mut added_reexports = Vec::new();
    for (index, name) in other.exports.into_iter().enumerate().filter(|(i, _)| keep[*i]) {
        if index < incoming_own {
            added_own.push(name);
        } else {
            added_reexports.push(name);
        }
    }
    into.own_exports = own + added_own.len();
    into.exports.splice(own..own, added_own);
    into.exports.extend(added_reexports);
}
