use bald_macho_aliases::expand_names;
use bald_macho_aliases::resolve::{resolve, resolve_with_warnings};
use bald_macho_core::Def;
use bald_macho_ids::DylibOrdinal;
use bald_macho_link_synthetics::common::Definition;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::{FxHashMap, FxHashSet};

struct Link {
    names: NameTable<'static>,
    roots: Vec<NameId>,
    globals: FxHashMap<NameId, Def>,
    commons: FxHashMap<NameId, Definition>,
    imports: FxHashMap<NameId, DylibOrdinal>,
}

/// `root0` is absolute, `root1` common, `root2` imported and `root3` undefined.
fn link() -> Link {
    let mut names = NameTable::default();
    let roots: Vec<_> = (0..4).map(|i| names.intern_unchecked(format!("root{i}").as_bytes())).collect();
    let globals = FxHashMap::from_iter([(roots[0], Def::Absolute { value: 77 })]);
    let commons = FxHashMap::from_iter([(roots[1], Definition { size: 8, align: 8, private: false, object: 0 })]);
    let imports = FxHashMap::from_iter([(roots[2], DylibOrdinal::SELF)]);
    Link { names, roots, globals, commons, imports }
}

/// A chain `root -> alias0 -> ... -> alias{len-1}`, listed last link first.
fn reversed_chain(root: usize, len: usize) -> Vec<(String, String)> {
    let mut aliases: Vec<_> = (0..len)
        .map(|i| (if i == 0 { format!("root{root}") } else { format!("alias{}", i - 1) }, format!("alias{i}")))
        .collect();
    aliases.reverse();
    aliases
}

#[test]
fn reversed_chains_reach_local_common_and_import_targets() {
    for root in 0..3 {
        let mut link = link();
        let aliases = reversed_chain(root, 257);
        let resolved =
            resolve(&aliases, &link.commons, &mut link.globals, &mut link.names, &link.imports, false, |_| true)
                .unwrap();
        let ids: Vec<_> = (0..257).map(|i| link.names.find(format!("alias{i}").as_bytes()).unwrap()).collect();
        let target = link.roots[root];
        match root {
            0 => {
                assert!(ids.iter().all(|id| matches!(link.globals[id], Def::Absolute { value: 77 })));
                assert!(resolved.commons.is_empty() && resolved.imports.is_empty());
            }
            1 => {
                assert!(ids.iter().all(|id| resolved.commons[id] == target));
                assert!(ids.iter().all(|id| matches!(link.globals[id], Def::Common { addr: 0 })));
                assert!(resolved.imports.is_empty());
            }
            _ => {
                assert!(ids.iter().all(|id| resolved.imports[id] == target));
                assert!(ids.iter().all(|id| !link.globals.contains_key(id)));
                assert!(resolved.commons.is_empty());
            }
        }
    }
}

#[test]
fn missing_bases_fail_or_warn_and_unrequired_aliases_are_skipped() {
    let aliases = reversed_chain(3, 3);
    let mut l = link();
    let error = resolve(&aliases, &l.commons, &mut l.globals, &mut l.names, &l.imports, false, |_| true).err().unwrap();
    assert_eq!(error.to_string(), "-alias alias1 alias2: no definition of alias1 in this link");

    let mut l = link();
    let resolved =
        resolve_with_warnings(&aliases, &l.commons, &mut l.globals, &mut l.names, &l.imports, false, |_| true).unwrap();
    assert_eq!(resolved.warnings.len(), 3);
    assert!(resolved.warnings.contains(&"undefined base symbol 'root3' for alias 'alias0'".to_string()));

    let mut l = link();
    let resolved = resolve(&aliases, &l.commons, &mut l.globals, &mut l.names, &l.imports, false, |_| false).unwrap();
    assert!(resolved.commons.is_empty() && resolved.imports.is_empty() && l.globals.len() == 1);
}

#[test]
fn duplicate_or_predefined_aliases_are_rejected() {
    for aliases in [
        vec![("root0".to_string(), "dup".to_string()), ("root2".to_string(), "dup".to_string())],
        vec![("root0".to_string(), "root1".to_string())],
        vec![("root2".to_string(), "root0".to_string())],
    ] {
        let mut l = link();
        let error =
            resolve(&aliases, &l.commons, &mut l.globals, &mut l.names, &l.imports, false, |_| true).err().unwrap();
        assert!(error.to_string().starts_with("duplicate symbol: "), "{error}");
    }
}

#[test]
fn touched_alias_closure_follows_reversed_chains_and_ignores_unreached_cycles() {
    let mut chain = reversed_chain(0, 2048);
    chain.extend([("absent".into(), "cycle".into()), ("cycle".into(), "absent".into())]);
    let mut names = FxHashSet::from_iter([b"root0".as_slice()]);
    expand_names(&mut names, &chain);
    assert_eq!(names.len(), 2049);
    assert!(names.contains(b"alias2047".as_slice()) && !names.contains(b"cycle".as_slice()));

    let branches: Vec<(String, String)> =
        [("root1", "a"), ("a", "b"), ("root2", "c"), ("b", "d")].map(|(r, a)| (r.into(), a.into())).to_vec();
    let mut names = FxHashSet::from_iter([b"root1".as_slice()]);
    expand_names(&mut names, &branches);
    let mut sorted: Vec<_> = names.into_iter().collect();
    sorted.sort_unstable();
    assert_eq!(sorted, [b"a".as_slice(), b"b", b"d", b"root1"]);

    let mut empty = FxHashSet::default();
    expand_names(&mut empty, &branches);
    assert!(empty.is_empty());
}
