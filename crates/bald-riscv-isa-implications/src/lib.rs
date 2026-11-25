//! LLD's rewrite of a merged RISC-V `Tag_RISCV_arch` attribute.
//!
//! ld.lld rebuilds the output architecture string with LLVM's
//! `RISCVISAInfo::createFromExtMap`, which adds every extension the merged
//! ones imply (`a` -> `zaamo`, `zalrsc`; `c` -> `zca`; `f` -> `zicsr`, ...)
//! and every combination they complete (`zba`+`zbb`+`zbs` -> `b`). GNU ld
//! writes the merged extensions alone. The table is LLVM 23's, generated
//! from `RISCVFeatures.td` (the `Implies` lists that name extensions), the
//! source of LLVM's `ImpliedExts`; it changes only with the reference LLD.

use std::collections::BTreeMap;

/// An extension's version, `major`p`minor`.
pub type Version = (u64, u64);

/// Every extension LLVM 23 knows, sorted by name: its default version (the
/// one an implication adds) and the extensions it implies.
struct Extension {
    name: (u16, u8),
    version: (u8, u8),
    children: (u16, u8),
}
include!(concat!(env!("OUT_DIR"), "/extensions.rs"));
impl Extension {
    fn name(&self) -> &'static str {
        let (at, len) = self.name;
        &NAMES[usize::from(at)..usize::from(at) + usize::from(len)]
    }
    fn implied(&self) -> impl Iterator<Item = &'static str> {
        let (at, len) = self.children;
        IMPLIED[usize::from(at)..usize::from(at) + usize::from(len)]
            .iter()
            .map(|&index| EXTENSIONS[usize::from(index)].name())
    }
}

fn entry(name: &str) -> Option<&'static Extension> {
    EXTENSIONS.binary_search_by(|entry| entry.name().cmp(name)).ok().map(|at| &EXTENSIONS[at])
}

fn implied(name: &str) -> impl Iterator<Item = &'static str> {
    entry(name).into_iter().flat_map(Extension::implied)
}

fn listed(indices: &'static [u16]) -> impl Iterator<Item = &'static str> {
    indices.iter().map(|&index| EXTENSIONS[usize::from(index)].name())
}

fn add_default(exts: &mut BTreeMap<String, Version>, name: &str) {
    let version = entry(name).map_or((1, 0), |entry| (u64::from(entry.version.0), u64::from(entry.version.1)));
    exts.insert(name.to_owned(), version);
}

/// Adds what LLVM's `updateImplication` and `updateCombination` add to the
/// merged extensions of an `xlen`-bit link. `exts` includes the base (`i` or
/// `e`) and keeps the versions it already has: an implied extension already
/// present is not touched. Unknown extensions imply nothing.
pub fn apply_lld_implications(xlen: u32, exts: &mut BTreeMap<String, Version>) {
    let mut work: Vec<String> = exts.keys().cloned().collect();
    while let Some(name) = work.pop() {
        for implied in implied(&name) {
            if !exts.contains_key(implied) {
                add_default(exts, implied);
                work.push(implied.to_owned());
            }
        }
    }
    let has = |exts: &BTreeMap<String, Version>, name: &str| exts.contains_key(name);
    let rv32 = xlen == 32;
    if has(exts, "c") && has(exts, "d") && !has(exts, "zcd") && (rv32 || !has(exts, "y")) {
        add_default(exts, "zcd");
    }
    if rv32 && has(exts, "c") && has(exts, "f") && !has(exts, "zcf") && !has(exts, "y") {
        add_default(exts, "zcf");
    }
    if rv32 && has(exts, "zce") && has(exts, "f") && !has(exts, "zcf") && !has(exts, "y") {
        add_default(exts, "zcf");
    }
    // MISA.C: Zca alone, or with Zcf (RV32 with F) and Zcd (with D).
    if has(exts, "zca") && !has(exts, "c") {
        let y = has(exts, "y");
        let (d, zcf, zcd) = (has(exts, "d"), has(exts, "zcf"), has(exts, "zcd"));
        let add_c = if !rv32 {
            !d || y || zcd
        } else if d {
            zcd && (y || zcf)
        } else {
            !has(exts, "f") || y || zcf
        };
        if add_c {
            add_default(exts, "c");
        }
    }
    if !has(exts, "zce") && ["zca", "zcb", "zcmp", "zcmt"].iter().all(|n| has(exts, n)) {
        let add_zce = if rv32 { !has(exts, "f") || has(exts, "zcf") || has(exts, "y") } else { !has(exts, "y") };
        if add_zce {
            add_default(exts, "zce");
        }
    }
    match (has(exts, "e"), has(exts, "i")) {
        (false, false) => add_default(exts, "i"),
        (true, true) => {
            exts.remove("i");
        }
        (true, false) | (false, true) => {}
    }
    let mut changed = true;
    while changed {
        changed = false;
        for combined in listed(COMBINATIONS) {
            if !has(exts, combined) && implied(combined).all(|n| has(exts, n)) {
                add_default(exts, combined);
                changed = true;
            }
        }
    }
}

/// LLVM's `checkDependency`, which ld.lld runs on the expanded extensions
/// and reports as a link error: the combinations no hart can implement.
pub fn check_lld_dependencies(xlen: u32, exts: &BTreeMap<String, Version>) -> Result<(), String> {
    let has = |name: &str| exts.contains_key(name);
    let incompatible = |a: &str, b: &str| Err(format!("'{a}' and '{b}' extensions are incompatible"));
    let base = |ext: &str, base: &str| Err(format!("'{ext}' is incompatible with {base} base"));
    let zvl = exts.keys().any(|name| {
        name.strip_prefix("zvl")
            .and_then(|rest| rest.strip_suffix('b'))
            .is_some_and(|len| !len.is_empty() && len.bytes().all(|b| b.is_ascii_digit()))
    });
    if has("i") && has("e") {
        return incompatible("i", "e");
    }
    if has("f") && has("zfinx") {
        return incompatible("f", "zfinx");
    }
    if zvl && !has("zve32x") {
        return Err("'zvl*b' requires 'v' or 'zve*' extension to also be specified".to_owned());
    }
    if has("xsfvfbfexp16e") && !(has("zvfbfmin") || has("zvfbfa")) {
        return Err("'xsfvfbfexp16e' requires 'zvfbfmin' or 'zvfbfa' extension to also be specified".to_owned());
    }
    if has("zcd")
        && let Some(ext) = listed(ZCD_OVERLAPS).find(|ext| has(ext))
    {
        return incompatible(ext, "zcd");
    }
    if xlen != 32
        && let Some(ext) = listed(RV32_ONLY).find(|ext| has(ext))
    {
        return Err(format!("'{ext}' is only supported for 'rv32'"));
    }
    if has("xwchc") && has("d") {
        return incompatible("d", "xwchc");
    }
    if has("xwchc") && has("zcb") {
        return incompatible("xwchc", "zcb");
    }
    if has("zclsd") && has("zcf") {
        return incompatible("zclsd", "zcf");
    }
    if has("y") {
        if xlen == 32 {
            if let Some(ext) = ["zclsd", "zcf"].into_iter().find(|ext| has(ext)) {
                return base(ext, "rv32y");
            }
        } else if let Some(ext) = ["zcd"].into_iter().chain(listed(ZCD_OVERLAPS)).find(|ext| has(ext)) {
            return base(ext, "rv64y");
        }
    }
    if has("zcmp") && has("xqccmp") {
        return incompatible("zcmp", "xqccmp");
    }
    if has("zcmt") && has("xqccmt") {
        return incompatible("zcmt", "xqccmt");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        COMBINATIONS, EXTENSIONS, Version, apply_lld_implications, check_lld_dependencies, entry, implied, listed,
    };
    use std::collections::BTreeMap;

    fn expand(xlen: u32, exts: &[&str]) -> Vec<String> {
        let mut map: BTreeMap<String, Version> = exts.iter().map(|name| ((*name).to_owned(), (9, 9))).collect();
        apply_lld_implications(xlen, &mut map);
        map.into_keys().collect()
    }

    #[test]
    fn table_is_sorted_and_closed() {
        assert!(EXTENSIONS.windows(2).all(|pair| pair[0].name() < pair[1].name()));
        for extension in EXTENSIONS {
            for implied in extension.implied() {
                assert!(entry(implied).is_some(), "{} implies unknown {implied}", extension.name());
            }
        }
    }

    /// FNV-1a, a hash that stays fixed across Rust releases.
    fn fnv1a(text: &str) -> u64 {
        text.bytes().fold(0xcbf2_9ce4_8422_2325, |hash, byte| (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3))
    }

    #[test]
    fn table_facts_are_llvm_23s() {
        let mut text = String::new();
        for extension in EXTENSIONS {
            let implied: Vec<_> = extension.implied().collect();
            text.push_str(&format!("{} {:?} {implied:?}\n", extension.name(), extension.version));
        }
        assert_eq!(EXTENSIONS.len(), 268);
        assert_eq!(fnv1a(&text), 11_188_522_607_260_113_669);
        assert_eq!(
            entry("sha").map(|e| e.implied().collect::<Vec<_>>()),
            Some(vec!["h", "ssstateen", "shcounterenw", "shvstvala", "shtvala", "shvstvecd", "shvsatpa", "shgatpa"])
        );
        assert_eq!(entry("p").map(|e| e.version), Some((0, 21)));
    }

    /// Expands every extension alone, every pair, and every combination's
    /// parts (alone and with each base) and fingerprints the expansions and
    /// dependency verdicts; the value was taken from the original
    /// `(name, major, minor, implied)` table implementation, which the
    /// packed table replaced.
    #[test]
    fn expansions_and_dependency_verdicts_are_unchanged() {
        let mut text = String::new();
        let mut check = |xlen, names: &[&str]| {
            let mut exts = BTreeMap::from([("xcustom_unknown".to_owned(), (11, 29))]);
            for (index, name) in names.iter().enumerate() {
                exts.insert((*name).to_owned(), (9 + index as u64, 17));
            }
            apply_lld_implications(xlen, &mut exts);
            let verdict = check_lld_dependencies(xlen, &exts);
            text.push_str(&format!("rv{xlen} {names:?} {exts:?} {verdict:?}\n"));
        };
        for xlen in [32, 64] {
            for (index, a) in EXTENSIONS.iter().enumerate() {
                check(xlen, &[a.name()]);
                for b in &EXTENSIONS[index..] {
                    check(xlen, &[a.name(), b.name()]);
                }
            }
            for combined in listed(COMBINATIONS) {
                let parts: Vec<_> = implied(combined).collect();
                check(xlen, &parts);
                for base in ["i", "e", "y"] {
                    let mut names = parts.clone();
                    names.push(base);
                    check(xlen, &names);
                }
            }
        }
        assert_eq!(text.lines().count(), 72_732);
        assert_eq!(fnv1a(&text), 13_883_358_815_759_275_622);
        assert_eq!(expand(64, &["i", "zba", "zbb", "zbs"]), ["b", "i", "zba", "zbb", "zbs"]);
        let exts = BTreeMap::from([("i".to_owned(), (2, 1)), ("zcf".to_owned(), (1, 0))]);
        assert_eq!(check_lld_dependencies(64, &exts), Err("'zcf' is only supported for 'rv32'".to_owned()));
    }

    #[test]
    fn rv32_and_rv64_differ_on_zcf_and_c() {
        assert_eq!(expand(32, &["i", "f", "c"]), ["c", "f", "i", "zca", "zcf", "zicsr"]);
        assert_eq!(expand(64, &["i", "f", "c"]), ["c", "f", "i", "zca", "zicsr"]);
        // Zca with D needs Zcd before it stands for C.
        assert_eq!(expand(64, &["i", "d", "zca"]), ["d", "f", "i", "zca", "zicsr"]);
    }

    #[test]
    fn present_versions_survive_and_unknown_names_imply_nothing() {
        let mut map: BTreeMap<String, Version> = [("i", (2, 1)), ("m", (3, 0)), ("zmmul", (7, 7))]
            .into_iter()
            .chain([("xunknown", (1, 0))])
            .map(|(name, version)| (name.to_owned(), version))
            .collect();
        apply_lld_implications(64, &mut map);
        assert_eq!(map.get("zmmul"), Some(&(7, 7)));
        assert_eq!(map.len(), 4);
    }
}
