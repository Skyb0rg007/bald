//! Resource merging and manifests against lld-link 23.1.1 and GNU ld 2.44
//! (`bfd/peXXigen.c` `rsrc_process_section`).
use bald_args_pe::PeArgs;
use bald_coff::CoffObject;
use bald_input_cache_state::CacheRecorder;
use bald_pe_resources::resources::build;
use std::path::{Path, PathBuf};

/// A resource type or name in a `.res` header.
#[derive(Clone, Copy)]
enum Key<'a> {
    Id(u16),
    Name(&'a str),
}

fn key(out: &mut Vec<u8>, key: Key<'_>) {
    match key {
        Key::Id(id) => {
            out.extend_from_slice(&0xffffu16.to_le_bytes());
            out.extend_from_slice(&id.to_le_bytes());
        }
        Key::Name(name) => {
            for unit in name.encode_utf16().chain(Some(0)) {
                out.extend_from_slice(&unit.to_le_bytes());
            }
        }
    }
}

/// A `.res` file holding `entries` (type, name, language, data), each
/// with the given DataVersion.
fn res_with_version(entries: &[(Key<'_>, Key<'_>, u16, &[u8])], data_version: u32) -> Vec<u8> {
    let mut out = vec![0, 0, 0, 0, 32, 0, 0, 0, 0xff, 0xff, 0, 0, 0xff, 0xff, 0, 0];
    out.resize(32, 0);
    for &(typ, name, language, data) in entries {
        let mut header = Vec::new();
        key(&mut header, typ);
        key(&mut header, name);
        while (header.len() + 8) % 4 != 0 {
            header.push(0);
        }
        header.extend_from_slice(&data_version.to_le_bytes());
        header.extend_from_slice(&0x30u16.to_le_bytes());
        header.extend_from_slice(&language.to_le_bytes());
        header.extend_from_slice(&[0; 8]);
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(&(header.len() as u32 + 8).to_le_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        out.resize(out.len().next_multiple_of(4), 0);
    }
    out
}

fn res(entries: &[(Key<'_>, Key<'_>, u16, &[u8])]) -> Vec<u8> {
    res_with_version(entries, 0)
}

fn write(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

fn lld_link() -> PeArgs {
    PeArgs { lld_link: true, ..Default::default() }
}

fn lld_mingw() -> PeArgs {
    PeArgs { lld_link: true, lld_mingw: true, ..Default::default() }
}

/// `build` for `.res` files and resource objects (name, COFF bytes).
fn link(files: &[PathBuf], objects: &[(&str, &[u8])], opts: &PeArgs) -> anyhow::Result<(Vec<u8>, Vec<String>)> {
    let mut objects: Vec<_> = objects.iter().map(|(name, bytes)| CoffObject::parse(*name, bytes).unwrap()).collect();
    let mut warnings = Vec::new();
    let object = build(files, &mut objects, opts, 0x8664, (false, false), CacheRecorder::default(), &mut warnings)?
        .expect("a resource object");
    Ok((object, warnings.iter().map(ToString::to_string).collect()))
}

/// A resource object as lld-link writes one for a lone `.res` file.
fn resource_object(dir: &Path, name: &str, entries: &[(Key<'_>, Key<'_>, u16, &[u8])]) -> Vec<u8> {
    let path = write(dir, name, &res(entries));
    link(&[path], &[], &lld_link()).unwrap().0
}

fn section(object: &[u8]) -> Vec<u8> {
    let parsed = CoffObject::parse("resources.obj", object).unwrap();
    parsed.section_data(&parsed.sections[0]).to_vec()
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(data[at..at + 2].try_into().unwrap())
}
fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

/// Every leaf of the tree: (type, name, language, data), names as strings
/// and IDs as `#n`.
fn leaves(tree: &[u8]) -> Vec<(String, String, u16, Vec<u8>)> {
    let entries = |at: usize| {
        let count = usize::from(u16_at(tree, at + 12)) + usize::from(u16_at(tree, at + 14));
        (0..count).map(move |i| (u32_at(tree, at + 16 + i * 8), u32_at(tree, at + 20 + i * 8)))
    };
    let label = |id: u32| {
        if id & 0x8000_0000 == 0 {
            return format!("#{id}");
        }
        let at = (id & 0x7fff_ffff) as usize;
        let units: Vec<_> = (0..usize::from(u16_at(tree, at))).map(|i| u16_at(tree, at + 2 + i * 2)).collect();
        String::from_utf16(&units).unwrap()
    };
    let mut out = Vec::new();
    for (typ, names) in entries(0) {
        for (name, languages) in entries((names & 0x7fff_ffff) as usize) {
            for (language, leaf) in entries((languages & 0x7fff_ffff) as usize) {
                let leaf = leaf as usize;
                let start = u32_at(tree, leaf) as usize;
                let data = tree[start..start + u32_at(tree, leaf + 4) as usize].to_vec();
                out.push((label(typ), label(name), language as u16, data));
            }
        }
    }
    out
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// lld-link keeps the string table and data list in first-read order; only
/// the directory entries are sorted.
#[test]
fn a34_peres_01_strings_and_data_keep_input_order() {
    let dir = tempfile::tempdir().unwrap();
    let rcdata = |name, data| (Key::Id(10), name, 1033u16, data);
    let path = write(
        dir.path(),
        "s.res",
        &res(&[
            rcdata(Key::Name("zeta"), b"z".as_slice()),
            rcdata(Key::Name("Alpha"), b"A"),
            rcdata(Key::Name("beta"), b"b"),
            rcdata(Key::Name("_u"), b"u"),
            rcdata(Key::Name("B"), b"B"),
            rcdata(Key::Name("\u{e9}"), b"e"),
            rcdata(Key::Id(5), b"5"),
        ]),
    );
    let (object, _) = link(&[path], &[], &lld_link()).unwrap();
    // lld-link 23.1.1's `.rsrc`, data RVAs less the section's 0x2000.
    let expected = hex(concat!(
        "000000000000000000000000000001000a000000180000800000000000000000000000000600010082010080600000809e010080",
        "7800008098010080900000808e010080a800008078010080c0000080a2010080d800008005000000f00000800000000000000000",
        "0000000000000100090400000801000000000000000000000000000000000100090400001801000000000000000000000000000000",
        "00010009040000280100000000000000000000000000000000010009040000380100000000000000000000000000000000010009",
        "040000480100000000000000000000000000000000010009040000580100000000000000000000000000000000010009040000680100",
        "00b8010000010000000000000000000000d0010000010000000000000000000000c8010000010000000000000000000000c0010000",
        "010000000000000000000000b0010000010000000000000000000000d8010000010000000000000000000000e00100000100000000",
        "0000000000000004007a00650074006100050041006c007000680061000400620065007400610002005f007500010042000100e900",
        "000000000000000000007a000000000000004100000000000000620000000000000075000000000000004200000000000000650000",
        "00000000003500000000000000",
    ));
    assert_eq!(section(&object), expected);
}

/// lld's MinGW mode allows one RT_MANIFEST ID 1 besides a language-0
/// default; two non-zero languages are "duplicate non-default manifests".
#[test]
fn a34_peres_02_mingw_rejects_two_non_default_manifests() {
    let dir = tempfile::tempdir().unwrap();
    let m1 = write(dir.path(), "m1.res", &res(&[(Key::Id(24), Key::Id(1), 1033, b"<en/>")]));
    let m2 = write(dir.path(), "m2.res", &res(&[(Key::Id(24), Key::Id(1), 1031, b"<de/>")]));
    let expected =
        format!("duplicate non-default manifests with languages 1031 in {} and 1033 in {}", m2.display(), m1.display());
    let error = link(&[m1, m2], &[], &lld_mingw()).expect_err("lld refuses two non-default manifests");
    assert_eq!(error.to_string(), expected);
}

/// lld's MinGW clean-up only looks at RT_MANIFEST name ID 1; other manifest
/// IDs keep their language-0 entry.
#[test]
fn a34_peres_03_mingw_keeps_language_zero_of_other_manifest_ids() {
    let dir = tempfile::tempdir().unwrap();
    let m3 = write(
        dir.path(),
        "m3.res",
        &res(&[(Key::Id(24), Key::Id(2), 0, b"<zero2/>"), (Key::Id(24), Key::Id(2), 1033, b"<en2/>")]),
    );
    let (object, _) = link(&[m3], &[], &lld_mingw()).unwrap();
    let languages: Vec<_> = leaves(&section(&object)).into_iter().map(|leaf| leaf.2).collect();
    assert_eq!(languages, [0, 1033]);
}

/// lld's MinGW mode ignores a repeated default manifest (ID 1, language 0;
/// `shouldIgnoreDuplicate`), as mingw-w64's default-manifest.o may bring one.
#[test]
fn a34_peres_04_mingw_ignores_repeated_default_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let manifest = res(&[(Key::Id(24), Key::Id(1), 0, b"<default/>")]);
    let m0 = write(dir.path(), "m0.res", &manifest);
    let m0b = write(dir.path(), "m0b.res", &manifest);
    let (object, warnings) = link(&[m0, m0b], &[], &lld_mingw()).unwrap();
    assert!(warnings.is_empty(), "{warnings:?}");
    assert_eq!(leaves(&section(&object)).len(), 1);
}

/// lld parses `.res` files before resource objects, so with
/// `/force:multipleres` the `.res` copy of a duplicate wins.
#[test]
fn a34_peres_05_mingw_res_files_merge_before_resource_objects() {
    let dir = tempfile::tempdir().unwrap();
    let object = resource_object(dir.path(), "r3.res", &[(Key::Id(10), Key::Id(3), 1033, b"OBJ")]);
    let r3b = write(dir.path(), "r3b.res", &res(&[(Key::Id(10), Key::Id(3), 1033, b"RES")]));
    let opts = PeArgs { force_multiple_res: true, ..lld_mingw() };
    let (merged, warnings) = link(std::slice::from_ref(&r3b), &[("r3.obj", &object)], &opts).unwrap();
    assert_eq!(leaves(&section(&merged))[0].3, b"RES");
    assert_eq!(
        warnings,
        [format!(
            "duplicate resource: type RCDATA (ID 10)/name ID 3/language 1033, in {} and in r3.obj",
            r3b.display()
        )]
    );
}

/// GNU ld sorts named entries case-insensitively (`rsrc_cmp`: `towlower` of
/// each UTF-16 unit, then length), so `_x` precedes `b` precedes `Ba`.
#[test]
fn a34_peres_06_gnu_merge_sorts_names_case_insensitively() {
    let dir = tempfile::tempdir().unwrap();
    let c1 = resource_object(
        dir.path(),
        "c1.res",
        &[(Key::Id(10), Key::Name("b"), 1033, b"b"), (Key::Id(10), Key::Name("_x"), 1033, b"x")],
    );
    let c2 = resource_object(dir.path(), "c2.res", &[(Key::Id(10), Key::Name("Ba"), 1033, b"Ba")]);
    let (merged, _) = link(&[], &[("c1.o", &c1), ("c2.o", &c2)], &PeArgs::default()).unwrap();
    let names: Vec<_> = leaves(&section(&merged)).into_iter().map(|leaf| leaf.1).collect();
    assert_eq!(names, ["_x", "b", "Ba"]);
}

/// GNU ld writes all directory tables, then every data entry, then the name
/// strings (padded to 8), then the data.
#[test]
fn a34_peres_07_gnu_merge_writes_data_entries_before_strings() {
    let dir = tempfile::tempdir().unwrap();
    let g1 = resource_object(dir.path(), "g1.res", &[(Key::Id(10), Key::Name("ALPHA"), 1033, b"A")]);
    let g2 = resource_object(dir.path(), "g2.res", &[(Key::Id(10), Key::Id(2), 1033, b"2")]);
    let (merged, _) = link(&[], &[("g1.o", &g1), ("g2.o", &g2)], &PeArgs::default()).unwrap();
    let tree = section(&merged);
    // Root, the RCDATA directory (two entries), two language directories.
    let tables = 24 + 32 + 24 * 2;
    let languages = (u32_at(&tree, 24 + 20) & 0x7fff_ffff) as usize;
    assert_eq!(u32_at(&tree, languages + 20) as usize, tables, "first data entry follows the tables");
    assert_eq!(u32_at(&tree, 24 + 16) & 0x7fff_ffff, (tables + 2 * 16) as u32, "strings follow the data entries");
}

/// GNU ld drops a language-0 manifest only while merging two RT_MANIFEST
/// ID 1 directories; one object's own ID 1 with languages 0 and 1033 is kept.
#[test]
fn a34_peres_08_gnu_merge_keeps_one_objects_default_manifest() {
    let dir = tempfile::tempdir().unwrap();
    let mb = resource_object(
        dir.path(),
        "mb.res",
        &[(Key::Id(24), Key::Id(1), 0, b"<zero/>"), (Key::Id(24), Key::Id(1), 1033, b"<en/>")],
    );
    let r3 = resource_object(dir.path(), "r3.res", &[(Key::Id(10), Key::Id(3), 1033, b"r3")]);
    let (merged, _) = link(&[], &[("mb.o", &mb), ("r3.o", &r3)], &PeArgs::default()).unwrap();
    let manifests: Vec<_> = leaves(&section(&merged)).into_iter().filter(|l| l.0 == "#24").map(|l| l.2).collect();
    assert_eq!(manifests, [0, 1033]);
}

/// lld-link ignores DataVersion: such a `.res` obeys `/force:multipleres`
/// and merges with resource objects in MinGW mode.
#[test]
fn a34_peres_09_data_version_does_not_need_the_external_converter() {
    let dir = tempfile::tempdir().unwrap();
    let dv1 = write(dir.path(), "dv1.res", &res_with_version(&[(Key::Id(10), Key::Id(1), 1033, b"one")], 1));
    let r2 = write(dir.path(), "r2.res", &res(&[(Key::Id(10), Key::Id(1), 1033, b"dup")]));
    let opts = PeArgs { force_multiple_res: true, ..lld_link() };
    let (object, warnings) = link(&[dv1.clone(), r2], &[], &opts).expect("/force:multipleres links");
    assert_eq!(warnings.len(), 1, "{warnings:?}");
    assert_eq!(leaves(&section(&object))[0].3, b"one");
    let r3 = resource_object(dir.path(), "r3.res", &[(Key::Id(10), Key::Id(3), 1033, b"r3")]);
    let (merged, _) = link(&[dv1], &[("r3.obj", &r3)], &lld_mingw()).expect("MinGW merges the object");
    assert_eq!(leaves(&section(&merged)).len(), 2);
}

/// Resource IDs are 32 bits; lld's MinGW merge keeps an ID above 0xffff.
#[test]
fn a34_peres_10_merge_keeps_32_bit_resource_ids() {
    let dir = tempfile::tempdir().unwrap();
    let mut big = resource_object(dir.path(), "r3.res", &[(Key::Id(10), Key::Id(3), 1033, b"r3")]);
    // The name entry of the RCDATA directory: section data at 60, entry at 40.
    assert_eq!(u32_at(&big, 60 + 40), 3);
    big[60 + 40..60 + 44].copy_from_slice(&0x10003u32.to_le_bytes());
    let r4 = resource_object(dir.path(), "r4.res", &[(Key::Id(10), Key::Id(4), 1033, b"r4")]);
    let (merged, _) = link(&[], &[("big.obj", &big), ("r4.obj", &r4)], &lld_mingw()).expect("lld merges it");
    let names: Vec<_> = leaves(&section(&merged)).into_iter().map(|leaf| leaf.1).collect();
    assert_eq!(names, ["#4", "#65539"]);
}

/// lld writes every data entry's CodePage as 0, also for MinGW-merged
/// resource objects (GNU ld keeps the input's).
#[test]
fn a34_peres_11_mingw_merge_writes_zero_code_pages() {
    let dir = tempfile::tempdir().unwrap();
    let mut cp = resource_object(dir.path(), "r3.res", &[(Key::Id(10), Key::Id(3), 1033, b"r3")]);
    // The only data entry follows the three 24-byte directories.
    assert_eq!(u32_at(&cp, 60 + 72 + 4), 2);
    cp[60 + 72 + 8..60 + 72 + 12].copy_from_slice(&1252u32.to_le_bytes());
    let r4 = resource_object(dir.path(), "r4.res", &[(Key::Id(10), Key::Id(4), 1033, b"r4")]);
    let (merged, _) = link(&[], &[("cp.obj", &cp), ("r4.obj", &r4)], &lld_mingw()).unwrap();
    let tree = section(&merged);
    // Root, RCDATA (two names), two language directories, then the entries.
    let entries = 24 + 32 + 24 * 2;
    assert_eq!([u32_at(&tree, entries + 8), u32_at(&tree, entries + 16 + 8)], [0, 0]);
}
