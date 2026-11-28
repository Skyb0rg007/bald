use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::{c_str, chained_imports, load_commands};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, objdump};
use std::path::{Path, PathBuf};
use std::process::Command;

fn description(path: &Path, name: &str) -> Option<u16> {
    let bytes = std::fs::read(path).unwrap();
    let sym = load_commands(&bytes).into_iter().find(|c| c.cmd == 2).unwrap();
    let (offset, count, strings) = (
        Le::get_at::<u32>(&bytes, sym.offset + 8) as usize,
        Le::get_at::<u32>(&bytes, sym.offset + 12) as usize,
        Le::get_at::<u32>(&bytes, sym.offset + 16) as usize,
    );
    (0..count).find_map(|i| {
        let at = offset + i * 16;
        (bytes[at + 4] & 0xe == 0 && c_str(&bytes, strings + Le::get_at::<u32>(&bytes, at) as usize) == name)
            .then_some(u16::from_le_bytes([bytes[at + 6], bytes[at + 7]]))
    })
}

fn ordinal(path: &Path, name: &str) -> u8 {
    (description(path, name).unwrap_or_else(|| panic!("no undefined symbol {name}")) >> 8) as u8
}

fn chained_import(path: &Path, name: &str) -> Option<(u8, bool)> {
    chained_imports(&std::fs::read(path).unwrap())
        .into_iter()
        .find_map(|(import, record)| (import == name).then_some((record as u8, record & 0x100 != 0)))
}

fn weak_metadata(path: &Path) -> (u32, Vec<String>) {
    let bytes = std::fs::read(path).unwrap();
    let flags = Le::get_at::<u32>(&bytes, 24) & 0x18000; // MH_WEAK_DEFINES | MH_BINDS_TO_WEAK
    let text = objdump(&["--macho", "--weak-bind"], path);
    let mut locations = std::collections::BTreeSet::new();
    let mut records = Vec::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() >= 3 && fields[2].starts_with("0x") {
            assert!(locations.insert(fields[..3].join(" ")), "duplicate weak binding: {text}");
            // Incremental placement may move a pointer. Its segment, section,
            // kind, addend and symbol must still agree, including multiplicity.
            records.push(fields[..2].iter().chain(fields[3..].iter()).copied().collect::<Vec<_>>().join(" "));
        } else if line.trim_start().starts_with("strong ") {
            records.push(line.trim().to_owned());
        }
    }
    records.sort();
    (flags, records)
}

#[test]
fn new_imports_preserve_namespace_and_definition_strength() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    // Classic call stubs need dyld's binder. Give both linkers the same
    // provider without changing the value libraries' lookup positions.
    let binder = t.path("binder.tbd");
    std::fs::write(
        &binder,
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n\
         install-name: '/usr/lib/libBinder.dylib'\nexports:\n  - targets: [ arm64-macos ]\n\
         \x20   symbols: [ dyld_stub_binder ]\n...\n",
    )
    .unwrap();
    for chained in [false, true] {
        for flat in [false, true] {
            for weak_first in [false, true] {
                for (reexport_first, reexport_second) in [(false, false), (true, false), (false, true), (true, true)] {
                    for call in [false, true] {
                        let key = format!("{chained}-{flat}-{weak_first}-{call}-{reexport_first}-{reexport_second}");
                        let first = t.path(&format!("first-{key}.tbd"));
                        let second = t.path(&format!("second-{key}.tbd"));
                        for (path, weak, anchor, reexport) in [
                            (&first, weak_first, "_anchor", reexport_first),
                            (&second, false, "_other", reexport_second),
                        ] {
                            let provider = path.with_extension("provider.tbd");
                            let value_path = if reexport { &provider } else { path };
                            let stub = |path: &Path, symbols: &str, weak: bool| {
                                format!(
                                    "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ {symbols} ]\n{}",
                                    path.display(),
                                    if weak { "    weak-symbols: [ _value ]\n" } else { "" }
                                )
                            };
                            let mut text = stub(path, anchor, false);
                            if reexport {
                                text += &format!(
                                    "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ '{}' ]\n",
                                    provider.display()
                                );
                                std::fs::write(
                                    &provider,
                                    stub(value_path, if weak { "" } else { "_value" }, weak) + "...\n",
                                )
                                .unwrap();
                            } else {
                                text = stub(path, &format!("{anchor}{}", if weak { "" } else { ", _value" }), weak);
                            }
                            if path == &first && !weak && !reexport {
                                let public = PathBuf::from(format!("/usr/lib/libInlinedValue-{key}.dylib"));
                                text += &format!(
                                    "reexported-libraries:\n  - targets: [ arm64-macos ]\n    libraries: [ '{}' ]\n",
                                    public.display()
                                );
                                text += &stub(&public, "", true);
                            }
                            std::fs::write(path, text + "...\n").unwrap();
                        }
                        let link = |object: &Path, cached: bool| {
                            let dir = t.path(&format!("out-{key}-{cached}"));
                            std::fs::create_dir_all(&dir).unwrap();
                            let out = dir.join("client.dylib");
                            let mut cmd =
                                bald_test_support_macho::macho::incremental_import_command(chained, "/x/client.dylib");
                            if flat {
                                cmd.arg("-flat_namespace");
                            }
                            let result = cmd
                                .args([object, &first, &second, &binder])
                                .arg("-o")
                                .arg(&out)
                                .env(
                                    "BALD_CACHE",
                                    if cached { t.path(&format!("cache-{key}")) } else { PathBuf::from("0") },
                                )
                                .output()
                                .unwrap();
                            assert_success(&result, "import relink");
                            (out, String::from_utf8_lossy(&result.stderr).into_owned())
                        };
                        let source = t.cc_with(
                            &format!("client-{key}.c"),
                            "extern int anchor; int use(void){return anchor;}",
                            &["-O1", "-g"],
                        );
                        link(&source, true);
                        let body = if call {
                            "int value(void); extern int anchor; int use(void){return anchor+value();}"
                        } else {
                            "extern int value,anchor; int use(void){return anchor+value;}"
                        };
                        let source = t.cc_with(&format!("client-{key}.c"), body, &["-O1", "-g"]);
                        let (cached, stats) = link(&source, true);
                        let (fresh, _) = link(&source, false);
                        assert_eq!(weak_metadata(&cached), weak_metadata(&fresh), "weak metadata {key}:\n{stats}");
                        // Private reexports participate in their parent's
                        // lookup position, rather than after every direct
                        // dylib. Keep the provider oracle tied to pinned LLD.
                        let reference = t.path(&format!("reference-{key}.dylib"));
                        let mut command = Command::new(reference_lld_path(Flavor::Ld64Lld));
                        let version = if chained { "13" } else { "11" };
                        command.args(["-arch", "arm64", "-dylib", "-platform_version", "macos", version, version]);
                        if flat {
                            command.arg("-flat_namespace");
                        }
                        let result = command
                            .args([&source, &first, &second, &binder])
                            .arg("-o")
                            .arg(&reference)
                            .output()
                            .unwrap();
                        assert_success(&result, "reference import lookup");
                        let expected = ordinal(&reference, "_value");
                        if flat {
                            assert_eq!(expected, 254, "flat namespace remains dynamic lookup");
                        }
                        assert_eq!(ordinal(&fresh, "_value"), expected, "full-link fixture {key}");
                        assert_eq!(
                            ordinal(&cached, "_value"),
                            expected,
                            "cached import binds the wrong provider, {key}:\n{stats}"
                        );
                        assert!(stats.contains("patch-link"), "new imports should still patch: {stats}");
                    }
                }
            }
        }
    }
}

/// Reusing an import at a newly relocated pointer site still needs the
/// selected provider's strength, even when name resolution adds no names.
#[test]
fn existing_flat_import_pointer_edits_keep_the_selected_definition_strength() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    for chained in [false, true] {
        for weak_first in [false, true] {
            let key = format!("{chained}-{weak_first}");
            let first = t.path(&format!("pointer-first-{key}.tbd"));
            let second = t.path(&format!("pointer-second-{key}.tbd"));
            for (path, weak, anchor) in [(&first, weak_first, "_anchor"), (&second, !weak_first, "_other")] {
                std::fs::write(
                    path,
                    format!(
                        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\n\
                     exports:\n  - targets: [ arm64-macos ]\n    symbols: [ {anchor}{} ]\n{}...\n",
                        path.display(),
                        if weak { "" } else { ", _value" },
                        if weak { "    weak-symbols: [ _value ]\n" } else { "" },
                    ),
                )
                .unwrap();
            }
            let link = |object: &Path, cached: bool| {
                let dir = t.path(&format!("pointer-out-{key}-{cached}"));
                std::fs::create_dir_all(&dir).unwrap();
                let out = dir.join("client.dylib");
                let result = bald_test_support_macho::macho::incremental_import_command(chained, "/x/client.dylib")
                    .arg("-flat_namespace")
                    .args([object, &first, &second])
                    .arg("-o")
                    .arg(&out)
                    .env(
                        "BALD_CACHE",
                        if cached { t.path(&format!("pointer-cache-{key}")) } else { PathBuf::from("0") },
                    )
                    .output()
                    .unwrap();
                assert_success(&result, "existing flat import relink");
                (out, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            let body = |target| {
                format!("extern int anchor,value; int *pointer=&{target}; int use(void){{return anchor+value;}}\n")
            };
            let object = t.cc_with(&format!("pointer-client-{key}.c"), &body("anchor"), &["-O1", "-g"]);
            link(&object, true);
            let object = t.cc_with(&format!("pointer-client-{key}.c"), &body("value"), &["-O1", "-g"]);
            let (cached, stats) = link(&object, true);
            let (fresh, _) = link(&object, false);
            let reference = t.path(&format!("pointer-reference-{key}.dylib"));
            let version = if chained { "13" } else { "11" };
            let result = Command::new(reference_lld_path(Flavor::Ld64Lld))
                .args(["-arch", "arm64", "-dylib", "-flat_namespace", "-platform_version", "macos", version, version])
                .args([&object, &first, &second])
                .arg("-o")
                .arg(&reference)
                .output()
                .unwrap();
            assert_success(&result, "existing flat import reference");
            assert_eq!(weak_metadata(&reference), (0, Vec::new()));
            assert_eq!(weak_metadata(&fresh), weak_metadata(&reference));
            assert_eq!(weak_metadata(&cached), weak_metadata(&fresh), "{key}: {stats}");
            assert_eq!(ordinal(&cached, "_value"), 254);
            assert!(stats.contains("patch-link"), "existing pointer edits should patch: {stats}");
        }
    }
}

/// A new strong import must make an automatically optional library required.
#[test]
fn new_strong_import_requires_previously_optional_library() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = t.path("optional.tbd");
    std::fs::write(&library, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _anchor, _value ]\n...\n", library.display())).unwrap();
    let stable = t.cc_with(
        "stable.c",
        "extern int anchor __attribute__((weak_import)); int stable(void){return anchor;}",
        &["-O1", "-g"],
    );
    for chained in [false, true] {
        for flat in [false, true] {
            for explicit in [false, true] {
                let key = format!("{chained}-{flat}-{explicit}");
                let link = |object: &Path, cached: bool| {
                    let dir = t.path(&format!("optional-out-{key}-{cached}"));
                    std::fs::create_dir_all(&dir).unwrap();
                    let out = dir.join("client.dylib");
                    let mut command =
                        bald_test_support_macho::macho::incremental_import_command(chained, "/x/optional.dylib");
                    if flat {
                        command.arg("-flat_namespace");
                    }
                    command.args([&stable, object]);
                    if explicit {
                        command.arg("-weak_library");
                    }
                    let result = command
                        .arg(&library)
                        .arg("-o")
                        .arg(&out)
                        .env(
                            "BALD_CACHE",
                            if cached { t.path(&format!("optional-cache-{key}")) } else { PathBuf::from("0") },
                        )
                        .output()
                        .unwrap();
                    assert_success(&result, "optional import relink");
                    let bytes = std::fs::read(&out).unwrap();
                    let load =
                        load_commands(&bytes).into_iter().find(|c| [0xc, 0x8000_0018].contains(&c.cmd)).unwrap().cmd;
                    (
                        load,
                        String::from_utf8_lossy(&result.stderr).into_owned(),
                        description(&out, "_value").unwrap_or(0) & 0x40 != 0,
                        chained_import(&out, "_value").map(|(_, weak)| weak),
                    )
                };
                let changed = t.cc_with(&format!("optional-{key}.c"), "int use(void){return 42;}", &["-O1", "-g"]);
                assert_eq!(link(&changed, true).0, 0x8000_0018);
                let changed = t.cc_with(
                    &format!("optional-{key}.c"),
                    "extern int value; int use(void){return value;}",
                    &["-O1", "-g"],
                );
                let (cached, stats, weak, chained_weak) = link(&changed, true);
                let expected = if explicit { 0x8000_0018 } else { 0xc };
                assert_eq!(link(&changed, false).0, expected, "fresh optional {key}");
                assert_eq!(cached, expected, "cached optional {key}: {stats}");
                assert_eq!(weak, explicit, "new import weak flag {key}: {stats}");
                if chained {
                    assert_eq!(chained_weak, Some(explicit));
                }
                assert!(stats.contains("patch-link"), "{stats}");
                let changed = t.cc_with(
                    &format!("optional-{key}.c"),
                    "extern int value; int use(void){return value+1;}",
                    &["-O1", "-g"],
                );
                let (next, stats, weak, _) = link(&changed, true);
                assert_eq!(next, expected, "next optional {key}: {stats}");
                assert_eq!(weak, explicit);
                assert!(stats.contains("patch-link"), "{stats}");
            }
        }
    }
}

#[test]
fn new_import_strength_merges_all_declarations() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = t.path("strength.tbd");
    std::fs::write(&library, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _anchor, _value ]\n...\n", library.display())).unwrap();
    for chained in [false, true] {
        for (first_weak, second_weak) in [(true, false), (false, true), (true, true), (false, false)] {
            let key = format!("{chained}-{first_weak}-{second_weak}");
            let names = [format!("first-{key}.c"), format!("second-{key}.c")];
            let sources: Vec<_> = names
                .iter()
                .enumerate()
                .map(|(index, name)| {
                    t.cc_with(
                        name,
                        &format!("extern int anchor; int use{index}(void){{return anchor;}}"),
                        &["-O1", "-g"],
                    )
                })
                .collect();
            let link = |cached: bool| {
                let dir = t.path(&format!("strength-out-{key}-{cached}"));
                std::fs::create_dir_all(&dir).unwrap();
                let out = dir.join("client.dylib");
                let result = bald_test_support_macho::macho::incremental_import_command(chained, "/x/strength.dylib")
                    .args(&sources)
                    .arg(&library)
                    .arg("-o")
                    .arg(&out)
                    .env(
                        "BALD_CACHE",
                        if cached { t.path(&format!("strength-cache-{key}")) } else { PathBuf::from("0") },
                    )
                    .output()
                    .unwrap();
                assert_success(&result, "new import strength");
                (out, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            link(true);
            for (index, weak) in [first_weak, second_weak].into_iter().enumerate() {
                let attribute = if weak { "__attribute__((weak_import))" } else { "" };
                t.cc_with(
                    &names[index],
                    &format!(
                        "extern int anchor; extern int value {attribute}; int use{index}(void){{return anchor+value;}}"
                    ),
                    &["-O1", "-g"],
                );
            }
            let (cached, stats) = link(true);
            let (fresh, _) = link(false);
            let expected = first_weak && second_weak;
            assert_eq!(description(&fresh, "_value").unwrap() & 0x40 != 0, expected);
            if chained {
                assert_eq!(chained_import(&cached, "_value").unwrap().1, expected);
            }
            assert_eq!(
                description(&cached, "_value").unwrap() & 0x40 != 0,
                expected,
                "new declarations {key}: {stats}"
            );
            assert!(stats.contains("patch-link"), "{stats}");
        }
    }
}

/// Optional references and actual weak definitions are independent dyld policies.
#[test]
fn imported_weak_definitions_keep_coalescing_metadata_across_patches() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let library = t.path("weak-definition.tbd");
    std::fs::write(&library, format!("--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\ninstall-name: '{}'\nexports:\n  - targets: [ arm64-macos ]\n    symbols: [ _anchor ]\n    weak-symbols: [ _value ]\n...\n", library.display())).unwrap();
    for chained in [false, true] {
        for flat in [false, true] {
            let key = format!("actual-weak-{chained}-{flat}");
            let link = |object: &Path, cached: bool| {
                let directory = t.path(&format!("{key}-{cached}"));
                std::fs::create_dir_all(&directory).unwrap();
                let output = directory.join("client.dylib");
                let mut command =
                    bald_test_support_macho::macho::incremental_import_command(chained, "/x/weak-definition.dylib");
                if flat {
                    command.arg("-flat_namespace");
                }
                let result = command
                    .args([object, &library])
                    .arg("-o")
                    .arg(&output)
                    .env("BALD_CACHE", if cached { t.path(&format!("cache-{key}")) } else { PathBuf::from("0") })
                    .output()
                    .unwrap();
                assert_success(&result, "weak definition relink");
                (output, String::from_utf8_lossy(&result.stderr).into_owned())
            };
            let name = format!("{key}.c");
            let object = t.cc_with(&name, "extern int anchor; int use(void){return anchor;}", &["-O1", "-g"]);
            link(&object, true);
            for addend in [1, 2] {
                let object = t.cc_with(
                    &name,
                    &format!("extern int anchor,value; int use(void){{return anchor+value+{addend};}}"),
                    &["-O1", "-g"],
                );
                let (cached, stats) = link(&object, true);
                let (fresh, _) = link(&object, false);
                assert!(stats.contains("patch-link"), "{key}: {stats}");
                assert_eq!(ordinal(&cached, "_value"), if flat { 254 } else { 1 });
                assert_eq!(ordinal(&cached, "_value"), ordinal(&fresh, "_value"));
                let actual = weak_metadata(&cached);
                assert_eq!(actual, weak_metadata(&fresh), "{key}: {stats}");
                assert_ne!(actual.0 & 0x10000, 0, "{key} must bind to weak definition");
                if chained {
                    // The weak lookup (-3) lives in the import's ordinal, in
                    // either namespace, as ld64 writes it. Apple's objdump also
                    // lists the bind under --weak-bind; upstream's lists nothing.
                    assert_eq!(chained_import(&cached, "_value").map(|import| import.0), Some(0xfd), "{key}");
                    assert!(actual.1.len() <= 1 && actual.1.iter().all(|r| r.contains("_value")), "{key}: {actual:?}");
                } else {
                    assert_eq!(actual.1.len(), 1, "{key}: {actual:?}");
                    assert!(actual.1[0].contains("_value"), "{actual:?}");
                }
            }
        }
    }
}
