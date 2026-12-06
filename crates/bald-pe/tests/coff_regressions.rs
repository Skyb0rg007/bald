//! Small, tool-independent COFF reproducers. Compare loader-visible fields
//! with the pinned LLD; these fixtures require no cross compiler or Wine.
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::{Path, PathBuf};
use std::process::Command;

fn put32(bytes: &mut [u8], at: usize, value: u32) {
    bytes[at..at + 4].copy_from_slice(&value.to_le_bytes());
}
fn get32(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap())
}
fn get16(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap())
}
struct Symbol<'a>(&'a str, u32, i16, u8, Vec<u8>);
struct Section<'a>(&'a str, Vec<u8>, u32, Vec<(u32, u32, u16)>);
fn symbol(name: &str, value: u32, section: i16) -> Symbol<'_> {
    Symbol(name, value, section, 2, Vec::new())
}
fn object(path: &Path, machine: u16, sections: &[Section<'_>], symbols: &[Symbol<'_>]) {
    let mut bytes = vec![0; 20 + sections.len() * 40];
    bytes[..2].copy_from_slice(&machine.to_le_bytes());
    bytes[2..4].copy_from_slice(&(sections.len() as u16).to_le_bytes());
    for (index, Section(name, data, chars, relocations)) in sections.iter().enumerate() {
        let header = 20 + index * 40;
        bytes[header..header + name.len()].copy_from_slice(name.as_bytes());
        put32(&mut bytes, header + 16, data.len() as u32);
        let raw = bytes.len() as u32;
        put32(&mut bytes, header + 20, raw);
        bytes.extend_from_slice(data);
        let reloc = bytes.len() as u32;
        put32(&mut bytes, header + 24, reloc);
        bytes[header + 32..header + 34].copy_from_slice(&(relocations.len() as u16).to_le_bytes());
        put32(&mut bytes, header + 36, *chars);
        for (offset, symbol, kind) in relocations {
            bytes.extend_from_slice(&offset.to_le_bytes());
            bytes.extend_from_slice(&symbol.to_le_bytes());
            bytes.extend_from_slice(&kind.to_le_bytes());
        }
    }
    let table = bytes.len();
    put32(&mut bytes, 8, table as u32);
    let mut strings = vec![0; 4];
    for Symbol(name, value, section, class, auxiliary) in symbols {
        let mut record = [0; 18];
        if name.len() <= 8 {
            record[..name.len()].copy_from_slice(name.as_bytes());
        } else {
            put32(&mut record, 4, strings.len() as u32);
            strings.extend_from_slice(name.as_bytes());
            strings.push(0);
        }
        put32(&mut record, 8, *value);
        record[12..14].copy_from_slice(&section.to_le_bytes());
        record[16] = *class;
        record[17] = (auxiliary.len() / 18) as u8;
        bytes.extend_from_slice(&record);
        bytes.extend_from_slice(auxiliary);
    }
    let count = (bytes.len() - table) / 18;
    put32(&mut bytes, 12, count as u32);
    let size = strings.len() as u32;
    put32(&mut strings, 0, size);
    bytes.extend_from_slice(&strings);
    std::fs::write(path, bytes).unwrap();
}
fn link(dir: &Path, inputs: &[&Path], flags: &[&str], lld: bool) -> Vec<u8> {
    let out = dir.join(if lld { "reference.exe" } else { "bald.exe" });
    let mut command = if lld { reference_lld(Flavor::LldLink) } else { Command::new(env!("CARGO_BIN_EXE_bald-pe")) };
    let flags = if let ["--flavor", flavor, rest @ ..] = flags {
        command.args(["--flavor", *flavor]);
        rest
    } else {
        flags
    };
    command
        .args(["/entry:entry", "/subsystem:console", "/nodefaultlib", "/opt:noref", "/safeseh:no"])
        .arg(format!("/out:{}", out.display()))
        .args(flags)
        .args(inputs);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    std::fs::read(out).unwrap()
}
fn section<'a>(image: &'a [u8], name: &[u8]) -> (u32, &'a [u8]) {
    let pe = get32(image, 60) as usize;
    let headers = pe + 24 + get16(image, pe + 20) as usize;
    for index in 0..get16(image, pe + 6) as usize {
        let at = headers + index * 40;
        if image[at..at + name.len()] == *name {
            let start = get32(image, at + 20) as usize;
            let len = get32(image, at + 8) as usize;
            return (get32(image, at + 12), &image[start..start + len]);
        }
    }
    panic!("missing section {name:?}")
}
fn entry(dir: &Path) -> PathBuf {
    let path = dir.join("entry.obj");
    object(&path, 0x8664, &[Section(".text", vec![0xc3], 0x60000020, vec![])], &[symbol("entry", 0, 1)]);
    path
}

#[test]
fn strong_definitions_override_references_to_external_absolute_symbols() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let absolute = dir.path().join("absolute.obj");
    object(
        &absolute,
        0x8664,
        &[Section(".rdata", vec![0; 8], 0x40000040, vec![(0, 0, 1)])],
        &[symbol("value", 42, -1)],
    );
    let strong = dir.path().join("strong.obj");
    object(&strong, 0x8664, &[Section(".data", vec![0; 4], 0xc0000040, vec![])], &[symbol("value", 0, 1)]);
    for inputs in [[main.as_path(), &absolute, &strong], [main.as_path(), &strong, &absolute]] {
        let image = link(dir.path(), &inputs, &["--flavor", "lld-link"], false);
        let reference = link(dir.path(), &inputs, &[], true);
        assert_eq!(section(&image, b".rdata").1, section(&reference, b".rdata").1);
    }
}

#[test]
fn weak_auxiliary_indices_can_resolve_object_local_comdat_definitions() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let path = dir.path().join("weak.obj");
    let mut weak_aux = vec![0; 18];
    put32(&mut weak_aux, 0, 4);
    put32(&mut weak_aux, 4, 3);
    let mut section_aux = vec![0; 18];
    section_aux[14] = 2;
    object(
        &path,
        0x8664,
        &[Section(".data", vec![0; 8], 0xc0000040, vec![(0, 0, 1)]), Section(".text", vec![0xc3], 0x60001020, vec![])],
        &[Symbol("weak", 0, 0, 105, weak_aux), Symbol(".text", 0, 2, 3, section_aux), Symbol("local", 0, 2, 3, vec![])],
    );
    for flags in [&["/opt:ref"][..], &["/opt:noref"][..], &["/opt:ref,icf"][..]] {
        let image = link(dir.path(), &[&main, &path], flags, false);
        let reference = link(dir.path(), &[&main, &path], flags, true);
        assert_eq!(section(&image, b".data").1, section(&reference, b".data").1);
    }
}

#[test]
fn section_relocations_accept_absolute_and_image_base_symbols() {
    for (machine, kind, instruction, name) in [
        (0x8664, 10, vec![0xc3], "entry"),
        (0xaa64, 13, 0xd65f03c0u32.to_le_bytes().to_vec(), "entry"),
        (0x14c, 10, vec![0xc3], "_entry"),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("section.obj");
        object(
            &path,
            machine,
            &[
                Section(".text", instruction, 0x60000020, vec![]),
                Section(".data", vec![0; 4], 0xc0000040, vec![(0, 1, kind), (2, 2, kind)]),
            ],
            &[
                symbol(name, 0, 1),
                symbol("absolute", 42, -1),
                symbol(if machine == 0x14c { "___ImageBase" } else { "__ImageBase" }, 0, 0),
            ],
        );
        let image = link(dir.path(), &[&path], &[], false);
        let reference = link(dir.path(), &[&path], &[], true);
        assert_eq!(section(&image, b".data").1, section(&reference, b".data").1);
    }
}

#[test]
fn arm64_branches_to_explicit_absolutes_reserve_a_thunk_in_small_images() {
    let dir = tempfile::tempdir().unwrap();
    for (class, external) in [(3, false), (2, false), (2, true)] {
        let path = dir.path().join("branch.obj");
        let absolute = dir.path().join("absolute.obj");
        object(
            &path,
            0xaa64,
            &[Section(".text", 0x94000000u32.to_le_bytes().to_vec(), 0x60000020, vec![(0, 1, 3)])],
            &[symbol("entry", 0, 1), Symbol("absolute", 0, if external { 0 } else { -1 }, class, vec![])],
        );
        object(&absolute, 0xaa64, &[], &[symbol("absolute", 0, -1)]);
        let image = link(dir.path(), &[&path, &absolute], &[], false);
        let (_, text) = section(&image, b".text");
        // The branch reaches a MOVZ/MOVK/BR island that jumps to address zero.
        let at = ((get32(text, 0) & 0x03ffffff) * 4) as usize;
        assert_eq!(get32(text, at), 0xd2800010);
        assert_eq!(get32(text, at + 4), 0xf2a00010);
        assert_eq!(get32(text, at + 8), 0xd61f0200);
    }
}

#[test]
fn icf_uses_the_prevailing_section_definition_of_an_absolute_external() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let mut paths = Vec::new();
    for (function, target) in [("first", "a"), ("second", "b")] {
        let path = dir.path().join(format!("{function}.obj"));
        let mut auxiliary = vec![0; 18];
        auxiliary[14] = 2;
        object(
            &path,
            0x8664,
            &[Section(".text", vec![0; 8], 0x60001020, vec![(0, 3, 1)])],
            &[Symbol(".text", 0, 1, 3, auxiliary), symbol(function, 0, 1), symbol(target, 42, -1)],
        );
        paths.push(path);
    }
    let definitions = dir.path().join("definitions.obj");
    object(
        &definitions,
        0x8664,
        &[Section(".data", vec![0; 8], 0xc0000040, vec![])],
        &[symbol("a", 0, 1), symbol("b", 4, 1)],
    );
    for flags in [&["/opt:noref,icf"][..], &["/opt:ref,icf", "/include:first", "/include:second"][..]] {
        let inputs = [&main as &Path, &paths[0], &paths[1], &definitions];
        let mut lld_flags = vec!["--flavor", "lld-link"];
        lld_flags.extend_from_slice(flags);
        let image = link(dir.path(), &inputs, &lld_flags, false);
        let reference = link(dir.path(), &inputs, flags, true);
        assert_eq!(section(&image, b".text").1, section(&reference, b".text").1);
    }
}

#[test]
fn weak_local_relinks_follow_the_auxiliary_symbol_coordinates() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let path = dir.path().join("weak.obj");
    for offset in [0u32, 16, 0] {
        let mut auxiliary = vec![0; 18];
        put32(&mut auxiliary, 0, 2);
        put32(&mut auxiliary, 4, 3);
        let mut code = vec![0x90; offset as usize];
        code.extend_from_slice(&[0xb8, 7, 0, 0, 0, 0xc3]);
        object(
            &path,
            0x8664,
            &[Section(".data", vec![0; 8], 0xc0000040, vec![(0, 0, 1)]), Section(".text", code, 0x60000020, vec![])],
            &[Symbol("weak", 0, 0, 105, auxiliary), Symbol("local", offset, 2, 3, vec![])],
        );
        let image = link(dir.path(), &[&main, &path], &["/incremental"], false);
        let pointer = u64::from_le_bytes(section(&image, b".data").1[..8].try_into().unwrap());
        let (rva, text) = section(&image, b".text");
        let target = (pointer - 0x140000000 - u64::from(rva)) as usize;
        assert_eq!(&text[target..target + 6], &[0xb8, 7, 0, 0, 0, 0xc3]);
    }
}

#[test]
fn arm64_overridden_absolutes_do_not_reserve_unused_islands() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("branch.obj");
    object(
        &path,
        0xaa64,
        &[Section(".text", 0x94000000u32.to_le_bytes().to_vec(), 0x60000020, vec![(0, 1, 3)])],
        &[symbol("entry", 0, 1), symbol("target", 0, -1)],
    );
    let strong = dir.path().join("strong.obj");
    object(
        &strong,
        0xaa64,
        &[Section(".text", 0xd65f03c0u32.to_le_bytes().to_vec(), 0x60000020, vec![])],
        &[symbol("target", 0, 1)],
    );
    let image = link(dir.path(), &[&path, &strong], &["--flavor", "lld-link"], false);
    let reference = link(dir.path(), &[&path, &strong], &[], true);
    let actual = section(&image, b".text").1;
    let expected = section(&reference, b".text").1;
    assert_eq!(actual.len(), expected.len());
    assert_eq!(get32(actual, 0), get32(expected, 0));
    assert_eq!(&actual[actual.len() - 4..], &expected[expected.len() - 4..]);
}

#[test]
fn live_section_class_reference_keeps_the_selected_group_under_gc() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let refs = dir.path().join("refs.obj");
    object(
        &refs,
        0x8664,
        &[Section(".rdata", vec![0; 4], 0x40000040, vec![(0, 0, 3)])],
        &[Symbol(".group$x", 0x40000040, 0, 104, vec![])],
    );
    let mut members = Vec::new();
    for (name, key, marker) in
        [(".group$z", "last", 3), (".group$a", "first", 1), (".group$a", "first", 2), (".unused", "unused", 4)]
    {
        let path = dir.path().join(format!("{marker}.obj"));
        let mut aux = vec![0; 18];
        aux[14] = 2; // IMAGE_COMDAT_SELECT_ANY
        object(
            &path,
            0x8664,
            &[Section(name, vec![marker], 0x40101040, vec![])],
            &[Symbol(name, 0, 1, 3, aux), symbol(key, 0, 1)],
        );
        members.push(path);
    }
    let mut inputs = vec![main.as_path(), refs.as_path()];
    inputs.extend(members.iter().map(PathBuf::as_path));
    // Large symbol tables use the precomputed parallel GC graph.
    let large = dir.path().join("locals.obj");
    let locals: Vec<_> = (0..16384).map(|_| Symbol("local", 0, -1, 3, Vec::new())).collect();
    object(&large, 0x8664, &[], &locals);
    for threads in ["--threads=1", "--threads=4"] {
        if threads == "--threads=4" {
            inputs.push(&large);
        }
        let image = link(dir.path(), &inputs, &["/opt:ref,noicf", "/incremental:no", threads], false);
        let (group_rva, group) = section(&image, b".group");
        assert_eq!(group, [1, 3]);
        assert_eq!(get32(section(&image, b".rdata").1, 0), group_rva);
        assert!(!image.windows(8).any(|name| name == b".unused\0"));
    }
}

#[test]
fn low_address_x64_executable_uses_a_representable_default_base() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let refs = dir.path().join("pointer.obj");
    object(&refs, 0x8664, &[Section(".data", vec![0; 4], 0xc0000040, vec![(0, 0, 2)])], &[symbol("entry", 0, 0)]);
    for (extra, base) in [("/fixed", 0x400000), ("/base:0x10000000", 0x10000000)] {
        let image = link(dir.path(), &[&main, &refs], &["/largeaddressaware:no", "/incremental:no", extra], false);
        let pe = get32(&image, 60) as usize;
        let base_offset = pe + 24 + 24;
        assert_eq!(u64::from_le_bytes(image[base_offset..base_offset + 8].try_into().unwrap()), base);
        assert_eq!(base + u64::from(section(&image, b".text").0), u64::from(get32(section(&image, b".data").1, 0)));
    }
}

#[test]
fn native_weak_search_defaults_follow_input_order_across_relinks() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let reference = dir.path().join("reference.obj");
    object(&reference, 0x8664, &[Section(".data", vec![0; 4], 0xc0000040, vec![(0, 0, 2)])], &[symbol("weak", 0, 0)]);
    let weak = |name: &str, value, search| {
        let path = dir.path().join(format!("{name}.obj"));
        let mut aux = vec![0; 18];
        put32(&mut aux, 4, search); // Fallback is the first symbol.
        object(&path, 0x8664, &[], &[symbol(name, value, -1), Symbol("weak", 0, 0, 105, aux)]);
        path
    };
    for mode in ["/incremental:no", "/incremental"] {
        for (left, right, expected) in [(1, 2, 17), (2, 1, 17), (4, 2, 17), (4, 3, 34), (3, 1, 17)] {
            let a = weak("a", 17, left);
            let b = weak("b", 34, right);
            let image = link(dir.path(), &[&main, &reference, &a, &b], &[mode], false);
            assert_eq!(get32(section(&image, b".data").1, 0), expected, "{mode} {left} {right}");
        }
    }
}

#[test]
fn native_absolute_conflicts_follow_link_order_and_preserve_absolute_relocations() {
    let dir = tempfile::tempdir().unwrap();
    let main = entry(dir.path());
    let absolute = dir.path().join("absolute.obj");
    let common = dir.path().join("common.obj");
    let regular = dir.path().join("regular.obj");
    let user = dir.path().join("user.obj");
    object(&absolute, 0x8664, &[], &[symbol("value", 0x1234, -1)]);
    object(&common, 0x8664, &[], &[symbol("value", 321, 0)]);
    object(&regular, 0x8664, &[Section(".data", vec![0; 4], 0xc0000040, vec![])], &[symbol("value", 0, 1)]);
    object(&user, 0x8664, &[Section(".rdata", vec![0; 8], 0x40000040, vec![(0, 0, 1)])], &[symbol("value", 0, 0)]);
    for incremental in ["/incremental:no", "/incremental"] {
        for (first, second) in [(&common, &absolute), (&regular, &absolute), (&absolute, &regular)] {
            let image = link(dir.path(), &[&main, &absolute, &common, &user], &[incremental], false);
            assert_eq!(u64::from_le_bytes(section(&image, b".rdata").1[..8].try_into().unwrap()), 0x1234);
            let output = Command::new(env!("CARGO_BIN_EXE_bald-pe"))
                .current_dir(dir.path())
                .args([
                    "/entry:entry",
                    "/subsystem:console",
                    "/nodefaultlib",
                    "/opt:noref",
                    "/safeseh:no",
                    "/out:bald.exe",
                    incremental,
                ])
                .args([&main, first, second, &user])
                .output()
                .unwrap();
            assert!(!output.status.success());
            let diagnostic = String::from_utf8_lossy(&output.stderr);
            assert!(diagnostic.contains("duplicate symbol `value`"), "{diagnostic}");
        }
    }
}
