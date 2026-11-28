//! Symbol lists and order files name symbols by their bytes, never by a
//! lossy UTF-8 reading, in the export tries and layouts bald writes.

use crate::support::{llvm_archive, macho_tools};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{LC_SYMTAB, load_commands};
use bald_test_support_macho::macho::{Md, assert_success, ld64};
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::path::Path;
use std::process::Command;

type Names = BTreeSet<Vec<u8>>;

/// An image's non-stab symbol values and its public (external, not
/// private-external) symbols, by name bytes, and the names its export
/// trie holds.
struct Symbols {
    values: BTreeMap<Vec<u8>, u64>,
    public: Names,
    exports: Names,
}

fn uleb(blob: &[u8], at: &mut usize) -> usize {
    let (mut value, mut shift) = (0, 0);
    loop {
        let byte = blob[*at];
        *at += 1;
        value |= usize::from(byte & 127) << shift;
        if byte < 128 {
            return value;
        }
        shift += 7;
    }
}

fn walk(blob: &[u8], mut at: usize, prefix: Vec<u8>, exports: &mut Names) {
    let terminal = uleb(blob, &mut at);
    if terminal != 0 {
        exports.insert(prefix.clone());
    }
    at += terminal;
    let count = blob[at];
    at += 1;
    for _ in 0..count {
        let end = at + blob[at..].iter().position(|&b| b == 0).unwrap();
        let edge = &blob[at..end];
        at = end + 1;
        let child = uleb(blob, &mut at);
        walk(blob, child, [&prefix[..], edge].concat(), exports);
    }
}

fn read(path: &Path) -> Symbols {
    let data = std::fs::read(path).unwrap();
    let mut symbols = Symbols { values: BTreeMap::new(), public: Names::new(), exports: Names::new() };
    let mut trie = None;
    for command in load_commands(&data) {
        let at = command.offset;
        match command.cmd {
            LC_SYMTAB => {
                let (symoff, count, stroff) = (
                    Le::get_at::<u32>(&data, at + 8) as usize,
                    Le::get_at::<u32>(&data, at + 12) as usize,
                    Le::get_at::<u32>(&data, at + 16) as usize,
                );
                for entry in (0..count).map(|i| symoff + 16 * i) {
                    let kind = data[entry + 4];
                    if kind & 0xe0 != 0 {
                        continue;
                    }
                    let start = stroff + Le::get_at::<u32>(&data, entry) as usize;
                    let name = data[start..start + data[start..].iter().position(|&b| b == 0).unwrap()].to_vec();
                    symbols.values.insert(name.clone(), Le::get_at::<u64>(&data, entry + 8));
                    if kind & 1 != 0 && kind & 0x10 == 0 {
                        symbols.public.insert(name);
                    }
                }
            }
            0x8000_0022 => {
                trie = Some((Le::get_at::<u32>(&data, at + 40) as usize, Le::get_at::<u32>(&data, at + 44) as usize))
            }
            0x8000_0033 => {
                trie = Some((Le::get_at::<u32>(&data, at + 8) as usize, Le::get_at::<u32>(&data, at + 12) as usize))
            }
            _ => {}
        }
    }
    if let Some((offset, size)) = trie.filter(|&(_, size)| size != 0) {
        walk(&data[offset..offset + size], 0, Vec::new(), &mut symbols.exports);
    }
    symbols
}

fn set(names: &[&[u8]]) -> Names {
    names.iter().map(|n| n.to_vec()).collect()
}

/// Run `tool` (bald as `-flavor darwin`, with `cache` for `BALD_CACHE`)
/// on `args`, which must succeed.
fn run(tool: &Path, args: &[OsString], cache: &OsStr) {
    let mut command = Command::new(tool);
    if tool == bald_executable() {
        command.args(["-flavor", "darwin"]);
    }
    let output = command.env("BALD_CACHE", cache).args(args).output().unwrap();
    assert_success(&output, &format!("{} {args:?}", tool.display()));
}

/// Whether `names` lie at increasing addresses.
fn in_order(values: &BTreeMap<Vec<u8>, u64>, names: &[Vec<u8>]) -> bool {
    names.windows(2).all(|pair| values[&pair[0]] <= values[&pair[1]])
}

fn os(items: &[&dyn AsRef<OsStr>]) -> Vec<OsString> {
    items.iter().map(|item| item.as_ref().to_owned()).collect()
}

/// Exported- and unexported-symbol lists, `-reexported_symbols_list` and
/// order files (plain, and arch- and object-qualified with the target
/// chosen early, late or changed) select names holding 0xff, Unicode spaces
/// or vertical tabs by their bytes, trimming only ASCII whitespace and
/// comments, as ld64.lld does; bald's uncached and cached links agree byte
/// for byte, and a byte-only list root pulls an archive member.
#[test]
fn symbol_lists_and_order_files_match_names_by_bytes() {
    if !macho_tools() {
        return;
    }
    let t = Md::new();
    let (bald, reference) = (bald_executable(), ld64());
    let out = t.path("out");
    let names_file = t.path("names");
    let order = t.path("order");
    let (cache, target_cache) = (t.path("cache").into_os_string(), t.path("target-cache").into_os_string());
    let uncached = OsString::from("0");
    for arch in ["x86_64", "arm64"] {
        let mut names: Vec<Vec<u8>> = [&b"_foo"[..], b"_other", b"_foo\xff", b"\xff_foo"].map(<[u8]>::to_vec).to_vec();
        for space in ['\u{a0}', '\u{2003}', '\u{85}'] {
            names.push(format!("{space}_foo").into_bytes());
            names.push(format!("_foo{space}").into_bytes());
        }
        let all: Vec<Vec<u8>> = names.iter().cloned().chain([b"_foo\x0b".to_vec(), b"\x0b_foo".to_vec()]).collect();
        let mut asm = b".subsections_via_symbols\n.text\n".to_vec();
        for name in &all {
            asm.extend([&b".globl \""[..], name, b"\"\n\"", name, b"\": ret\n"].concat());
        }
        std::fs::write(t.path("x.s"), asm).unwrap();
        let object = t.path("x.o");
        let compiled = Command::new("clang")
            .args(["-target", &format!("{arch}-apple-macos11"), "-c"])
            .arg(t.path("x.s"))
            .arg("-o")
            .arg(&object)
            .output()
            .unwrap();
        assert_success(&compiled, "clang");
        let prefix = os(&[&"-arch", &arch, &"-platform_version", &"macos", &"11", &"11", &"-dylib", &object]);
        for kind in ["exported", "unexported"] {
            let flag = format!("-{kind}_symbols_list");
            let mut cases: Vec<(Vec<u8>, Names)> =
                names.iter().map(|n| ([&n[..], b"\n"].concat(), set(&[n]))).collect();
            for (text, selected) in [
                (&b" \t_foo \t# comment\r\n\n#ignored\n"[..], &[&b"_foo"[..]][..]),
                (b"\x0b\x0c_foo\x0b\x0c\n", &[b"_foo"]),
                (b"\x0b_foo\n", &[b"_foo"]),
                (b"_foo\x0b\n", &[b"_foo"]),
                (b"\x0b_foo\x0b\n", &[b"_foo"]),
                (b"_foo\xff*\n", &[b"_foo\xff"]),
                (b"\n", &[]),
            ] {
                cases.push((text.to_vec(), set(selected)));
            }
            for (text, selected) in cases {
                std::fs::write(&names_file, &text).unwrap();
                let link = [prefix.clone(), os(&[&flag, &names_file, &"-o", &out])].concat();
                run(&reference, &link, &uncached);
                let expected = if kind == "exported" {
                    selected
                } else {
                    all.iter().filter(|n| !selected.contains(*n)).cloned().collect()
                };
                assert_eq!(read(&out).public, expected, "ld64.lld {arch} {kind} {text:?}");
                let mut fresh = None;
                for store in [&uncached, &cache, &cache] {
                    run(&bald, &link, store);
                    let bytes = std::fs::read(&out).unwrap();
                    assert!(
                        fresh.get_or_insert_with(|| bytes.clone()) == &bytes,
                        "{arch} {kind} {text:?}: cached bytes"
                    );
                    assert_eq!(read(&out).exports, expected, "bald {arch} {kind} {text:?}");
                }
            }
        }
        // A byte-only list root pulls an otherwise unreferenced archive member.
        std::fs::write(&names_file, b"_foo\xff\n").unwrap();
        let archive = llvm_archive(&t.path("x.a"), &[&object]);
        let link =
            [prefix[..prefix.len() - 1].to_vec(), os(&[&archive, &"-exported_symbols_list", &names_file, &"-o", &out])]
                .concat();
        for tool in [&reference, &bald] {
            run(tool, &link, &uncached);
            assert_eq!(read(&out).public, set(&[b"_foo\xff"]), "{}", tool.display());
            if tool == &bald {
                assert_eq!(read(&out).exports, set(&[b"_foo\xff"]));
            }
        }
        // A provider whose trie keeps 0xff, which ld64.lld's export trie drops.
        let provider = t.path("provider.dylib");
        run(&bald, &[prefix.clone(), os(&[&"-install_name", &provider, &"-o", &provider])].concat(), &uncached);
        let root = t.compile(
            &["clang", "-target", &format!("{arch}-apple-macos11")],
            "root.s",
            ".text\n.globl _root\n_root: ret\n",
            &[],
        );
        let link = [
            prefix[..prefix.len() - 1].to_vec(),
            os(&[&root, &provider, &"-reexported_symbols_list", &names_file, &"-o", &out]),
        ]
        .concat();
        run(&reference, &link, &uncached);
        assert!(read(&out).public.contains(&b"_root"[..]));
        run(&bald, &link, &uncached);
        assert_eq!(read(&out).exports, set(&[b"_root", b"_foo\xff"]));
        let ordered: Vec<Vec<u8>> = names.iter().rev().cloned().collect();
        std::fs::write(&order, [ordered.join(&b"\n"[..]), b"\n".to_vec()].concat()).unwrap();
        let link = [prefix.clone(), os(&[&"-order_file", &order, &"-o", &out])].concat();
        for tool in [&reference, &bald] {
            run(tool, &link, &uncached);
            assert!(in_order(&read(&out).values, &ordered), "{} {arch}", tool.display());
        }
        // Qualifiers are filtered after a late or changed target selection.
        let foreign = if arch == "x86_64" { "arm64" } else { "x86_64" };
        for edit in [false, true] {
            let mut selected: Vec<Vec<u8>> =
                [&b"_foo\xff"[..], b"_foo\xc2\xa0", b"_other", b"_foo"].map(<[u8]>::to_vec).to_vec();
            if edit {
                selected.reverse();
            }
            let mut records: Vec<Vec<u8>> =
                selected.iter().rev().map(|n| [foreign.as_bytes(), b":", n].concat()).collect();
            records.extend(selected.iter().map(|n| [arch.as_bytes(), b":x.o:", n].concat()));
            std::fs::write(&order, [records.join(&b"\n"[..]), b"\n".to_vec()].concat()).unwrap();
            let body = [prefix[2..].to_vec(), os(&[&"-order_file", &order, &"-o", &out])].concat();
            for placement in ["early", "late", "changed"] {
                let link = match placement {
                    "early" => [os(&[&"-arch", &arch]), body.clone()].concat(),
                    "late" => [body.clone(), os(&[&"-arch", &arch])].concat(),
                    _ => [os(&[&"-arch", &foreign]), body.clone(), os(&[&"-arch", &arch])].concat(),
                };
                run(&reference, &link, &uncached);
                assert!(in_order(&read(&out).values, &selected), "ld64.lld {arch} {placement} {edit}");
                let mut fresh = None;
                for store in [&uncached, &target_cache, &target_cache] {
                    run(&bald, &link, store);
                    assert!(in_order(&read(&out).values, &selected), "bald {arch} {placement} {edit}");
                    let bytes = std::fs::read(&out).unwrap();
                    assert!(
                        fresh.get_or_insert_with(|| bytes.clone()) == &bytes,
                        "{arch} {placement} {edit}: cached bytes"
                    );
                }
            }
        }
    }
}
