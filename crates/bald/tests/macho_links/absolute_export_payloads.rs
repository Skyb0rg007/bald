#![cfg(target_os = "linux")]
//! An absolute symbol's export-trie payload at a nonzero image base,
//! compared with ld64.lld.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_macho::image::{Symbol, symbol_table};
use bald_test_support_macho::lld_pairs::Image;
use std::collections::BTreeMap;

const LC_DYLD_INFO: u32 = 0x22;
const LC_DYLD_INFO_ONLY: u32 = 0x8000_0022;
const LC_DYLD_EXPORTS_TRIE: u32 = 0x8000_0033;

fn uleb(trie: &[u8], mut at: usize) -> (u64, usize) {
    let (mut value, mut shift) = (0, 0);
    loop {
        let byte = trie[at];
        at += 1;
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return (value, at);
        }
        shift += 7;
    }
}

fn visit(trie: &[u8], at: usize, name: String, exports: &mut BTreeMap<String, (u64, u64)>) {
    let (size, body) = uleb(trie, at);
    let end = body + size as usize;
    if size > 0 {
        let (flags, value) = uleb(trie, body);
        exports.insert(name.clone(), (flags, uleb(trie, value).0));
    }
    let mut at = end + 1;
    for _ in 0..trie[end] {
        let stop = at + trie[at..].iter().position(|&byte| byte == 0).unwrap();
        let label = std::str::from_utf8(&trie[at..stop]).unwrap();
        let (child, next) = uleb(trie, stop + 1);
        at = next;
        visit(trie, child as usize, format!("{name}{label}"), exports);
    }
}

/// Each export's (flags, address) as the image's trie encodes them.
fn exports(image: &Image) -> BTreeMap<String, (u64, u64)> {
    let (command, field) = [(LC_DYLD_INFO, 40), (LC_DYLD_INFO_ONLY, 40), (LC_DYLD_EXPORTS_TRIE, 8)]
        .into_iter()
        .find_map(|(cmd, field)| Some((*image.commands(cmd).first()?, field)))
        .expect("missing export trie");
    let word = |at: usize| u32::from_le_bytes(command[at..at + 4].try_into().unwrap()) as usize;
    let (offset, size) = (word(field), word(field + 4));
    let mut found = BTreeMap::new();
    visit(&image.data[offset..offset + size], 0, String::new(), &mut found);
    found
}

/// Dyld consumes EXPORT_SYMBOL_FLAGS_KIND_ABSOLUTE without adding the image
/// base. LLD subtracts it, while bald keeps the raw N_ABS value as ld64
/// does. llvm-objdump adds the image base to the trie address it displays,
/// so matching that presentation would copy LLD's incorrect payload.
#[test]
fn absolute_exports_keep_the_raw_value_at_a_nonzero_image_base() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-objdump"], false) else { return };
    let object = t.obj_for(
        "absolute",
        "x86_64-apple-macos",
        &[],
        ".text\n.globl _main\n_main: retq\n.globl _absolute\n.set _absolute, 0x1234\n",
    );
    let platform = ["-arch", "x86_64", "-platform_version", "macos", "11.0", "11.0"];
    let [reference, bald] = t.lld_pair(Flavor::Ld64Lld);
    let library = ["-dylib", "-o", "libSystem.dylib", "-install_name", "/usr/lib/libSystem.B.dylib", &object];
    t.run_ok(&reference, &[&platform[..], &library].concat());
    for (lld, linker) in [(true, reference), (false, bald)] {
        t.run_ok(&linker, &[&platform[..], &["-o", "out", &object, "libSystem.dylib", "-e", "_main"]].concat());
        let listing = t.tool("llvm-objdump", &["--macho", "--exports-trie", "out"]);
        let row = listing.lines().find(|line| line.contains("_absolute")).unwrap();
        assert!(row.contains("_absolute [absolute]"), "{}: {row}", linker.display());
        let image = Image::read(&t.path("out"));
        let base = image.segment("__TEXT").unwrap().vmaddr;
        assert_ne!(base, 0, "exercise absolute exports at a nonzero image base");
        let expected = if lld { 0x1234u64.wrapping_sub(base) } else { 0x1234 };
        assert_eq!(exports(&image)["_absolute"], (2, expected), "{} base {base:#x}: {row}", linker.display());
        let symbol: Symbol = symbol_table(&image.data).into_iter().find(|symbol| symbol.name == "_absolute").unwrap();
        assert_eq!((symbol.n_type & 0x0e, symbol.n_value), (2, 0x1234), "{}", linker.display());
    }
}

#[test]
fn absolute_export_values_and_aliases_survive_nonzero_bases_and_cached_edits() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    t.write(
        "libSystem.tbd",
        "--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n\
         install-name: /usr/lib/libSystem.B.dylib\nexports:\n  - targets: [ arm64-macos, x86_64-macos ]\n\
         \x20   symbols: [ dyld_stub_binder ]\n...\n",
    );
    for arch in ["arm64", "x86_64"] {
        for dylib in [false, true] {
            let mut flags =
                vec!["-arch", arch, "-platform_version", "macos", "13.0", "13.0", "-alias", "_abs", "_alias"];
            if dylib {
                flags.extend(["-dylib", "-image_base", "0x100000000", "-no_fixup_chains"]);
            }
            for value in [0x1234u64, 0, 0x1_0000_1234, 0x1234] {
                let source = format!(".text\n.globl _main\n_main:ret\n.globl _abs\n_abs={value}\n");
                let object = t.obj_for("absolute", &format!("{arch}-apple-macos13"), &[], &source);
                std::fs::create_dir_all(t.path("fresh")).unwrap();
                for (output, warm, extra) in
                    [("out", true, &["--stats", "--incremental"][..]), ("fresh/out", false, &["--incremental"])]
                {
                    t.link_to_ok(
                        &t.bald("ld64.lld"),
                        output,
                        &[&flags[..], extra, &[&object, "libSystem.tbd"]].concat(),
                        warm,
                    );
                    let what = format!("{arch} dylib={dylib} {value:#x} {output}");
                    let image = Image::read(&t.path(output));
                    let table = exports(&image);
                    assert_eq!((table["_abs"], table["_alias"]), ((2, value), (2, value)), "{what}");
                    assert_eq!(image.value("_abs"), value, "{what}");
                }
            }
        }
    }
}
