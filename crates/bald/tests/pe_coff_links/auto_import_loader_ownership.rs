//! Full-width auto-imported data pointers that need no runtime
//! pseudo-relocation: the DLL and ordinal owning each IAT slot, and the values
//! a loader leaves after rebasing and binding them.

use crate::lld_link_fixture::Image;
use crate::warm_fresh_links::Twins;

/// Import libraries `alpha.lib` (exporting `first` by name) and `beta.lib`
/// (`second` as ordinal 7), both data, for `arch`.
fn libraries(twins: &Twins, arch: &str) -> [String; 2] {
    let machine = match arch {
        "x86_64" => "i386:x86-64",
        "i686" => "i386",
        _ => "arm64",
    };
    [("alpha", "first", ""), ("beta", "second", "@7 NONAME ")].map(|(name, symbol, ordinal)| {
        twins.links.write(&format!("{name}.def"), &format!("LIBRARY {name}.dll\nEXPORTS\n{symbol} {ordinal}DATA\n"));
        let library = format!("{name}.lib");
        twins.links.tool("llvm-dlltool", &["-m", machine, "-d", &format!("{name}.def"), "-l", &library]);
        library
    })
}

#[test]
fn loader_bound_pointers_keep_their_dll_and_ordinal_owners() {
    let Some(twins) = Twins::new(&["llvm-dlltool"]) else { return };
    let bald = twins.bald("bald");
    let [alpha, beta] = libraries(&twins, "x86_64");
    for order in [[&alpha, &beta], [&beta, &alpha]] {
        for symbols in [["first", "second", "second", "first"], ["second", "first", "first", "second"]] {
            let source: String = format!(
                ".text\n.globl entry\nentry:ret\n.data\n{}",
                symbols.map(|symbol| format!(".quad {symbol}\n")).concat()
            );
            let object = twins.obj("pointers", &source, "x86_64");
            let args = ["-m", "i386pep", "-e", "entry", "--disable-runtime-pseudo-reloc", &object, order[0], order[1]];
            twins.compare(&bald, &args, true);
            let mut image = Image::load(&twins.path("out"));
            let slots = image.slots();
            let data = image.find(b".data").unwrap().rva;
            let owner = |symbol: &str| match symbol {
                "first" => ("alpha.dll".to_owned(), "first".to_owned()),
                _ => ("beta.dll".to_owned(), "#7".to_owned()),
            };
            for (index, symbol) in symbols.iter().enumerate() {
                assert_eq!(slots[&(data + 8 * index as u32)], owner(symbol), "{order:?} {symbols:?}");
            }
            // Rebase first, then apply the loader's imported values, as Windows does.
            image.rebase(0x23_0000);
            let value =
                |owner: &(String, String)| image.base + if owner.0 == "alpha.dll" { 0x9_0000 } else { 0xa_0000 };
            let bound: Vec<(u32, u64)> = slots.iter().map(|(&site, owner)| (site, value(owner))).collect();
            let expected: Vec<u64> = symbols.iter().map(|symbol| value(&owner(symbol))).collect();
            for (site, value) in bound {
                image.memory[site as usize..site as usize + 8].copy_from_slice(&value.to_le_bytes());
            }
            let found: Vec<u64> = (0..4).map(|index| image.pointer_at(data + 8 * index)).collect();
            assert_eq!(found, expected, "{order:?} {symbols:?}");
            twins.compare(&bald, &args, true);
            twins.obj(
                "pointers",
                &source.replacen(&format!(".quad {}", symbols[0]), &format!(".quad {}+8", symbols[0]), 1),
                "x86_64",
            );
            let result = twins.link(&bald, &args, "out", true);
            assert!(!result.status.success());
            assert!(String::from_utf8_lossy(&result.stderr).contains("requires runtime pseudo-relocations"));
            twins.obj("pointers", &source, "x86_64");
            twins.compare(&bald, &args, true);
        }
    }
}

#[test]
fn a_data_import_without_runtime_pseudo_relocations_is_refused_on_every_architecture() {
    let Some(twins) = Twins::new(&["llvm-dlltool"]) else { return };
    let lld_link = twins.bald("lld-link");
    for arch in ["x86_64", "i686", "aarch64"] {
        let [alpha, beta] = libraries(&twins, arch);
        let (prefix, word) = if arch == "i686" { ("_", ".long") } else { ("", ".quad") };
        let source = format!(".text\n.globl {prefix}entry\n{prefix}entry:ret\n.data\n{word} {prefix}first\n");
        let object = twins.obj("unsupported", &source, arch);
        let args =
            ["/entry:entry", "/subsystem:console", "/lldmingw", "/runtime-pseudo-reloc:no", &object, &alpha, &beta];
        let result = twins.link(&lld_link, &args, "out", false);
        assert!(!result.status.success(), "{arch}");
        assert!(String::from_utf8_lossy(&result.stderr).contains("requires runtime pseudo-relocations"), "{arch}");
    }
}
