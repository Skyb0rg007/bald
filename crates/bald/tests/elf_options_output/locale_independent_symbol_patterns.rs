//! GNU-style links match version-script, dynamic-list and export patterns
//! by bytes, whatever locale the environment names, cached or fresh.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::collections::BTreeSet;

fn exports(t: &AsmLinks, image: &str) -> BTreeSet<String> {
    let records = Image::read(&t.path(image)).symbol_records(true);
    let named =
        records.into_iter().filter(|(name, symbol)| symbol.shndx != 0 && ["fé", "fab", "fe", "fz"].contains(&&**name));
    named.map(|(name, _)| name).collect()
}

fn locale(t: &AsmLinks, all: &str, ctype: &str, collate: &str, lang: &str) {
    for (name, value) in [("LC_ALL", all), ("LC_CTYPE", ctype), ("LC_COLLATE", collate), ("LANG", lang)] {
        t.set_env(name, value);
    }
}

#[test]
fn locale_changes_leave_symbol_policies_alone() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    t.obj("input", ".text\n.globl _start\n_start: ret\n.globl \"fé\"\n\"fé\": ret\n.globl fab\nfab: ret\n");
    t.write("version.map", "V { global: f?; local: *; };\n");
    t.write("dynamic.list", "{ f?; };\n");
    let gnu = bald_test_support_host_tools::gnu_ld();
    for flags in [
        &["-shared", "--version-script", "version.map"][..],
        &["-pie", "--dynamic-list", "dynamic.list"],
        &["-pie", "--export-dynamic-symbol=f?"],
    ] {
        let args = [flags, &["input.o"]].concat();
        for name in ["C", "C", "C.UTF-8", "C.UTF-8", "C", "C.UTF-8"] {
            locale(&t, name, "", "", "");
            // GNU ld matches characters of the locale: it agrees under C.
            if name == "C" {
                t.link_to_ok(&gnu, "reference", &args, false);
                assert_eq!(exports(&t, "reference"), BTreeSet::new(), "{flags:?}");
            }
            t.incremental_pair(&t.bald("ld.bfd"), &args, true);
            assert_eq!(exports(&t, "out"), BTreeSet::new(), "{flags:?} {name}");
        }
    }
}

#[test]
fn symbol_patterns_ignore_ctype_and_collate_environment() {
    let Some(t) = AsmLinks::ready(&["clang", "locale"], true) else { return };
    if !t.tool("locale", &["-a"]).to_lowercase().contains("en_us.utf8") {
        eprintln!("skipping: needs the en_US.utf8 locale to distinguish collation policies");
        return;
    }
    t.obj("input", ".text\n.globl \"fé\"\n\"fé\": ret\n.globl fe\nfe: ret\n.globl fz\nfz: ret\n");
    let gnu = bald_test_support_host_tools::gnu_ld();
    let expected = BTreeSet::from(["fe".to_owned(), "fz".to_owned()]);
    let args = ["-shared", "--version-script", "version.map", "input.o"];
    for pattern in ["f[a-z]", "f?"] {
        t.write("version.map", &format!("V {{ global: {pattern}; local: *; }};\n"));
        for collate in ["C", "en_US.utf8", "bald-invalid-locale", "C"] {
            locale(&t, "", "en_US.utf8", collate, "C");
            // Under this CTYPE, GNU ld's `?` also takes the two-byte `é`.
            if pattern != "f?" {
                t.link_to_ok(&gnu, "reference", &args, false);
                assert_eq!(exports(&t, "reference"), expected, "{pattern} {collate}");
            }
            t.incremental_pair(&t.bald("ld.bfd"), &args, true);
            assert_eq!(exports(&t, "out"), expected, "{pattern} {collate}");
        }
    }
}
