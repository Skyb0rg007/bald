#![cfg(target_os = "linux")]
//! Symbol size, type and visibility through linker-script assignment
//! histories and `--just-symbols` definitions, compared with GNU ld 2.44 and
//! LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use std::collections::BTreeMap;
use std::path::PathBuf;

/// Per name: the value (when asked for), size, type and visibility, with
/// `PRIVATE` for a local or hidden/internal symbol.
type Rows = BTreeMap<String, (Option<u64>, u64, String, String)>;

const SECTIONS: &str = " SECTIONS { .text 0x400000 : { *(.text) } .data : { *(.data) } }";

fn setup() -> Option<AsmLinks> {
    AsmLinks::ready(&["clang", "readelf"], true)
}

/// The `.symtab` rows and the externally visible `.dynsym` rows of `names`.
/// GNU may retain a hidden global in `.dynsym` where bald localizes it;
/// neither is externally visible, so a local's `st_other` is immaterial.
fn metadata(t: &AsmLinks, names: &[&str], addresses: bool) -> (Rows, Rows) {
    let mut tables = (Rows::new(), Rows::new());
    for (flags, dynamic) in [(&["-sW", "out"][..], false), (&["--dyn-syms", "-W", "out"], true)] {
        for line in t.tool("readelf", flags).lines() {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.len() != 8 || !names.contains(&fields[7]) {
                continue;
            }
            let visible = fields[4] != "LOCAL" && !["HIDDEN", "INTERNAL"].contains(&fields[5]);
            if dynamic && !visible {
                continue;
            }
            let value = addresses.then(|| u64::from_str_radix(fields[1], 16).unwrap());
            let visibility = if visible { fields[5] } else { "PRIVATE" };
            let row = (value, fields[2].parse().unwrap(), fields[3].to_owned(), visibility.to_owned());
            if dynamic { &mut tables.1 } else { &mut tables.0 }.insert(fields[7].to_owned(), row);
        }
    }
    tables
}

/// Link `args` with each of `linkers` and require the same metadata.
fn agree(t: &AsmLinks, linkers: &[PathBuf], args: &[&str], names: &[&str], addresses: bool) {
    t.agree(linkers, args, |t| metadata(t, names, addresses));
}

fn gnu_and_bald(t: &AsmLinks) -> [PathBuf; 2] {
    [gnu_ld(), t.bald("ld.bfd")]
}

#[test]
fn reassigned_script_symbols_keep_the_last_values_metadata() {
    let Some(t) = setup() else { return };
    for visibility in ["hidden", "protected", "internal"] {
        let object = t.obj(
            "symbols",
            &format!(
                ".text\n.globl f\n.type f,@function\nf: ret\n.data\n.globl h,g\n.{visibility} h\n\
                 .type h,@object\nh: .quad 1\n.type g,@object\ng: .quad 2\n"
            ),
        );
        for section_body in [false, true] {
            for history in [
                "a = h; a = f;",
                "a = h; a = f; b = a;",
                "a = h; a = f; b = a + 1;",
                "b = a; a = h; a = f;",
                "a = h; a = f; b = a; a = g; c = a;",
                "a = h; a = 7; b = a;",
                "a = h; a = f - g; b = a;",
                "a = h; a = f; a = h; b = a;",
                "a = f; PROVIDE(a = h); b = a;",
                "a = 0 ? h : f; a = g; b = a;",
            ] {
                let script = if section_body {
                    format!("SECTIONS {{ .text 0x400000 : {{ *(.text) {history} }} .data : {{ *(.data) }} }}")
                } else {
                    format!("{history}{SECTIONS}")
                };
                t.write("script.ld", &script);
                agree(&t, &gnu_and_bald(&t), &["-shared", "-T", "script.ld", &object], &["a", "b", "c"], false);
            }
        }
    }
}

/// Reassignments and forward references settle without recursion or
/// repeated whole-graph walks; every alias keeps f's type and h's privacy.
/// GNU ld rejects very long reverse-order chains during its early
/// expression pass, so that order is compared on a short chain.
#[test]
fn a_long_reassigned_alias_chain_keeps_its_metadata() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "symbols",
        ".text\n.globl f\n.type f,@function\nf: ret\n.data\n.globl h\n.hidden h\n.type h,@object\nh: .quad 1\n",
    );
    let chain = |indices: Vec<usize>| {
        let links: String = indices.into_iter().map(|i| format!("a{i} = a{}; ", i - 1)).collect();
        t.write("script.ld", &format!("a0 = h; a0 = f; {links}{SECTIONS}"));
    };
    for forward in [false, true] {
        let length = if forward { 4 } else { 2000 };
        chain(if forward { (1..=length).rev().collect() } else { (1..=length).collect() });
        let names = ["a0".to_owned(), format!("a{}", length / 2), format!("a{length}")];
        let names: Vec<&str> = names.iter().map(String::as_str).collect();
        agree(&t, &gnu_and_bald(&t), &["-shared", "-T", "script.ld", &object], &names, false);
    }
    chain((1..=2000).rev().collect());
    t.link_ok(&t.bald("ld.bfd"), &["-shared", "-T", "script.ld", &object]);
    let (symbols, exports) = metadata(&t, &["a0", "a1000", "a2000"], false);
    let private = (None, 0, "FUNC".to_owned(), "PRIVATE".to_owned());
    assert_eq!(symbols, Rows::from(["a0", "a1000", "a2000"].map(|name| (name.to_owned(), private.clone()))));
    assert_eq!(exports, Rows::new());
}

#[test]
fn visibility_strengthens_through_earlier_aliases() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "symbols",
        ".text\n.globl f\n.type f,@function\nf: ret\n.data\n.globl h,p,i\n.hidden h\n.protected p\n.internal i\n\
         .type h,@object\nh: .quad 1\n.type p,@object\np: .quad 2\n.type i,@object\ni: .quad 3\n",
    );
    for history in
        ["a = p; a = f; b = a; a = h; c = a;", "a = h; a = f; b = a; a = p; c = a;", "a = p; a = i; a = f; b = a;"]
    {
        t.write("script.ld", &format!("{history}{SECTIONS}"));
        agree(&t, &gnu_and_bald(&t), &["-shared", "-T", "script.ld", &object], &["a", "b", "c"], false);
    }
}

#[test]
fn borrowed_definitions_keep_visibility_type_size_and_aliases() {
    let Some(t) = setup() else { return };
    for (bits, target) in [(64, "x86_64-linux-gnu"), (32, "i386-linux-gnu")] {
        let regular = t.obj_for("regular", target, &[], ".text\n.globl _start\n_start: ret\n");
        let arch: &[&str] = if bits == 32 { &["-melf_i386"] } else { &[] };
        for absolute in [false, true] {
            for visibility in ["default", "hidden", "protected", "internal"] {
                let marker = if visibility == "default" { String::new() } else { format!(".{visibility} borrowed\n") };
                let body = if absolute { ".set borrowed,0x1234\n" } else { "borrowed: nop; nop; ret\n" };
                let source =
                    format!(".text\n.globl borrowed\n.type borrowed,@function\n.size borrowed,3\n{marker}{body}");
                let donor = t.obj_for("donor", target, &[], &source);
                let borrowed = format!("--just-symbols={donor}");
                for output in [&[][..], &["-shared"], &["-r"]] {
                    for alias in ["none", "defsym", "script"] {
                        let (options, names): (&[&str], &[&str]) = match alias {
                            "none" => (&[], &["borrowed"]),
                            "defsym" => (&["--defsym=alias=borrowed"], &["borrowed", "alias"]),
                            _ => (&["-T", "alias.ld"], &["borrowed", "alias"]),
                        };
                        t.write("alias.ld", "alias = borrowed;");
                        for pair in t.pairs() {
                            let args = [arch, output, &[&regular, &borrowed], options].concat();
                            agree(&t, &pair, &args, names, true);
                        }
                    }
                }
            }
        }
    }
}

/// GNU does not import this borrowed TLS definition into the script
/// evaluator, while LLD accepts it.
#[test]
fn a_borrowed_tls_alias_reassignment_survives_a_partial_link() {
    let Some(t) = setup() else { return };
    let donor = t.obj(
        "tlsdonor",
        ".section .tdata,\"awT\",@progbits\n.globl borrowed\n.protected borrowed\n.type borrowed,@tls_object\n\
         borrowed: .quad 42\n.size borrowed,8\n",
    );
    let regular = t.obj(
        "native",
        ".text\n.globl f\n.type f,@function\nf: ret\n.data\n.quad 1\n.section .tdata,\"awT\",@progbits\n.quad 1\n",
    );
    t.write(
        "alias.ld",
        "SECTIONS { .text : { *(.text) } .data : { *(.data) alias = borrowed; } } alias = f; next = alias;",
    );
    let borrowed = format!("--just-symbols={donor}");
    let args = ["-r", &regular, &borrowed, "-T", "alias.ld"];
    assert!(!t.link(&gnu_ld(), &args).status.success());
    let names = ["borrowed", "alias", "next"];
    let [_, lld_pair] = t.pairs();
    let observed: Vec<_> = lld_pair
        .iter()
        .map(|linker| {
            let result = t.link(linker, &args);
            if !result.status.success() {
                assert!(!String::from_utf8_lossy(&result.stderr).contains("panicked"));
                return None;
            }
            let partial = metadata(&t, &names, false);
            std::fs::copy(t.path("out"), t.path("partial.o")).unwrap();
            t.link_ok(linker, &["-shared", "partial.o"]);
            Some((partial, metadata(&t, &names, false)))
        })
        .collect();
    assert_eq!(observed[0], observed[1]);
}

/// Absolute STT_TLS values are module-relative offsets in both bald
/// personalities, including after -r. GNU ld subtracts the output TLS VMA
/// even for SHN_ABS. elf_gnu_resolution covers bald's direct `-shared` links.
#[test]
fn absolute_tls_values_survive_partial_links() {
    let Some(t) = setup() else { return };
    let object = t.obj(
        "absolute_tls",
        ".section .tdata,\"awT\",@progbits\n.quad 1\n.globl absolute\n.type absolute,@tls_object\n.set absolute,5\n\
         .local local_tls\n.type local_tls,@tls_object\n.set local_tls,7\n",
    );
    for (gnu, pair) in [true, false].into_iter().zip(t.pairs()) {
        for (reference, linker) in [true, false].into_iter().zip(&pair) {
            for partial in [false, true] {
                if !reference && !partial {
                    continue;
                }
                let source = if partial {
                    t.link_to_ok(linker, "partial.o", &["-r", &object], false);
                    "partial.o"
                } else {
                    &object
                };
                t.link_ok(linker, &["-shared", source]);
                let sections = t.readelf("-SW");
                let tdata = sections
                    .lines()
                    .filter_map(|line| Some(line.split(']').nth(1)?.split_whitespace().collect::<Vec<_>>()))
                    .find(|fields| fields.first() == Some(&".tdata"))
                    .unwrap();
                let tls = u64::from_str_radix(tdata[2], 16).unwrap();
                let table = t.readelf("-sW");
                for (name, expected) in [("absolute", 5), ("local_tls", 7)] {
                    let rows: Vec<Vec<&str>> = table
                        .lines()
                        .map(|line| line.split_whitespace().collect::<Vec<_>>())
                        .filter(|row| row.last() == Some(&name))
                        .collect();
                    let what = format!("{} partial={partial} {name}", linker.display());
                    assert!(!rows.is_empty(), "{what}\n{table}");
                    for row in rows {
                        assert_eq!((row[3], row[6]), ("TLS", "ABS"), "{what}");
                        let value = u64::from_str_radix(row[1], 16).unwrap();
                        let bias = if gnu && reference { tls } else { 0 };
                        assert_eq!(value.wrapping_add(bias), expected, "{what}: {row:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn borrowed_visibility_merges_with_regular_declarations() {
    let Some(t) = setup() else { return };
    for reference in ["hidden", "protected", "internal"] {
        let regular = t.obj("regular", &format!(".{reference} borrowed\n.data\n.quad borrowed\n"));
        for definition in ["default", "hidden", "protected", "internal"] {
            let marker = if definition == "default" { String::new() } else { format!(".{definition} borrowed\n") };
            let donor = t.obj(
                "donor",
                &format!(".globl borrowed\n.type borrowed,@object\n.size borrowed,8\n.set borrowed,0x1234\n{marker}"),
            );
            for pair in t.pairs() {
                agree(&t, &pair, &["-shared", &regular, &format!("--just-symbols={donor}")], &["borrowed"], true);
            }
        }
    }
}

#[test]
fn borrowed_object_aliases_have_their_own_size() {
    let Some(t) = setup() else { return };
    let regular = t.obj("regular", ".data\n.quad 1\n");
    t.write("alias.ld", "alias = borrowed;");
    for visibility in ["default", "hidden", "protected", "internal"] {
        let marker = if visibility == "default" { String::new() } else { format!(".{visibility} borrowed\n") };
        let donor = t.obj(
            "donor",
            &format!(".globl borrowed\n.type borrowed,@object\n.size borrowed,64\n.set borrowed,0x1234\n{marker}"),
        );
        let borrowed = format!("--just-symbols={donor}");
        for output in ["-shared", "-r"] {
            for flags in [&["--defsym=alias=borrowed"][..], &["-T", "alias.ld"]] {
                for pair in t.pairs() {
                    let args = [&[output, &regular, &borrowed][..], flags].concat();
                    agree(&t, &pair, &args, &["borrowed", "alias"], true);
                }
            }
        }
    }
}

/// A TLS/non-TLS mismatch between a reference and a (possibly borrowed)
/// definition in a `-r` link: LLD is checked refusing a TLS definition for
/// a non-TLS reference, and GNU the reverse. References
/// defer mismatch checks for command-line aliases, and GNU's borrowed TLS
/// alias evaluation differs even for matching types.
#[test]
fn borrowed_tls_type_mismatches_are_refused_as_the_references_do() {
    let Some(t) = setup() else { return };
    for alias in [false, true] {
        for donor_tls in [false, true] {
            let (section, kind) =
                if donor_tls { (".section .tdata,\"awT\",@progbits", "tls_object") } else { (".data", "object") };
            let donor = t.obj("donor", &format!("{section}\n.globl value\n.type value,@{kind}\nvalue: .quad 0\n"));
            for reference_tls in [false, true] {
                let name = if alias { "alias" } else { "value" };
                let kind = if reference_tls { "tls_object" } else { "object" };
                let user = t.obj("user", &format!(".globl {name}\n.type {name},@{kind}\n.data\n.quad {name}\n"));
                for (gnu, pair) in [true, false].into_iter().zip(t.pairs()) {
                    if donor_tls != reference_tls && donor_tls == gnu {
                        continue;
                    }
                    if alias && donor_tls && gnu {
                        continue;
                    }
                    let expected = donor_tls == reference_tls || alias;
                    for borrowed in [false, true] {
                        let input = if borrowed { format!("--just-symbols={donor}") } else { donor.clone() };
                        let defsym: &[&str] = if alias { &["--defsym=alias=value"] } else { &[] };
                        for linker in &pair {
                            let result = t.link(linker, &[&["-r", &user, &input][..], defsym].concat());
                            let stderr = String::from_utf8_lossy(&result.stderr);
                            let what = format!(
                                "{} tls={donor_tls} reference={reference_tls} borrowed={borrowed} alias={alias}",
                                linker.display()
                            );
                            assert_eq!(result.status.success(), expected, "{what}: {stderr}");
                            if !expected {
                                assert!(stderr.contains("TLS"), "{what}: {stderr}");
                            }
                        }
                    }
                }
            }
        }
    }
}
