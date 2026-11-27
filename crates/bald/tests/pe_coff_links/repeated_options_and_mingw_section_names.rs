//! Repeated `/stack`, `/heap` and `/subsystem` values, MinGW export
//! precedence, and MinGW's merging of dotted section names, compared with
//! lld-link and LLD's MinGW driver.

use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::le;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;

#[test]
fn optional_header_values_reset_with_each_option() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj_for("win", "x86_64-windows-msvc", &[], ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    let options = [
        "/stack:0x200000,0x2000",
        "/stack:0x300000",
        "/heap:0x400000,0x3000",
        "/heap:0x500000",
        "/subsystem:console,10.2",
        "/subsystem:windows",
    ];
    for linker in t.lld_pair(Flavor::LldLink) {
        t.run_ok(&linker, &[&["/entry:mainCRTStartup", "/out:out", &obj], &options[..]].concat());
        let image = Image::read(&t.path("out"));
        let optional = le(&image.data[60..64]) as usize + 24;
        let field = |at: usize, size: usize| le(&image.data[optional + at..optional + at + size]);
        assert_eq!((field(48, 2), field(50, 2)), (6, 0), "{}", linker.display());
        assert_eq!(
            [72, 80, 88, 96].map(|at| field(at, 8)),
            [0x300000, 0x1000, 0x500000, 0x1000],
            "{}",
            linker.display()
        );
    }
}

#[test]
fn a_mingw_export_all_request_beats_exclusion_in_either_order() {
    let Some(t) = AsmLinks::ready(&["clang", "llvm-readobj"], false) else { return };
    let obj = t.obj_for("export", "x86_64-windows-gnu", &[], ".text\n.globl exported\nexported: ret\n");
    for linker in t.lld_pair(Flavor::LdLld) {
        for options in
            [["--exclude-all-symbols", "--export-all-symbols"], ["--export-all-symbols", "--exclude-all-symbols"]]
        {
            t.link_ok(&linker, &[&["-m", "i386pep", "-shared", "-e", "exported", &obj], &options[..]].concat());
            let exports = t.tool("llvm-readobj", &["--coff-exports", "out"]);
            assert!(exports.contains("Name: exported"), "{} {options:?}", linker.display());
        }
    }
}

#[test]
fn mingw_merges_dotted_section_names_into_their_prefix() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj_for(
        "win",
        "x86_64-windows-msvc",
        &[],
        ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .foo.bar,\"dr\"\n.byte 7\n.section .foo.baz,\"dr\"\n.byte 8\n.section nodot.ext,\"dr\"\n.byte 9\n",
    );
    let lld_link = ["/entry:mainCRTStartup", "/subsystem:console", "/out:out"];
    let cases: [(bool, Flavor, &[&str]); 3] = [
        (true, Flavor::LldLink, &[&["/lldmingw"], &lld_link[..]].concat()),
        (false, Flavor::LldLink, &lld_link),
        (true, Flavor::LdLld, &["-m", "i386pep", "-e", "mainCRTStartup", "--subsystem=console", "-o", "out"]),
    ];
    for (mingw, flavor, flags) in cases {
        for linker in t.lld_pair(flavor) {
            t.run_ok(&linker, &[flags, &[&obj]].concat());
            let image = Image::read(&t.path("out"));
            let names: Vec<&[u8]> = image.sections.iter().map(|section| &section.name[..]).collect();
            let case = format!("{} {flags:?}: {names:?}", linker.display());
            if mingw {
                assert_eq!(names.iter().filter(|name| **name == b".foo").count(), 1, "{case}");
                assert!(names.contains(&&b"nodot"[..]), "{case}");
                let offset = image.find(b".foo").unwrap().offset as usize;
                assert_eq!(image.data[offset..offset + 2], [7, 8], "{case}");
            } else {
                assert!(names.contains(&&b".foo.bar"[..]) && names.contains(&&b".foo.baz"[..]), "{case}");
            }
        }
    }
}

fn optional_header(image: &str, ranges: &[std::ops::Range<usize>]) -> Vec<Vec<u8>> {
    let data = std::fs::read(image).unwrap();
    let optional = le(&data[60..64]) as usize + 24;
    ranges.iter().map(|range| data[optional + range.start..optional + range.end].to_vec()).collect()
}

const SEQUENCES: [&str; 3] = ["0x200000,0x2000", "0x300000", "0x400000,0x4000"];

fn triples(values: [&'static str; 3]) -> impl Iterator<Item = [&'static str; 3]> {
    (0..27).map(move |index| [values[index % 3], values[index / 3 % 3], values[index / 9]])
}

#[test]
fn three_compound_header_options_match_lld_link() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj_for("w", "x86_64-windows-msvc", &[], ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n");
    for (name, values) in [
        ("stack", SEQUENCES),
        ("heap", SEQUENCES),
        ("subsystem", ["console,10.2", "windows", "console,6.1"]),
        ("base", ["0x180000000,0x200000", "0x190000000", "0x1a0000000,0x400000"]),
    ] {
        for sequence in triples(values) {
            let flags = sequence.map(|value| format!("/{name}:{value}"));
            for response in [false, true] {
                let headers: Vec<_> = t
                    .lld_pair(Flavor::LldLink)
                    .iter()
                    .map(|linker| {
                        let mut args = ["/entry:mainCRTStartup", "/subsystem:console", "/out:pe", &obj]
                            .map(str::to_owned)
                            .to_vec();
                        args.extend(flags.iter().cloned());
                        if response {
                            t.write("args.rsp", &args.join(" "));
                            args = vec!["@args.rsp".into()];
                        }
                        let args: Vec<&str> = args.iter().map(String::as_str).collect();
                        let linked = t.run(linker, &args).status.success();
                        linked.then(|| {
                            optional_header(&t.path("pe").display().to_string(), &[24..32, 48..52, 68..70, 72..104])
                        })
                    })
                    .collect();
                assert_eq!(headers[0], headers[1], "{name}: {sequence:?} response={response}");
            }
        }
    }
}

#[test]
fn directive_subfields_inherit_across_channels_like_lld_link() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    for (name, values, command_line) in [
        ("stack", SEQUENCES, "/stack:0x500000,0x5000"),
        ("subsystem", ["console,10.2", "windows", "console,6.1"], "/subsystem:console,8.1"),
    ] {
        for sequence in triples(values) {
            let directives = sequence.map(|value| format!("/{name}:{value}")).join(" ");
            let source = format!(
                ".text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.section .drectve,\"yn\"\n.ascii \" {directives}\"\n"
            );
            let obj = t.obj_for("w", "x86_64-windows-msvc", &[], &source);
            let headers: Vec<_> = t
                .lld_pair(Flavor::LldLink)
                .iter()
                .map(|linker| {
                    t.run_ok(linker, &["/entry:mainCRTStartup", "/subsystem:console", command_line, &obj, "/out:pe"]);
                    optional_header(&t.path("pe").display().to_string(), &[40..52, 68..70, 72..88])
                })
                .collect();
            assert_eq!(headers[0], headers[1], "{name}: {sequence:?}");
        }
    }
}
