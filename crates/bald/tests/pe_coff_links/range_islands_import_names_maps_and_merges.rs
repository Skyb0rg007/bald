#![cfg(target_os = "linux")]
//! arm64 range-extension islands, case-folded import DLL names, export
//! forwarders in `/mapinfo:exports` maps, and where `/merge:` and the
//! MinGW drivers put the import directory, compared with lld-link, ld.lld
//! and MinGW GNU ld.

use crate::lld_link_fixture::{Image, Section};
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use bald_test_support_pe::pe::reference_mingw_ld;
use std::path::PathBuf;

const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;
const CONSOLE: [&str; 3] = ["/nodefaultlib", "/subsystem:console", "/entry:main"];

fn holding(image: &Image, rva: u32) -> &Section {
    let section = image.sections.iter().find(|s| s.rva <= rva && rva < s.rva + s.size.max(s.raw));
    section.unwrap_or_else(|| panic!("no section holds {rva:#x}"))
}

/// `pe-caller.obj`, calling `xfunc` and `yfunc`, with `.xdata` and `.bss`
/// inputs, and import libraries for `ydll.dll` and `xdll.dll`, in that order.
fn callers(t: &AsmLinks) -> [String; 3] {
    let functions = t.obj_for(
        "pe-functions",
        "x86_64-windows-msvc",
        &[],
        ".text\n.globl xfunc,yfunc,main\nxfunc: ret\nyfunc: ret\nmain: ret\n",
    );
    let [lld, _] = t.lld_pair(Flavor::LldLink);
    for (index, (dll, function)) in [("ydll.dll", "yfunc"), ("xdll.dll", "xfunc")].into_iter().enumerate() {
        t.write(&format!("library-{index}.def"), &format!("LIBRARY {dll}\nEXPORTS\n{function}\n"));
        let (definition, library) = (format!("/def:library-{index}.def"), format!("/implib:library-{index}.lib"));
        let out = format!("/out:{dll}");
        t.run_ok(
            &lld,
            &[
                "/dll",
                "/noentry",
                "/nodefaultlib",
                definition.as_str(),
                out.as_str(),
                library.as_str(),
                functions.as_str(),
            ],
        );
    }
    let caller = t.obj_for(
        "pe-caller",
        "x86_64-windows-msvc",
        &[],
        ".text\n.globl main\nmain: call xfunc\ncall yfunc\nret\n.section .xdata,\"dr\"\n.long 123\n.bss\n.space 32\n",
    );
    [caller, "library-0.lib".into(), "library-1.lib".into()]
}

/// An out-of-range arm64 `bl` reaches a range-extension island in its own
/// section, never its target directly. Islands are ADRP+ADD+BR or LDR+BR;
/// an input function is a bare RET.
#[test]
fn arm64_out_of_range_branches_reach_local_islands() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let object = t.obj_for(
        "arm64-range",
        "aarch64-windows-msvc",
        &[],
        ".text\n.globl main\nmain: bl far\nret\n.section .big,\"bw\"\n.space 0x9000000\n\
         .section .far,\"xr\"\nfar: ret\nbl main\n",
    );
    for linker in t.lld_pair(Flavor::LldLink) {
        t.run_ok(&linker, &[&CONSOLE[..], &["/out:range.exe", &object]].concat());
        let image = Image::read(&t.path("range.exe"));
        for (name, offset) in [(&b".text"[..], 0), (&b".far"[..], 4)] {
            let section = image.find(name).unwrap();
            let at = (section.offset + offset) as usize;
            let instruction = u32::from_le_bytes(image.data[at..at + 4].try_into().unwrap());
            let displacement = ((instruction & 0x03ff_ffff) << 6) as i32 >> 6;
            let source = section.rva + offset;
            let destination = source.wrapping_add_signed(displacement * 4);
            assert_eq!(holding(&image, destination).name, name, "{} {destination:#x}", linker.display());
            assert_ne!(destination, source);
        }
    }
}

/// Import libraries whose DLL names differ only in case share one import
/// descriptor.
#[test]
fn dll_names_differing_in_case_share_an_import_descriptor() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let inputs = callers(&t);
    t.write("case.def", "EXPORTS\nyfunc\n");
    let object = t.obj_for("case-func", "x86_64-windows-msvc", &[], ".text\n.globl yfunc\nyfunc: ret\n");
    let [lld, _] = t.lld_pair(Flavor::LldLink);
    t.run_ok(
        &lld,
        &[
            "/dll",
            "/noentry",
            "/nodefaultlib",
            "/def:case.def",
            "/out:XDLL.dll",
            "/implib:library-0.lib",
            object.as_str(),
        ],
    );
    for linker in t.lld_pair(Flavor::LldLink) {
        t.run_ok(&linker, &[&CONSOLE[..], &["/out:imports.exe"], &inputs.each_ref().map(String::as_str)].concat());
        let image = Image::read(&t.path("imports.exe"));
        let names: Vec<Vec<u8>> = image.import_entries().into_iter().map(|(dll, _)| dll.to_ascii_lowercase()).collect();
        assert_eq!((image.imports(), names), (1, vec![b"xdll.dll".to_vec(); 2]), "{}", linker.display());
    }
}

/// `/mapinfo:exports` lists forwarders by ordinal and name only, without
/// their targets.
#[test]
fn export_maps_list_forwarders_by_ordinal_and_name() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let object = t.obj_for("map", "x86_64-windows-msvc", &[], ".text\n.globl zeta\nzeta: ret\n");
    t.write("exports.def", "EXPORTS\nzeta @5\nfwd=other.dll.func @24\nfwd2=other.#7 @25\n");
    for linker in t.lld_pair(Flavor::LldLink) {
        let args = [
            "/dll",
            "/noentry",
            "/nodefaultlib",
            "/def:exports.def",
            "/out:map.dll",
            "/map:map.map",
            "/mapinfo:exports",
        ];
        t.run_ok(&linker, &[&args[..], &[object.as_str()]].concat());
        let text = std::fs::read_to_string(t.path("map.map")).unwrap();
        let exports = text.rsplit(" Exports").next().unwrap();
        assert!(exports.contains("24    fwd") && exports.contains("25    fwd2"), "{}:\n{exports}", linker.display());
        assert!(
            !exports.contains("other.dll") && !exports.contains("exported name:"),
            "{}:\n{exports}",
            linker.display()
        );
    }
}

/// The import directory stays in read-only `.rdata`, follows
/// `/merge:.rdata=CONST`, and takes `/merge:.idata=CUSTOM`'s section; `.bss`
/// and `.xdata` leave no sections of their own.
#[test]
fn import_directory_follows_merges() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let inputs = callers(&t);
    for (merge, expected) in [
        (None, &b".rdata"[..]),
        (Some("/merge:.rdata=CONST"), &b"CONST"[..]),
        (Some("/merge:.idata=CUSTOM"), &b"CUSTOM"[..]),
    ] {
        for linker in t.lld_pair(Flavor::LldLink) {
            let inputs = inputs.each_ref().map(String::as_str);
            t.run_ok(&linker, &[&CONSOLE[..], &["/out:merge.exe"], merge.as_slice(), &inputs].concat());
            let image = Image::read(&t.path("merge.exe"));
            let host = holding(&image, image.directory(1).0);
            assert_eq!(host.name, expected, "{} {merge:?}", linker.display());
            if expected != b"CUSTOM" {
                assert_eq!(host.characteristics & IMAGE_SCN_MEM_WRITE, 0, "{merge:?}");
            }
            assert!(image.find(b".bss").is_none() && image.find(b".xdata").is_none(), "{merge:?}");
        }
    }
}

/// The section names holding the import directory and each constructor
/// list marker, and whether the import directory's section is writable.
fn hosts(image: &Image, markers: &[(&str, u64)]) -> (Vec<u8>, bool, Vec<Vec<u8>>) {
    let host = holding(image, image.directory(1).0);
    let found = markers.iter().map(|(_, value)| {
        let marker = value.to_le_bytes();
        let section = image.sections.iter().find(|s| {
            let at = s.offset as usize;
            image.data[at..at + s.raw as usize].windows(8).any(|window| window == marker)
        });
        section.unwrap().name.clone()
    });
    (host.name.clone(), host.characteristics & IMAGE_SCN_MEM_WRITE != 0, found.collect())
}

/// lld-link's `-lldmingw` and ld.lld's MinGW driver put the import directory
/// and `.ctors`/`.dtors`/`.CRT` in read-only `.rdata`, following merges
/// passed directly or through `--Xlink`; GNU ld's script keeps a `.idata`
/// section, of the same permissions as the MinGW GNU ld reference's.
#[test]
fn mingw_drivers_place_imports_and_constructor_lists() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let inputs = callers(&t);
    let markers = [(".ctors", 0x1122_3344u64), (".dtors", 0x2233_4455), (".CRT", 0x3344_5566)];
    let sections: String =
        markers.iter().map(|(name, value)| format!(".section {name},\"dw\"\n.quad {value}\n")).collect();
    let constructors = t.obj_for("mingw-constructors", "x86_64-windows-msvc", &[], &sections);
    let [lld_link, bald_lld_link] = t.lld_pair(Flavor::LldLink);
    let [lld, bald_lld] = t.lld_pair(Flavor::LdLld);
    let pep = ["-m", "i386pep", "--subsystem", "console", "-e", "main"];
    let mut frontends: Vec<([PathBuf; 2], &[&str], &[bool])> = vec![
        (
            [lld_link, bald_lld_link],
            &["-lldmingw", "/nodefaultlib", "/subsystem:console", "/entry:main"],
            &[false, true],
        ),
        ([lld, bald_lld], &pep, &[false, true]),
    ];
    match reference_mingw_ld() {
        Some(gnu) => frontends.push(([gnu, t.bald("ld")], &pep, &[false])),
        None => eprintln!("skipping: MinGW GNU ld is not available, so its frontend is not compared"),
    }
    for (index, (linkers, options, priorities)) in frontends.into_iter().enumerate() {
        let (lld_link, gnu) = (index == 0, index == 2);
        for &priority in priorities {
            let shapes: Vec<_> = linkers
                .iter()
                .map(|linker| {
                    let mut rules: Vec<String> = if priority {
                        ["/merge:.CRT=USER", "/merge:.ctors=USER", "/merge:.rdata=CONST"].map(str::to_owned).to_vec()
                    } else {
                        Vec::new()
                    };
                    if !lld_link {
                        rules = rules.into_iter().map(|rule| format!("--Xlink={rule}")).collect();
                    }
                    let output: &[&str] = if lld_link { &["/out:mingw.exe"] } else { &["-o", "mingw.exe"] };
                    let inputs = inputs.each_ref().map(String::as_str);
                    let rules: Vec<&str> = rules.iter().map(String::as_str).collect();
                    t.run_ok(linker, &[options, &rules[..], output, &inputs, &[constructors.as_str()]].concat());
                    let image = Image::read(&t.path("mingw.exe"));
                    let (host, writable, found) = hosts(&image, &markers);
                    if gnu {
                        assert_eq!(host, b".idata", "{}", linker.display());
                        return (host, writable, Vec::new());
                    }
                    let rdata = if priority { &b"CONST"[..] } else { &b".rdata"[..] };
                    assert_eq!((&host[..], writable), (rdata, false), "{} priority={priority}", linker.display());
                    assert!(image.find(b".bss").is_none() && image.find(b".xdata").is_none(), "{}", linker.display());
                    for ((name, _), section) in markers.iter().zip(&found) {
                        let user = priority && [".ctors", ".CRT"].contains(name);
                        assert_eq!(
                            &section[..],
                            if user { &b"USER"[..] } else { rdata },
                            "{} {name}",
                            linker.display()
                        );
                    }
                    (host, writable, found)
                })
                .collect();
            assert!(shapes.windows(2).all(|pair| pair[0] == pair[1]), "{options:?} priority={priority}: {shapes:?}");
        }
    }
}
