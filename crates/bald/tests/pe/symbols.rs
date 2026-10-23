//! Windows PE/COFF symbol-resolution tests.

mod map;

use bald_test_support_lld::{Flavor, reference_lld};
use bald_test_support_pe::pe::{
    P, assert_exit_in_prefix, assert_ok, bald, bald_as_lld_link, file_has_u64, has, header_field,
    lld_link, output_with_timeout, pe_section_bytes, readobj, run, run_err, stderr, tools,
};
use std::{
    path::{Path, PathBuf},
    process::{Command, Output},
    time::Duration,
};

/// COFF encodes a tentative definition as an external section-0 symbol whose
/// value is its size; it must be allocated, not reported undefined.
#[test]
fn common_symbols_are_allocated_not_undefined() {
    if !tools() {
        eprintln!("skipping: clang windows target or llvm-readobj unavailable");
        return;
    }
    let t = P::new();
    // The same tentative definition in two objects collapses to one block, and
    // the larger request wins.
    let a = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "ca.c",
        "int shared_common; int other_common;\nint reader(void){ return shared_common + other_common; }\n",
        &["-fcommon"],
    );
    let b = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "cb.c",
        "int shared_common;\nlong long other_common;\nint reader(void);\nint entry(void){ return reader() + shared_common; }\n",
        &["-fcommon"],
    );
    let exe = t.link_bald("common.exe", "entry", &[&a, &b]);

    let secs = readobj(&["--sections"], &exe);
    assert!(
        secs.contains(".bss"),
        "no .bss section for the common symbols:\n{secs}"
    );
    // 4 bytes for shared_common and 8 for the widened other_common, plus
    // alignment: not a per-object copy of both.
    let vsize = secs
        .split("Name: .bss")
        .nth(1)
        .and_then(|s| s.split("VirtualSize:").nth(1))
        .and_then(|s| s.split_whitespace().next())
        .and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())
        .expect("no .bss VirtualSize");
    assert!(
        (12..=32).contains(&vsize),
        ".bss is {vsize} bytes; expected one merged block per common (~12-32), \
         not a per-object copy"
    );
}

#[test]
fn duplicate_external_definitions_are_rejected_unless_allowed() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let first = t.cc("first.c", "int clash(void){return 1;}\n");
    let second = t.cc("second.c", "int clash(void){return 2;}\n");
    let entry = t.cc(
        "entry.c",
        "int clash(void); int mainCRTStartup(void){return clash();}\n",
    );

    let error =
        run_err(bald("mainCRTStartup", &t.path("duplicate.exe")).args([&entry, &first, &second]));
    assert!(error.contains("duplicate symbol `clash`"), "{error}");

    run(bald("mainCRTStartup", &t.path("multiple.exe"))
        .args(["--allow-multiple-definition", "/debug:full"])
        .arg(format!("/pdb:{}", t.path("multiple.pdb").display()))
        .args([&entry, &first, &second]));
    assert!(t.path("multiple.pdb").is_file());
}

/// A COFF weak external's auxiliary record names the fallback used when no
/// strong definition exists.
#[test]
fn weak_external_uses_its_auxiliary_fallback() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let weak = t.cc(
        "weak.c",
        "__attribute__((weak)) int chosen(void){ return 41; }\n",
    );
    let main_obj = t.cc(
        "weak_main.c",
        "int chosen(void); int mainCRTStartup(void){ return chosen()+1; }\n",
    );
    let bald = t.link_bald("weak.exe", "mainCRTStartup", &[&weak, &main_obj]);
    let lld = t.link_lld("weak_lld.exe", "mainCRTStartup", &[&weak, &main_obj]);
    let prefix = t.path("wineprefix-weak");
    for exe in [&bald, &lld] {
        assert_exit_in_prefix(exe, &prefix, 42);
    }
}

/// Fallback aliases must neither shadow a real absolute definition nor leave
/// an absolute target unresolved when /INCLUDE forces the alias.
#[test]
fn absolute_definitions_take_precedence_over_fallback_aliases() {
    if !tools() {
        return;
    }
    for (target, width, entry_body) in [
        ("x86_64-pc-windows-msvc", 8, "movabs $chosen, %rax\nretq"),
        ("i686-pc-windows-msvc", 4, "movl $chosen, %eax\nretl"),
    ] {
        let t = P::new();
        let entry_name = if width == 8 { "entry" } else { "_entry" };
        let absolute = t.cc_flags(target, "absolute.s", ".globl chosen\nchosen = 42\n", &[]);
        for weak in [false, true] {
            let alias = if weak {
                ".weak chosen\n.set chosen, fallback\n"
            } else {
                ""
            };
            let source = t.cc_flags(target, "use.s", &format!(
                "{alias}.text\n.globl {entry_name}\n{entry_name}:\n{entry_body}\n.data\n.globl fallback\nfallback: .long 99\nprobe: {} chosen\n",
                if width == 8 { ".quad" } else { ".long" }
            ), &[]);
            for reverse in [false, true] {
                let inputs = if reverse {
                    [&source, &absolute]
                } else {
                    [&absolute, &source]
                };
                for (tag, mut linker) in [
                    ("bald", bald(entry_name, &t.path("absolute.exe"))),
                    ("lld", lld_link("entry", &t.path("absolute_lld.exe"))),
                ] {
                    if width == 4 {
                        linker.arg("/safeseh:no");
                    }
                    if !weak {
                        linker.arg("/alternatename:chosen=fallback");
                    }
                    run(linker.args(inputs));
                    let image = t.path(if tag == "bald" {
                        "absolute.exe"
                    } else {
                        "absolute_lld.exe"
                    });
                    let data = pe_section_bytes(&image, b".data");
                    assert_eq!(
                        &data[4..4 + width],
                        &42u64.to_le_bytes()[..width],
                        "{target}, {weak}, {reverse}, {tag}"
                    );
                    let text = pe_section_bytes(&image, b".text");
                    let start = if width == 8 { 2 } else { 1 };
                    assert_eq!(&text[start..start + width], &42u64.to_le_bytes()[..width]);
                    assert!(
                        !readobj(&["--sections"], &image).contains("Name: .reloc"),
                        "constant was treated as an address"
                    );
                    if width == 8 && !weak && !reverse {
                        assert_exit_in_prefix(&image, &t.path("wineprefix-absolute"), 42);
                    }
                }
            }
        }
    }
}

#[test]
fn include_accepts_fallback_aliases_to_absolute_symbols() {
    if !tools() {
        return;
    }
    let t = P::new();
    for weak in [false, true] {
        for value in [0, 42] {
            let alias = if weak {
                ".weak chosen\n.set chosen, fallback\n"
            } else {
                ""
            };
            let object = t.cc_flags("x86_64-pc-windows-msvc", "forced.s", &format!(
                "{alias}.globl fallback\nfallback = {value}\n.text\n.globl entry\nentry:\nxorl %eax, %eax\nretq\n"
            ), &[]);
            for mut linker in [
                bald("entry", &t.path("forced.exe")),
                lld_link("entry", &t.path("forced_lld.exe")),
            ] {
                linker.arg("/include:chosen");
                if !weak {
                    linker.arg("/alternatename:chosen=fallback");
                }
                run(linker.arg(&object));
            }
        }
    }
}

/// Aliases to the linker-defined header address remain image addresses,
/// including loader base relocations, rather than becoming absolute constants.
/// A two-hop chain resolves only as lld-link 23 applies one: `chosen=middle`
/// is refused while `middle` is still a bare undefined name, but
/// `chosen=base_alias` takes the `/include`d `base_alias`, whose own
/// alternate name sorts, and so applies, first.
#[test]
fn image_base_aliases_and_forced_roots_resolve_to_the_header() {
    if !tools() {
        return;
    }
    for (target, base_symbol, width, base) in [
        ("x86_64-pc-windows-msvc", "__ImageBase", 8, 0x180000000u64),
        ("aarch64-pc-windows-msvc", "__ImageBase", 8, 0x180000000),
        ("i686-pc-windows-msvc", "___ImageBase", 4, 0x600000),
    ] {
        let t = P::new();
        let entry = t.cc_flags(target, "entry.c", "int entry(void){return 0;}", &[]);
        let probe = t.cc_flags(
            target,
            "probe.s",
            &format!(
                ".data\nprobe: {} chosen + 7\n",
                if width == 8 { ".quad" } else { ".long" }
            ),
            &[],
        );
        let weak = t.cc_flags(
            target,
            "weak.s",
            &format!(".weak optional\n.set optional, {base_symbol}\n"),
            &[],
        );
        for (coff_weak, reverse, chain) in
            (0..12).map(|i| (i & 1 != 0, i & 2 != 0, ["", "middle", "base_alias"][i / 4]))
        {
            for (tag, mut linker) in [
                // A GNU-style command line keeps following the chain.
                (
                    "gnu",
                    bald(
                        if width == 4 { "_entry" } else { "entry" },
                        &t.path("base.exe"),
                    ),
                ),
                ("bald", bald_lld_link(&t, "entry", &t.path("base.exe"))),
                ("lld", lld_link("entry", &t.path("base_lld.exe"))),
            ] {
                let last = if coff_weak { "optional" } else { base_symbol };
                linker.args([
                    "/include:chosen".to_string(),
                    format!("/include:{base_symbol}"),
                    format!("/base:0x{base:x}"),
                ]);
                if !chain.is_empty() {
                    linker.args([
                        format!("/alternatename:chosen={chain}"),
                        format!("/alternatename:{chain}={last}"),
                        format!("/include:{chain}"),
                    ]);
                } else {
                    linker.arg(format!("/alternatename:chosen={last}"));
                }
                if width == 4 {
                    linker.arg("/safeseh:no");
                }
                let inputs = if reverse {
                    [&weak, &probe, &entry]
                } else {
                    [&entry, &probe, &weak]
                };
                if chain == "middle" && tag != "gnu" {
                    let output = linker.args(inputs).output().unwrap();
                    let error = stderr(&output);
                    assert!(
                        !output.status.success() && error.contains("chosen"),
                        "{target}/{coff_weak}/{reverse}/{tag}: {error}"
                    );
                    continue;
                }
                run(linker.args(inputs));
                let image = t.path(if tag == "lld" {
                    "base_lld.exe"
                } else {
                    "base.exe"
                });
                assert_eq!(header_field(&image, "ImageBase"), format!("0x{base:X}"));
                assert_eq!(
                    &pe_section_bytes(&image, b".data")[..width],
                    &(base + 7).to_le_bytes()[..width],
                    "{target}/{coff_weak}/{reverse}/{chain}/{tag}"
                );
                let relocations = readobj(&["--coff-basereloc"], &image);
                assert!(
                    relocations.contains(if width == 8 { "DIR64" } else { "HIGHLOW" }),
                    "{relocations}"
                );
            }
        }
    }
}

/// Bald run as lld-link with [`lld_link`]'s console options.
fn bald_lld_link(t: &P, entry: &str, out: &Path) -> Command {
    let mut command = bald_as_lld_link(t.dir.path());
    command
        .arg(format!("/entry:{entry}"))
        .args(["/subsystem:console", "/nodefaultlib"])
        .arg(format!("/out:{}", out.display()));
    command
}

/// `/ALTERNATENAME:from=to` activates only when `from` stays unresolved, may
/// chain, and may lazily pull `to` from an archive. A real definition and a
/// COFF weak alias both take precedence.
#[test]
fn alternatename_fallbacks_are_lazy_and_respect_precedence() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    const FALLBACK_MARKER: u64 = 0x1357_9bdf_2468_ace0;
    const OTHER_MARKER: u64 = 0x8877_6655_4433_2211;
    const UNUSED_MARKER: u64 = 0x0f1e_2d3c_4b5a_6978;
    let fallback = t.cc(
        "alternate_fallback.c",
        r"
unsigned long long fallback_marker = 0x13579bdf2468ace0ULL;
int fallback(void){ return 42; }
",
    );
    let other = t.cc(
        "alternate_other.c",
        r"
unsigned long long other_marker = 0x8877665544332211ULL;
int other(void){ return 7; }
",
    );
    let unused = t.cc(
        "alternate_unused.c",
        "unsigned long long alternate_unused = 0x0f1e2d3c4b5a6978ULL;\n",
    );
    let library = t.llvm_lib("alternates.lib", &[&fallback, &other, &unused]);

    let link_pair = |name: &str, inputs: &[&Path]| -> [PathBuf; 2] {
        [
            t.link_bald(&format!("{name}.exe"), "mainCRTStartup", inputs),
            t.link_lld(&format!("{name}_lld.exe"), "mainCRTStartup", inputs),
        ]
    };
    let prefix = t.path("wineprefix-alternatename");
    let run_pair = |pair: &[PathBuf; 2], expected: i32| {
        for image in pair {
            assert_exit_in_prefix(image, &prefix, expected);
        }
    };

    let direct = t.cc(
        "alternate_direct.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=fallback")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    let direct_pair = link_pair("alternate_direct", &[&direct, &library]);
    run_pair(&direct_pair, 42);
    for image in &direct_pair {
        assert!(file_has_u64(image, FALLBACK_MARKER));
        assert!(!file_has_u64(image, UNUSED_MARKER));
    }

    let chain = t.cc(
        "alternate_chain.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=middle")
#pragma comment(linker, "/alternatename:middle=fallback")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    // lld-link 23 applies one /alternatename hop here: `middle` is still a
    // bare undefined name when `chosen=middle` is considered.
    for (tag, mut linker) in [
        (
            "bald",
            bald_lld_link(&t, "mainCRTStartup", &t.path("alternate_chain.exe")),
        ),
        (
            "lld",
            lld_link("mainCRTStartup", &t.path("alternate_chain_lld.exe")),
        ),
    ] {
        let linked = linker.args([&chain, &library]).output().unwrap();
        let error = stderr(&linked);
        assert!(
            !linked.status.success() && error.contains("chosen"),
            "{tag} alternate_chain: {error}"
        );
    }

    let strong = t.cc("alternate_strong.c", "int chosen(void){ return 19; }\n");
    let strong_pair = link_pair("alternate_strong", &[&direct, &strong, &library]);
    run_pair(&strong_pair, 19);
    for image in &strong_pair {
        assert!(
            !file_has_u64(image, FALLBACK_MARKER),
            "{} pulled the fallback despite a strong definition",
            image.display()
        );
    }

    let weak = t.cc(
        "alternate_weak.c",
        "__attribute__((weak)) int chosen(void){ return 41; }\n",
    );
    let weak_root = t.cc(
        "alternate_weak_root.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=other")
int chosen(void);
int mainCRTStartup(void){ return chosen(); }
"#,
    );
    let weak_pair = link_pair("alternate_weak", &[&weak_root, &weak, &library]);
    run_pair(&weak_pair, 41);
    for image in &weak_pair {
        assert!(
            !file_has_u64(image, OTHER_MARKER),
            "{} let /ALTERNATENAME override the COFF weak alias",
            image.display()
        );
    }
}

/// An x64 COFF object assembled from `source`.
fn assemble(t: &P, name: &str, source: &str) -> PathBuf {
    let path = t.path(&format!("{name}.s"));
    std::fs::write(&path, source).unwrap();
    let object = t.path(&format!("{name}.obj"));
    run(Command::new("llvm-mc")
        .args(["-triple", "x86_64-pc-windows-msvc", "-filetype=obj", "-o"])
        .arg(&object)
        .arg(&path));
    object
}

/// Link `args` with Bald run as lld-link and with lld-link 23, and require
/// the same outcome: both fail naming `error`, or both link the same
/// `.text`.
fn same_as_lld_link(t: &P, name: &str, args: &[std::ffi::OsString], error: Option<&str>) {
    let mut texts = Vec::new();
    for (tag, mut linker) in [
        ("bald", bald_as_lld_link(t.dir.path())),
        ("lld", reference_lld(Flavor::LldLink)),
    ] {
        let out = t.path(&format!("{name}_{tag}.dll"));
        let linked = linker
            .args(args)
            .arg(format!("/out:{}", out.display()))
            .output()
            .unwrap();
        match error {
            Some(error) => assert!(
                !linked.status.success() && stderr(&linked).contains(error),
                "{name} {tag}: {}",
                stderr(&linked)
            ),
            None => {
                assert_ok(&linked);
                texts.push(pe_section_bytes(&out, b".text"));
            }
        }
    }
    assert!(
        texts.is_empty() || texts[0] == texts[1],
        "{name}: .text differs"
    );
}

/// lld-link 23 applies `/ALTERNATENAME:z=c` when `c` is by then more than a
/// bare undefined name: an export or entry point already gave `c` its own
/// alias `c=d`, or an import library holds `c` (whose own alias then never
/// applies).
#[test]
fn alternatename_chains_through_exports_entries_and_import_libraries() {
    if !tools() || !has("llvm-mc") || !has("llvm-dlltool") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let body = "  .text\n  .globl d\nd: ret\n  .globl f\nf: call z\n  ret\n";
    let drectve = |extra: &str| {
        format!(
            "{body}  .section .drectve,\"yn\"\n  .ascii \" /alternatename:z=c /alternatename:c=d{extra}\"\n"
        )
    };
    let exported = assemble(&t, "chain_export", &drectve(" /export:c"));
    let plain = assemble(&t, "chain_plain", &drectve(""));
    let direct = assemble(
        &t,
        "chain_direct",
        "  .text\n  .globl d\nd: ret\n  .globl f\nf: call c\n  ret\n\
         \x20 .section .drectve,\"yn\"\n  .ascii \" /alternatename:c=d\"\n",
    );
    let def = t.path("chain.def");
    std::fs::write(&def, "LIBRARY foo.dll\nEXPORTS\n c\n").unwrap();
    let library = t.path("chain_foo.lib");
    run(Command::new("llvm-dlltool")
        .args(["-m", "i386:x86-64", "-d"])
        .arg(&def)
        .arg("-l")
        .arg(&library));
    let dll = |inputs: &[&Path], extra: &[&str]| -> Vec<std::ffi::OsString> {
        let flags = ["/dll", "/noentry", "/nodefaultlib", "/include:f"];
        (flags.iter().chain(extra).map(Into::into))
            .chain(inputs.iter().map(|path| path.as_os_str().to_owned()))
            .collect()
    };
    same_as_lld_link(&t, "drectve_export", &dll(&[&exported], &[]), None);
    same_as_lld_link(&t, "command_export", &dll(&[&plain], &["/export:c"]), None);
    let mut entry = dll(&[&plain], &["/entry:c", "/subsystem:console"]);
    entry.retain(|arg| arg != "/dll" && arg != "/noentry");
    same_as_lld_link(&t, "entry", &entry, None);
    let unreferenced = dll(&[&plain], &[]);
    same_as_lld_link(&t, "unreferenced", &unreferenced, Some("undefined symbol"));
    same_as_lld_link(&t, "import", &dll(&[&plain, &library], &[]), None);
    same_as_lld_link(&t, "import_alias", &dll(&[&direct, &library], &[]), None);
}

/// lld-link 23 repeats its `/ALTERNATENAME` pass only when applying a pair
/// loads an archive member, not when the target's member was already
/// loaded for another name (`d`).
#[test]
fn alternatename_targets_in_loaded_members_load_nothing_more() {
    if !tools() || !has("llvm-mc") || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let member = |name: &str, target: &str| {
        let source =
            format!("  .text\n  .globl d\nd: .quad 1\n  .globl {target}\n{target}: .quad 2\n");
        let object = assemble(&t, name, &source);
        t.llvm_lib(&format!("{name}.lib"), &[&object])
    };
    let lib_z = member("member_z", "z");
    let lib_a = member("member_a", "a");
    for (name, refs, aliases, library) in [
        ("chain", "d e c", "c=z b=c e=c", &lib_z),
        ("cycle", "d e", "b=e e=a a=e", &lib_a),
    ] {
        for loaded in [true, false] {
            let quads: String = (refs.split(' '))
                .filter(|&r| loaded || r != "d")
                .map(|r| format!("  .quad {r}\n"))
                .collect();
            let directives: String = (aliases.split(' '))
                .map(|pair| format!(" /alternatename:{pair}"))
                .collect();
            let source =
                format!("  .text\n{quads}  .section .drectve,\"yn\"\n  .ascii \"{directives}\"\n");
            let tag = format!("{name}_{loaded}");
            let object = assemble(&t, &tag, &source);
            let args: Vec<std::ffi::OsString> = ["/dll", "/noentry", "/nodefaultlib", "/include:b"]
                .iter()
                .map(Into::into)
                .chain([object.into_os_string(), library.clone().into_os_string()])
                .collect();
            // With `d` referenced the member is loaded before any pair
            // applies, so `b`'s chain stays unapplied.
            let error = loaded.then_some("undefined symbol");
            same_as_lld_link(&t, &tag, &args, error);
        }
    }
}

/// Conflicting aliases are diagnosed while collecting directives, even when
/// their source is unused.
#[test]
fn alias_selected_archive_member_still_reports_late_directive_conflicts() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: LLVM PE archive tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "alias_root.c",
        r#"
#pragma comment(linker, "/alternatename:chosen=late")
#pragma comment(linker, "/alternatename:unused=first")
int chosen(void);
int mainCRTStartup(void) { return chosen(); }
"#,
    );
    let member = t.cc(
        "alias_member.c",
        r#"
#pragma comment(linker, "/alternatename:unused=second")
int late(void) { return 42; }
"#,
    );
    let library = t.llvm_lib("late.lib", &[&member]);
    let error = run_err(bald("mainCRTStartup", &t.path("late.exe")).args([root, library]));
    assert!(
        error.contains("conflicting /ALTERNATENAME for `unused`: `first` and `second`"),
        "{error}"
    );
}

#[test]
fn conflicting_alternatenames_are_rejected() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "alternate_conflict_root.c",
        "int mainCRTStartup(void){ return 0; }\n",
    );
    let first = t.cc(
        "alternate_conflict_first.c",
        "#pragma comment(linker, \"/alternatename:unused_name=one\")\nint one(void){return 1;}\n",
    );
    let second = t.cc(
        "alternate_conflict_second.c",
        "#pragma comment(linker, \"/alternatename:unused_name=two\")\nint two(void){return 2;}\n",
    );
    let inputs = [&root, &first, &second];
    let error = run_err(bald("mainCRTStartup", &t.path("alternate_conflict.exe")).args(inputs));
    assert!(error.contains("conflicting /ALTERNATENAME"), "{error}");
    run_err(lld_link("mainCRTStartup", &t.path("alternate_conflict_lld.exe")).args(inputs));
}

/// `#pragma detect_mismatch`: identical requirements coexist, conflicting live
/// objects fail, and an archive member counts only once it is pulled.
#[test]
fn fail_if_mismatch_checks_only_live_objects() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "mismatch_root.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let same = t.cc(
        "mismatch_same.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int same_mode(void){ return 1; }
"#,
    );
    let conflict = t.cc(
        "mismatch_conflict.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "dynamic release")
int pulled_mode(void){ return 2; }
"#,
    );

    let link = |name: &str, inputs: &[&Path]| -> [Output; 2] {
        [
            {
                let mut command = bald_as_lld_link(t.dir.path());
                command
                    .args([
                        "/entry:mainCRTStartup",
                        "/subsystem:console",
                        "/nodefaultlib",
                    ])
                    .arg(format!("/out:{}", t.path(&format!("{name}.exe")).display()));
                command
            },
            lld_link("mainCRTStartup", &t.path(&format!("{name}_lld.exe"))),
        ]
        .map(|mut command| command.args(inputs).output().unwrap())
    };
    let [bald, lld] = link("mismatch_same", &[&root, &same]);
    assert_ok(&bald);
    assert_ok(&lld);

    let [bald, lld] = link("mismatch_direct", &[&root, &conflict]);
    assert!(!bald.status.success());
    let bald_error = stderr(&bald);
    assert!(
        bald_error.contains("mismatch detected for 'RuntimeLibrary'")
            && bald_error.contains("static debug")
            && bald_error.contains("dynamic release"),
        "{bald_error}"
    );
    assert!(!lld.status.success());

    let library = t.llvm_lib("mismatch.lib", &[&conflict]);
    let [bald, lld] = link("mismatch_unpulled", &[&root, &library]);
    assert_ok(&bald);
    assert_ok(&lld);

    let pulling_root = t.cc(
        "mismatch_pulling_root.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int pulled_mode(void);
int mainCRTStartup(void){ return pulled_mode(); }
"#,
    );
    let [bald, lld] = link("mismatch_pulled", &[&pulling_root, &library]);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let malformed = t.cc(
        "mismatch_malformed.c",
        r#"
#pragma comment(linker, "/failifmismatch:missing_equals")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let [bald, lld] = link("mismatch_malformed", &[&malformed]);
    assert!(!bald.status.success());
    assert!(
        stderr(&bald).contains("invalid argument"),
        "{}",
        stderr(&bald)
    );
    assert!(!lld.status.success());
}

/// A command-line `/FAILIFMISMATCH:key=value` takes part as lld-link's
/// "cmd-line" source, before every object's.
#[test]
fn fail_if_mismatch_from_the_command_line() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let root = t.cc(
        "cmd_mismatch_root.c",
        r#"
#pragma detect_mismatch("RuntimeLibrary", "static debug")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let link = |option: &str| {
        bald_as_lld_link(t.dir.path())
            .args(["/entry:mainCRTStartup", "/subsystem:console", option])
            .arg(format!("/out:{}", t.path("cmd_mismatch.exe").display()))
            .arg(&root)
            .output()
            .unwrap()
    };
    assert_ok(&link("/failifmismatch:RuntimeLibrary=static debug"));
    let output = link("/FAILIFMISMATCH:RuntimeLibrary=dynamic");
    assert!(!output.status.success());
    let error = stderr(&output);
    assert!(
        error.contains("mismatch detected for 'RuntimeLibrary':")
            && error.contains(">>> cmd-line has value dynamic")
            && error.contains("has value static debug"),
        "{error}"
    );
}

/// `/DEFAULTLIB:` is processed only from live objects, can chain through an
/// extracted member's own request, and obeys `/NODEFAULTLIB:` stream order.
#[test]
fn default_library_directives_are_live_transitive_and_ordered() {
    if !tools() || !has("llvm-lib") {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let link = |name: &str, inputs: &[&Path], nostdlib: bool| -> [Output; 2] {
        let mut bald = bald_as_lld_link(t.dir.path());
        bald.args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/out:{}", t.path(&format!("{name}.exe")).display()))
            .arg(format!("/libpath:{}", t.dir.path().display()));
        if nostdlib {
            bald.arg("-nostdlib");
        }
        // Unlike `lld_link`, default libraries stay enabled unless requested.
        let mut lld = reference_lld(Flavor::LldLink);
        lld.args(["/entry:mainCRTStartup", "/subsystem:console"])
            .arg(format!("/libpath:{}", t.dir.path().display()))
            .arg(format!(
                "/out:{}",
                t.path(&format!("{name}_lld.exe")).display()
            ));
        if nostdlib {
            lld.arg("/nodefaultlib");
        }
        [bald, lld].map(|mut command| command.args(inputs).output().unwrap())
    };

    let leaf = t.cc(
        "default_leaf.c",
        r"
unsigned long long default_leaf_marker = 0x1029384756abcdefULL;
int default_leaf(void){ return 22; }
",
    );
    let leaf_library = t.llvm_lib("default_leaf.lib", &[&leaf]);
    let middle = t.cc(
        "default_middle.c",
        r#"
#pragma comment(lib, "default_leaf")
int default_leaf(void);
int default_middle(void){ return default_leaf() + 20; }
"#,
    );
    let middle_library = t.llvm_lib("default middle.lib", &[&middle]);
    let dormant = t.cc(
        "default_dormant.c",
        r#"
#pragma comment(lib, "library_that_does_not_exist")
unsigned long long dormant_default_marker = 0xfedcba9876543210ULL;
int dormant_default(void){ return 9; }
"#,
    );
    let dormant_library = t.llvm_lib("default_dormant.lib", &[&dormant]);
    let root = t.cc(
        "default_root.c",
        r#"
#pragma comment(lib, "default middle")
int default_middle(void);
int mainCRTStartup(void){ return default_middle(); }
"#,
    );
    let [bald, lld] = link("default_transitive", &[&root, &dormant_library], false);
    assert_ok(&bald);
    assert_ok(&lld);
    for image in [
        t.path("default_transitive.exe"),
        t.path("default_transitive_lld.exe"),
    ] {
        assert!(file_has_u64(&image, 0x1029_3847_56ab_cdef));
        assert!(!file_has_u64(&image, 0xfedc_ba98_7654_3210));
        assert_exit_in_prefix(&image, &t.path("wineprefix-defaultlib"), 42);
    }

    let requested = t.cc(
        "default_requested.c",
        "int default_requested(void){ return 17; }\n",
    );
    let requested_library = t.llvm_lib("default_requested.lib", &[&requested]);
    let default_first = t.cc(
        "default_first.c",
        r#"
#pragma comment(lib, "default_requested")
#pragma comment(linker, "/nodefaultlib:default_requested.lib")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let [bald, lld] = link("default_before_suppression", &[&default_first], false);
    assert_ok(&bald);
    assert_ok(&lld);

    let suppression_first = t.cc(
        "suppression_first.c",
        r#"
#pragma comment(linker, "/nodefaultlib:default_requested.lib")
#pragma comment(lib, "default_requested")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let [bald, lld] = link("suppression_before_default", &[&suppression_first], false);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let only_default = t.cc(
        "only_default.c",
        r#"
#pragma comment(lib, "default_requested")
int default_requested(void);
int mainCRTStartup(void){ return default_requested(); }
"#,
    );
    let [bald, lld] = link("all_defaults_suppressed", &[&only_default], true);
    assert!(!bald.status.success());
    assert!(!lld.status.success());

    let missing = t.cc(
        "missing_default.c",
        r#"
#pragma comment(lib, "library_that_does_not_exist")
int mainCRTStartup(void){ return 0; }
"#,
    );
    let [bald, lld] = link("missing_default", &[&missing], false);
    assert!(!bald.status.success());
    assert!(
        stderr(&bald).contains("cannot find default library"),
        "{}",
        stderr(&bald)
    );
    assert!(!lld.status.success());

    // Found only through directives, never named on the command line.
    for library in [leaf_library, middle_library, requested_library] {
        assert!(library.exists());
    }
}

/// An alternate target may be an import: the alias pulls the short-import
/// member and calls land on the imported function's thunk.
#[test]
fn alternatename_can_resolve_to_an_import() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let root = t.cc(
        "alternate_import.c",
        r#"
#pragma comment(linker, "/alternatename:ExitAlias=ExitProcess")
void ExitAlias(unsigned);
int mainCRTStartup(void){ ExitAlias(42); return 1; }
"#,
    );
    let inputs = [root.as_path(), library.as_path()];
    let bald = t.link_bald("alternate_import.exe", "mainCRTStartup", &inputs);
    let lld = t.link_lld("alternate_import_lld.exe", "mainCRTStartup", &inputs);
    for image in [&bald, &lld] {
        assert!(
            readobj(&["--coff-imports"], image).contains("ExitProcess"),
            "{} omitted the alternate import",
            image.display()
        );
    }
    let prefix = t.path("wineprefix-alternate-import");
    for image in [&bald, &lld] {
        assert_exit_in_prefix(image, &prefix, 42);
    }
}

/// A corrupt archive index may point at an import member that names another
/// symbol; the `/ALTERNATENAME` fixpoint must reject it rather than loop.
#[test]
fn malformed_archive_claim_cannot_repeat_across_fixpoint_rounds() {
    if !tools() {
        eprintln!("skipping: tools unavailable");
        return;
    }
    let t = P::new();
    let Some(library) = t.import_lib("kernel32", &["ExitProcess"]) else {
        eprintln!("skipping: llvm-dlltool unavailable");
        return;
    };
    let mut bytes = std::fs::read(&library).unwrap();
    let needle = b"ExitProcess\0kernel32.dll\0";
    let at = bytes
        .windows(needle.len())
        .rposition(|window| window == needle)
        .expect("short-import payload");
    bytes[at + b"ExitProcess".len() - 1] = b'X';
    let corrupt = t.path("corrupt-index.lib");
    std::fs::write(&corrupt, bytes).unwrap();
    let root = t.cc(
        "corrupt_index_root.c",
        r"
__declspec(dllimport) void ExitProcess(unsigned);
int mainCRTStartup(void){ ExitProcess(0); return 1; }
",
    );
    let mut command = bald("mainCRTStartup", &t.path("corrupt-index.exe"));
    command.args([&root, &corrupt]);
    let (linked, timed_out) = output_with_timeout(&mut command, Duration::from_secs(5));
    assert!(
        !timed_out,
        "linker repeated the malformed archive member until timeout"
    );
    assert!(!linked.status.success());
    let error = stderr(&linked);
    assert!(
        error.contains("undefined symbol `__imp_ExitProcess`"),
        "{error}"
    );
}
