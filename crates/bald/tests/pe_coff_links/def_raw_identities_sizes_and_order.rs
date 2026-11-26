//! Raw `.def` byte identities, GNU ld's lexical rules, repeated stack and
//! heap sizes and `/order:@file` names, against lld-link and GNU ld, with
//! bald's retained links after edits.

use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::byte_object;
use crate::lld_link_fixture::le;
use crate::lld_link_fixture::returns;
use crate::support::gnu_ld;
use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;
use std::process::Output;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Lld,
    Gnu,
}

/// The modes whose reference runs here.
fn modes() -> Vec<Mode> {
    if gnu_ld().is_file() {
        vec![Mode::Lld, Mode::Gnu]
    } else {
        eprintln!("skipping: GNU rows, {} missing", gnu_ld().display());
        vec![Mode::Lld]
    }
}

/// The reference or bald for `mode`; `retained` links use the shared cache.
fn driver(f: &Fixture, mode: Mode, reference: bool, retained: bool) -> Command {
    let mut command = match (mode, reference) {
        (Mode::Lld, true) => f.command(Linker::Lld),
        (Mode::Lld, false) => f.command(Linker::Bald),
        (Mode::Gnu, true) => Command::new(gnu_ld()),
        (Mode::Gnu, false) => {
            let mut command = Command::new(bald_test_support_base::bald_as(f.t.dir.path(), "ld"));
            command.arg("--no-fork");
            command
        }
    };
    if mode == Mode::Gnu {
        command.arg("-mi386pep");
    }
    let cache = if retained { f.path("cache") } else { PathBuf::from("0") };
    command.current_dir(f.t.dir.path()).env("BALD_CACHE", cache);
    command
}

fn run(command: &mut Command) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
    output
}

#[allow(clippy::too_many_arguments)]
fn link(
    f: &Fixture,
    mode: Mode,
    reference: bool,
    object: &Path,
    definition: &Path,
    image: &Path,
    flags: &[&OsStr],
    retained: bool,
) -> Output {
    let library = image.with_extension("lib");
    let mut command = driver(f, mode, reference, retained);
    match mode {
        Mode::Lld => command
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(object)
            .args(flags)
            .arg(format!("/def:{}", definition.display()))
            .arg(format!("/out:{}", image.display()))
            .arg(format!("/implib:{}", library.display())),
        Mode::Gnu => command
            .arg("--shared")
            .arg(object)
            .args(flags)
            .arg(definition)
            .arg("--out-implib")
            .arg(library)
            .arg("-o")
            .arg(image),
    };
    if retained {
        command.arg(if mode == Mode::Lld { "/incremental" } else { "--incremental" });
    }
    run(&mut command)
}

/// Link a program entered at `entry` that calls through `__imp_<name>` of
/// `library`; its imports.
fn consumer(
    f: &Fixture,
    mode: Mode,
    reference: bool,
    dir: &Path,
    name: &[u8],
    library: &Path,
) -> Vec<(Vec<u8>, Vec<u8>)> {
    let client = dir.join("client.obj");
    byte_object(&client, &[(b"entry", 0)], Some(&[b"__imp_", name].concat()), false);
    let image = dir.join("client.exe");
    let mut command = driver(f, mode, reference, false);
    match mode {
        Mode::Lld => {
            command.args(["/entry:entry", "/subsystem:console", "/nodefaultlib"]).arg(&client).arg(library);
            command.arg(format!("/out:{}", image.display()))
        }
        Mode::Gnu => command.args(["--entry", "entry"]).arg(&client).arg(library).arg("-o").arg(&image),
    };
    run(&mut command);
    Image::read(&image).import_entries()
}

/// Each export's name and its target's first six bytes.
fn export_codes(image: &Path) -> BTreeMap<Vec<u8>, Vec<u8>> {
    let image = Image::read(image);
    image.export_entries().into_iter().map(|(name, target)| (name, image.bytes(target, 6).to_vec())).collect()
}

/// Stack reserve and commit, heap reserve and commit.
fn sizes(image: &Path) -> [u64; 4] {
    let image = Image::read(image);
    [0, 1, 2, 3].map(|index| le(&image.data[image.optional + 72 + index * 8..][..8]))
}

type Exports = Vec<(Vec<u8>, u32)>;

/// Link `text` over an object defining `definitions` (`foo` returning 17 and
/// `a` 19 by default) with the reference and bald: the same exports, each
/// returning `expected`'s value, and consumers that import them from
/// `module`. Bald's retained links then take an edit to every export's name.
fn check_identity(
    f: &Fixture,
    mode: Mode,
    label: &str,
    text: &[u8],
    expected: &Exports,
    module: &[u8],
    definitions: &Exports,
) {
    let case = f.path(&format!("{mode:?}-{label}"));
    std::fs::create_dir_all(&case).unwrap();
    let object = case.join("p.obj");
    let definitions: Vec<_> = definitions.iter().map(|(name, value)| (name.as_slice(), *value)).collect();
    byte_object(&object, &definitions, None, false);
    let definition = case.join("x.def");
    std::fs::write(&definition, text).unwrap();
    let want: BTreeMap<_, _> = expected.iter().map(|(name, value)| (name.clone(), returns(*value))).collect();
    let mut oracle = None;
    for reference in [true, false] {
        let dest = case.join(if reference { "reference" } else { "candidate" });
        std::fs::create_dir_all(&dest).unwrap();
        let (image, library) = (dest.join("x.dll"), dest.join("x.lib"));
        link(f, mode, reference, &object, &definition, &image, &[], false);
        let codes = export_codes(&image);
        assert_eq!(codes, want, "{mode:?} {label} reference={reference}");
        let bound: Vec<_> =
            expected.iter().map(|(name, _)| consumer(f, mode, reference, &dest, name, &library)).collect();
        for ((name, _), imports) in expected.iter().zip(&bound) {
            assert_eq!(imports, &[(module.to_vec(), name.clone())], "{mode:?} {label} reference={reference}");
        }
        if reference {
            oracle = Some((codes, bound));
            continue;
        }
        assert!(oracle.as_ref() == Some(&(codes, bound)), "{mode:?} {label}");
        link(f, mode, false, &object, &definition, &image, &[], true);
        // A retained export identity edit must replace the public bytes.
        let edited: Vec<_> = expected.iter().map(|(name, _)| [b"edited-", name.as_slice()].concat()).collect();
        let mut source = b"LIBRARY edited\nEXPORTS\n".to_vec();
        for name in &edited {
            source.extend([b"\"", name.as_slice(), b"\"=foo\n"].concat());
        }
        std::fs::write(&definition, source).unwrap();
        link(f, mode, false, &object, &definition, &image, &[], true);
        let warm = export_codes(&image);
        let want: BTreeMap<_, _> = edited.iter().map(|name| (name.clone(), returns(17))).collect();
        assert_eq!(warm, want, "{mode:?} {label}: retained names");
        for name in &edited {
            let imports = consumer(f, mode, false, &dest, name, &library);
            assert_eq!(imports, [(b"edited.dll".to_vec(), name.clone())], "{mode:?} {label}");
        }
        link(f, mode, false, &object, &definition, &image, &[], false);
        assert_eq!(export_codes(&image), warm, "{mode:?} {label}: fresh after retained");
    }
}

fn exports(pairs: &[(&[u8], u32)]) -> Exports {
    pairs.iter().map(|&(name, value)| (name.to_vec(), value)).collect()
}

/// (label, text, exports, module, the object's definitions)
type Control = (&'static str, Vec<u8>, Exports, &'static [u8], Exports);

#[test]
fn raw_def_identities_match_references_through_retained_edits() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let plain = exports(&[(b"foo", 17), (b"a", 19)]);
    let collision = [b"a".as_slice(), "\u{e080}".as_bytes()].concat();
    let collision_entry = [b"EXPORTS \"a\x80\"=foo\n\"".as_slice(), &collision, b"\"=a\n"].concat();
    let controls: [Control; 8] = [
        ("ascii", b"EXPORTS foo\n".to_vec(), exports(&[(b"foo", 17)]), b"x.dll", plain.clone()),
        ("utf8", "EXPORTS \"λ\"=foo\n".into(), exports(&[("λ".as_bytes(), 17)]), b"x.dll", plain.clone()),
        ("quoted-ff", b"EXPORTS \"a\xffb\"=foo\n".to_vec(), exports(&[(b"a\xffb", 17)]), b"x.dll", plain.clone()),
        (
            "module-ff",
            b"LIBRARY \"x\xff.dll\"\nEXPORTS foo\n".to_vec(),
            exports(&[(b"foo", 17)]),
            b"x\xff.dll",
            plain.clone(),
        ),
        ("comment-ff", b"; comment \xff\nEXPORTS foo\n".to_vec(), exports(&[(b"foo", 17)]), b"x.dll", plain.clone()),
        ("marker-collision", collision_entry, exports(&[(b"a\x80", 17), (&collision, 19)]), b"x.dll", plain.clone()),
        (
            "two-bytes",
            b"EXPORTS \"a\xff\"=foo\n\"a\x80\"=a\n".to_vec(),
            exports(&[(b"a\xff", 17), (b"a\x80", 19)]),
            b"x.dll",
            plain.clone(),
        ),
        (
            "raw-target",
            b"EXPORTS \"p\xff\"=\"t\x80\"\n".to_vec(),
            exports(&[(b"p\xff", 23)]),
            b"x.dll",
            exports(&[(b"t\x80", 23), (b"foo", 17)]),
        ),
    ];
    for mode in modes() {
        for (label, text, expected, module, definitions) in &controls {
            check_identity(&f, mode, label, text, expected, module, definitions);
        }
        // GNU ld ends an unquoted name at the 0x80 byte; lld-link keeps it.
        let unquoted = match mode {
            Mode::Lld => exports(&[(b"a\x80b", 17)]),
            Mode::Gnu => exports(&[(b"a", 19), (b"b", 17)]),
        };
        check_identity(&f, mode, "unquoted-80", b"EXPORTS a\x80b=foo\n", &unquoted, b"x.dll", &plain);
    }
}

/// GNU ld's quote kinds and newline boundaries before a following
/// statement, separators that split a name, and quoted VT and FF.
#[test]
fn gnu_def_quotes_and_separators_match_gnu_ld() {
    if !available(&[]) {
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return;
    }
    let f = Fixture::new();
    let plain = exports(&[(b"foo", 17), (b"a", 19)]);
    for quote in [b"\"", b"'"] {
        for separator in [b"\n".as_slice(), b"\r\n", b"\r", b" "] {
            let name = [b"a", separator, b"b"].concat();
            let text = [b"EXPORTS\n".as_slice(), quote, &name, quote, b"=foo\nLIBRARY x\n"].concat();
            let label = format!("quote-{:02x}-{separator:02x?}", quote[0]);
            check_identity(&f, Mode::Gnu, &label, &text, &vec![(name, 17)], b"x.dll", &plain);
        }
    }
    for separator in [b" ", b"\t", b"\x0b", b"\x0c"] {
        let text = [b"EXPORTS\na", separator.as_slice(), b"b=foo\n"].concat();
        let label = format!("separator-{:02x}", separator[0]);
        check_identity(&f, Mode::Gnu, &label, &text, &exports(&[(b"a", 19), (b"b", 17)]), b"x.dll", &plain);
    }
    for quote in [b"\x0b", b"\x0c"] {
        let name = [b"a", quote.as_slice(), b"b"].concat();
        let text = [b"EXPORTS\n\"", name.as_slice(), b"\"=foo\n"].concat();
        let label = format!("quoted-control-{:02x}", quote[0]);
        check_identity(&f, Mode::Gnu, &label, &text, &vec![(name, 17)], b"x.dll", &plain);
    }
}

/// Repeated compound STACKSIZE and HEAPSIZE fields inherit differently in GNU
/// ld and LLVM; bald matches each, fresh, retained and after an edit.
#[test]
fn repeated_def_stack_and_heap_sizes_match_references() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let lists: [(&str, &[&str]); 7] = [
        ("full-short", &["131072,32768", "262144"]),
        ("three", &["131072,32768", "262144", "524288"]),
        ("short-full", &["131072", "262144,16384"]),
        ("full-full", &["131072,32768", "262144,16384"]),
        ("short", &["262144"]),
        ("zero", &["131072,32768", "262144,0"]),
        ("zero-short", &["131072,32768", "262144,0", "524288"]),
    ];
    for mode in modes() {
        for keyword in ["STACKSIZE", "HEAPSIZE"] {
            for (label, values) in lists {
                let case = f.path(&format!("{mode:?}-{keyword}-{label}"));
                std::fs::create_dir_all(&case).unwrap();
                let object = case.join("p.obj");
                byte_object(&object, &[(b"foo", 17)], None, false);
                let definition = case.join("x.def");
                let statements: String = values.iter().map(|value| format!("{keyword} {value}\n")).collect();
                let text = format!("{statements}EXPORTS foo\n");
                let edited = format!("{statements}{keyword} 1048576\nEXPORTS foo\n");
                let case_name = format!("{mode:?} {keyword} {label}");
                let reference = case.join("reference.dll");
                std::fs::write(&definition, &text).unwrap();
                link(&f, mode, true, &object, &definition, &reference, &[], false);
                let oracle = sizes(&reference);
                std::fs::write(&definition, &edited).unwrap();
                link(&f, mode, true, &object, &definition, &reference, &[], false);
                let edited_oracle = sizes(&reference);
                std::fs::write(&definition, &text).unwrap();
                let image = case.join("candidate.dll");
                for (contents, retained, expected) in [
                    (&text, false, oracle),
                    (&text, true, oracle),
                    (&edited, true, edited_oracle),
                    (&edited, false, edited_oracle),
                ] {
                    std::fs::write(&definition, contents).unwrap();
                    link(&f, mode, false, &object, &definition, &image, &[], retained);
                    assert_eq!(sizes(&image), expected, "{case_name} retained={retained} {contents:?}");
                }
            }
        }
    }
}

/// With several `/DEF` files lld-link uses the last, whose sizes override
/// `/stack` and `/heap`; GNU ld's `--stack` and `--heap` override the DEF's.
#[test]
fn def_size_channels_follow_reference_precedence() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = f.path("channels.obj");
    byte_object(&object, &[(b"foo", 17)], None, false);
    std::fs::write(f.path("a.def"), "STACKSIZE 131072,32768\nEXPORTS foo\n").unwrap();
    let last = f.path("b.def");
    std::fs::write(&last, "STACKSIZE 262144\nHEAPSIZE 524288,8192\nEXPORTS foo\n").unwrap();
    let earlier = format!("/def:{}", f.path("a.def").display());
    let flag_sets: [&[&str]; 4] =
        [&[], &["/stack:1048576,65536", "/heap:1048576,32768"], &[&earlier], &["/stack:1048576,65536", &earlier]];
    for flags in flag_sets {
        let flags: Vec<&OsStr> = flags.iter().map(OsStr::new).collect();
        let [reference, candidate] = [true, false].map(|reference| {
            let image = f.path(if reference { "channels-reference.dll" } else { "channels-candidate.dll" });
            link(&f, Mode::Lld, reference, &object, &last, &image, &flags, false);
            sizes(&image)
        });
        assert_eq!(candidate, reference, "{flags:?}");
    }
    if !modes().contains(&Mode::Gnu) {
        return;
    }
    for flags in [["--stack", "1048576,65536", "--heap", "1048576,32768"], ["--stack", "1048576", "--heap", "1048576"]]
    {
        let flags: Vec<&OsStr> = flags.iter().map(OsStr::new).collect();
        let [reference, candidate] = [true, false].map(|reference| {
            let image = f.path(if reference { "gnu-reference.dll" } else { "gnu-candidate.dll" });
            link(&f, Mode::Gnu, reference, &object, &last, &image, &flags, false);
            sizes(&image)
        });
        assert_eq!(candidate, reference, "{flags:?}");
    }
}

/// `/order:@file` records naming COMDAT leaders, with ASCII and Unicode
/// padding and raw bytes, rank the exports and warn of missing names as
/// lld-link does; bald keeps that across a retained edit of the order.
#[test]
fn order_file_byte_names_rank_comdat_exports_as_lld_link() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let unicode = ["\u{a0}", "\u{2003}", "\u{85}", "\u{3000}"].map(str::as_bytes);
    let mut records: Vec<Vec<u8>> = [b"".as_slice(), b" ", b"\t", b"\x0b", b"\x0c", b"\r"]
        .iter()
        .map(|padding| [padding, b"bar".as_slice(), padding, b"\nfoo\n"].concat())
        .collect();
    records.extend(unicode.iter().map(|character| [character, b"bar\nfoo\n".as_slice()].concat()));
    records
        .extend(unicode.iter().chain([&b"\xff".as_slice()]).map(|character| [b"bar", *character, b"\nfoo\n"].concat()));
    for exact in [false, true] {
        let mut names = exports(&[(b"foo", 11), (b"bar", 22)]);
        if exact {
            names.extend(exports(&[(b"bar\xff", 33), ("bar\u{a0}".as_bytes(), 44)]));
        }
        let case = f.path(if exact { "order-exact" } else { "order-missing" });
        std::fs::create_dir_all(&case).unwrap();
        let object = case.join("p.obj");
        let definitions: Vec<_> = names.iter().map(|(name, value)| (name.as_slice(), *value)).collect();
        byte_object(&object, &definitions, None, true);
        let definition = case.join("x.def");
        let mut text = b"EXPORTS\n".to_vec();
        for (name, _) in &names {
            text.extend([b"\"", name.as_slice(), b"\"\n"].concat());
        }
        std::fs::write(&definition, text).unwrap();
        let order = case.join("x.order");
        let flag = format!("/order:@{}", order.display());
        let flags: [&OsStr; 3] = ["/opt:noref".as_ref(), "/opt:noicf".as_ref(), flag.as_ref()];
        let ranked = |image: &Path| {
            let mut exports = Image::read(image).export_entries();
            exports.sort_by_key(|&(_, target)| target);
            exports.into_iter().map(|(name, _)| name).collect::<Vec<_>>()
        };
        for record in &records {
            std::fs::write(&order, record).unwrap();
            let [oracle, actual] = [true, false].map(|reference| {
                let image = case.join(if reference { "reference.dll" } else { "candidate.dll" });
                let output = link(&f, Mode::Lld, reference, &object, &definition, &image, &flags, false);
                (ranked(&image), String::from_utf8_lossy(&output.stderr).contains("LNK4037"))
            });
            assert_eq!(actual, oracle, "{record:?}");
            let image = case.join("candidate.dll");
            link(&f, Mode::Lld, false, &object, &definition, &image, &flags, true);
            std::fs::write(&order, "foo\nbar\n").unwrap();
            link(&f, Mode::Lld, false, &object, &definition, &image, &flags, true);
            let warm = ranked(&image);
            link(&f, Mode::Lld, false, &object, &definition, &image, &flags, false);
            assert_eq!(ranked(&image), warm, "{record:?}: fresh after retained");
        }
    }
}

/// Byte identities bald cannot carry, and a SECTIONS statement, fail
/// before replacing earlier outputs.
#[test]
fn unsupported_raw_def_identities_fail_without_replacing_outputs() {
    if !available(&[]) {
        return;
    }
    let f = Fixture::new();
    let object = f.path("unsupported.obj");
    byte_object(&object, &[(b"foo", 17), (b"t\x80", 23)], None, false);
    std::fs::write(f.path("ir.c"), "int ir_function(void) { return 1; }\n").unwrap();
    f.tool("clang", &["--target=x86_64-pc-windows-msvc", "-O2", "-emit-llvm", "-c", "ir.c", "-o", "ir.obj"]);
    let cases: [(&[u8], &[&str], &str); 2] = [
        (b"EXPORTS \"p\xff\"=\"t\x80\"\n", &["ir.obj"], "non-UTF-8 LTO export target is unsupported"),
        (b"EXPORTS foo\nSECTIONS \"a\xff\" READ\n", &[], "unknown directive: SECTIONS"),
    ];
    for (text, extra, diagnostic) in cases {
        std::fs::write(f.path("x.def"), text).unwrap();
        std::fs::write(f.path("x.dll"), "prior-image").unwrap();
        std::fs::write(f.path("x.lib"), "prior-library").unwrap();
        let output = driver(&f, Mode::Lld, false, false)
            .args(["/dll", "/noentry", "/nodefaultlib"])
            .arg(&object)
            .args(extra)
            .args(["/def:x.def", "/out:x.dll", "/implib:x.lib"])
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(!output.status.success() && stderr.contains(diagnostic), "{diagnostic}: {stderr}");
        assert_eq!(std::fs::read(f.path("x.dll")).unwrap(), b"prior-image", "{diagnostic}");
        assert_eq!(std::fs::read(f.path("x.lib")).unwrap(), b"prior-library", "{diagnostic}");
    }
}
