//! `.def` export, target and module names holding delimiters and raw bytes,
//! through the DLL, its import library and a consumer, on loose objects,
//! archives, thin archives and LTO inputs, fresh and replayed from the
//! cache, against lld-link and GNU ld.

use crate::lld_link_fixture::Arch;
use crate::lld_link_fixture::Fixture;
use crate::lld_link_fixture::Image;
use crate::lld_link_fixture::Linker;
use crate::lld_link_fixture::available;
use crate::lld_link_fixture::rename_symbol;
use crate::support::gnu_ld;
use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Frontend {
    Lld,
    Gnu,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Route {
    Loose,
    Archive,
    Thin,
    FullLto,
    ThinLto,
}

/// (label, public name, target name, DLL name, quoted public, trailing
/// comment, EXPORTAS name)
type Variant = (&'static str, &'static [u8], &'static [u8], &'static [u8], bool, &'static [u8], Option<&'static [u8]>);

const VARIANTS: [Variant; 18] = [
    ("ascii", b"public", b"foo", b"identity.dll", true, b"", None),
    ("comma-public", b"a,b", b"foo", b"identity.dll", true, b"", None),
    ("equal-public", b"a=b", b"foo", b"identity.dll", true, b"", None),
    ("both-public", b"a,b=c", b"foo", b"identity.dll", true, b"", None),
    ("comma-target", b"public", b"a,b", b"identity.dll", true, b"", None),
    ("equal-target", b"public", b"a=b", b"identity.dll", true, b"", None),
    ("invalid-public-ff", b"a\xffb", b"foo", b"identity.dll", true, b"", None),
    ("invalid-public-80", b"a\x80b", b"foo", b"identity.dll", false, b"", None),
    ("invalid-target", b"public", b"a\xffb", b"identity.dll", true, b"", None),
    ("invalid-module", b"public", b"foo", b"x\xff.dll", true, b"", None),
    ("invalid-module-long", b"public", b"foo", b"long-import-library-name-\xff.dll", true, b"", None),
    ("invalid-public-long", b"long-public-identifier-\xff-name", b"foo", b"identity.dll", true, b"", None),
    ("invalid-target-long", b"public", b"long-native-target-\xff-name", b"identity.dll", true, b"", None),
    ("invalid-comment", b"public", b"foo", b"identity.dll", true, b"; ignored \xff\n", None),
    ("unicode", "a\u{a0}b".as_bytes(), b"foo", b"identity.dll", true, b"", None),
    ("replacement-char", "a\u{fffd}b".as_bytes(), b"foo", b"identity.dll", true, b"", None),
    ("exportas-delimiters", b"public", b"foo", b"identity.dll", true, b"", Some(b"a,b=c")),
    ("exportas-bytes", b"public", b"foo", b"identity.dll", true, b"", Some(b"a\xffb")),
];

/// An i386 target decorated `@4`.
const DECORATED: Variant = ("invalid-decorated-target", b"public", b"a\xffb", b"identity.dll", true, b"", None);

/// BFD stamps archive headers with wall time even with PE timestamps off.
fn without_archive_dates(mut data: Vec<u8>) -> Vec<u8> {
    assert_eq!(&data[..8], b"!<arch>\n");
    let mut at = 8;
    while at < data.len() {
        assert_eq!(&data[at + 58..at + 60], b"`\n");
        let size: usize = std::str::from_utf8(&data[at + 48..at + 58]).unwrap().trim().parse().unwrap();
        data[at + 16..at + 28].fill(b' ');
        at += 60 + size + size % 2;
    }
    assert_eq!(at, data.len());
    data
}

struct Links<'a> {
    f: &'a mut Fixture,
    frontend: Frontend,
    arch: Arch,
}

impl Links<'_> {
    fn emulation(&self) -> &'static str {
        if self.arch == Arch::I386 { "i386pe" } else { "i386pep" }
    }

    /// Run the reference or bald with `flags`; whether it links must be
    /// `accepted`.
    fn run(&mut self, reference: bool, flags: &[OsString], cached: bool, accepted: bool, case: &str) {
        let f = &mut *self.f;
        f.cache = cached.then(|| f.path(&format!("cache-{}", self.arch.name())));
        let mut command = match self.frontend {
            Frontend::Lld => {
                let mut command = f.command(if reference { Linker::Lld } else { Linker::Bald });
                let machine = match self.arch {
                    Arch::X64 => "x64",
                    Arch::I386 => "x86",
                    Arch::Arm64 => "arm64",
                };
                command.arg(format!("/machine:{machine}"));
                if self.arch == Arch::I386 {
                    command.arg("/safeseh:no");
                }
                command
            }
            Frontend::Gnu => {
                let mut command = Command::new(if reference {
                    gnu_ld()
                } else {
                    bald_test_support_base::bald_as(f.t.dir.path(), "ld")
                });
                let cache = f.cache.clone().unwrap_or_else(|| "0".into());
                command.current_dir(f.t.dir.path()).env("BALD_CACHE", cache);
                command
            }
        };
        if !reference {
            command.arg("--no-fork");
        }
        let output = command.env("BALD_THREADS", "1").args(flags).output().unwrap();
        assert_eq!(
            output.status.success(),
            accepted,
            "{:?} {:?} {case} reference={reference}: {}",
            self.frontend,
            self.arch,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn dll_flags(&self, input: &Path) -> Vec<OsString> {
        let mut flags: Vec<OsString> = match self.frontend {
            Frontend::Lld => {
                ["/dll", "/noentry", "/nodefaultlib", "/timestamp:0", "/out:x.dll", "/implib:x.lib", "/def:x.def"]
                    .map(OsString::from)
                    .to_vec()
            }
            Frontend::Gnu => ["-m", self.emulation(), "--shared", "--entry=0", "--no-insert-timestamp"]
                .into_iter()
                .chain(["--out-implib=x.lib", "-o", "x.dll", "x.def"])
                .map(OsString::from)
                .collect(),
        };
        flags.push(input.into());
        flags
    }

    fn consumer_flags(&self) -> Vec<OsString> {
        let entry = format!("{}mainCRTStartup", self.arch.prefix());
        let flags = match self.frontend {
            Frontend::Lld => vec![
                "/entry:mainCRTStartup".to_owned(),
                "/subsystem:console".to_owned(),
                "/nodefaultlib".to_owned(),
                "/timestamp:0".to_owned(),
                "/out:consumer.exe".to_owned(),
            ],
            Frontend::Gnu => vec![
                "-m".to_owned(),
                self.emulation().to_owned(),
                format!("--entry={entry}"),
                "--no-insert-timestamp".to_owned(),
                "-o".to_owned(),
                "consumer.exe".to_owned(),
            ],
        };
        flags.into_iter().chain(["consumer.obj".to_owned(), "x.lib".to_owned()]).map(OsString::from).collect()
    }

    /// The DLL and its import library, archive dates blanked for GNU ld's.
    fn products(&self, reference: bool) -> (Image, Vec<u8>) {
        let library = std::fs::read(self.f.path("x.lib")).unwrap();
        let library =
            if self.frontend == Frontend::Gnu && reference { without_archive_dates(library) } else { library };
        (Image::read(&self.f.path("x.dll")), library)
    }
}

fn check(frontend: Frontend) {
    let mut f = Fixture::new();
    let arches: &[Arch] = match frontend {
        Frontend::Lld => &[Arch::X64, Arch::I386, Arch::Arm64],
        Frontend::Gnu => &[Arch::X64, Arch::I386],
    };
    for &arch in arches {
        let prefix = arch.prefix().as_bytes();
        let body = if arch == Arch::Arm64 { "mov w0, #11\nret" } else { "mov $11, %eax\nret" };
        let template = f.cc("template", &format!(".text\n.globl implfunc\nimplfunc:\n{body}\n"), arch);
        let template = std::fs::read(template).unwrap();
        let entry = format!("{}mainCRTStartup", arch.prefix());
        let consumer_source = format!(".text\n.globl {entry}\n{entry}: ret\n.data\n{} __imp_lookup\n", arch.word());
        let consumer_template = std::fs::read(f.cc("consumer-template", &consumer_source, arch)).unwrap();
        let mut variants = VARIANTS.to_vec();
        if arch == Arch::I386 {
            variants.push(DECORATED);
        }
        let mut routed: Vec<(Variant, Route)> = variants.iter().map(|&v| (v, Route::Loose)).collect();
        let archived = [
            "comma-public",
            "invalid-target",
            "invalid-public-ff",
            "invalid-decorated-target",
            "invalid-public-long",
            "invalid-target-long",
        ];
        for route in [Route::Archive, Route::Thin] {
            routed.extend(
                variants
                    .iter()
                    .filter(|v| archived.contains(&v.0) && !(frontend == Frontend::Gnu && v.0 == DECORATED.0))
                    .map(|&v| (v, route)),
            );
        }
        if frontend == Frontend::Lld {
            for route in [Route::FullLto, Route::ThinLto] {
                routed.extend(
                    variants
                        .iter()
                        .filter(|v| ["comma-public", "invalid-public-ff"].contains(&v.0))
                        .map(|&v| (v, route)),
                );
            }
        }
        let mut links = Links { f: &mut f, frontend, arch };
        for ((label, public, target, module, quoted, comment, renamed), route) in routed {
            if frontend == Frontend::Gnu && renamed.is_some() {
                continue;
            }
            let decorated = if label == DECORATED.0 { &b"@4"[..] } else { b"" };
            let f = &*links.f;
            let object = f.path("x.obj");
            std::fs::write(&object, rename_symbol(&template, b"implfunc", &[prefix, target, decorated].concat()))
                .unwrap();
            let input = match route {
                Route::Loose => object.clone(),
                Route::Archive | Route::Thin => {
                    let archive = f.path("provider.a");
                    let _ = std::fs::remove_file(&archive);
                    let flags = if route == Route::Thin { "rcsT" } else { "rcs" };
                    f.tool("llvm-ar", &[flags.as_ref(), archive.as_os_str(), object.as_os_str()]);
                    archive
                }
                Route::FullLto | Route::ThinLto => {
                    std::fs::write(f.path("lto.c"), "int foo(void) { return 11; }\n").unwrap();
                    let lto = if route == Route::FullLto { "-flto=full" } else { "-flto=thin" };
                    let target = format!("--target={}-pc-windows-msvc", arch.name());
                    f.tool("clang", &[target.as_str(), "-O2", lto, "-c", "lto.c", "-o", "x.obj"]);
                    object.clone()
                }
            };
            let imported_decoration = if frontend == Frontend::Lld { decorated } else { b"" };
            let consumer = rename_symbol(
                &consumer_template,
                b"__imp_lookup",
                &[b"__imp_", prefix, public, imported_decoration].concat(),
            );
            std::fs::write(f.path("consumer.obj"), consumer).unwrap();
            let public_spelling = if quoted { [b"\"", public, b"\""].concat() } else { public.to_vec() };
            let mut definition =
                [b"LIBRARY \"", module, b"\"\nEXPORTS\n", &public_spelling, b"=\"", target, b"\" @17"].concat();
            if let Some(renamed) = renamed {
                definition.extend([b" EXPORTAS \"", renamed, b"\""].concat());
            }
            definition.extend([b"\n", comment].concat());
            std::fs::write(f.path("x.def"), definition).unwrap();
            let expected = renamed.unwrap_or(public);
            let case = format!("{label} {route:?}");
            // GNU ld rejects an unquoted 0x80 in a public name.
            let accepted = !(frontend == Frontend::Gnu && label == "invalid-public-80");
            let want: &[u8] =
                if arch == Arch::Arm64 { b"\x60\x01\x80\x52\xc0\x03\x5f\xd6" } else { b"\xb8\x0b\0\0\0\xc3" };
            let dll_flags = links.dll_flags(&input);
            let consumer_flags = links.consumer_flags();
            for reference in [true, false] {
                let mut previous = None;
                for repeat in 0..3 {
                    links.run(reference, &dll_flags, repeat > 0, accepted, &case);
                    if !accepted {
                        continue;
                    }
                    let (dll, library) = links.products(reference);
                    let exports = dll.export_entries();
                    assert_eq!(exports.len(), 1, "{arch:?} {case}");
                    assert_eq!(exports[0].0, expected, "{arch:?} {case} reference={reference}");
                    let code = dll.at(exports[0].1);
                    assert_eq!(&dll.data[code..code + want.len()], want, "{arch:?} {case}: wrong export target");
                    let current = (dll.data, library);
                    if let Some(previous) = previous.replace(current.clone()) {
                        assert!(
                            previous == current,
                            "{frontend:?} {arch:?} {case} {repeat}: replayed DLL or library differs"
                        );
                    }
                    links.run(reference, &consumer_flags, repeat > 0, true, &case);
                    let imports = Image::read(&links.f.path("consumer.exe")).import_entries();
                    assert_eq!(imports[0], (module.to_vec(), expected.to_vec()), "{arch:?} {case}");
                }
            }
        }
        // Raw bytes and an actual replacement character must coexist.
        let f = &*links.f;
        let identities: [&[u8]; 3] = [b"a\xffb", b"a\x80b", "a\u{fffd}b".as_bytes()];
        let object = f.path("x.obj");
        std::fs::write(&object, rename_symbol(&template, b"implfunc", &[prefix, b"foo"].concat())).unwrap();
        let mut definition = b"LIBRARY \"x\xff.dll\"\nEXPORTS\n".to_vec();
        for (ordinal, name) in (17..).zip(identities) {
            definition.extend([b"\"", name, format!("\"=foo @{ordinal}\n").as_bytes()].concat());
        }
        std::fs::write(f.path("x.def"), definition).unwrap();
        let slots: String = (0..3).map(|index| format!("{} __imp_lookup{index}\n", arch.word())).collect();
        let multi = f.cc("multi", &format!(".text\n.globl {entry}\n{entry}: ret\n.data\n{slots}"), arch);
        let mut consumer = std::fs::read(multi).unwrap();
        for (index, name) in identities.iter().enumerate() {
            consumer = rename_symbol(
                &consumer,
                format!("__imp_lookup{index}").as_bytes(),
                &[b"__imp_", prefix, name].concat(),
            );
        }
        std::fs::write(f.path("consumer.obj"), consumer).unwrap();
        let mut sorted = identities.map(<[u8]>::to_vec);
        sorted.sort();
        let dll_flags = links.dll_flags(&object);
        let consumer_flags = links.consumer_flags();
        for reference in [true, false] {
            let mut previous = None;
            for repeat in 0..3 {
                links.run(reference, &dll_flags, repeat > 0, true, "raw-collision");
                let (dll, library) = links.products(reference);
                let names: Vec<_> = dll.export_entries().into_iter().map(|(name, _)| name).collect();
                assert_eq!(names, sorted, "{frontend:?} {arch:?}");
                let current = (dll.data, library);
                if let Some(previous) = previous.replace(current.clone()) {
                    assert!(previous == current, "{frontend:?} {arch:?} raw-collision {repeat}: replay differs");
                }
                links.run(reference, &consumer_flags, repeat > 0, true, "raw-collision");
                let mut imports = Image::read(&links.f.path("consumer.exe")).import_entries();
                imports.sort();
                let expected: Vec<_> = sorted.iter().map(|name| (b"x\xff.dll".to_vec(), name.clone())).collect();
                assert_eq!(imports, expected, "{frontend:?} {arch:?}");
            }
        }
    }
}

#[test]
fn def_byte_identities_reach_lld_link_dlls_and_consumers() {
    if available(&[]) {
        check(Frontend::Lld);
    }
}

#[test]
fn def_byte_identities_reach_gnu_ld_dlls_and_consumers() {
    if !available(&[]) {
        return;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: {} missing", gnu_ld().display());
        return;
    }
    check(Frontend::Gnu);
}
