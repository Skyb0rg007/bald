#![cfg(not(windows))]

//! Cold-link resolution across the spellings of a default-version symbol.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok, run};
use bald_test_support_base::elf_tools::readelf_stdout;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn link(t: &TestDir, objects: &[&Path], flags: &[&str]) -> (PathBuf, Output) {
    link_with(t, &bald_executable(), objects, flags)
}

fn link_with(t: &TestDir, linker: &Path, objects: &[&Path], flags: &[&str]) -> (PathBuf, Output) {
    let output = t.path("linked");
    let result = Command::new(linker)
        .env("BALD_CACHE", "0")
        .arg("--no-fork")
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(&output)
        .output()
        .unwrap();
    (output, result)
}

fn linked(t: &TestDir, objects: &[&Path], flags: &[&str]) -> PathBuf {
    let (path, result) = link(t, objects, flags);
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stderr)
    );
    path
}

fn entry(t: &mut TestDir, versioned: bool) -> PathBuf {
    t.obj(
        "entry.s",
        &format!(
            ".text\n.globl _start\n_start: call requested; mov %eax,%edi; mov $60,%eax; syscall\n{}",
            if versioned {
                ".symver requested,foo@V1\n"
            } else {
                ".set requested,foo\n"
            },
        ),
        &[],
    )
}

fn definition(t: &mut TestDir, name: &str, binding: &str, version: &str, value: u8) -> PathBuf {
    t.obj(
        name,
        &format!(
            ".section .text.{name},\"ax\",@progbits\n.{binding} impl_{value}\n\
             .type impl_{value},@function\nimpl_{value}: mov ${value},%eax; ret\n\
             .symver impl_{value},foo{version}\n",
        ),
        &[],
    )
}

#[test]
fn gc_follows_version_aliases_and_their_transitive_references() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let implementation = t.obj(
        "implementation.s",
        ".section .text.impl,\"ax\",@progbits\n.globl impl\n.type impl,@function\n\
         impl: jmp helper\n.symver impl,foo@@V1\n\
         .section .text.helper,\"ax\",@progbits\nhelper: mov $42,%eax; ret\n\
         .section .text.unused,\"ax\",@progbits\n.globl unused\nunused: ret\n",
        &[],
    );
    for versioned in [false, true] {
        let start = entry(&mut t, versioned);
        for threads in ["1", "4"] {
            let width = format!("--threads={threads}");
            let out = linked(&t, &[&start, &implementation], &["--gc-sections", &width]);
            assert_eq!(
                run(&out).status.code(),
                Some(42),
                "versioned={versioned}, threads={threads}"
            );
            assert!(!readelf_stdout(&["-Ws"], &out).contains(" unused"));
        }
    }
}

#[test]
fn default_version_obeys_strong_weak_and_first_definition_precedence() {
    if !elf_x86_64_host() {
        return;
    }
    for (version_binding, plain_binding, reverse, expected) in [
        ("globl", "weak", false, 42),
        ("globl", "weak", true, 42),
        ("weak", "globl", false, 7),
        ("weak", "globl", true, 7),
        ("weak", "weak", false, 42),
        ("weak", "weak", true, 7),
    ] {
        let mut t = TestDir::new();
        let start = entry(&mut t, false);
        let version = definition(&mut t, "version.s", version_binding, "@@V1", 42);
        let plain = t.obj(
            "plain.s",
            &format!(".text\n.{plain_binding} foo\n.type foo,@function\nfoo: mov $7,%eax; ret\n"),
            &[],
        );
        let objects = if reverse {
            [&start, &plain, &version]
        } else {
            [&start, &version, &plain]
        };
        for flags in [&[][..], &["--gc-sections"][..]] {
            let out = linked(&t, &objects.map(PathBuf::as_path), flags);
            assert_eq!(
                run(&out).status.code(),
                Some(expected),
                "{version_binding}, {plain_binding}, reverse={reverse}"
            );
        }
    }
}

#[test]
fn default_version_rejects_duplicate_strong_aliases() {
    if !elf_x86_64_host() {
        return;
    }
    for explicit in [false, true] {
        let mut t = TestDir::new();
        let start = entry(&mut t, explicit);
        let version = definition(&mut t, "version.s", "globl", "@@V1", 42);
        let other = if explicit {
            definition(&mut t, "other.s", "globl", "@V1", 7)
        } else {
            t.obj(
                "other.s",
                ".text\n.globl foo\n.type foo,@function\nfoo: mov $7,%eax; ret\n",
                &[],
            )
        };
        for reverse in [false, true] {
            let objects = if reverse {
                [&start, &other, &version]
            } else {
                [&start, &version, &other]
            };
            let (_, result) = link(&t, &objects.map(PathBuf::as_path), &[]);
            assert!(
                !result.status.success(),
                "accepted duplicate strong foo definitions"
            );
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(
                error.contains("foo") && error.contains("version.o") && error.contains("other.o"),
                "{error}"
            );
            let out = linked(
                &t,
                &objects.map(PathBuf::as_path),
                &["--allow-multiple-definition"],
            );
            assert_eq!(run(&out).status.code(), Some(if reverse { 7 } else { 42 }));
        }
    }
}

#[test]
fn hidden_version_alias_stays_local_under_interposition() {
    if !elf_x86_64_host() {
        return;
    }
    for explicit in [false, true] {
        let mut t = TestDir::new();
        let version = definition(&mut t, "version.s", "globl", "@@V1", 42);
        let reference = t.obj("reference.s", &format!(
            ".text\n.globl probe\n.type probe,@function\nprobe: jmp requested@PLT\n.hidden requested\n{}",
            if explicit { ".symver requested,foo@V1\n" } else { ".set requested,foo\n.hidden foo\n" },
        ), &[]);
        let map = t.path("versions.map");
        std::fs::write(&map, "V1 {};\n").unwrap();
        let library = linked(
            &t,
            &[&version, &reference],
            &["-shared", "--version-script", map.to_str().unwrap()],
        );
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
        assert!(
            !symbols.contains("foo"),
            "hidden alias escaped into .dynsym:\n{symbols}"
        );
        let main = t.path("main.c");
        std::fs::write(
            &main,
            "extern int probe(void); int foo(void) {return 99;} int main(void) {return probe();}\n",
        )
        .unwrap();
        let exe = t.path("main");
        output_ok(
            Command::new("cc")
                .arg("-Wl,-E")
                .arg(&main)
                .arg(&library)
                .arg("-o")
                .arg(&exe),
            "cc",
        );
        assert_eq!(run(&exe).status.code(), Some(42));
    }
}

#[test]
fn version_alias_cannot_hide_a_tls_type_mismatch() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let version = definition(&mut t, "version.s", "globl", "@@V1", 42);
    let reference = t.obj(
        "tls.s",
        ".text\n.globl _start\n_start: mov foo@tpoff,%eax\n.type foo,@tls_object\n",
        &[],
    );
    let (_, result) = link(&t, &[&reference, &version], &[]);
    assert!(
        !result.status.success(),
        "accepted TLS reference to a non-TLS version definition"
    );
    let error = String::from_utf8_lossy(&result.stderr);
    assert!(
        error.contains("TLS") && error.contains("mismatch"),
        "{error}"
    );
}

#[test]
fn competing_version_definitions_preserve_both_tls_constraints() {
    if !elf_x86_64_host() {
        return;
    }
    for default_tls in [false, true] {
        let mut t = TestDir::new();
        let normal = definition(
            &mut t,
            "normal.s",
            "globl",
            if default_tls { "@V1" } else { "@@V1" },
            42,
        );
        let tls = t.obj(
            "tls.s",
            &format!(
                ".section .tdata,\"awT\",@progbits\n.weak storage\n\
                 .type storage,@tls_object\nstorage: .long 7\n.symver storage,foo{}V1\n",
                if default_tls { "@@" } else { "@" },
            ),
            &[],
        );
        let map = t.path("versions.map");
        std::fs::write(&map, "V1 {};\n").unwrap();
        for objects in [
            [normal.as_path(), tls.as_path()],
            [tls.as_path(), normal.as_path()],
        ] {
            let (_, result) = link(
                &t,
                &objects,
                &["-shared", "--version-script", map.to_str().unwrap()],
            );
            assert!(
                !result.status.success(),
                "accepted incompatible versioned TLS definitions"
            );
            let error = String::from_utf8_lossy(&result.stderr);
            assert!(
                error.contains("TLS")
                    && error.contains("mismatch")
                    && error.contains("tls.o")
                    && error.contains("normal.o"),
                "{error}"
            );
        }
    }
}

#[test]
fn explicit_and_default_definitions_of_one_version_obey_gnu_precedence() {
    if !elf_x86_64_host() {
        return;
    }
    for (default_binding, explicit_binding, reverse, expected) in [
        ("globl", "weak", false, 42),
        ("globl", "weak", true, 42),
        ("weak", "globl", false, 7),
        ("weak", "globl", true, 7),
        ("weak", "weak", false, 42),
        ("weak", "weak", true, 7),
    ] {
        let mut t = TestDir::new();
        let default = definition(&mut t, "default.s", default_binding, "@@V1", 42);
        let explicit = definition(&mut t, "explicit.s", explicit_binding, "@V1", 7);
        let independent = default_binding == "weak" && explicit_binding == "weak" && reverse;
        for requested_version in [false, true] {
            let start = entry(&mut t, requested_version);
            let objects = if reverse {
                [&start, &explicit, &default]
            } else {
                [&start, &default, &explicit]
            };
            for flags in [&[][..], &["--gc-sections"][..]] {
                let out = linked(&t, &objects.map(PathBuf::as_path), flags);
                assert_eq!(
                    run(&out).status.code(),
                    Some(if independent && !requested_version {
                        42
                    } else {
                        expected
                    }),
                    "{default_binding}, {explicit_binding}, reverse={reverse}, versioned={requested_version}"
                );
            }
        }
        // The winning body must also be exported under its default version,
        // including when it came from the single-@ spelling.
        let map = t.path("versions.map");
        std::fs::write(&map, "V1 {};\n").unwrap();
        let objects = if reverse {
            [&explicit, &default]
        } else {
            [&default, &explicit]
        };
        let library = linked(
            &t,
            &objects.map(PathBuf::as_path),
            &["-shared", "--version-script", map.to_str().unwrap()],
        );
        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &library);
        assert_eq!(symbols.matches(" foo@@V1").count(), 1, "{symbols}");
        assert_eq!(
            symbols.matches(" foo@V1").count(),
            usize::from(independent),
            "{symbols}"
        );
        let main = t.path("main.c");
        std::fs::write(
            &main,
            "extern int foo(void); int main(void) {return foo();}\n",
        )
        .unwrap();
        let exe = t.path("main");
        output_ok(
            Command::new("cc")
                .arg(&main)
                .arg(&library)
                .arg("-o")
                .arg(&exe),
            "cc",
        );
        assert_eq!(
            run(&exe).status.code(),
            Some(if independent { 42 } else { expected })
        );
    }
}

#[test]
fn plain_definitions_before_and_after_a_weak_default_bind_in_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let default = definition(&mut t, "default.s", "weak", "@@V1", 42);
    for explicit_binding in ["globl", "weak"] {
        let explicit = definition(&mut t, "explicit.s", explicit_binding, "@V1", 7);
        let plain = t.obj(
            "plain.s",
            ".text\n.globl foo\n.type foo,@function\nfoo: mov $11,%eax; ret\n",
            &[],
        );
        for versioned in [false, true] {
            let start = entry(&mut t, versioned);
            let out = linked(&t, &[&start, &plain, &default, &explicit], &[]);
            assert_eq!(
                run(&out).status.code(),
                Some(if !versioned {
                    11
                } else if explicit_binding == "weak" {
                    42
                } else {
                    7
                })
            );
            // Installing the default before the other definitions makes all
            // its aliases compete, including a later plain winner.
            let objects: [&Path; 4] = [&start, &default, &explicit, &plain];
            if explicit_binding == "globl" {
                let (_, result) = link(&t, &objects, &[]);
                assert!(
                    !result.status.success(),
                    "accepted conflicting strong aliases"
                );
                let out = linked(&t, &objects, &["--allow-multiple-definition"]);
                assert_eq!(run(&out).status.code(), Some(7));
            } else {
                let out = linked(&t, &objects, &["--gc-sections"]);
                assert_eq!(run(&out).status.code(), Some(11));
            }
        }
    }
}

#[test]
fn lld_keeps_explicit_and_default_definitions_independent() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let default = definition(&mut t, "default.s", "globl", "@@V1", 42);
    let explicit = definition(&mut t, "explicit.s", "globl", "@V1", 7);
    for versioned in [false, true] {
        let start = entry(&mut t, versioned);
        let (out, result) = link_with(&t, &linker, &[&start, &default, &explicit], &[]);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            run(&out).status.code(),
            Some(if versioned { 7 } else { 42 })
        );
    }
}

#[test]
fn muldefs_allows_two_default_versions_and_keeps_input_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let first = definition(&mut t, "first.s", "globl", "@@V1", 42);
    let second = definition(&mut t, "second.s", "globl", "@@V2", 7);
    let start = entry(&mut t, false);
    for reverse in [false, true] {
        let objects = if reverse {
            [&start, &second, &first]
        } else {
            [&start, &first, &second]
        };
        let out = linked(
            &t,
            &objects.map(PathBuf::as_path),
            &["--allow-multiple-definition"],
        );
        assert_eq!(run(&out).status.code(), Some(if reverse { 7 } else { 42 }));
    }
}

#[test]
fn version_definition_orders_match_gnu_ld() {
    if !elf_x86_64_host() {
        return;
    }
    let Ok(version) = Command::new("ld").arg("--version").output() else {
        eprintln!("skipping: GNU ld required for version-binding differential cases");
        return;
    };
    if !String::from_utf8_lossy(&version.stdout).starts_with("GNU ld") {
        eprintln!("skipping: GNU ld required for version-binding differential cases");
        return;
    }
    let mut t = TestDir::new();
    let start = t.obj("checksum.s", ".text\n.globl _start\n_start: call foo\n mov %eax,%ebx\n shl $4,%ebx\n call version_ref\n add %eax,%ebx\n mov %ebx,%edi\n mov $60,%eax\n syscall\n.symver version_ref,foo@V1\n", &[]);
    let defaults = [
        definition(&mut t, "default-strong.s", "globl", "@@V1", 2),
        definition(&mut t, "default-weak.s", "weak", "@@V1", 2),
    ];
    let explicit = [
        definition(&mut t, "explicit-strong.s", "globl", "@V1", 3),
        definition(&mut t, "explicit-weak.s", "weak", "@V1", 3),
    ];
    let plain = [
        t.obj(
            "plain-strong.s",
            ".text\n.globl foo\nfoo: mov $5,%eax; ret\n",
            &[],
        ),
        t.obj(
            "plain-weak.s",
            ".text\n.weak foo\nfoo: mov $5,%eax; ret\n",
            &[],
        ),
    ];
    let reference = t.path("reference");
    for default in &defaults {
        for explicit in &explicit {
            for plain in [None, Some(&plain[0]), Some(&plain[1])] {
                let permutations: &[&[usize]] = if plain.is_some() {
                    &[
                        &[0, 1, 2],
                        &[0, 2, 1],
                        &[1, 0, 2],
                        &[1, 2, 0],
                        &[2, 0, 1],
                        &[2, 1, 0],
                    ]
                } else {
                    &[&[0, 1], &[1, 0]]
                };
                let mut definitions = vec![default.as_path(), explicit.as_path()];
                definitions.extend(plain.map(PathBuf::as_path));
                for order in permutations {
                    let objects: Vec<&Path> = std::iter::once(start.as_path())
                        .chain(order.iter().map(|&index| definitions[index]))
                        .collect();
                    for flags in [&[][..], &["--allow-multiple-definition"][..]] {
                        let expected = Command::new("ld")
                            .args(flags)
                            .args(&objects)
                            .arg("-o")
                            .arg(&reference)
                            .output()
                            .unwrap();
                        let (actual, result) = link(&t, &objects, flags);
                        assert_eq!(
                            result.status.success(),
                            expected.status.success(),
                            "{objects:?} {flags:?}: {}",
                            String::from_utf8_lossy(&result.stderr)
                        );
                        if expected.status.success() {
                            assert_eq!(
                                run(&actual).status.code(),
                                run(&reference).status.code(),
                                "{objects:?} {flags:?}"
                            );
                        }
                    }
                }
            }
        }
    }
}
