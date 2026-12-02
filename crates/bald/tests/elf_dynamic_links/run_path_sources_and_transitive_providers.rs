//! Run paths from `-rpath` sequences and `LD_RUN_PATH`, and the search for
//! a shared library's own dependency through `-rpath-link`, `-rpath`, `-L`
//! and the environment, against GNU ld 2.44 and LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use std::path::Path;
use std::process::{Command, Output};

/// Link flags and the environment they run in.
type Case<'a> = (&'a [&'a str], &'a [(&'a str, &'a str)]);

/// `linker <args>` in the directory without the caller's `LD_RUN_PATH`,
/// with `env`; bald runs with `--no-fork`.
fn run(t: &AsmLinks, linker: &Path, args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut command = Command::new(linker);
    if linker.starts_with(t.path("")) {
        command.arg("--no-fork");
    }
    command.current_dir(t.path("")).env_remove("LD_RUN_PATH").env("BALD_CACHE", "0").envs(env.iter().copied());
    let output = command.args(args).output().unwrap();
    assert!(output.status.success(), "{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&output.stderr));
    output
}

/// `DT_RPATH` (15) and `DT_RUNPATH` (29) entries of `output`, in order.
fn run_paths(t: &AsmLinks, output: &str) -> Vec<(u64, String)> {
    let image = Image::read(&t.path(output));
    let dynamic = image.expect(".dynamic");
    let strings = image.contents(&image.sections[dynamic.link as usize]);
    image
        .contents(dynamic)
        .as_chunks::<16>()
        .0
        .iter()
        .map(|entry| {
            (u64::from_le_bytes(entry[..8].try_into().unwrap()), u64::from_le_bytes(entry[8..].try_into().unwrap()))
        })
        .filter(|(tag, _)| matches!(tag, 15 | 29))
        .map(|(tag, at)| {
            let name = strings[at as usize..].split(|byte| *byte == 0).next().unwrap();
            (tag, String::from_utf8_lossy(name).into_owned())
        })
        .collect()
}

#[test]
fn run_paths_match_references_across_sequences_fallbacks_and_warm_links() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let obj = t.obj("shared", ".data\n.globl marker\nmarker: .long 1\n");
    let sequences: [&[&str]; 12] = [
        &[],
        &[""],
        &["a"],
        &["a::b"],
        &[":"],
        &["a", "a"],
        &["a:b", "b"],
        &["a:b", "a"],
        &["a", ""],
        &["", "a"],
        &["a", "", "b"],
        &["a", "b", "a"],
    ];
    let cache = t.path("cache");
    let cache = cache.to_str().unwrap();
    let mut differences = Vec::new();
    for [reference, candidate] in t.pairs() {
        for dtags in ["--disable-new-dtags", "--enable-new-dtags"] {
            for sequence in sequences {
                let mut flags = vec!["-shared", dtags];
                flags.extend(sequence.iter().flat_map(|item| ["-rpath", item]));
                flags.push(&obj);
                for fallback in [None, Some(""), Some(":env::other:"), Some("changed")] {
                    let env: Vec<(&str, &str)> = fallback.map(|value| ("LD_RUN_PATH", value)).into_iter().collect();
                    run(&t, &reference, &[&flags[..], &["-o", "reference"]].concat(), &env);
                    let expected = run_paths(&t, "reference");
                    let warm = [&env[..], &[("BALD_CACHE", cache)]].concat();
                    for repeated in [false, true] {
                        let result = run(&t, &candidate, &[&flags[..], &["--stats", "-o", "retained"]].concat(), &warm);
                        let actual = run_paths(&t, "retained");
                        if actual != expected {
                            differences.push((candidate.clone(), dtags, sequence, fallback, actual, expected.clone()));
                        }
                        if repeated {
                            assert!(String::from_utf8_lossy(&result.stderr).contains("null-link:"), "{sequence:?}");
                        }
                    }
                    let retained = std::fs::read(t.path("retained")).unwrap();
                    run(&t, &candidate, &[&flags[..], &["-o", "retained"]].concat(), &env);
                    assert!(std::fs::read(t.path("retained")).unwrap() == retained, "{sequence:?} {fallback:?}");
                }
            }
        }
    }
    assert!(differences.is_empty(), "{differences:#?}");
}

/// GNU ld 2.44 defaults to `DT_RPATH`, which outranks `LD_LIBRARY_PATH`;
/// `--enable-new-dtags` keeps the runtime search on the good provider, so
/// running tests the link without confusing link-time paths.
#[test]
fn transitive_providers_are_found_from_the_same_search_sources_as_gnu() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let gnu = bald_test_support_host_tools::gnu_ld();
    let entry = t.obj("main", ".text\n.globl _start\n_start: call parent\nmov %eax,%edi\nmov $60,%eax\nsyscall\n");
    let parent = t.obj("parent", ".text\n.globl parent\nparent: jmp dep@PLT\n");
    let good = t.obj("good", ".text\n.globl dep\ndep: mov $11,%eax\nret\n");
    let bad = t.obj("bad", ".text\n.globl other\nother: ret\n");
    for (folder, obj) in [("a", &good), ("b", &bad)] {
        std::fs::create_dir(t.path(folder)).unwrap();
        run(&t, &gnu, &["-shared", "-soname", "libdep.so", obj, "-o", &format!("{folder}/libdep.so")], &[]);
    }
    std::fs::copy(t.path("b/libdep.so"), t.path("libdep.so")).unwrap();
    run(
        &t,
        &gnu,
        &["-shared", "-soname", "libparent.so", &parent, "--no-as-needed", "-La", "-ldep", "-o", "libparent.so"],
        &[],
    );
    let cases: [Case; 10] = [
        (&["-rpath-link", "a", "-rpath", "b"], &[]),
        (&["-rpath-link", "b", "-rpath", "a"], &[]),
        (&[], &[("LD_RUN_PATH", "a")]),
        (&["-rpath", "b"], &[("LD_RUN_PATH", "a")]),
        (&[], &[("LD_LIBRARY_PATH", "a")]),
        (&[], &[("LD_RUN_PATH", ":a")]),
        (&[], &[("LD_RUN_PATH", "a:")]),
        (&["-rpath-link", ":a"], &[]),
        (&["-rpath-link", "a:"], &[]),
        (&["-La"], &[]),
    ];
    let runtime = format!("{}:{}", t.path("a").display(), t.path("").display());
    for (flags, env) in cases {
        let mut outcomes = Vec::new();
        for linker in [gnu.clone(), t.bald("ld.bfd")] {
            let mut command = Command::new(&linker);
            if linker == t.bald("ld.bfd") {
                command.arg("--no-fork");
            }
            let args = [&["--enable-new-dtags", "-dynamic-linker", "/lib64/ld-linux-x86-64.so.2"], flags].concat();
            let linked = command
                .current_dir(t.path(""))
                .env_remove("LD_RUN_PATH")
                .env("BALD_CACHE", "0")
                .envs(env.iter().copied())
                .args(args)
                .args([&entry, "libparent.so", "-o", "transitive"])
                .output()
                .unwrap();
            outcomes.push(linked.status.success());
            if linked.status.success() {
                let ran = Command::new(t.path("transitive"))
                    .current_dir(t.path(""))
                    .envs(env.iter().copied())
                    .env("LD_LIBRARY_PATH", &runtime)
                    .output()
                    .unwrap();
                assert_eq!(ran.status.code(), Some(11), "{} {flags:?} {env:?}", linker.display());
            }
        }
        assert_eq!(outcomes[0], outcomes[1], "{flags:?} {env:?}: {outcomes:?}");
    }
}
