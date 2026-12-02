#![cfg(target_os = "linux")]
//! Archive demand observes which `--as-needed` DSOs a link actually keeps,
//! compared with GNU ld 2.44 and LLD by symbols, `DT_NEEDED` and the program's
//! exit status.

use bald_test_support_base::elf_core::elf_x86_64_host;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::gnu_ld;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;
use std::process::Command;

const LOADER: &str = "--dynamic-linker=/lib64/ld-linux-x86-64.so.2";
const EXIT: &str = "mov %eax,%edi; mov $60,%eax; syscall\n";

/// Whether `extracted` is defined, the sorted `DT_NEEDED` names, and the
/// exit status.
type Observation = (bool, Vec<String>, Option<i32>);

fn assemble(t: &AsmLinks, name: &str, source: &str) {
    t.write(&format!("{name}.s"), source);
    t.tool("as", &[&format!("{name}.s"), "-o", &format!("{name}.o")]);
}

fn shared(t: &AsmLinks, name: &str, inputs: &[&str]) {
    t.tool(gnu_ld(), &[&["-shared", "-soname", name], inputs, &["-o", name]].concat());
}

/// `libprovider.so` (`foo` returns 7, `bar` 99); `libuser.so` and its
/// dependency-free twin `libfree.so`, whose `user` calls `foo`;
/// `libmember.a`, whose `foo` returns 42 beside `extracted`; and
/// `libcaller.a`, whose `caller` calls `foo`.
fn setup() -> Option<AsmLinks> {
    if !elf_x86_64_host() || !gnu_ld().is_file() {
        eprintln!("skipping: needs GNU ld 2.44 on an x86-64 Linux ELF host");
        return None;
    }
    let t = AsmLinks::new();
    assemble(
        &t,
        "provider",
        ".text\n.globl foo,bar\n.type foo,@function\nfoo: mov $7,%eax; ret\n.type bar,@function\nbar: mov $99,%eax; ret\n",
    );
    shared(&t, "libprovider.so", &["provider.o"]);
    assemble(&t, "user", ".text\n.globl user\n.type user,@function\nuser: jmp foo@PLT\n");
    shared(&t, "libuser.so", &["user.o", "libprovider.so"]);
    shared(&t, "libfree.so", &["user.o"]);
    assemble(
        &t,
        "member",
        ".text\n.globl foo\n.type foo,@function\nfoo: mov $42,%eax; ret\n.globl extracted\n.set extracted,23\n",
    );
    t.archive("libmember", &["member.o"]);
    assemble(&t, "caller", ".text\n.globl caller\ncaller: jmp foo@PLT\n");
    t.archive("libcaller", &["caller.o"]);
    Some(t)
}

fn run(t: &AsmLinks) -> (Option<i32>, String) {
    let output =
        Command::new(t.path("out")).current_dir(t.path("")).env("LD_LIBRARY_PATH", t.path("")).output().unwrap();
    (output.status.code(), String::from_utf8_lossy(&output.stderr).into_owned())
}

fn observe(t: &AsmLinks) -> Observation {
    let symbols = t.readelf("-sW");
    let extracted = symbols.lines().any(|line| line.split_whitespace().last() == Some("extracted"));
    let mut needed: Vec<String> = t
        .readelf("-dW")
        .lines()
        .filter(|line| line.contains("(NEEDED)"))
        .map(|line| line.split('[').nth(1).unwrap().split(']').next().unwrap().to_owned())
        .collect();
    needed.sort();
    let (code, stderr) = run(t);
    if code == Some(127) {
        assert!(stderr.contains("undefined symbol: foo"), "{stderr}");
    } else {
        assert!(matches!(code, Some(7 | 23 | 42)), "{code:?}: {stderr}");
    }
    (extracted, needed, code)
}

/// LLD intentionally permits the unresolved shared reference of
/// `libfree.so` when an `--as-needed` `libprovider.so` comes first.
#[test]
fn archive_demand_follows_as_needed_activation_in_every_order_and_personality() {
    let Some(t) = setup() else { return };
    let lld = reference_lld_path(Flavor::LdLld);
    let pairs: [(PathBuf, PathBuf); 2] = [(gnu_ld(), t.bald("ld.bfd")), (lld.clone(), t.bald("ld.lld"))];
    for source in ["direct", "archive", "dso-needed", "dso-free", "dso-dropped", "dso-retained"] {
        let call = match source {
            "direct" => "foo",
            "archive" => "caller",
            _ => "user",
        };
        let mut code = if source == "dso-dropped" { "mov $23,%eax".to_owned() } else { format!("call {call}@PLT") };
        if source == "dso-retained" {
            code = format!("call bar@PLT\n{code}");
        }
        assemble(&t, "main", &format!(".text\n.globl _start\n_start:\n{code}\n{EXIT}"));
        let mut inputs = vec!["main.o"];
        if source == "archive" {
            inputs.push("libcaller.a");
        }
        if source.starts_with("dso") {
            if source == "dso-dropped" {
                inputs.push("--as-needed");
            }
            inputs.extend([if source == "dso-free" { "libfree.so" } else { "libuser.so" }, "--no-as-needed"]);
        }
        for as_needed in [false, true] {
            for provider_first in [false, true] {
                for grouped in [false, true] {
                    let provider = [if as_needed { "--as-needed" } else { "--no-as-needed" }, "libprovider.so"];
                    let mut tail: Vec<&str> = if provider_first {
                        [&provider[..], &["libmember.a"]].concat()
                    } else {
                        [&["libmember.a"][..], &provider].concat()
                    };
                    if grouped {
                        tail = [&["--start-group"][..], &tail, &["--end-group"]].concat();
                    }
                    let args = [&[LOADER][..], &inputs, &tail].concat();
                    for (reference, candidate) in &pairs {
                        t.link_ok(reference, &args);
                        let expected = observe(&t);
                        if expected.2 == Some(127) {
                            assert_eq!((reference, source, as_needed, provider_first), (&lld, "dso-free", true, true));
                        }
                        for (threads, warm) in [
                            ("--threads=1", false),
                            ("--threads=4", false),
                            ("--threads=1", true),
                            ("--threads=1", true),
                        ] {
                            let own = [&[threads, "--why-extract=why.txt"][..], &args].concat();
                            t.link_to_ok(candidate, "out", &own, warm);
                            let found = observe(&t);
                            let why = format!(
                                "{source} as_needed={as_needed} first={provider_first} grouped={grouped} {} {threads} warm={warm}",
                                reference.display()
                            );
                            assert_eq!(found, expected, "{why}");
                            if found.0 {
                                assert!(std::fs::read_to_string(t.path("why.txt")).unwrap().contains("foo"), "{why}");
                            }
                        }
                    }
                }
            }
        }
    }
}

/// `libuser.so` -> `libprovider.so` -> `libuser.so` is an actual `DT_NEEDED`
/// cycle, and the archive introduces activation's only demand after both
/// conditional providers. An ungrouped GNU link can reject a provider met too
/// early, so rejection is compared too.
#[test]
fn a_needed_cycle_and_an_archive_activated_provider_match_gnu() {
    let Some(t) = setup() else { return };
    shared(&t, "libprovider.so", &["provider.o", "--no-as-needed", "libuser.so"]);
    assemble(&t, "activation", ".text\n.globl activation\n.type activation,@function\nactivation: mov $42,%eax; ret\n");
    shared(&t, "libactivation.so", &["activation.o"]);
    assemble(
        &t,
        "member",
        ".text\n.globl foo\n.type foo,@function\nfoo: jmp activation@PLT\n.globl extracted\n.set extracted,23\n",
    );
    std::fs::remove_file(t.path("libmember.a")).unwrap();
    t.archive("libmember", &["member.o"]);
    assemble(&t, "main", &format!(".text\n.globl _start\n_start: call user@PLT\n{EXIT}"));
    let linkers = [gnu_ld(), t.bald("ld.bfd")];
    for grouped in [false, true] {
        for order in [["libprovider.so", "libactivation.so"], ["libactivation.so", "libprovider.so"]] {
            let mut tail = [&["--as-needed"][..], &order, &["libmember.a"]].concat();
            if grouped {
                tail = [&["--start-group"][..], &tail, &["--end-group"]].concat();
            }
            let args = [&[LOADER, "main.o", "libuser.so"][..], &tail].concat();
            let results: Vec<Option<Observation>> = linkers
                .iter()
                .map(|linker| {
                    let own = if linker == &gnu_ld() { args.clone() } else { [&["--threads=1"][..], &args].concat() };
                    let output = t.link(linker, &own);
                    assert!(!String::from_utf8_lossy(&output.stderr).contains("panicked"));
                    output.status.success().then(|| observe(&t))
                })
                .collect();
            assert_eq!(results[0], results[1], "grouped={grouped} {order:?}");
        }
    }
}

#[test]
fn another_kept_shadowing_library_still_suppresses_extraction() {
    let Some(t) = setup() else { return };
    assemble(&t, "second", ".text\n.globl foo\n.type foo,@function\nfoo: mov $11,%eax; ret\n");
    shared(&t, "libsecond.so", &["second.o"]);
    assemble(&t, "main", &format!(".text\n.globl _start\n_start: call user@PLT\n{EXIT}"));
    for libraries in [["libprovider.so", "libsecond.so"], ["libsecond.so", "libprovider.so"]] {
        let mut expected = None;
        for linker in [gnu_ld(), t.bald("ld.bfd")] {
            let own: &[&str] = if linker == gnu_ld() { &[] } else { &["--threads=4"] };
            let args = [own, &[LOADER, "main.o", "libuser.so", "--as-needed"], &libraries, &["libmember.a"]].concat();
            t.link_ok(&linker, &args);
            let found = (t.readelf("-sW").contains("extracted"), t.needs("libsecond.so"), run(&t).0);
            assert!(!found.0, "{libraries:?} {}", linker.display());
            assert!(matches!(found.2, Some(7 | 11)), "{found:?}");
            assert_eq!(*expected.get_or_insert(found), found, "{libraries:?} {}", linker.display());
        }
    }
}
