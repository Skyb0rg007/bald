//! `--trace-symbol` reports the providers, archive selections, IR and
//! versioned references GNU ld 2.44 and LLD report, fresh and retained.

use bald_test_support_base::elf_core::{elf_x86_64_host, output_ok};
use bald_test_support_dynamic::elf_dynamic::clang_llvmgold_path;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::{gnu_ld, have};
use std::path::PathBuf;
use std::process::{Command, Output};

fn ready() -> bool {
    if !elf_x86_64_host() || !have(&["clang", "llvm-ar"]) {
        eprintln!("skipping: needs clang and llvm-ar on an x86-64 Linux ELF host");
        return false;
    }
    if !gnu_ld().is_file() {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return false;
    }
    true
}

/// (reference, bald) for GNU ld and LLD.
fn pairs(t: &AsmLinks) -> [(PathBuf, PathBuf); 2] {
    let [gnu, lld, bald_gnu, bald_lld] = t.gnu_lld_and_bald();
    [(gnu, bald_gnu), (lld, bald_lld)]
}

fn report(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stderr), String::from_utf8_lossy(&output.stdout))
}

fn stdout_then_stderr(output: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr))
}

/// `line` from the first position where `input_name` accepts an input name
/// followed by `: `.
fn from_input_name(line: &str, input_name: impl Fn(&str) -> bool) -> &str {
    (0..line.len()).find(|at| line.is_char_boundary(*at) && input_name(&line[*at..])).map_or(line, |at| &line[at..])
}

fn image_name(rest: &str) -> bool {
    rest.strip_prefix("image-").is_some_and(|name| {
        let digits = name.bytes().take_while(u8::is_ascii_digit).count();
        digits > 0 && name[digits..].starts_with(": ")
    })
}

/// `trace-<name>.o`, `trace.a(<member>)` or `image-<n>`, the
/// name not crossing `/`, `:` or a space.
fn traced_input(rest: &str) -> bool {
    if let Some(name) = rest.strip_prefix("trace-") {
        let run = name.bytes().take_while(|byte| !b"/: ".contains(byte)).count();
        return run > 2 && name[..run].ends_with(".o") && name[run..].starts_with(": ");
    }
    if let Some(member) = rest.strip_prefix("trace.a(") {
        return member.find(')').is_some_and(|close| member[close + 1..].starts_with(": "));
    }
    image_name(rest)
}

/// `trace-<name>.o`, optionally followed by ` (symbol from plugin)`, or
/// `image-<n>`, the name not crossing `/` or a space.
fn traced_ir_input(rest: &str) -> bool {
    if let Some(name) = rest.strip_prefix("trace-") {
        let run = name.bytes().take_while(|byte| !b"/ ".contains(byte)).count();
        return (3..=run).any(|end| {
            name[..end].ends_with(".o")
                && [" (symbol from plugin): ", ": "].iter().any(|suffix| name[end..].starts_with(suffix))
        });
    }
    image_name(rest)
}

/// `line` without bald's or GNU ld's program-name prefix.
fn without_tool_name(line: &str) -> &str {
    let line = line.strip_prefix("bald: ").unwrap_or(line);
    let gnu = format!("{}: ", gnu_ld().display());
    line.strip_prefix("ld: ").or_else(|| line.strip_prefix(gnu.as_str())).unwrap_or(line)
}

fn trace_lines(output: &Output) -> Vec<String> {
    report(output)
        .replace("bald: <internal>:", "<internal>:")
        .lines()
        .filter(|line| {
            ["definition of ", "reference to ", "lazy definition of "].iter().any(|event| {
                ["provider", "alias", "unused"].iter().any(|symbol| line.ends_with(&format!("{event}{symbol}")))
            })
        })
        .map(|line| from_input_name(line, traced_input).to_owned())
        .collect()
}

#[test]
fn current_providers_and_archive_selection_trace() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let entry = t.obj("trace-entry", ".text\n.globl _start\n_start:call provider\nret\n");
    let provider = t.obj("trace-provider", ".text\n.globl provider,alias\nprovider:ret\n.set alias,provider\n");
    let unused = t.obj("trace-unused", ".text\n.globl unused\nunused:ret\n");
    let weak = t.obj("trace-weak", ".text\n.weak provider\nprovider:ret\n");
    let weak_entry =
        t.obj("trace-weak-entry", ".text\n.globl _start\n.weak provider\n_start:lea provider(%rip),%rax\nret\n");
    let pack = || {
        output_ok(
            Command::new("llvm-ar").current_dir(t.path("")).args(["rcs", "trace.a", &provider, &unused]),
            "llvm-ar",
        )
    };
    pack();
    t.link_to_ok(&gnu_ld(), "image-1", &["-shared", "-soname", "provider.so", &provider], false);
    let rows: [&[&str]; 8] = [
        &[&entry, "trace.a"],
        &["trace.a", &entry],
        &["trace.a", &entry, "--undefined=provider"],
        &[&weak_entry, "trace.a"],
        &[&entry, &weak, "trace.a"],
        &[&entry, "--as-needed", "image-1"],
        &[&entry, "--no-as-needed", "image-1", &weak],
        &[&entry, &provider],
    ];
    for (personality, (reference, bald)) in pairs(&t).iter().enumerate() {
        for inputs in rows {
            if personality == 0 && inputs == ["trace.a", entry.as_str()] {
                // This row exercises LLD's backward archive extraction.
                continue;
            }
            for symbol in ["provider", "alias", "unused"] {
                let trace = format!("--trace-symbol={symbol}");
                let args = [&[trace.as_str()], inputs].concat();
                let expected = t.link(reference, &args);
                assert!(expected.status.success(), "{args:?}: {}", report(&expected));
                for _ in 0..2 {
                    let actual = t.link_to(bald, "traced", &[&args[..], &["--stats"]].concat(), true);
                    assert!(actual.status.success(), "{args:?}: {}", report(&actual));
                    assert_eq!(trace_lines(&actual), trace_lines(&expected), "{} {args:?}", bald.display());
                }
            }
        }
    }
    // A changed archive must report its current symbol table, not retained providers.
    std::fs::copy(t.path(&unused), t.path(&provider)).unwrap();
    pack();
    let [_, (_, bald_lld)] = pairs(&t);
    let result = t.link_to(&bald_lld, "traced", &["--trace-symbol=provider", "--stats", &entry, "trace.a"], true);
    assert!(!result.status.success());
    assert!(!trace_lines(&result).iter().any(|line| line.contains("definition of provider")), "{}", report(&result));
}

#[test]
fn versioned_ir_and_repeated_trace_requests() {
    if !ready() {
        return;
    }
    let Some(gold) = clang_llvmgold_path() else {
        eprintln!("skipping: clang's LLVMgold.so is not available");
        return;
    };
    let gold = gold.display().to_string();
    let t = AsmLinks::new();
    let entry = t.obj("trace-entry", ".text\n.globl _start\n_start:call provider\nret\n");
    t.write("versions.map", "V1 { global: provider; alias; };");
    for thin in [false, true] {
        let flags: &[&str] = if thin { &["-fPIC", "-flto=thin"] } else { &["-fPIC"] };
        let obj = t.compile(
            "clang",
            "trace-ir.c",
            flags,
            "int provider(void){return 42;} int alias(void) __attribute__((alias(\"provider\")));",
        );
        for (personality, (reference, bald)) in pairs(&t).iter().enumerate() {
            let mut prefix = vec!["-m", "elf_x86_64"];
            if personality == 0 && thin {
                prefix.extend(["-plugin", &gold]);
            }
            t.link_to_ok(
                reference,
                "image-1",
                &[&prefix[..], &["-shared", "--version-script=versions.map", &obj]].concat(),
                false,
            );
            for inputs in [[entry.as_str(), &obj], [entry.as_str(), "image-1"]] {
                let traces = ["--trace-symbol=provider", "--trace-symbol=provider", "--trace-symbol=alias"];
                let args = [&prefix[..], &traces, &inputs].concat();
                let results = [reference, bald].map(|linker| {
                    let output = t.link(linker, &args);
                    assert!(output.status.success(), "{} {args:?}: {}", linker.display(), report(&output));
                    stdout_then_stderr(&output)
                        .lines()
                        .filter(|line| {
                            ["definition of ", "reference to "].iter().any(|event| {
                                ["provider", "alias"].iter().any(|symbol| line.ends_with(&format!("{event}{symbol}")))
                            })
                        })
                        .map(|line| {
                            // Compare current occurrences; generated backend paths
                            // are implementation-specific temporary names.
                            let line = without_tool_name(line);
                            let line = if ["lto-llvm-", ".lto.", "/bald-lto-codegen-"]
                                .iter()
                                .any(|name| line.contains(name))
                            {
                                format!("<backend>: {}", line.split_once(": ").unwrap().1)
                            } else {
                                line.to_owned()
                            };
                            from_input_name(&line, traced_ir_input).to_owned()
                        })
                        .collect::<Vec<_>>()
                });
                assert_eq!(results[0], results[1], "thin {thin} {} {inputs:?}", bald.display());
            }
        }
    }
}

#[test]
fn explicit_versioned_references_keep_display_identity() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    let obj = t.obj("version-provider", ".text\n.globl provider\nprovider:ret\n");
    t.write("version.map", "V1 { global: provider; };");
    t.link_to_ok(&gnu_ld(), "provider.so", &["-shared", "--version-script=version.map", &obj], false);
    let entry = t.obj("version-entry", ".text\n.globl _start\n.symver need,provider@V1\n_start:call need\nret\n");
    for (reference, bald) in pairs(&t) {
        for symbols in [&["provider@V1"][..], &["provider@V1", "provider"], &["provider", "provider@V1"]] {
            let mut args: Vec<String> = symbols.iter().map(|name| format!("--trace-symbol={name}")).collect();
            args.extend([entry.clone(), "provider.so".to_owned()]);
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            let results = [&reference, &bald].map(|linker| {
                let output = t.link(linker, &args);
                assert!(output.status.success(), "{} {args:?}: {}", linker.display(), report(&output));
                stdout_then_stderr(&output)
                    .lines()
                    .filter(|line| line.contains("provider"))
                    .map(|line| without_tool_name(line).to_owned())
                    .collect::<Vec<_>>()
            });
            assert_eq!(results[0], results[1], "{} {symbols:?}", bald.display());
        }
    }
}
