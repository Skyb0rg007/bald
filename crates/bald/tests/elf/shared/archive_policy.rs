//! Reduced PyTorch/ClickHouse export mismatches from the Mold README corpus.
use super::*;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn audit_archive_policy(dso_provider: bool, visibility: &str) {
    if !elf_x86_64_host() {
        eprintln!("skipping: requires x86-64 Linux and a C compiler");
        return;
    }
    let mut t = TestDir::new();
    let entry = t.obj(
        "entry.c",
        "int anchor(void); int entry(void) { return anchor(); }",
        &["-fPIC"],
    );
    let anchor = t.obj(
        "anchor.c",
        "int choose(void); int anchor(void) { return choose(); }",
        &["-fPIC"],
    );
    let early = t.obj(
        "early.c",
        "int choose(void) { return 11; } int companion = 1;",
        &["-fPIC"],
    );
    let late = t.obj(
        "late.c",
        &format!(
            "__attribute__((visibility(\"{visibility}\"))) int choose(void) {{ return 22; }}\n\
         __attribute__((visibility(\"{visibility}\"))) int companion = 2;"
        ),
        &["-fPIC"],
    );
    let early_archive = t.archive("libearly.a", &[&early], "rcs");
    let late_archive = if dso_provider {
        t.archive("liblate.a", &[&anchor], "rcs")
    } else {
        t.archive("liblate.a", &[&anchor, &late], "rcs")
    };
    let provider = t.path("libprovider.so");
    checked(
        Command::new("ld.bfd")
            .args(["-shared", "-soname", "libprovider.so", "-o"])
            .arg(&provider)
            .arg(&early),
    );
    let inputs = if dso_provider {
        vec![entry, early_archive, late_archive, provider]
    } else {
        vec![entry, early_archive, late_archive]
    };
    let bald_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &bald_lld).unwrap();
    let output = t.path("libpolicy.so");
    let main = t.obj(
        "main.c",
        "int entry(void); int main(void) { return entry(); }",
        &[],
    );
    let runner = t.path("runner");
    for lld in [false, true] {
        let reference = if lld {
            reference_lld_path(Flavor::LdLld)
        } else {
            PathBuf::from("ld.bfd")
        };
        let args = [
            "-shared",
            "-soname",
            "libpolicy.so",
            "-rpath",
            "$ORIGIN",
            "-o",
        ];
        checked(
            Command::new(reference)
                .args(args)
                .arg(&output)
                .args(&inputs),
        );
        let expected_exports = lld || (!dso_provider && visibility == "default");
        let expected_value = if lld || dso_provider { 11 } else { 22 };
        assert_eq!(
            dynsym_defines(&readelf_ok(&["--dyn-syms", "--wide"], &output), "choose"),
            expected_exports
        );
        checked(
            Command::new("cc")
                .arg(&main)
                .arg(&output)
                .arg("-Wl,-rpath,$ORIGIN")
                .arg(format!("-Wl,-rpath-link,{}", t.dir.path().display()))
                .arg("-o")
                .arg(&runner),
        );
        assert_eq!(run(&runner).status.code(), Some(expected_value));
        std::fs::remove_file(&output).unwrap();
        let mut fresh_bytes = None;
        for no_fork in [false, true] {
            for reuse in [false, true] {
                if reuse {
                    let size = std::fs::metadata(&output).unwrap().len() as usize;
                    std::fs::write(&output, vec![0xa5; size]).unwrap();
                } else if output.exists() {
                    std::fs::remove_file(&output).unwrap();
                }
                let mut command = Command::new(if lld {
                    bald_lld.clone()
                } else {
                    bald_executable()
                });
                command
                    .env("BALD_CACHE", "off")
                    .args(args)
                    .arg(&output)
                    .args(&inputs);
                if no_fork {
                    command.arg("--no-fork");
                }
                checked(&mut command);
                let symbols = readelf_ok(&["--dyn-syms", "--wide"], &output);
                for name in ["choose", "companion"] {
                    assert_eq!(
                        dynsym_defines(&symbols, name),
                        expected_exports,
                        "{visibility} dso={dso_provider} lld={lld} no-fork={no_fork} reuse={reuse}: {name}"
                    );
                }
                assert_eq!(run(&runner).status.code(), Some(expected_value));
                let bytes = std::fs::read(&output).unwrap();
                if let Some(expected) = &fresh_bytes {
                    assert_eq!(&bytes, expected, "fork/reuse changed the linked image");
                } else {
                    fresh_bytes = Some(bytes);
                }
            }
        }
        std::fs::remove_file(&output).unwrap();
    }
}

#[test]
fn internal_archive_provider_follows_driver_policy() {
    audit_archive_policy(false, "internal");
}

#[test]
fn hidden_archive_provider_follows_driver_policy() {
    audit_archive_policy(false, "hidden");
}

#[test]
fn public_archive_provider_changes_implementation_without_changing_exports() {
    audit_archive_policy(false, "default");
}

#[test]
fn earlier_archive_and_later_dso_follow_driver_policy() {
    audit_archive_policy(true, "default");
}

/// Nested immediate references must precede an already pending sibling.
/// Taking a before b causes a strong-definition collision; correct LLD order
/// takes b's a, with the same extraction causes for both execution modes.
#[test]
fn ld_lld_nested_members_preserve_depth_first_causes() {
    if !elf_x86_64_host() {
        eprintln!("skipping: requires x86-64 Linux assembly and execution");
        return;
    }
    let mut t = TestDir::new();
    let sources = [
        ("a.s", ".globl a\na: mov $1, %eax\nret\n"),
        ("b.s", ".globl b, a\nb: ret\na: mov $2, %eax\nret\n"),
        ("x.s", ".globl x\nx: mov $3, %eax\nret\n"),
        ("d.s", ".globl d\nd: call b\njmp x\n"),
        ("c.s", ".globl c\nc: call d\njmp a\n"),
    ];
    for (name, text) in sources {
        t.obj(
            name,
            &format!(".text\n{text}.section .note.GNU-stack,\"\",@progbits\n"),
            &[],
        );
    }
    t.archive(
        "nested.a",
        &[
            &t.path("a.o"),
            &t.path("b.o"),
            &t.path("x.o"),
            &t.path("d.o"),
            &t.path("c.o"),
        ],
        "rcs",
    );
    t.obj("main.s", ".text\n.globl _start\n_start: call c\nmov %eax,%edi\nmov $60,%eax\nsyscall\n.section .note.GNU-stack,\"\",@progbits\n", &[]);
    let bald_lld = t.path("ld.lld");
    bald_test_support_base::fs::make_file_link(bald_executable(), &bald_lld).unwrap();
    let main_name = t.path("main.o").display().to_string();
    let archive_name = t.path("nested.a").display().to_string();
    let mut expected = vec![
        format!("{main_name}\t{archive_name}(c.o)\tc"),
        format!("{archive_name}(c.o)\t{archive_name}(d.o)\td"),
        format!("{archive_name}(d.o)\t{archive_name}(b.o)\tb"),
        format!("{archive_name}(d.o)\t{archive_name}(x.o)\tx"),
    ];
    expected.sort_unstable();
    let mut bald_causes = None;
    for (index, (linker, no_fork)) in [
        (reference_lld_path(Flavor::LdLld), false),
        (bald_lld.clone(), false),
        (bald_lld, true),
    ]
    .into_iter()
    .enumerate()
    {
        let mut command = Command::new(linker);
        command
            .current_dir(t.path(""))
            .env("BALD_CACHE", "off")
            .args([
                "-static",
                "-e",
                "_start",
                "--why-extract=why.txt",
                "-o",
                "out",
            ])
            .arg(t.path("main.o"))
            .arg(t.path("nested.a"));
        if no_fork {
            command.arg("--no-fork");
        }
        checked(&mut command);
        assert_eq!(run(&t.path("out")).status.code(), Some(2));
        let causes = std::fs::read_to_string(t.path("why.txt")).unwrap();
        let mut lines = causes.lines();
        assert_eq!(lines.next(), Some("reference\textracted\tsymbol"));
        // LLD emits recursive causes in postorder. The extraction causes
        // agree even when the diagnostic rows have a different order.
        let mut rows: Vec<_> = lines.map(str::to_owned).collect();
        rows.sort_unstable();
        assert_eq!(rows, expected);
        if index != 0 {
            if let Some(previous) = &bald_causes {
                assert_eq!(&causes, previous, "fork changed why-extract row order");
            } else {
                bald_causes = Some(causes);
            }
        }
    }
}
