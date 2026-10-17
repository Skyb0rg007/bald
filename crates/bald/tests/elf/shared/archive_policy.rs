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
