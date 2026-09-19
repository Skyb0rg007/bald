#![cfg(not(windows))]

//! ELF positional `--as-needed` tests.

use bald_test_support_dynamic::pie_as_needed::*;
use std::process::Command;

#[test]
fn regular_references_and_archive_members_affect_as_needed_at_their_position() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, _, _) = fixture.base_dsos();
    let reference = fixture.compile(
        "late-reference.c",
        "extern int leaf(void); int late_reference(void){ return leaf()+3; }\n",
        &["-fpic"],
    );
    let main = fixture.t.path("missing-late.c");
    std::fs::write(
        &main,
        "extern int late_reference(void); int main(void){ return late_reference()==43 ? 0 : 1; }\n",
    )
    .unwrap();
    let missing = Command::new("gcc")
        .arg(format!("-B{}", fixture.bdir.display()))
        .arg("-o")
        .arg(fixture.t.path("missing-late.out"))
        .arg(&main)
        .arg("-Wl,--as-needed")
        .arg(&provider)
        .arg(&reference)
        .arg("-Wl,-rpath,$ORIGIN")
        .output()
        .unwrap();
    assert!(!missing.status.success());

    let ignored = Command::new("gcc")
        .arg(format!("-B{}", fixture.bdir.display()))
        .arg("-o")
        .arg(fixture.t.path("ignored-late.out"))
        .arg(&main)
        .args([
            "-Wl,--unresolved-symbols=ignore-in-object-files",
            "-Wl,--as-needed",
        ])
        .arg(&provider)
        .arg(&reference)
        .output()
        .unwrap();
    assert!(ignored.status.success());

    let late = fixture.link(
        "late-object",
        "extern int late_reference(void); int main(void){ return late_reference()==43 ? 0 : 1; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--as-needed", reference.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert_eq!(fixture.dynamic(&late).matches("libprovider.so").count(), 1);
    fixture.assert_runs(&late);

    let archive = fixture.t.path("liblate-reference.a");
    let archived = Command::new("ar")
        .arg("rcs")
        .arg(&archive)
        .arg(&reference)
        .output()
        .unwrap();
    assert!(archived.status.success());
    let late_archive = fixture.link(
        "late-archive",
        "extern int late_reference(void); int main(void){ return late_reference()==43 ? 0 : 1; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--as-needed", archive.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    fixture.assert_runs(&late_archive);
}

#[test]
fn definitions_do_not_retroactively_change_as_needed_history() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, requester, _) = fixture.base_dsos();
    let definition = fixture.compile(
        "local-definition.c",
        "int leaf(void){ return 40; }\n",
        &["-fpic"],
    );
    let source = "extern int request(void); int main(void){ return request()==41 ? 0 : 1; }\n";
    let late = fixture.link(
        "late-definition",
        source,
        &[
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", provider.as_path()),
            ("--as-needed", definition.as_path()),
        ],
    );
    assert!(fixture.dynamic(&late).contains("libprovider.so"));
    fixture.assert_runs(&late);

    let early = fixture.link(
        "early-definition",
        source,
        &[
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", definition.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert!(!fixture.dynamic(&early).contains("libprovider.so"));
    fixture.assert_runs(&early);
}

#[test]
fn weak_definitions_and_early_references_preserve_positional_history() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, requester, _) = fixture.base_dsos();
    let strong = fixture.compile(
        "strong-definition.c",
        "int leaf(void){ return 40; }\n",
        &["-fpic"],
    );
    let weak = fixture.compile(
        "weak-definition.c",
        "__attribute__((weak)) int leaf(void){ return 40; }\n",
        &["-fpic"],
    );
    let weak_then_strong = fixture.link(
        "weak-then-strong",
        "extern int request(void); int main(void){ return request()==41 ? 0 : 1; }\n",
        &[
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", weak.as_path()),
            ("--as-needed", provider.as_path()),
            ("--as-needed", strong.as_path()),
        ],
    );
    assert!(
        !fixture
            .dynamic(&weak_then_strong)
            .contains("libprovider.so")
    );
    fixture.assert_runs(&weak_then_strong);

    let reference = fixture.compile(
        "early-reference.c",
        "extern int leaf(void); int early_reference(void){ return leaf(); }\n",
        &["-fpic"],
    );
    let reference_then_strong = fixture.link(
        "reference-then-strong",
        "extern int early_reference(void); int main(void){ return early_reference()==40 ? 0 : 1; }\n",
        &[
            ("--as-needed", reference.as_path()),
            ("--as-needed", provider.as_path()),
            ("--as-needed", strong.as_path()),
        ],
    );
    assert!(
        fixture
            .dynamic(&reference_then_strong)
            .contains("libprovider.so")
    );
    fixture.assert_runs(&reference_then_strong);
}
