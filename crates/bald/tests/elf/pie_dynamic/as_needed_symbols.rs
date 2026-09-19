#![cfg(not(windows))]

//! ELF `--as-needed` dynamic-symbol metadata tests.

use bald_test_support_dynamic::pie_as_needed::*;
use std::process::Command;

#[test]
fn naked_undefined_symbols_are_dynamic_imports_with_stable_types() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let naked = fixture.naked_reference();
    let shared = fixture.t.path("libnaked-undefined.so");
    let result = Command::new("gcc")
        .arg(format!("-B{}", fixture.bdir.display()))
        .args(["-shared", "-nostdlib", "-o"])
        .arg(&shared)
        .arg(&naked)
        .output()
        .unwrap();
    assert!(result.status.success());
    let dynamic = fixture.dynamic(&shared);
    let leaf = dynamic
        .lines()
        .find(|line| line.ends_with(" leaf"))
        .expect("naked shared-library import missing");
    assert!(leaf.contains(" GLOBAL "));
    assert!(leaf.contains(" UND "));
    assert!(leaf.contains(" OBJECT "));

    let notype = fixture.compile(
        "naked-notype.s",
        ".globl typed_order\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let typed = fixture.compile(
        "typed-order.s",
        ".globl typed_order\n.type typed_order,@object\n\
         .globl first_typed\n.type first_typed,@function\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let later = fixture.compile(
        "later-type.s",
        ".globl first_typed\n.type first_typed,@object\n\
         .section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let type_order = fixture.t.path("libtype-order.so");
    let result = Command::new("gcc")
        .arg(format!("-B{}", fixture.bdir.display()))
        .args(["-shared", "-nostdlib", "-o"])
        .arg(&type_order)
        .args([&notype, &typed, &later])
        .output()
        .unwrap();
    assert!(result.status.success());
    let dynamic = fixture.dynamic(&type_order);
    assert!(
        dynamic
            .lines()
            .find(|line| line.ends_with(" typed_order"))
            .unwrap()
            .contains(" OBJECT ")
    );
    assert!(
        dynamic
            .lines()
            .find(|line| line.ends_with(" first_typed"))
            .unwrap()
            .contains(" FUNC ")
    );
}

#[test]
fn naked_undefined_symbols_retain_the_provider_that_survives() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, _, _) = fixture.base_dsos();
    let naked = fixture.naked_reference();
    let retained = fixture.link(
        "naked-provider",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", naked.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&retained);
    assert!(dynamic.contains("libprovider.so"));
    assert!(
        dynamic
            .lines()
            .find(|line| line.ends_with(" leaf"))
            .unwrap()
            .contains(" FUNC ")
    );

    let alternate = fixture.build_dso("alternate-provider", "int leaf(void){ return 40; }\n", &[]);
    let retained = fixture.link(
        "naked-alternate-provider",
        "int main(void){ return 0; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--as-needed", naked.as_path()),
            ("--as-needed", alternate.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&retained);
    assert!(!dynamic.contains("libprovider.so"));
    assert!(dynamic.contains("libalternate-provider.so"));
    assert!(dynamic.lines().any(|line| line.ends_with(" leaf")));
}

#[test]
fn relocation_classification_uses_the_retained_provider() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (function_provider, _, _) = fixture.base_dsos();
    let object_provider = fixture.build_dso("object-provider", "int leaf = 40;\n", &[]);
    let call = fixture.compile(
        "late-call.c",
        "extern int leaf(void); int late_call(void){ return leaf(); }\n",
        &["-fpic"],
    );
    let output = fixture.link(
        "alternate-provider-type",
        "extern int late_call(void); int main(void){ return late_call()==40 ? 0 : 1; }\n",
        &[
            ("--as-needed", object_provider.as_path()),
            ("--as-needed", call.as_path()),
            ("--as-needed", function_provider.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&output);
    assert!(!dynamic.contains("libobject-provider.so"));
    assert!(dynamic.contains("libprovider.so"));
    let leaf = dynamic
        .lines()
        .find(|line| line.ends_with(" leaf"))
        .expect("retained provider import missing");
    assert!(leaf.contains(" FUNC "));
    assert!(leaf.contains(" UND "));
    fixture.assert_runs(&output);
}
