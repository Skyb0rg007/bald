#![cfg(not(windows))]

//! ELF `--as-needed` transitive dependency tests.

use bald_test_support_dynamic::pie_as_needed::*;

#[test]
fn as_needed_distinguishes_immediate_and_deep_dependencies() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, requester, carrier) = fixture.base_dsos();
    let immediate = [
        ("--no-as-needed", requester.as_path()),
        ("--no-as-needed", carrier.as_path()),
        ("--as-needed", provider.as_path()),
    ];
    let indirect = fixture.link(
        "indirect",
        "extern int request(void); extern int carry(void);\n\
         int main(void){ return request()==41 && carry()==42 ? 0 : 1; }\n",
        &immediate,
    );
    let dynamic = fixture.dynamic(&indirect);
    assert!(dynamic.contains("librequester.so"));
    assert!(dynamic.contains("libcarrier.so"));
    assert!(!dynamic.contains("libprovider.so"));
    fixture.assert_runs(&indirect);

    let promoted = fixture.link(
        "promoted",
        "extern int request(void); extern int carry(void); extern int leaf(void);\n\
         int main(void){ return request()==41 && carry()==42 && leaf()==40 ? 0 : 1; }\n",
        &immediate,
    );
    assert!(fixture.dynamic(&promoted).contains("libprovider.so"));
    fixture.assert_runs(&promoted);

    let bridge = fixture.build_dso("bridge", "int bridge(void){ return 3; }\n", &[&provider]);
    let deep_carrier = fixture.build_dso(
        "deep-carrier",
        "int deep_carry(void){ return 2; }\n",
        &[&bridge],
    );
    let deep = fixture.link(
        "deep",
        "extern int request(void); extern int deep_carry(void);\n\
         int main(void){ return request()==41 && deep_carry()==2 ? 0 : 1; }\n",
        &[
            ("--no-as-needed", requester.as_path()),
            ("--no-as-needed", deep_carrier.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert!(fixture.dynamic(&deep).contains("libprovider.so"));
    fixture.assert_runs(&deep);
}

#[test]
fn retained_indirect_dependencies_activate_later_decisions() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, requester, _) = fixture.base_dsos();
    let bridge = fixture.build_dso("bridge", "int bridge(void){ return 3; }\n", &[&provider]);
    let deep_carrier = fixture.build_dso(
        "deep-carrier",
        "int deep_carry(void){ return 2; }\n",
        &[&bridge],
    );
    let source = "extern int request(void); extern int deep_carry(void);\n\
                  int main(void){ return request()==41 && deep_carry()==2 ? 0 : 1; }\n";
    let activated = fixture.link(
        "activated",
        source,
        &[
            ("--no-as-needed", deep_carrier.as_path()),
            ("--as-needed", bridge.as_path()),
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&activated);
    assert!(!dynamic.contains("libbridge.so"));
    assert!(!dynamic.contains("libprovider.so"));
    fixture.assert_runs(&activated);

    let repeated = fixture.link(
        "repeated-activation",
        source,
        &[
            ("--as-needed", bridge.as_path()),
            ("--no-as-needed", deep_carrier.as_path()),
            ("--as-needed", bridge.as_path()),
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    let dynamic = fixture.dynamic(&repeated);
    assert!(!dynamic.contains("libbridge.so"));
    assert!(!dynamic.contains("libprovider.so"));
    fixture.assert_runs(&repeated);
}

#[test]
fn repeated_dsos_are_deduplicated_and_can_be_retained_late() {
    let Some(fixture) = AsNeeded::new() else {
        return;
    };
    let (provider, requester, carrier) = fixture.base_dsos();
    let alias = fixture.t.path("libcarrier-alias.so");
    std::fs::copy(&carrier, &alias).unwrap();
    let duplicate = fixture.link(
        "duplicate",
        "extern int carry(void); int main(void){ return carry()==42 ? 0 : 1; }\n",
        &[
            ("--no-as-needed", carrier.as_path()),
            ("--no-as-needed", alias.as_path()),
        ],
    );
    assert_eq!(
        fixture.dynamic(&duplicate).matches("libcarrier.so").count(),
        1
    );
    fixture.assert_runs(&duplicate);

    let retained = fixture.link(
        "late-provider",
        "extern int request(void); int main(void){ return request()==41 ? 0 : 1; }\n",
        &[
            ("--as-needed", provider.as_path()),
            ("--no-as-needed", requester.as_path()),
            ("--as-needed", provider.as_path()),
        ],
    );
    assert_eq!(
        fixture.dynamic(&retained).matches("libprovider.so").count(),
        1
    );
    fixture.assert_runs(&retained);
}
