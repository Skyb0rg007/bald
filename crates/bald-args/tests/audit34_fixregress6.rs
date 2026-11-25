mod support {
    pub mod checked;
}

use support::checked::checked;

/// GNU ld 2.44 (and 2.42) m68k emulations declare `--got` with a
/// required argument (ld/emultempl/m68kelf.em, `getopt_long`), so
/// `--got single` and `--got target` are the same options as `--got=single`
/// and `--got=target`.
#[test]
fn a34_fixregress6_05_gnu_m68k_got_takes_a_separate_argument() {
    for value in ["single", "target"] {
        checked("ld", &["-m", "m68kelf", "--got", value, "-shared", "g.o", "-o", "g.so"])
            .unwrap_or_else(|e| panic!("--got {value}: {e}"));
    }
    for value in ["negative", "multigot"] {
        let error = checked("ld", &["-m", "m68kelf", "--got", value, "-shared", "g.o", "-o", "g.so"]).unwrap_err();
        assert!(error.contains("not implemented"), "--got {value}: {error}");
    }
    let error = checked("ld", &["-m", "m68kelf", "-shared", "g.o", "-o", "g.so", "--got"]).unwrap_err();
    assert!(!error.contains("unknown flag"), "--got without a value: {error}");
}
