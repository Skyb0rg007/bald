use bald_input_name::stable_input_name;

#[test]
fn rustc_temporary_directories_get_one_name() {
    assert_eq!(
        stable_input_name(r"C:\t\deps\rustcf95p8X\symbols.o"),
        r"C:\t\deps\rustc\symbols.o"
    );
    assert_eq!(
        stable_input_name("/t/deps/rustcAb12Cd/symbols.o"),
        "/t/deps/rustc/symbols.o"
    );
    assert_eq!(
        stable_input_name(r"C:\t\deps\rg.02d829b2u57j508eutiwnebzm.0ei4v51.rcgu.o"),
        r"C:\t\deps\rg.02d829b2u57j508eutiwnebzm.rcgu.o"
    );
    assert_eq!(
        stable_input_name("grep-1f2e.abc123.17lsz2s.rcgu.o"),
        "grep-1f2e.abc123.rcgu.o"
    );
    for path in [
        "/t/deps/rustc/symbols.o",
        "/t/deps/rustcX/symbols.o",
        "/t/deps/main.o",
        "symbols.o",
        "/t/deps/rg.02d829b2u57j508eutiwnebzm.rcgu.o",
        "/t/deps/rg.cgu.UPPERCA.rcgu.o",
    ] {
        assert_eq!(stable_input_name(path), path);
    }
}
