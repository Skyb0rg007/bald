use bald_lto_assembly::saved::select;

#[test]
fn selected_stages_keep_native_inputs_and_unrelated_outputs() {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("app");
    let names = [
        "app",
        "app.resolution.txt",
        "app.0.0.preopt.bc",
        "app.0.4.opt.bc",
        "app.lto.o",
        "app.lto.o1",
        "input.o",
        "other.0.4.opt.bc",
    ];
    for name in names {
        std::fs::write(dir.path().join(name), name).unwrap();
    }
    select(&output, &["bald-save-temps=opt".to_owned()], std::iter::empty(), &[dir.path().join("app.lto.o1")]).unwrap();
    for name in ["app", "app.0.4.opt.bc", "input.o", "other.0.4.opt.bc"] {
        assert!(dir.path().join(name).exists(), "{name}");
    }
    for name in ["app.resolution.txt", "app.0.0.preopt.bc", "app.lto.o", "app.lto.o1"] {
        assert!(!dir.path().join(name).exists(), "{name}");
    }
}
