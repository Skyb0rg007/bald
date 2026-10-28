use super::*;
use crate::adapter::Options;

#[test]
fn cache_tracks_codegen_but_not_output_location_or_worker_count() {
    let temp = tempfile::tempdir().unwrap();
    let helper = temp.path().join("helper");
    let runtime = temp.path().join("llvm");
    std::fs::write(&helper, b"helper").unwrap();
    std::fs::write(&runtime, b"LLVM build one").unwrap();
    let options = Options::default();
    let args = vec!["-inline-threshold=4".into()];
    let request = |options| Request {
        options,
        modules: &[],
        skipped: &[],
        output: Path::new("first"),
        optimize: 2,
        threads: 2,
        pic: false,
        cache: None,
        llvm_args: &args,
    };
    let key = |request: &Request<'_>| {
        namespace(
            temp.path(),
            [
                bald_sha256::sha256(&std::fs::read(&helper).unwrap()),
                bald_sha256::sha256(&std::fs::read(&runtime).unwrap()),
            ],
            request,
        )
        .unwrap()
    };
    let initial = key(&request(&options));
    assert_eq!(initial, key(&request(&options)));
    let mut other = request(&options);
    other.output = Path::new("elsewhere");
    assert_eq!(initial, key(&other));
    for threads in [0, 1, 4, 32] {
        other.threads = threads;
        assert_eq!(initial, key(&other));
    }
    let partitioned = Options {
        partitions: Some(2),
        ..Default::default()
    };
    assert_ne!(initial, key(&request(&partitioned)));
    other.llvm_args = &[];
    assert_ne!(initial, key(&other));
    let module_model = Options {
        preserve_relocation_model: true,
        ..Default::default()
    };
    assert_ne!(initial, key(&request(&module_model)));
    let codegen = Options {
        codegen_level: Some(0),
        ..Default::default()
    };
    assert_ne!(initial, key(&request(&codegen)));
    std::fs::write(&runtime, b"LLVM build two, same version string").unwrap();
    assert_ne!(initial, key(&request(&options)));
    std::fs::write(&runtime, b"LLVM build one").unwrap();
    std::fs::write(&helper, b"new helper").unwrap();
    assert_ne!(initial, key(&request(&options)));
}
