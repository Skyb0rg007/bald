use bald_lto_built::bundle::find;
use serde_json::json;

fn hash(bytes: &[u8]) -> String {
    bald_sha256::sha256(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[test]
fn catalog_requires_the_exact_runtime_and_intact_helper() {
    let root = tempfile::tempdir().unwrap();
    let path = |name: &str| root.path().join(name);
    let manifest = path("helpers.json");
    let runtime = path("LLVM");
    assert!(
        find(&manifest, "LLVM version 22.1.8", &runtime)
            .unwrap()
            .is_none()
    );
    std::fs::write(&runtime, b"runtime build A").unwrap();
    std::fs::write(path("helper"), b"helper for build A").unwrap();
    let mut catalog = json!({"version": 1, "helpers": [{
        "llvm_version": "LLVM version 22.1.8",
        "runtime_sha256": hash(b"runtime build A"),
        "helper_sha256": hash(b"helper for build A"),
        "sources_sha256": bald_lto_built::bundle::sources_sha256(),
        "helper": "helper"
    }]});
    let write = |value: &serde_json::Value| std::fs::write(&manifest, value.to_string()).unwrap();
    write(&catalog);
    assert_eq!(
        find(&manifest, "LLVM version 22.1.8", &runtime).unwrap(),
        Some(path("helper"))
    );
    // Matching LLVM version text does not imply matching C++ layout/build flags.
    std::fs::write(&runtime, b"runtime build B").unwrap();
    assert!(
        find(&manifest, "LLVM version 22.1.8", &runtime)
            .unwrap()
            .is_none()
    );
    std::fs::write(&runtime, b"runtime build A").unwrap();
    assert!(
        find(&manifest, "LLVM version 22.1.9", &runtime)
            .unwrap()
            .is_none()
    );
    catalog["helpers"][0]["sources_sha256"] = json!("an older Bald's helper");
    write(&catalog);
    assert!(
        find(&manifest, "LLVM version 22.1.8", &runtime)
            .unwrap()
            .is_none()
    );
    catalog["helpers"][0]["sources_sha256"] = json!(bald_lto_built::bundle::sources_sha256());
    write(&catalog);
    std::fs::write(path("helper"), b"damaged").unwrap();
    assert!(
        find(&manifest, "LLVM version 22.1.8", &runtime)
            .unwrap_err()
            .to_string()
            .contains("SHA256 mismatch")
    );
    for invalid in ["../helper", "/helper"] {
        catalog["helpers"][0]["helper"] = json!(invalid);
        write(&catalog);
        assert!(
            find(&manifest, "LLVM version 22.1.8", &runtime)
                .unwrap_err()
                .to_string()
                .contains("within its catalog")
        );
    }
    catalog["version"] = json!(2);
    write(&catalog);
    assert!(
        find(&manifest, "LLVM version 22.1.8", &runtime)
            .unwrap_err()
            .to_string()
            .contains("catalog version")
    );
}
