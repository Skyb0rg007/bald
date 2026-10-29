#![cfg(unix)]
use bald_response::Arguments;
use std::os::unix::process::CommandExt;
use std::process::Command;

#[test]
fn child_dump() {
    if std::env::var_os("BALD_RESPONSE_ENV_CHILD").is_none() {
        return;
    }
    let arguments = Arguments::load().unwrap();
    let actual: Vec<_> = arguments.iter().collect();
    let bytes = actual
        .iter()
        .flat_map(|arg| arg.bytes().chain([0]))
        .collect();
    let restored =
        Arguments::from_expanded(arguments.program().map(ToOwned::to_owned), bytes).unwrap();
    assert_eq!(
        restored.iter().collect::<Vec<_>>(),
        actual,
        "handoff must not reinject LINK"
    );
    println!("EXPANDED={actual:?}");
}

#[test]
fn environment_and_nested_responses_preserve_literal_argv_order() {
    let dir = std::env::temp_dir().join(format!("bald-env-rsp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let inner = dir.join("inner space.rsp");
    let outer = dir.join("outer space.rsp");
    std::fs::write(&inner, "\"literal value\" \"\" \"apostrophe's\"").unwrap();
    std::fs::write(&outer, format!("\"@{}\" /stack:0x100000", inner.display())).unwrap();
    let output = Command::new(std::env::current_exe().unwrap())
        .arg0("lld-link")
        .args(["--exact", "child_dump", "--nocapture"])
        .env("BALD_RESPONSE_ENV_CHILD", "1")
        .env(
            "LINK",
            format!("/out:\"early name.dll\" \"@{}\"", outer.display()),
        )
        .env("_LINK_", "/out:\"late name.dll\" /stack:0x300000")
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let expected = [
        "/out:late name.dll",
        "/stack:0x300000",
        "/out:early name.dll",
        "literal value",
        "",
        "apostrophe's",
        "/stack:0x100000",
        "--exact",
        "child_dump",
        "--nocapture",
    ];
    assert!(String::from_utf8_lossy(&output.stdout).contains(&format!("EXPANDED={expected:?}")));
}
