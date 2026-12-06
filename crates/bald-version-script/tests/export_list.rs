//! A mapped export list in rustc's shape takes a parallel path that skips
//! tokens; it must parse exactly as the token parser does, and every other
//! shape must reach the token parser.
use bald_script_bytes::ScriptText;
use bald_version_script::VersionScript;

fn names(count: usize, legacy: bool) -> Vec<String> {
    (0..count)
        .map(|index| {
            if legacy {
                format!("_ZN4core3ptr{index}drop_in_place$LT$alloc..vec..Vec$LT$u8$GT$$GT$17h{index:016x}E")
            } else {
                format!("_RNvMs{index}_NtCs{index:08}_5crate{}4name", "x".repeat(index % 97))
            }
        })
        .collect()
}

fn body(names: &[String], line_end: &str) -> String {
    names.iter().map(|name| format!("    {name};{line_end}")).collect()
}

/// The token parser's script and the mapped (fast-path) script, as text.
fn both(text: &str, lld: bool) -> (Result<String, String>, Result<String, String>) {
    assert!(text.len() >= 1 << 20, "too small to be mapped");
    let file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(file.path(), text).unwrap();
    let bytes = ScriptText::read(file.path()).unwrap();
    assert!(bytes.keep().is_some());
    let show = |script: bald_error_core::Result<VersionScript>| {
        script.map(|script| format!("{script:?}")).map_err(|error| error.to_string())
    };
    let tokens = show(VersionScript::parse_bytes_with(text.as_bytes(), lld));
    let mapped = show(VersionScript::check_syntax_owned(bytes, lld).and_then(|checked| checked.into_script(lld)));
    (tokens, mapped)
}

#[test]
fn mapped_export_lists_parse_as_tokens_do() {
    let v0 = names(30_000, false);
    let legacy = names(20_000, true);
    let mut keywords = names(25_000, false);
    keywords.extend(["local", "global", "extern", "a.b", "_$x", "x9"].map(String::from));
    let scripts = [
        format!("{{\n  global:\n{}\n  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}\n  local:\n    *;\n}};\n", body(&legacy, "\n")),
        format!("{{ global:{}local:*;}};", body(&keywords, " ")),
        format!("{{\r\n  global:\r\n{}  local:\r\n    *;\r\n}};\r\n", body(&v0, "\r\n")),
        format!("{{\n  global:\n{}}};\n", body(&v0, "\n")),
        format!("  {{global :{} local : * ; }} ;  ", body(&v0, "\t")),
        // Shapes the fast path declines.
        format!("{{\n  global:\n{}    glob_*;\n  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n    /* note */\n{}  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("V1 {{\n  global:\n{}  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}    9digit;\n  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}  local:\n    hidden;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global::\n{}  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}  local:\n    *;\n}}\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}    missing\n  local:\n    *;\n}};\n", body(&v0, "\n")),
        format!("{{\n  global:\n{}  local:\n    *;\n}};\n{{ global: more; }};\n", body(&v0, "\n")),
    ];
    for (index, text) in scripts.iter().enumerate() {
        for lld in [false, true] {
            let (tokens, mapped) = both(text, lld);
            assert_eq!(tokens, mapped, "script {index}, lld {lld}");
        }
    }
}
