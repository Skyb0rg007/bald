use bald_driver_reports::write_dependency_file;
use bald_output_io::OutputTransaction;
use std::{
    fmt::Write as _,
    path::{Path, PathBuf},
};

// Independent look-behind model: count each escape site's preceding slashes.
fn escaped(path: &Path, target: bool, final_input: bool) -> String {
    let path = path.to_string_lossy();
    let mut out = String::new();
    for (index, c) in path.char_indices() {
        let slashes = path.as_bytes()[..index]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if c == '\t' && target {
            out.extend(std::iter::repeat_n('\\', slashes + 1));
            out.push_str("$(subst t,\t,t)");
            continue;
        }
        if c == '$' {
            out.push('$');
        }
        if matches!(c, ' ' | '\t' | '#' | ':') || (target && c == '%') {
            out.extend(std::iter::repeat_n('\\', slashes + 1));
        }
        out.push(c);
    }
    if !final_input {
        out.extend(std::iter::repeat_n(
            '\\',
            path.bytes().rev().take_while(|&b| b == b'\\').count(),
        ));
    }
    out
}

fn model(output: &Path, deps: &[PathBuf], aux: &[PathBuf]) -> String {
    let mut all: Vec<&Path> = Vec::new();
    for dep in deps.iter().chain(aux) {
        if !all.contains(&dep.as_path()) {
            all.push(dep);
        }
    }
    let mut text = format!("{}:", escaped(output, true, false));
    for (index, dep) in all.iter().enumerate() {
        write!(
            text,
            " \\\n  {}",
            escaped(dep, false, index + 1 == all.len())
        )
        .unwrap();
    }
    text.push_str(" \n");
    for dep in all {
        write!(text, "\n{}:\n", escaped(dep, true, false)).unwrap();
    }
    text
}

fn check(path: &Path, output: &Path, deps: &[PathBuf], aux: &[PathBuf]) {
    let transaction = OutputTransaction::default();
    write_dependency_file(path, output, deps, aux, &transaction).unwrap();
    transaction.commit().unwrap();
    assert_eq!(
        std::fs::read(path).unwrap(),
        model(output, deps, aux).into_bytes()
    );
}

#[test]
fn reports_match_independent_escaping_and_stable_deduplication() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.mk");
    let mut names: Vec<PathBuf> = (0..=127)
        .map(|b| format!("directory/{}tail.o", char::from(b)).into())
        .collect();
    names.extend(
        [
            "",
            "目录/成员_λ.o",
            "🙂.o",
            "simple.o",
            "a\\b.o",
            "tail\\",
            "tail\\\\",
            "slash\\%.o",
            "slash\\\t.o",
            "a/./b.o",
            "a/b.o",
        ]
        .map(PathBuf::from),
    );
    let mut seed = 0x739ba512u64;
    for case in 0..240 {
        let output = &names[case % names.len()];
        let mut deps = Vec::new();
        for _ in 0..case % 17 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            deps.push(names[(seed >> 32) as usize % names.len()].clone());
        }
        let aux = [
            names[(case + 3) % names.len()].clone(),
            names[(case + 5) % names.len()].clone(),
        ];
        check(&path, output, &deps, &aux);
        check(&path, output, &deps, &[]);
    }
}

#[cfg(unix)]
#[test]
fn invalid_utf8_paths_remain_distinct_before_lossy_rendering() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.mk");
    let deps: Vec<_> = [
        b"input-\xff.o".as_slice(),
        b"input-\xfe.o",
        b"space \xff.o",
        b"tail-\xff\\",
        b"input-\xff.o",
    ]
    .iter()
    .map(|s| PathBuf::from(OsString::from_vec(s.to_vec())))
    .collect();
    check(&path, Path::new("result"), &deps, &deps[..2]);
}
