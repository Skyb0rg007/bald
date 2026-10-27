#![cfg(unix)]
use bald_driver_reports::write_dependency_file;
use bald_output_io::OutputTransaction;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

// Independent look-behind model over the native bytes make reads back:
// count each escape site's preceding slashes.
fn escaped(path: &Path, target: bool, final_input: bool) -> Vec<u8> {
    let path = path.as_os_str().as_bytes();
    let mut out = Vec::new();
    for (index, &c) in path.iter().enumerate() {
        let slashes = path[..index]
            .iter()
            .rev()
            .take_while(|&&b| b == b'\\')
            .count();
        if c == b'\t' && target {
            out.extend(std::iter::repeat_n(b'\\', slashes + 1));
            out.extend_from_slice(b"$(subst t,\t,t)");
            continue;
        }
        if c == b'$' {
            out.push(b'$');
        }
        if matches!(c, b' ' | b'\t' | b'#' | b':') || (target && c == b'%') {
            out.extend(std::iter::repeat_n(b'\\', slashes + 1));
        }
        out.push(c);
    }
    if !final_input {
        out.extend(std::iter::repeat_n(
            b'\\',
            path.iter().rev().take_while(|&&b| b == b'\\').count(),
        ));
    }
    out
}

fn model(output: &Path, deps: &[PathBuf], aux: &[PathBuf]) -> Vec<u8> {
    let mut all: Vec<&Path> = Vec::new();
    for dep in deps.iter().chain(aux) {
        if !all.contains(&dep.as_path()) {
            all.push(dep);
        }
    }
    let mut text = escaped(output, true, false);
    text.push(b':');
    for (index, dep) in all.iter().enumerate() {
        text.extend_from_slice(b" \\\n  ");
        text.extend(escaped(dep, false, index + 1 == all.len()));
    }
    text.extend_from_slice(b" \n");
    for dep in all {
        text.push(b'\n');
        text.extend(escaped(dep, true, false));
        text.extend_from_slice(b":\n");
    }
    text
}

fn check(path: &Path, output: &Path, deps: &[PathBuf], aux: &[PathBuf]) {
    let transaction = OutputTransaction::default();
    write_dependency_file(path, output, deps, aux, &transaction).unwrap();
    transaction.commit().unwrap();
    assert_eq!(std::fs::read(path).unwrap(), model(output, deps, aux));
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

#[test]
fn invalid_utf8_paths_render_their_native_bytes_beside_lossy_decoys() {
    use std::{ffi::OsString, os::unix::ffi::OsStringExt};
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("report.mk");
    let deps: Vec<_> = [
        b"input-\xff.o".as_slice(),
        b"input-\xfe.o",
        "input-\u{fffd}.o".as_bytes(),
        b"space \xff.o",
        b"tail-\xff\\",
        b"input-\xff.o",
    ]
    .iter()
    .map(|s| PathBuf::from(OsString::from_vec(s.to_vec())))
    .collect();
    check(&path, Path::new("result"), &deps, &deps[..2]);
    let text = std::fs::read(&path).unwrap();
    for name in [
        b"input-\xff.o".as_slice(),
        b"input-\xfe.o",
        b"space\\ \xff.o",
    ] {
        assert!(text.windows(name.len()).any(|w| w == name), "{name:?}");
    }
    let decoy = "input-\u{fffd}.o".as_bytes();
    assert_eq!(text.windows(decoy.len()).filter(|w| *w == decoy).count(), 2);
}
