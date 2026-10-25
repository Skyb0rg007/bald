//! Full dependency report generation/writing; fixtures and validation untimed.
use bald_driver_reports::{make_escape, write_dependency_file};
use bald_output_io::OutputTransaction;
use std::{
    hint::black_box,
    path::{Path, PathBuf},
    time::Instant,
};

fn fixture(count: usize, shape: &str) -> (Vec<PathBuf>, Vec<PathBuf>, PathBuf) {
    let path = |index: usize| {
        let index = if shape == "duplicate" {
            index % 8
        } else {
            index
        };
        let name = match shape {
            "long" => format!("{}unit_{index:08x}.o", "directory/".repeat(32)),
            "unicode" => format!("目录/成员_λ_{index}.o"),
            "space" => format!("space name {index}.o"),
            "dollar" => format!("dollar${index}$$.o"),
            "colon" => format!("C:\\dir\\unit:{index}.obj"),
            "percent" => format!("unit%{index}.o"),
            "tabs" => format!("unit\t{index}.o"),
            "trailing" => format!("unit_{index}{}", "\\".repeat(index % 9 + 1)),
            "mixed" => format!("unit\\ \\#\\:\t$%_{index}.o"),
            "slashes" => format!("{}\t#{index}{}", "\\".repeat(64), "\\".repeat(16)),
            "raw" => format!("unit\0\n\r_{index}.o"),
            "empty" => String::new(),
            _ => format!("input/unit_{index:08x}.o"),
        };
        #[cfg(unix)]
        if shape == "invalid" {
            use std::os::unix::ffi::OsStringExt;
            let mut bytes = name.into_bytes();
            bytes.extend([0xff, 0xfe]);
            return PathBuf::from(std::ffi::OsString::from_vec(bytes));
        }
        PathBuf::from(name)
    };
    let dependencies: Vec<_> = (0..count).map(path).collect();
    let aux = if shape == "aux" {
        dependencies
            .iter()
            .take(4)
            .cloned()
            .chain(["script.ld".into(), "version.map".into()])
            .collect()
    } else {
        Vec::new()
    };
    (dependencies, aux, path(0))
}

#[inline(never)]
fn run(path: &Path, output: &Path, deps: &[PathBuf], aux: &[PathBuf], tx: &OutputTransaction) {
    write_dependency_file(
        black_box(path),
        black_box(output),
        black_box(deps),
        black_box(aux),
        black_box(tx),
    )
    .unwrap();
}
#[inline(never)]
fn escape(deps: &[PathBuf]) {
    for dep in black_box(deps) {
        black_box(make_escape(black_box(&dep.to_string_lossy())));
    }
}
fn main() {
    let args: Vec<_> = std::env::args().filter(|a| a != "--bench").collect();
    let count: usize = args[1].parse().unwrap();
    let shape = args[2].as_str();
    let iterations: usize = args[3].parse().unwrap();
    let mode = args.get(4).map(String::as_str).unwrap_or("report");
    let (deps, aux, output) = fixture(count, shape);
    let bytes = if mode == "escape" {
        deps.iter()
            .flat_map(|dep| {
                let text = make_escape(&dep.to_string_lossy());
                (text.len() as u64)
                    .to_le_bytes()
                    .into_iter()
                    .chain(text.into_bytes())
            })
            .collect::<Vec<_>>()
    } else {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("deps.mk");
        let tx = OutputTransaction::default();
        run(&path, &output, &deps, &aux, &tx);
        tx.commit().unwrap();
        std::fs::read(path).unwrap()
    };
    if let Some(path) = args.get(5) {
        std::fs::write(path, &bytes).unwrap();
    }
    let fingerprint = bytes
        .iter()
        .fold(0u64, |h, &b| h.wrapping_mul(31).wrapping_add(u64::from(b)));
    let size = bytes.len();
    drop(bytes);
    let tx = OutputTransaction::default();
    let start = Instant::now();
    for _ in 0..iterations {
        if mode == "escape" {
            escape(&deps);
        } else {
            run(Path::new("/dev/null"), &output, &deps, &aux, &tx);
        }
    }
    println!(
        "{{\"ns\":{},\"bytes\":{size},\"fingerprint\":{fingerprint}}}",
        start.elapsed().as_nanos()
    );
}
