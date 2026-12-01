#![cfg(target_os = "linux")]
//! Modules written to standard output by name, through `/dev` and `/proc`
//! aliases of a redirected descriptor, beside reports, to `/dev/null`, to a
//! FIFO and to a closed pipe, against wasm-ld; and which of bald's buffered
//! and staged writers a stream uses.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::Flavor;
use std::collections::BTreeSet;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, Output, Stdio};
use std::time::Duration;

fn module(t: &AsmLinks, size: usize) -> String {
    let text = format!(
        "volatile unsigned char data[{size}]={{[0]=42,[{}]=1}}; int value(void){{return data[0]+data[{}];}}",
        size - 1,
        size - 1
    );
    t.compile("clang", &format!("data{size}.c"), &["--target=wasm32", "-O0"], &text)
}

fn validate(t: &AsmLinks, module: &[u8]) {
    assert!(module.starts_with(b"\0asm"));
    std::fs::write(t.path("check.wasm"), module).unwrap();
    let script = "const fs=require('fs');const m=new WebAssembly.Instance(new WebAssembly.Module(\
                  fs.readFileSync(process.argv[1])));if(m.exports.value()!=43)process.exit(1)";
    t.tool("node", &["-e", script, "check.wasm"]);
}

fn succeeded(linker: &Path, args: &[&str], output: Output) -> Output {
    assert!(output.status.success(), "{} {args:?}: {}", linker.display(), String::from_utf8_lossy(&output.stderr));
    output
}

/// The `.tmp` files a trace shows created, and those of them reopened.
fn staged_files(trace: &str) -> (BTreeSet<&str>, BTreeSet<&str>) {
    let created: BTreeSet<&str> = trace
        .lines()
        .filter(|line| line.contains("openat(") && line.contains("O_CREAT"))
        .flat_map(|line| line.split('"').skip(1).step_by(2))
        .filter(|name| name.contains(".tmp"))
        .collect();
    let reopened = created.iter().copied().filter(|name| trace.contains(&format!("\"{name}\", O_RDONLY"))).collect();
    (created, reopened)
}

/// As root, LLD renames its staged file over the host's `/dev/stdout`, so
/// that reference row is skipped. Unprivileged, LLD's regular-file writer
/// tries to stage beside a `/dev` or `/proc` alias, which the host refuses;
/// bald writes through the held descriptor. Closing the consumer is a
/// diagnosed error, without a named output or cache sidecar. bald's
/// `Staged::finish` reopens its named temporary file to copy it out; the
/// buffered path for small modules never creates or reopens one.
#[test]
fn streamed_modules_match_wasm_ld_through_every_destination() {
    let Some(t) = AsmLinks::ready(&["clang", "node", "strace", "mkfifo"], false) else { return };
    let root = std::fs::metadata("/proc/self").unwrap().uid() == 0;
    let [reference, candidate] = t.lld_pair(Flavor::WasmLd);
    for size in [1024, 2 * 1024 * 1024] {
        let obj = module(&t, size);
        for (label, linker) in [("reference", &reference), ("candidate", &candidate)] {
            let threads: &[&str] = if label == "candidate" { &["--threads=1"] } else { &[] };
            let args = |more: &[&str]| -> Vec<String> {
                [threads, &["--no-entry", "--export=value", "--strip-all", &obj], more]
                    .concat()
                    .into_iter()
                    .map(str::to_owned)
                    .collect()
            };
            let run = |more: &[&str], cache: &str| {
                let args = args(more);
                let args: Vec<&str> = args.iter().map(String::as_str).collect();
                succeeded(linker, &args, t.run_cached(linker, &args, cache))
            };
            run(&["-o", "regular.wasm"], "0");
            let expected = std::fs::read(t.path("regular.wasm")).unwrap();
            validate(&t, &expected);
            let why = |what: &str| format!("{label} size {size} {what}");
            let stream_cache = t.path("stream-cache");
            for destination in ["-", "/dev/stdout", "/proc/self/fd/1", "/dev/fd/1"] {
                let streamed = run(&["-o", destination], stream_cache.to_str().unwrap());
                assert!(streamed.stdout == expected, "{}", why(destination));
                assert!(!stream_cache.exists(), "{}", why(destination));
            }
            for destination in ["/dev/stdout", "/proc/self/fd/1", "/dev/fd/1"] {
                if label == "reference" && destination == "/dev/stdout" && root {
                    continue;
                }
                let sink = t.path("redirected");
                std::fs::write(&sink, b"old contents").unwrap();
                let identity = std::fs::metadata(&sink).unwrap().ino();
                let output = std::fs::File::options().read(true).write(true).open(&sink).unwrap();
                let child = Command::new(linker)
                    .current_dir(t.path(""))
                    .env("BALD_CACHE", "0")
                    .args(args(&["-o", destination]))
                    .stdout(output)
                    .stderr(Stdio::piped())
                    .output()
                    .unwrap();
                let stderr = String::from_utf8_lossy(&child.stderr);
                if label == "reference" && !child.status.success() {
                    assert!(stderr.contains("cannot open output"), "{}: {stderr}", why(destination));
                    assert_eq!(std::fs::read(&sink).unwrap(), b"old contents", "{}", why(destination));
                } else {
                    assert!(child.status.success(), "{}: {stderr}", why(destination));
                    assert!(std::fs::read(&sink).unwrap() == expected, "{}", why(destination));
                }
                assert_eq!(std::fs::metadata(&sink).unwrap().ino(), identity, "{}", why(destination));
            }
            for report in ["--print-map", "--trace", "--verbose", "--Map=-"] {
                if label == "candidate" && report != "--verbose" {
                    let args = args(&[report, "-o", "-"]);
                    let args: Vec<_> = args.iter().map(String::as_str).collect();
                    let mixed = t.run_cached(linker, &args, "0");
                    assert!(!mixed.status.success() && mixed.stdout.is_empty(), "{}", why(report));
                    assert!(String::from_utf8_lossy(&mixed.stderr).contains("text reports to standard output"));
                    continue;
                }
                let mixed = run(&[report, "-o", "-"], "0").stdout;
                let start = mixed.windows(4).position(|window| window == b"\0asm");
                let start = start.unwrap_or_else(|| panic!("{}", why(report)));
                assert!(mixed.get(start..start + expected.len()) == Some(&expected[..]), "{}", why(report));
            }
            let null = std::fs::metadata("/dev/null").unwrap();
            run(&["-o", "/dev/null"], "0");
            let after = std::fs::metadata("/dev/null").unwrap();
            assert_eq!((after.dev(), after.ino()), (null.dev(), null.ino()), "{}", why("/dev/null"));
            let pipe = t.path("pipe");
            assert!(Command::new("mkfifo").arg(&pipe).status().unwrap().success());
            let identity = std::fs::symlink_metadata(&pipe).unwrap().ino();
            let (sender, received) = std::sync::mpsc::channel();
            let reader = pipe.clone();
            std::thread::spawn(move || sender.send(std::fs::read(reader).unwrap()));
            let pipe_cache = t.path("pipe-cache");
            run(&["-o", "pipe"], pipe_cache.to_str().unwrap());
            assert!(received.recv_timeout(Duration::from_secs(10)).unwrap() == expected, "{}", why("FIFO"));
            assert_eq!(std::fs::symlink_metadata(&pipe).unwrap().ino(), identity, "{}", why("FIFO"));
            assert!(!pipe_cache.exists(), "{}", why("FIFO"));
            std::fs::remove_file(&pipe).unwrap();
            let mut child = Command::new(linker)
                .current_dir(t.path(""))
                .env("BALD_CACHE", "0")
                .args(args(&["-o", "-"]))
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            drop(child.stdout.take());
            let closed = child.wait_with_output().unwrap();
            assert!(!closed.status.success(), "{}", why("closed pipe"));
            if label == "candidate" {
                assert!(!closed.stderr.is_empty(), "{}", why("closed pipe"));
                let trace = format!("trace-{size}");
                let traced = Command::new("strace")
                    .current_dir(t.path(""))
                    .env("BALD_CACHE", "0")
                    .args(["-f", "-o", &trace, "-e", "trace=openat,read,write,copy_file_range"])
                    .arg(linker)
                    .args(args(&["-o", "-"]))
                    .output()
                    .unwrap();
                assert!(traced.status.success(), "{}", String::from_utf8_lossy(&traced.stderr));
                assert!(traced.stdout == expected, "{}", why("traced"));
                let text = std::fs::read_to_string(t.path(&trace)).unwrap();
                let (created, reopened) = staged_files(&text);
                assert_eq!(!reopened.is_empty(), size >= 1024 * 1024, "{}: {created:?}", why("staging"));
            }
        }
    }
}
