#![cfg(any(target_os = "linux", target_os = "macos"))]
use serde_json::{Value, json};
use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
    process::{Command, Output},
    time::{Duration, Instant},
};

fn write_executable(path: &Path, content: impl AsRef<[u8]>) {
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o700)).unwrap();
}

struct Fixture {
    _dir: tempfile::TempDir,
    plan: PathBuf,
    report: PathBuf,
    linker: PathBuf,
}
impl Fixture {
    fn new(extra: &[&str]) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let linker = root.join("linker");
        write_executable(
            &linker,
            r#"#!/bin/sh
mode=good
counter=
while [ "$#" -gt 0 ]; do
  case "$1" in
    -o) shift; output=$1 ;;
    --bad|--vary|--corrupt-later|--hang) mode=$1 ;;
    --counter) shift; counter=$1 ;;
  esac
  shift
done
if [ "$mode" = --hang ]; then sleep 20; fi
printf '#!/bin/sh\nexit 0\n' > "$output"
chmod +x "$output"
case "$mode" in
  --bad) printf '#!/bin/sh\nexit 9\n' > "$output" ;;
  --vary) printf '# %s\n' "$0" >> "$output" ;;
  --corrupt-later)
    n=0
    if [ -f "$counter" ]; then read -r n < "$counter"; fi
    n=$((n+1)); printf '%s\n' "$n" > "$counter"
    if [ "$n" -eq 7 ]; then printf '# changed\n' >> "$output"; fi ;;
esac
"#,
        );
        let plan = root.join("plan.json");
        // Concurrent macOS exec checks can exceed one second under CI load.
        // Keep fixture scheduling headroom independent of benchmark timing.
        fs::write(&plan,serde_json::to_vec(&json!({"binaries":{"base":linker,"cand":linker,"sham":linker},
            "seed":"fixture","blocks":32,"validation":"reference","timeout":5,
            "comparisons":[{"before":"base","after":"cand"},{"before":"base","after":"sham","equivalence":true}],
            "workloads":[{"name":"row","cwd":root,"args":extra,"expected":0,"rounds":6}]})).unwrap()).unwrap();
        Self {
            plan,
            report: root.join("report.json"),
            linker,
            _dir: dir,
        }
    }
    fn dir(&self) -> &Path {
        self.plan.parent().unwrap()
    }
    fn read(&self) -> Value {
        serde_json::from_slice(&fs::read(&self.report).unwrap()).unwrap()
    }
    fn change(&self, f: impl FnOnce(&mut Value)) {
        let mut p: Value = serde_json::from_slice(&fs::read(&self.plan).unwrap()).unwrap();
        f(&mut p);
        fs::write(&self.plan, serde_json::to_vec(&p).unwrap()).unwrap();
    }
    fn command(&self, screen: bool) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_bald-bench"));
        c.arg(if screen { "screen" } else { "confirm" })
            .arg(&self.plan)
            .arg(&self.report);
        if screen {
            c.args(["--before", "base", "--after", "cand", "--workload", "row"]);
        }
        c
    }
    fn run(&self, screen: bool, args: &[&str]) -> Output {
        self.command(screen).args(args).output().unwrap()
    }
}

#[test]
fn real_screen_and_fixed_confirmation() {
    let f = Fixture::new(&[]);
    let output = f.run(true, &["--blocks", "2"]);
    assert!(output.status.success(), "{:?}", output);
    let report = f.read();
    assert_eq!(report["status"], "complete");
    assert_eq!(report["timing_boundary"], "release-to-exit-observed");
    assert_eq!(report["blocks"].as_array().unwrap().len(), 2);
    assert!(report["summary"]["passes"].is_null());
    assert_eq!(report["acceptance_eligible"], false);
    assert_eq!(f.run(true, &["--blocks", "2"]).status.code(), Some(2)); // Exclusive report.
    let f = Fixture::new(&[]);
    assert_eq!(f.run(false, &["--blocks", "1"]).status.code(), Some(1));
    assert_eq!(f.read()["summary"]["passes"], false); // Not enough independent copies.
}

#[test]
fn estimate_does_not_launch_or_write_a_report() {
    let f = Fixture::new(&["--hang"]);
    assert!(f.run(true, &["--estimate"]).status.success());
    assert!(!f.report.exists());
}

#[test]
fn failed_checks_and_different_or_late_corrupted_outputs_invalidate() {
    for mode in ["--bad", "--vary", "--corrupt-later"] {
        let f = Fixture::new(&[mode]);
        f.change(|p| {
            p["workloads"][0]["args"] = json!([mode, "--counter", f.dir().join("counter")])
        });
        let output = f.run(true, &["--blocks", "1"]);
        assert_eq!(output.status.code(), Some(2), "{mode}: {output:?}");
        assert_eq!(f.read()["status"], "invalid");
        assert_eq!(f.read()["acceptance_eligible"], false);
    }
}

#[test]
fn external_checker_is_fingerprinted_and_cannot_mutate_output_or_itself() {
    for mode in ["good", "bad", "output", "self"] {
        let f = Fixture::new(&[]);
        let checker = f.dir().join("checker");
        let script = match mode {
            "bad" => "#!/bin/sh\nexit 9\n",
            "output" => "#!/bin/sh\necho changed >> \"$1\"\n",
            "self" => "#!/bin/sh\necho '# changed' >> \"$0\"\n",
            _ => "#!/bin/sh\ntest -s \"$1\"\n",
        };
        write_executable(&checker, script);
        f.change(|p| p["workloads"][0]["check_command"] = json!([checker, "{output}"]));
        assert_eq!(
            f.run(true, &["--blocks", "1"]).status.code(),
            Some(if mode == "good" { 0 } else { 2 })
        );
        assert!(
            f.read()["fingerprints"]
                .get(checker.to_str().unwrap())
                .is_some()
        );
    }
}

#[test]
fn time_cap_is_incomplete_not_an_acceptance_look() {
    let f = Fixture::new(&[]);
    assert_eq!(
        f.run(false, &["--blocks", "32", "--seconds", "0.000000001"])
            .status
            .code(),
        Some(1)
    );
    let report = f.read();
    assert_eq!(report["status"], "incomplete");
    assert_eq!(report["acceptance_eligible"], false);
    assert!(report["summary"]["passes"].is_null());
}

#[test]
fn validation_modes_keep_their_check_frequency() {
    for (mode, checks) in [("reference", 2), ("bytes", 6), ("execute", 14)] {
        let f = Fixture::new(&[]);
        let counter = f.dir().join("checks");
        let checker = f.dir().join("checker");
        write_executable(
            &checker,
            format!(
                "#!/bin/sh\nprintf 'checked\\n' >> '{}'\n",
                counter.display()
            ),
        );
        f.change(|p| {
            p["validation"] = json!(mode);
            p["workloads"][0]["check_command"] = json!([checker, "{output}"]);
        });
        let output = f.run(true, &["--blocks", "1"]);
        assert!(output.status.success(), "{output:?}");
        assert_eq!(fs::read_to_string(counter).unwrap().lines().count(), checks);
    }
}

#[test]
fn nonidentical_control_is_rejected() {
    let f = Fixture::new(&[]);
    let other = f.dir().join("other");
    fs::copy(&f.linker, &other).unwrap();
    let mut content = fs::read(&other).unwrap();
    content.extend(b"# different\n");
    fs::write(&other, content).unwrap();
    f.change(|p| p["binaries"]["sham"] = json!(other));
    assert_eq!(f.run(false, &["--blocks", "16"]).status.code(), Some(2));
    assert_eq!(f.read()["status"], "invalid");
}

#[test]
fn interrupt_keeps_a_readable_invalid_report() {
    let f = Fixture::new(&["--hang"]);
    f.change(|plan| plan["timeout"] = json!(60));
    let mut child = f
        .command(true)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(5);
    while Instant::now() < deadline {
        if fs::read(&f.report)
            .ok()
            .and_then(|b| serde_json::from_slice::<Value>(&b).ok())
            .is_some_and(|r| r.get("fingerprints").is_some())
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    unsafe {
        libc::kill(child.id() as i32, libc::SIGINT);
    }
    assert_eq!(child.wait().unwrap().code(), Some(2));
    assert_eq!(f.read()["status"], "invalid");
}
