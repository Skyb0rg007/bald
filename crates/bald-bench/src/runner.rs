use crate::{process, stats};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    env,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn confidence() -> f64 {
    0.95
}
fn budget() -> f64 {
    0.5
}
fn timeout() -> f64 {
    120.0
}
fn auto() -> Value {
    json!("auto")
}
fn execute() -> String {
    "execute".into()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    binaries: BTreeMap<String, PathBuf>,
    comparisons: Vec<Comparison>,
    workloads: Vec<Workload>,
    seed: String,
    #[serde(default)]
    blocks: Option<usize>,
    #[serde(default = "confidence")]
    confidence: f64,
    #[serde(default = "budget")]
    budget_percent: f64,
    #[serde(default = "timeout")]
    timeout: f64,
    #[serde(default = "auto")]
    threads: Value,
    #[serde(default = "execute")]
    validation: String,
    #[serde(default)]
    affinity: Option<Vec<usize>>,
    #[serde(default)]
    replica_root: Option<PathBuf>,
    #[serde(default)]
    output_root: Option<PathBuf>,
    #[serde(default)]
    inputs: Vec<PathBuf>,
    #[serde(default)]
    provenance: Value,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Comparison {
    before: String,
    after: String,
    #[serde(default)]
    equivalence: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Workload {
    name: String,
    cwd: PathBuf,
    args: Vec<String>,
    expected: Value,
    rounds: usize,
    #[serde(default)]
    check_command: Option<Vec<String>>,
}

const USAGE: &str = "bald-bench screen|confirm PLAN [REPORT] [options]
  screen:  --before ARM --after ARM --workload NAME (repeatable)
           --blocks N (default 8), --seconds S (default 30)
  confirm: --blocks N (required); uses the plan's arms, comparisons and workloads
  both:    --estimate (no execution/report); --seconds S (soft cap between blocks)
No adaptive stopping. Confirmation requires every fixed-count sample.
Use a fresh report path. Build with: cargo build --release -p bald-bench";

struct Options {
    screen: bool,
    plan: PathBuf,
    report: Option<PathBuf>,
    blocks: usize,
    seconds: Option<f64>,
    before: Option<String>,
    after: Option<String>,
    names: Vec<String>,
    estimate: bool,
}

impl Options {
    fn parse(args: Vec<String>) -> Result<Self> {
        ensure!(
            args.len() >= 2 && matches!(args[0].as_str(), "screen" | "confirm"),
            "{USAGE}"
        );
        let screen = args[0] == "screen";
        let mut out = Self {
            screen,
            plan: args[1].clone().into(),
            report: None,
            blocks: if screen { 8 } else { 0 },
            seconds: if screen { Some(30.0) } else { None },
            before: None,
            after: None,
            names: vec![],
            estimate: false,
        };
        let mut args = args.into_iter().skip(2);
        let mut seen = BTreeSet::new();
        while let Some(arg) = args.next() {
            if !arg.starts_with('-') {
                ensure!(out.report.is_none(), "only one report path is allowed");
                out.report = Some(arg.into());
                continue;
            }
            ensure!(
                arg == "--workload" || seen.insert(arg.clone()),
                "duplicate option: {arg}"
            );
            if arg == "--estimate" {
                out.estimate = true;
                continue;
            }
            let value = args.next().context("missing option value")?;
            match arg.as_str() {
                "--before" => out.before = Some(value),
                "--after" => out.after = Some(value),
                "--workload" => out.names.push(value),
                "--blocks" => out.blocks = value.parse()?,
                "--seconds" => out.seconds = Some(value.parse()?),
                _ => bail!("unknown option: {arg}"),
            }
        }
        ensure!(
            out.blocks > 0,
            "positive --blocks is required for confirmation"
        );
        ensure!(
            out.seconds
                .is_none_or(|s| s.is_finite() && s > 0.0 && s <= 86400.0),
            "seconds must be in (0, 86400]"
        );
        ensure!(out.estimate || out.report.is_some(), "report path required");
        if screen {
            ensure!(
                out.before.is_some() && out.after.is_some() && !out.names.is_empty(),
                "screen needs --before, --after and explicit --workload selections"
            );
        } else {
            ensure!(
                out.before.is_none() && out.after.is_none() && out.names.is_empty(),
                "confirm uses the complete plan; selection options are screen-only"
            );
        }
        Ok(out)
    }

    fn prepare(&self, mut plan: Plan) -> Result<Plan> {
        validate(&plan)?; // Never hide malformed fields by selecting a subset.
        if self.screen {
            let before = self.before.as_ref().unwrap();
            let after = self.after.as_ref().unwrap();
            ensure!(
                before != after
                    && plan.binaries.contains_key(before)
                    && plan.binaries.contains_key(after),
                "select distinct source arm names"
            );
            let names: BTreeSet<_> = self.names.iter().cloned().collect();
            ensure!(
                names.len() == self.names.len()
                    && names
                        .iter()
                        .all(|n| plan.workloads.iter().any(|w| &w.name == n)),
                "unknown or duplicate workload selection"
            );
            plan.binaries
                .retain(|name, _| name == before || name == after);
            plan.comparisons = vec![Comparison {
                before: before.clone(),
                after: after.clone(),
                equivalence: false,
            }];
            plan.workloads.retain(|w| names.contains(&w.name));
            for w in &mut plan.workloads {
                w.rounds = 4;
            }
        } else {
            ensure!(
                plan.comparisons.iter().any(|c| c.equivalence)
                    && plan.comparisons.iter().any(|c| !c.equivalence),
                "confirm requires a candidate comparison and A/A equivalence control"
            );
        }
        plan.blocks = Some(self.blocks);
        validate(&plan)?;
        Ok(plan)
    }
}

fn validate(plan: &Plan) -> Result<()> {
    ensure!(
        plan.binaries.len() >= 2 && !plan.workloads.is_empty() && !plan.comparisons.is_empty(),
        "need arms, workloads and comparisons"
    );
    ensure!(
        plan.confidence > 0.0
            && plan.confidence < 1.0
            && plan.budget_percent > 0.0
            && plan.budget_percent < 100.0,
        "invalid confidence or budget"
    );
    ensure!(
        plan.timeout.is_finite() && plan.timeout > 0.0 && plan.timeout <= 86400.0,
        "timeout must be in (0, 86400]"
    );
    ensure!(
        plan.threads == "auto" || plan.threads.as_u64().is_some_and(|n| n > 0),
        "threads must be auto or a positive integer"
    );
    ensure!(plan.blocks != Some(0), "blocks must be positive");
    for path in plan
        .binaries
        .values()
        .chain(plan.inputs.iter())
        .chain(plan.replica_root.iter())
        .chain(plan.output_root.iter())
    {
        ensure!(
            path.is_absolute(),
            "path must be absolute: {}",
            path.display()
        );
    }
    let mut pairs = BTreeSet::new();
    for c in &plan.comparisons {
        ensure!(
            c.before != c.after
                && plan.binaries.contains_key(&c.before)
                && plan.binaries.contains_key(&c.after)
                && pairs.insert((&c.before, &c.after)),
            "invalid/duplicate comparison"
        );
    }
    let mut names = BTreeSet::new();
    for w in &plan.workloads {
        ensure!(
            names.insert(&w.name) && !w.name.is_empty() && w.cwd.is_absolute() && w.cwd.is_dir(),
            "duplicate workload or invalid cwd: {}",
            w.name
        );
        ensure!(
            w.rounds > 0 && w.rounds.is_multiple_of(2 * plan.binaries.len()),
            "rounds need complete cyclic/reverse blocks"
        );
        ensure!(
            w.expected.as_i64().is_some_and(|n| (0..=255).contains(&n)) || w.expected == "version",
            "expected must be exit code 0..255 or version"
        );
        if let Some(command) = &w.check_command {
            ensure!(
                !command.is_empty()
                    && Path::new(&command[0]).is_absolute()
                    && command.iter().all(|a| !a.is_empty())
                    && command.iter().filter(|s| *s == "{output}").count() == 1
                    && w.expected != "version",
                "invalid check_command"
            );
        }
    }
    ensure!(
        matches!(plan.validation.as_str(), "execute" | "bytes" | "reference"),
        "invalid validation mode"
    );
    Ok(())
}

fn hash(path: &Path) -> Result<String> {
    let mut file = File::open(path).with_context(|| format!("open {}", path.display()))?;
    let before = file.metadata()?;
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes)?;
    let after = fs::metadata(path)?;
    ensure!(
        (
            before.dev(),
            before.ino(),
            before.len(),
            before.mtime(),
            before.mtime_nsec(),
            before.ctime(),
            before.ctime_nsec()
        ) == (
            after.dev(),
            after.ino(),
            after.len(),
            after.mtime(),
            after.mtime_nsec(),
            after.ctime(),
            after.ctime_nsec()
        ),
        "file changed while hashing: {}",
        path.display()
    );
    Ok(bald_sha256::sha256(&bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

fn copy(source: &Path, destination: &Path, expected: &str) -> Result<Value> {
    let mut reader = File::open(source)?;
    let mut writer = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(destination)?;
    let mut buffer = [0_u8; 65536];
    loop {
        let n = reader.read(&mut buffer)?;
        if n == 0 {
            break;
        }
        writer.write_all(&buffer[..n])?;
    }
    writer.set_permissions(fs::Permissions::from_mode(0o700))?;
    let a = reader.metadata()?;
    let b = writer.metadata()?;
    ensure!(
        (a.dev(), a.ino()) != (b.dev(), b.ino()) && hash(destination)? == expected,
        "copy identity/content mismatch"
    );
    Ok(json!({"sha256":expected, "device":b.dev(), "inode":b.ino(), "size":b.len()}))
}

fn environment(plan: &Plan) -> BTreeMap<OsString, OsString> {
    let prefixes = [
        "BALD_",
        "WILD_",
        "RELD_",
        "RAYON_",
        "OMP_",
        "GOMP_",
        "MALLOC_",
        "MIMALLOC_",
        "JEMALLOC_",
        "KMP_",
        "MOLD_",
        "DYLD_",
        "Malloc",
    ];
    let exact = [
        "CARGO_MAKEFLAGS",
        "GLIBC_TUNABLES",
        "LD_BIND_NOW",
        "LD_LIBRARY_PATH",
        "LD_PRELOAD",
        "MAKEFLAGS",
        "MFLAGS",
        "NUM_JOBS",
        "RUST_BACKTRACE",
        "RUST_LIB_BACKTRACE",
        "RUST_MIN_STACK",
    ];
    let mut env: BTreeMap<_, _> = env::vars_os()
        .filter(|(k, _)| {
            let k = k.to_string_lossy();
            !prefixes.iter().any(|p| k.starts_with(p)) && !exact.contains(&k.as_ref())
        })
        .collect();
    for (key, value) in [
        ("LANG", "C"),
        ("LC_ALL", "C"),
        ("TZ", "UTC"),
        ("BALD_CACHE", "0"),
    ] {
        env.insert(key.into(), value.into());
    }
    if plan.threads != "auto" {
        env.insert("RAYON_NUM_THREADS".into(), plan.threads.to_string().into());
    }
    env
}

fn affinity(requested: &Option<Vec<usize>>) -> Result<Value> {
    #[cfg(target_os = "linux")]
    unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if let Some(cpus) = requested {
            ensure!(
                !cpus.is_empty() && cpus.iter().all(|n| *n < libc::CPU_SETSIZE as usize),
                "invalid affinity"
            );
            for cpu in cpus {
                libc::CPU_SET(*cpu, &mut set);
            }
            ensure!(
                libc::sched_setaffinity(0, std::mem::size_of_val(&set), &set) == 0,
                "set CPU affinity: {}",
                std::io::Error::last_os_error()
            );
        }
        ensure!(
            libc::sched_getaffinity(0, std::mem::size_of_val(&set), &mut set) == 0,
            "read CPU affinity"
        );
        Ok(json!(
            (0..libc::CPU_SETSIZE as usize)
                .filter(|n| libc::CPU_ISSET(*n, &set))
                .collect::<Vec<_>>()
        ))
    }
    #[cfg(target_os = "macos")]
    {
        ensure!(requested.is_none(), "CPU affinity is unavailable on macOS");
        Ok(Value::Null)
    }
}

fn host() -> Value {
    let mut files = BTreeMap::new();
    for p in [
        "/proc/sys/kernel/randomize_va_space",
        "/proc/self/cgroup",
        "/sys/devices/system/cpu/online",
        "/sys/devices/system/cpu/smt/control",
        "/proc/loadavg",
    ] {
        files.insert(p.to_string(), fs::read_to_string(p).ok());
    }
    if let Ok(cgroup) = fs::read_to_string("/proc/self/cgroup")
        && let Some(path) = cgroup.lines().find_map(|line| line.strip_prefix("0::"))
    {
        let root = Path::new("/sys/fs/cgroup");
        let mut current = root.join(path.trim_start_matches('/'));
        while current.starts_with(root) {
            for name in [
                "cpu.max",
                "cpu.stat",
                "cpu.pressure",
                "cpuset.cpus.effective",
                "memory.max",
                "memory.pressure",
            ] {
                files.insert(
                    current.join(name).display().to_string(),
                    fs::read_to_string(current.join(name)).ok(),
                );
            }
            if !current.pop() {
                break;
            }
        }
    }
    if let Ok(cpus) = fs::read_dir("/sys/devices/system/cpu") {
        for cpu in cpus.flatten() {
            for name in ["scaling_governor", "scaling_driver"] {
                let path = cpu.path().join("cpufreq").join(name);
                if let Ok(value) = fs::read_to_string(&path) {
                    files.insert(path.display().to_string(), Some(value));
                }
            }
        }
    }
    json!({"os":env::consts::OS,"arch":env::consts::ARCH,"controls":files})
}

fn save(path: &Path, report: &Value) -> Result<()> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    serde_json::to_writer_pretty(&mut file, report)?;
    file.write_all(b"\n")?;
    file.persist(path)?;
    Ok(())
}

#[derive(Deserialize, Serialize)]
struct Row {
    times_ms: BTreeMap<String, Vec<f64>>,
    orders: Vec<Vec<String>>,
    warm_order: Vec<String>,
    output_sha256: String,
}
#[derive(Deserialize, Serialize)]
struct Block {
    index: usize,
    replicas: BTreeMap<String, Value>,
    rows: BTreeMap<String, Row>,
    workload_order: Vec<String>,
    elapsed_seconds: f64,
}

fn summary(blocks: &[Block], plan: &Plan, acceptance: bool) -> Value {
    let tails = plan.workloads.len()
        * plan
            .comparisons
            .iter()
            .map(|c| if c.equivalence { 2 } else { 1 })
            .sum::<usize>();
    let alpha = (1.0 - plan.confidence) / tails as f64;
    let mut rows = BTreeMap::new();
    let mut all_pass = acceptance && !blocks.is_empty();
    for w in &plan.workloads {
        let mut comparisons = BTreeMap::new();
        for c in &plan.comparisons {
            let logs: Vec<_> = blocks
                .iter()
                .map(|b| {
                    let times = &b.rows[&w.name].times_ms;
                    stats::median(
                        &times[&c.before]
                            .iter()
                            .zip(&times[&c.after])
                            .map(|(a, b)| (b / a).ln())
                            .collect::<Vec<_>>(),
                    )
                })
                .collect();
            let mut row = json!({"block_log_ratios":logs,"change_percent": if logs.is_empty() { None } else { Some(100.0 * stats::median(&logs).exp_m1()) }});
            if acceptance && !logs.is_empty() {
                let (_, low, high) = stats::bounds(&logs, alpha);
                let passes = high < 1.0 + plan.budget_percent / 100.0
                    && (!c.equivalence || low > 1.0 - plan.budget_percent / 100.0);
                all_pass &= passes;
                row["lower_percent"] = json!(100.0 * (low - 1.0));
                row["upper_percent"] = json!(if high.is_finite() {
                    Some(100.0 * (high - 1.0))
                } else {
                    None
                });
                row["passes"] = json!(passes);
            }
            comparisons.insert(format!("{}/{}", c.after, c.before), row);
        }
        rows.insert(w.name.clone(), comparisons);
    }
    json!({"passes":if acceptance { Some(all_pass) } else { None }, "acceptance_eligible":acceptance,
        "rows":rows,"blocks":blocks.len(),"family_tails":tails,"tail_probability":alpha})
}

fn sample(
    w: &Workload,
    binary: &Path,
    output: &Path,
    plan: &Plan,
    env: &BTreeMap<OsString, OsString>,
    check: bool,
    reference: &mut Option<String>,
) -> Result<f64> {
    ensure!(!output.try_exists()?, "output path is not fresh");
    let mut command = vec![binary.display().to_string()];
    command.extend(w.args.clone());
    command.extend(["-o".into(), output.display().to_string()]);
    let (ms, code, errors) =
        process::run(&command, &w.cwd, env, Duration::from_secs_f64(plan.timeout))?;
    ensure!(
        code == 0 && ms.is_finite() && ms > 0.0,
        "{} link failed ({code}): {errors}",
        w.name
    );
    let digest = hash(output)?; // Every output, including execute-mode timed outputs.
    if let Some(expected) = reference {
        ensure!(*expected == digest, "{} output bytes differ", w.name);
    }
    if check {
        let mut command = w
            .check_command
            .clone()
            .unwrap_or_else(|| vec![output.display().to_string()]);
        for arg in &mut command {
            if arg == "{output}" {
                *arg = output.display().to_string();
            }
        }
        if w.expected == "version" {
            command.push("--version".into());
        }
        let (_, code, errors) =
            process::run(&command, &w.cwd, env, Duration::from_secs_f64(plan.timeout))?;
        ensure!(
            code as i64 == w.expected.as_i64().unwrap_or(0),
            "{} output check failed ({code}): {errors}",
            w.name
        );
        ensure!(hash(output)? == digest, "checker modified output");
    }
    *reference = Some(digest);
    fs::remove_file(output)?;
    Ok(ms)
}

fn run(options: &Options, plan: &Plan) -> Result<i32> {
    let started = Instant::now();
    let report_path = std::path::absolute(options.report.as_ref().unwrap())?;
    // Reserve exclusively before doing any benchmark work. Never overwrite a report.
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&report_path)?;
    let mut report = json!({"schema":"bald-bench-v1","status":"incomplete","mode":if options.screen {"screen"} else {"confirm"},
        "timing_boundary":"release-to-exit-observed",
        "plan":plan,"max_seconds":options.seconds,"acceptance_eligible":false,"blocks":[],
        "started":SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs_f64(),"host_before":host()});
    save(&report_path, &report)?;
    let mut blocks = Vec::new();
    let result = (|| -> Result<i32> {
        process::install_signals()?;
        report["affinity"] = affinity(&plan.affinity)?;
        let env = environment(plan);
        report["benchmark_env"] = json!({"BALD_CACHE":"0","RAYON_NUM_THREADS":env.get(&OsString::from("RAYON_NUM_THREADS")).map(|s|s.to_string_lossy())});
        let mut identities = BTreeMap::<PathBuf, String>::new();
        let mut paths = plan.inputs.clone();
        paths.extend(plan.binaries.values().cloned());
        paths.push(env::current_exe()?);
        paths.push(std::path::absolute(&options.plan)?);
        for w in &plan.workloads {
            if let Some(command) = &w.check_command {
                paths.push(command[0].clone().into());
                for arg in &command[1..] {
                    let path = w.cwd.join(arg);
                    if arg != "{output}" && path.is_file() {
                        paths.push(path);
                    }
                }
            }
        }
        for path in paths {
            identities.insert(path.clone(), hash(&path)?);
        }
        report["fingerprints"] = json!(identities);
        if !options.screen {
            for c in plan.comparisons.iter().filter(|c| c.equivalence) {
                ensure!(
                    identities[&plan.binaries[&c.before]] == identities[&plan.binaries[&c.after]],
                    "A/A control binaries must have identical bytes"
                );
            }
        }
        save(&report_path, &report)?;
        let mut rng = stats::Schedule(u64::from_le_bytes(
            bald_sha256::sha256(plan.seed.as_bytes())[..8]
                .try_into()
                .unwrap(),
        ));
        let arms: Vec<_> = plan.binaries.keys().cloned().collect();
        let mut references = BTreeMap::<String, Option<String>>::new();
        let mut checked = BTreeSet::new();
        let output_dir =
            tempfile::tempdir_in(plan.output_root.as_deref().unwrap_or(&env::temp_dir()))?;
        let output = output_dir.path().join("linked.out");
        for index in 0..options.blocks {
            process::check_interrupted()?;
            if options
                .seconds
                .is_some_and(|s| started.elapsed().as_secs_f64() >= s)
            {
                break;
            }
            let block_start = Instant::now();
            let copies =
                tempfile::tempdir_in(plan.replica_root.as_deref().unwrap_or(&env::temp_dir()))?;
            let mut block = Block {
                index,
                replicas: BTreeMap::new(),
                rows: BTreeMap::new(),
                workload_order: vec![],
                elapsed_seconds: 0.0,
            };
            let mut assignment = arms.clone();
            rng.shuffle(&mut assignment);
            let mut binaries = BTreeMap::new();
            for (slot, arm) in assignment.iter().enumerate() {
                let path = copies.path().join(format!("slot-{slot}"));
                let source = &plan.binaries[arm];
                let mut identity = copy(source, &path, &identities[source])?;
                identity["slot"] = json!(slot);
                block.replicas.insert(arm.clone(), identity);
                binaries.insert(arm.clone(), path);
            }
            let mut workloads: Vec<_> = plan.workloads.iter().collect();
            rng.shuffle(&mut workloads);
            block.workload_order = workloads.iter().map(|w| w.name.clone()).collect();
            for w in workloads {
                let reference = references.entry(w.name.clone()).or_default();
                let mut warm = arms.clone();
                rng.shuffle(&mut warm);
                for _ in 0..3 {
                    for arm in &warm {
                        let check = plan.validation != "reference"
                            || !checked.contains(&(w.name.clone(), arm.clone()));
                        sample(w, &binaries[arm], &output, plan, &env, check, reference)?;
                        checked.insert((w.name.clone(), arm.clone()));
                    }
                }
                let orders: Vec<Vec<String>> = rng
                    .orders(arms.len(), w.rounds)
                    .iter()
                    .map(|o| o.iter().map(|i| arms[*i].clone()).collect())
                    .collect();
                let mut times_ms: BTreeMap<_, Vec<f64>> =
                    arms.iter().map(|a| (a.clone(), vec![])).collect();
                for order in &orders {
                    for arm in order {
                        let ms = sample(
                            w,
                            &binaries[arm],
                            &output,
                            plan,
                            &env,
                            plan.validation == "execute",
                            reference,
                        )?;
                        times_ms.get_mut(arm).unwrap().push(ms);
                    }
                }
                block.rows.insert(
                    w.name.clone(),
                    Row {
                        times_ms,
                        orders,
                        warm_order: warm,
                        output_sha256: reference.clone().unwrap(),
                    },
                );
            }
            block.elapsed_seconds = block_start.elapsed().as_secs_f64();
            report["blocks"]
                .as_array_mut()
                .unwrap()
                .push(serde_json::to_value(&block)?);
            blocks.push(block);
            save(&report_path, &report)?;
            println!(
                "block {}/{}; {:.1}s",
                index + 1,
                options.blocks,
                started.elapsed().as_secs_f64()
            );
        }
        for (path, expected) in &identities {
            ensure!(
                &hash(path)? == expected,
                "file changed during measurement: {}",
                path.display()
            );
        }
        process::check_interrupted()?;
        let complete = blocks.len() == options.blocks;
        report["summary"] = summary(&blocks, plan, complete && !options.screen);
        report["status"] = json!(if complete { "complete" } else { "incomplete" });
        report["stop_reason"] = json!(if complete {
            "block_limit"
        } else {
            "time_limit"
        });
        report["acceptance_eligible"] = json!(complete && !options.screen);
        report["elapsed_seconds"] = json!(started.elapsed().as_secs_f64());
        report["host_after"] = host();
        save(&report_path, &report)?;
        if options.screen {
            println!("SCREEN ONLY — no acceptance claim");
            for (name, row) in report["summary"]["rows"].as_object().unwrap() {
                for (pair, effect) in row.as_object().unwrap() {
                    if let Some(change) = effect["change_percent"].as_f64() {
                        println!("{name} {pair}: {change:+.3}%");
                    } else {
                        println!("{name} {pair}: no samples");
                    }
                }
            }
            Ok(if complete { 0 } else { 1 })
        } else {
            let passes = report["summary"]["passes"] == true;
            println!(
                "{}",
                if passes {
                    "PASS"
                } else {
                    "INCONCLUSIVE / OVER BUDGET"
                }
            );
            Ok(if passes { 0 } else { 1 })
        }
    })();
    if let Err(error) = &result {
        report["status"] = json!("invalid");
        report["error"] = json!(format!("{error:#}"));
        report["acceptance_eligible"] = json!(false);
        report["summary"] = Value::Null;
        save(&report_path, &report)?;
    }
    result
}

pub fn main() -> Result<i32> {
    let args: Vec<_> = env::args().skip(1).collect();
    if args == ["--help"] {
        println!("{USAGE}");
        return Ok(0);
    }
    let options = Options::parse(args)?;
    let plan: Plan = serde_json::from_slice(&fs::read(&options.plan)?)
        .context("read plan (staged plans are no longer supported)")?;
    let plan = options.prepare(plan)?;
    let per_block = plan
        .binaries
        .len()
        .checked_mul(
            plan.workloads
                .iter()
                .try_fold(0_usize, |total, w| {
                    total.checked_add(w.rounds)?.checked_add(3)
                })
                .context("launch count overflow")?,
        )
        .context("launch count overflow")?;
    println!(
        "{} blocks maximum, {} arms, {} workloads, {} link launches; time cap {}",
        options.blocks,
        plan.binaries.len(),
        plan.workloads.len(),
        per_block
            .checked_mul(options.blocks)
            .context("launch count overflow")?,
        options
            .seconds
            .map_or_else(|| "none".into(), |s| format!("{s}s"))
    );
    if options.estimate {
        return Ok(0);
    }
    run(&options, &plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plan() -> Plan {
        serde_json::from_value(json!({"binaries":{"a":"/bin/sh","b":"/bin/sh","sham":"/bin/sh"},
            "comparisons":[{"before":"a","after":"b"},{"before":"a","after":"sham","equivalence":true}],
            "seed":"test", "blocks":32,
            "workloads":[{"name":"row","cwd":"/","args":[],"expected":0,"rounds":6}]})).unwrap()
    }

    #[test]
    fn rejects_staged_and_misspelled_plans() {
        for (key, value) in [
            ("checkpoints", json!([16, 32])),
            ("confidnce", json!(0.9)),
            ("mode", json!("confirm")),
        ] {
            let mut p = serde_json::to_value(plan()).unwrap();
            p[key] = value;
            assert!(serde_json::from_value::<Plan>(p).is_err());
        }
        for value in [json!(true), json!(-1), json!(1.5)] {
            let mut p = serde_json::to_value(plan()).unwrap();
            p["blocks"] = value;
            assert!(serde_json::from_value::<Plan>(p).is_err());
        }
    }

    #[test]
    fn validates_checks_and_balancing() {
        for bad in [json!(true), json!(-1), json!(256), json!("anything")] {
            let mut p = plan();
            p.workloads[0].expected = bad;
            assert!(validate(&p).is_err());
        }
        for command in [
            vec![],
            vec!["relative", "{output}"],
            vec!["/bin/sh"],
            vec!["/bin/sh", "{output}", "{output}"],
        ] {
            let mut p = plan();
            p.workloads[0].check_command = Some(command.iter().map(|s| s.to_string()).collect());
            assert!(validate(&p).is_err());
        }
        let mut p = plan();
        p.workloads[0].rounds = 4;
        assert!(validate(&p).is_err());
        p.workloads[0].rounds = 6;
        validate(&p).unwrap();
    }

    #[test]
    fn screen_selects_in_memory_without_changing_budget() {
        let args = "screen plan report --before a --after b --workload row"
            .split_whitespace()
            .map(String::from)
            .collect();
        let options = Options::parse(args).unwrap();
        let p = options.prepare(plan()).unwrap();
        assert_eq!(options.blocks, 8);
        assert_eq!(p.binaries.len(), 2);
        assert_eq!(p.workloads[0].rounds, 4);
        assert_eq!(p.budget_percent, 0.5);
        assert!(
            Options::parse(
                "confirm plan report"
                    .split_whitespace()
                    .map(String::from)
                    .collect()
            )
            .is_err()
        );
        assert!(
            Options::parse(
                "confirm plan report --blocks 16 --workload row"
                    .split_whitespace()
                    .map(String::from)
                    .collect()
            )
            .is_err()
        );
    }

    #[test]
    fn summary_keeps_copy_noise_and_both_control_tails() {
        let p = plan();
        let make = |candidate: f64, control: f64| -> Vec<Block> {
            (0..32)
                .map(|index| Block {
                    index,
                    replicas: BTreeMap::new(),
                    elapsed_seconds: 0.0,
                    workload_order: vec![],
                    rows: BTreeMap::from([(
                        "row".into(),
                        Row {
                            times_ms: BTreeMap::from([
                                ("a".into(), vec![1.0; 6]),
                                ("b".into(), vec![candidate; 6]),
                                ("sham".into(), vec![control; 6]),
                            ]),
                            orders: vec![],
                            warm_order: vec![],
                            output_sha256: String::new(),
                        },
                    )]),
                })
                .collect()
        };
        assert_eq!(summary(&make(0.9, 1.0), &p, true)["passes"], true);
        assert_eq!(summary(&make(1.006, 1.0), &p, true)["passes"], false);
        for control in [0.99, 1.01] {
            assert_eq!(summary(&make(0.9, control), &p, true)["passes"], false);
        }
        let screen = summary(&make(0.9, 1.0), &p, false);
        assert!(screen["passes"].is_null());
        assert!(screen["rows"]["row"]["b/a"].get("upper_percent").is_none());
        let mut blocks = make(1.0, 1.0);
        for (i, b) in blocks.iter_mut().enumerate() {
            b.rows
                .get_mut("row")
                .unwrap()
                .times_ms
                .get_mut("b")
                .unwrap()
                .fill(if i % 2 == 0 { 0.96 } else { 1.04 });
        }
        let first = summary(&blocks, &p, true);
        for b in &mut blocks {
            for times in b.rows.get_mut("row").unwrap().times_ms.values_mut() {
                *times = times.repeat(100);
            }
        }
        assert_eq!(first, summary(&blocks, &p, true));
        assert_eq!(first["passes"], false);
    }

    #[test]
    fn userspace_copies_are_independent_and_content_checked() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let dest = dir.path().join("dest");
        fs::write(&source, b"original").unwrap();
        let digest = hash(&source).unwrap();
        let identity = copy(&source, &dest, &digest).unwrap();
        assert_ne!(
            identity["inode"].as_u64().unwrap(),
            fs::metadata(&source).unwrap().ino()
        );
        fs::write(&source, b"changed").unwrap();
        assert_eq!(fs::read(&dest).unwrap(), b"original");
        assert!(copy(&source, &dir.path().join("bad"), &digest).is_err());
        assert!(copy(&source, &dest, &digest).is_err());
    }
}
