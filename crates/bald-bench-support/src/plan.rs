use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

pub fn confidence() -> f64 {
    0.95
}
pub fn budget() -> f64 {
    0.5
}
pub fn timeout() -> f64 {
    120.0
}
pub fn auto() -> Value {
    json!("auto")
}
pub fn execute() -> String {
    "execute".into()
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub binaries: BTreeMap<String, PathBuf>,
    pub comparisons: Vec<Comparison>,
    pub workloads: Vec<Workload>,
    pub seed: String,
    #[serde(default)]
    pub blocks: Option<usize>,
    #[serde(default = "confidence")]
    pub confidence: f64,
    #[serde(default = "budget")]
    pub budget_percent: f64,
    #[serde(default = "timeout")]
    pub timeout: f64,
    #[serde(default = "auto")]
    pub threads: Value,
    #[serde(default = "execute")]
    pub validation: String,
    #[serde(default)]
    pub affinity: Option<Vec<usize>>,
    #[serde(default)]
    pub replica_root: Option<PathBuf>,
    #[serde(default)]
    pub output_root: Option<PathBuf>,
    #[serde(default)]
    pub inputs: Vec<PathBuf>,
    #[serde(default)]
    pub provenance: Value,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Comparison {
    pub before: String,
    pub after: String,
    #[serde(default)]
    pub equivalence: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Workload {
    pub name: String,
    pub cwd: PathBuf,
    pub args: Vec<String>,
    pub expected: Value,
    pub rounds: usize,
    #[serde(default)]
    pub check_command: Option<Vec<String>>,
}

pub const USAGE: &str = "bald-bench screen|confirm PLAN [REPORT] [options]
  screen:  --before ARM --after ARM --workload NAME (repeatable)
           --blocks N (default 8), --seconds S (default 30)
  confirm: --blocks N (required); uses the plan's arms, comparisons and workloads
  both:    --estimate (no execution/report); --seconds S (soft cap between blocks)
No adaptive stopping. Confirmation requires every fixed-count sample.
Use a fresh report path. Build with: cargo build --release -p bald-bench";

pub struct Options {
    pub screen: bool,
    pub plan: PathBuf,
    pub report: Option<PathBuf>,
    pub blocks: usize,
    pub seconds: Option<f64>,
    pub before: Option<String>,
    pub after: Option<String>,
    pub names: Vec<String>,
    pub estimate: bool,
}

impl Options {
    pub fn parse(args: Vec<String>) -> Result<Self> {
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

    pub fn prepare(&self, mut plan: Plan) -> Result<Plan> {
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

pub fn validate(plan: &Plan) -> Result<()> {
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
