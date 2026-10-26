//! Relink-vs-scratch timings. With `BALD_RELINK_FUZZ_TIMING=FILE`, every
//! checked step appends one JSON line to `FILE`: the cached link's verdicts,
//! the wall and `--stats` times of both links and both links' logs (with
//! their phase times), so a run doubles as a screen for relinks slower than
//! the cache-disabled link they replace. `scripts/relink-fuzz-timing.py`
//! summarises the file.

use std::io::Write as _;

use crate::session::LinkRun;

/// The last `(total N ms)` a linker run's `--stats` printed.
pub fn stats_total(stderr: &str) -> f64 {
    let last = stderr
        .lines()
        .rev()
        .find_map(|line| line.rsplit_once("(total "));
    last.and_then(|(_, tail)| tail.split(' ').next()?.parse().ok())
        .unwrap_or(0.0)
}

fn quote(text: &str) -> String {
    serde_json::to_string(text).unwrap_or_default()
}

pub fn record(format: &str, seed: u64, step: Option<&String>, live: &LinkRun, scratch: &LinkRun) {
    let Some(path) = std::env::var_os("BALD_RELINK_FUZZ_TIMING") else {
        return;
    };
    let verdicts: Vec<String> = live.verdicts.iter().map(|v| quote(v)).collect();
    let line = format!(
        "{{\"format\":{},\"seed\":{seed},\"step\":{},\"verdicts\":[{}],\"live_wall_ms\":{:.3},\"scratch_wall_ms\":{:.3},\"live_stats_ms\":{:.3},\"scratch_stats_ms\":{:.3},\"live_log\":{},\"scratch_log\":{}}}\n",
        quote(format),
        quote(step.map_or("initial", String::as_str)),
        verdicts.join(","),
        live.wall_ms,
        scratch.wall_ms,
        live.stats_ms,
        scratch.stats_ms,
        quote(&live.log),
        quote(&scratch.log),
    );
    // One write per line keeps concurrent jobs' lines whole.
    let file = std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path);
    let _ = file.and_then(|mut f| f.write_all(line.as_bytes()));
}
