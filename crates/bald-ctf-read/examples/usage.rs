//! Resource totals for trusted, extracted CTF sections used in workload checks.
use std::path::PathBuf;

use anyhow::{Context, Result};
use bald_ctf_read::read_with_usage;
use bald_ctf_types::{Limits, ReadContext};

fn main() -> Result<()> {
    println!("expanded_bytes\tcopied_strings\ttypes\treferences\tdictionaries\tpath");
    for path in std::env::args_os().skip(1).map(PathBuf::from) {
        let bytes = std::fs::read(&path).with_context(|| format!("reading {}", path.display()))?;
        let (_, used) = read_with_usage(&bytes, ReadContext::default(), Limits::default())
            .with_context(|| format!("decoding {}", path.display()))?;
        println!(
            "{}\t{}\t{}\t{}\t{}\t{}",
            used.expanded_bytes,
            used.copied_strings,
            used.types,
            used.references,
            used.dictionaries,
            path.display(),
        );
    }
    Ok(())
}
