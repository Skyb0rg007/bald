//! `bald-elf-equiv LEFT RIGHT [--limit N]`: report the order-insensitive
//! differences between two linked ELF files; exit 1 when they differ.
use anyhow::{Context, Result};

fn main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut paths = Vec::new();
    let mut limit = 10usize;
    let mut i = 0;
    while i < args.len() {
        if args[i] == "--limit" {
            limit = args.get(i + 1).context("--limit needs a value")?.parse()?;
            i += 2;
        } else {
            paths.push(std::path::PathBuf::from(&args[i]));
            i += 1;
        }
    }
    let [left, right] = paths.as_slice() else {
        anyhow::bail!("usage: bald-elf-equiv LEFT RIGHT [--limit N]");
    };
    let (l, r) = rayon::join(|| bald_elf_equiv::model::model_file(left), || bald_elf_equiv::model::model_file(right));
    let (l, r) = (l?, r?);
    for note in l.notes.iter().chain(&r.notes) {
        eprintln!("note: {note}");
    }
    let differences = bald_elf_equiv::compare::compare(&l, &r);
    for d in &differences {
        println!("{}: {} only in left, {} only in right", d.category, d.only_left.len(), d.only_right.len());
        for (key, count) in d.only_left.iter().take(limit) {
            println!("  < {key}{}", if *count > 1 { format!(" (x{count})") } else { String::new() });
        }
        for (key, count) in d.only_right.iter().take(limit) {
            println!("  > {key}{}", if *count > 1 { format!(" (x{count})") } else { String::new() });
        }
    }
    if differences.is_empty() {
        println!("equivalent");
        return Ok(());
    }
    std::process::exit(1)
}
