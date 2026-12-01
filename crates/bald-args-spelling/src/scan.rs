//! GNU operand counts for the rare invocation-level control scans.

/// A separate operand, or no separate operand, for a known GNU spelling.
/// Joined values have already supplied their operand. Optional values are
/// joined, except Bald's numeric `--threads` and Solaris `-G` handling.
pub fn gnu_operands(arg: &str) -> Option<usize> {
    let rest = arg.strip_prefix("--").or_else(|| arg.strip_prefix('-'))?;
    let name = rest.split('=').next().unwrap_or(rest);
    if super::exact_gnu_long_option(name) && (arg.starts_with("--") || !super::short_with_one_dash(name)) {
        return Some(usize::from(!rest.contains('=') && super::gnu_required_option(name)));
    }
    if let Some(full) = super::gnu_abbreviation(arg).ok().flatten() {
        return gnu_operands(&full);
    }
    if !arg.starts_with("--")
        && let Some(short) = arg.as_bytes().get(1)
    {
        if b"aAbcefFGhIlLmOoPRTuYyz".contains(short) {
            return Some(usize::from(arg.len() == 2));
        }
        if arg[1..].bytes().all(|byte| b"dEgiMnNqrsStvVxX()".contains(&byte)) {
            return Some(0);
        }
    }
    None
}
