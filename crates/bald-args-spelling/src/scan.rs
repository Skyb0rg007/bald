//! GNU operand counts for the rare invocation-level control scans.

/// A parsed one-dash long alias, rather than a joined GNU short operand.
pub fn parsed_long_alias(arg: &str) -> bool {
    arg.strip_prefix('-')
        .filter(|name| !name.starts_with('-'))
        .is_some_and(|name| super::parsed_long_option(name) && !super::short_with_one_dash(name))
}

/// A joined GNU emulation selector, excluding long options such as -mllvm.
pub fn joined_emulation(arg: &str) -> Option<&str> {
    let value = arg.strip_prefix("-m")?;
    let option = arg.split('=').next().unwrap_or(arg);
    (!super::parsed_single_option(&option[1..]) && !parsed_long_alias(option)).then_some(value)
}

/// Whether a word can be the optional operand of GNU-style `--threads`.
/// Include out-of-range counts so the parser can diagnose them.
pub fn thread_count_operand(word: &str) -> bool {
    let (radix, digits) = super::auto_radix_digits(word);
    !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit() || radix == 16 && byte.is_ascii_hexdigit())
}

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
