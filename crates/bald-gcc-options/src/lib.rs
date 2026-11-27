//! The GCC driver's options as it hands them to collect2 and the linker in
//! `COLLECT_GCC_OPTIONS`.

/// `COLLECT_GCC_OPTIONS` as the driver writes it: each option in single
/// quotes, a quote inside one as `'\''`, separated by spaces.
pub fn split(options: &str) -> Option<Vec<String>> {
    let mut split = Vec::new();
    let mut current: Option<String> = None;
    let mut chars = options.chars();
    while let Some(c) = chars.next() {
        match c {
            ' ' => split.extend(current.take()),
            '\'' => {
                let token = current.get_or_insert_with(String::new);
                loop {
                    match chars.next()? {
                        '\'' => break,
                        c => token.push(c),
                    }
                }
            }
            '\\' => current.get_or_insert_with(String::new).push(chars.next()?),
            c => current.get_or_insert_with(String::new).push(c),
        }
    }
    split.extend(current);
    Some(split)
}

/// Whether the driver's last `-O` option optimizes: `-O`, `-O1` and above,
/// `-Os`, `-Oz` and `-Ofast` do; `-O0` and `-Og` (optimized for debugging)
/// do not, nor does a driver given none.
pub fn optimized(options: &[String]) -> bool {
    let level = options.iter().rev().find_map(|option| option.strip_prefix("-O"));
    level.is_some_and(|level| match level {
        "" | "s" | "z" | "fast" => true,
        "g" => false,
        digits => digits.parse::<u32>().is_ok_and(|n| n > 0),
    })
}

#[cfg(test)]
mod tests {
    use super::{optimized, split};

    #[test]
    fn options_split_as_gcc_quotes_them() {
        let options = split("'-O2' '-flto' '-B' '/opt/my bin' '-DQ=it'\\''s' '-o' 'app'").unwrap();
        assert_eq!(options, ["-O2", "-flto", "-B", "/opt/my bin", "-DQ=it's", "-o", "app"]);
        assert_eq!(split("'unterminated"), None);
    }

    #[test]
    fn the_last_level_decides() {
        let optimized = |options: &[&str]| optimized(&options.iter().map(|o| o.to_string()).collect::<Vec<_>>());
        for yes in ["-O", "-O1", "-O2", "-O3", "-Os", "-Oz", "-Ofast"] {
            assert!(optimized(&["-flto", yes, "-o", "app"]), "{yes}");
        }
        for no in ["-O0", "-Og"] {
            assert!(!optimized(&[no]), "{no}");
        }
        assert!(!optimized(&["-o", "app"]));
        assert!(!optimized(&["-O2", "-O0"]));
        assert!(optimized(&["-O0", "-O2"]));
    }
}
