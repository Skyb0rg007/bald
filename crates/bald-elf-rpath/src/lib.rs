//! Runtime-library search path option spelling.
/// GNU ld deduplicates a colon-bounded sequence already in the joined
/// path; LLD preserves each option value in encounter order.
pub fn join(paths: &[String], lld: bool) -> Option<String> {
    if paths.is_empty() {
        return None;
    }
    if let [path] = paths {
        return Some(path.clone());
    }
    if lld {
        return Some(paths.join(":"));
    }
    let mut joined = String::new();
    let mut first = true;
    for path in paths {
        let duplicate = !first
            && joined.match_indices(path.as_str()).any(|(at, _)| {
                (at == 0 || joined.as_bytes()[at - 1] == b':')
                    && (at + path.len() == joined.len()
                        || joined.as_bytes()[at + path.len()] == b':')
            });
        if duplicate {
            continue;
        }
        if !first {
            joined.push(':');
        }
        joined.push_str(path);
        first = false;
    }
    Some(joined)
}
