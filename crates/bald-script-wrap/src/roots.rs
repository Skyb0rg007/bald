/// Forced original and wrapper names stay literal, while `__real_X` names X.
/// Extraction must make this redirection before the wrapped GC-root pass.
pub fn literal_wrap_roots(
    roots: &[bald_script_name::Name],
    wrap: &[String],
) -> Vec<bald_script_name::Name> {
    roots
        .iter()
        .map(|root| {
            if let Some(real) = root.strip_prefix(b"__real_")
                && wrap.iter().any(|name| name.as_bytes() == real)
            {
                real.into()
            } else {
                root.clone()
            }
        })
        .collect()
}

/// LLD wraps option roots for symbol liveness after archive extraction.
pub fn wrap_roots(
    mut roots: Vec<bald_script_name::Name>,
    wrap: &[String],
    lld: bool,
) -> Vec<bald_script_name::Name> {
    if lld && !wrap.is_empty() {
        for root in &mut roots {
            if wrap.iter().any(|name| name.as_bytes() == root.as_bytes()) {
                *root = format!("__wrap_{root}").into();
            } else if let Some(name) = root.strip_prefix(b"__real_")
                && wrap.iter().any(|wrapped| wrapped.as_bytes() == name)
            {
                *root = name.into();
            }
        }
    }
    roots
}
