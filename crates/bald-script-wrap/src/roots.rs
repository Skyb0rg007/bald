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
