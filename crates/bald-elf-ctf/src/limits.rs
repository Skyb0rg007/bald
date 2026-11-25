use bald_ctf_types::Limits;

/// The merged-CTF resource limits: the defaults, less the overrides
/// `bald_env` has parsed.
fn limits(overrides: bald_env::CtfLimits) -> Limits {
    let defaults = Limits::default();
    Limits {
        max_bytes: overrides.bytes.unwrap_or(defaults.max_bytes),
        max_strings: overrides.strings.unwrap_or(defaults.max_strings),
        max_types: overrides.types.unwrap_or(defaults.max_types),
        max_references: overrides.references.unwrap_or(defaults.max_references),
        max_dictionaries: overrides.dictionaries.unwrap_or(defaults.max_dictionaries),
    }
}

pub(super) fn read() -> Limits {
    limits(bald_env::ctf_limits())
}

#[cfg(test)]
mod tests {
    #[test]
    fn unset_overrides_keep_their_defaults() {
        let defaults = bald_ctf_types::Limits::default();
        let limits = super::limits(bald_env::CtfLimits::default());
        assert_eq!(
            [limits.max_bytes, limits.max_strings, limits.max_types, limits.max_references, limits.max_dictionaries],
            [
                defaults.max_bytes,
                defaults.max_strings,
                defaults.max_types,
                defaults.max_references,
                defaults.max_dictionaries
            ]
        );
    }

    #[test]
    fn each_override_replaces_only_its_limit() {
        let defaults = bald_ctf_types::Limits::default();
        let limits = super::limits(bald_env::CtfLimits { types: Some(17), ..Default::default() });
        assert_eq!(limits.max_types, 17);
        assert_eq!(limits.max_bytes, defaults.max_bytes);
    }
}
