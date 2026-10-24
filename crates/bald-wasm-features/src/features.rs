//! Shared target-feature policy for final and relocatable links.
use crate::{Options, object::Object};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub fn collect(
    opts: &Options,
    objects: &[Object],
    active: &[bool],
) -> Result<BTreeMap<String, u8>> {
    let live = objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .map(|(_, o)| o);
    let mut used = BTreeSet::new();
    let mut disallowed = BTreeSet::new();
    for object in live {
        for (prefix, name) in &object.features {
            match prefix {
                b'+' => {
                    used.insert(name.as_str());
                }
                b'-' => {
                    disallowed.insert(name.as_str());
                }
                _ => unreachable!(),
            }
        }
    }
    // Inputs and options outlive the checks; only the returned map needs owners.
    let mut allowed = opts
        .features
        .as_ref()
        .map(|names| names.iter().map(String::as_str).collect())
        .unwrap_or_else(|| used.clone());
    allowed.extend(opts.extra_features.iter().map(String::as_str));
    if opts.pic() {
        allowed.insert("mutable-globals");
    }
    if opts.check_features {
        for feature in &used {
            ensure!(
                !disallowed.contains(feature),
                "incompatible target feature {feature}: used and disallowed by inputs"
            );
            ensure!(
                allowed.contains(feature),
                "target feature {feature} is not allowed"
            );
        }
        if opts.shared_memory {
            ensure!(
                !disallowed.contains("shared-mem"),
                "--shared-memory is disallowed by an input compiled without atomics or bulk-memory"
            );
            for feature in ["atomics", "bulk-memory"] {
                ensure!(
                    allowed.contains(feature),
                    "--shared-memory requires {feature}"
                );
            }
        }
    }
    Ok(allowed.into_iter().map(|n| (n.to_owned(), b'+')).collect())
}
