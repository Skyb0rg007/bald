//! Shared target-feature policy for final and relocatable links.
use crate::{Options, object::Object};
use anyhow::{Result, ensure};
use std::collections::{BTreeMap, BTreeSet};

pub fn collect(
    opts: &Options,
    objects: &[Object],
    active: &[bool],
) -> Result<BTreeMap<String, u8>> {
    let live: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .map(|(_, o)| o)
        .collect();
    let mut used = BTreeSet::new();
    let mut required = BTreeSet::new();
    let mut disallowed = BTreeSet::new();
    for object in &live {
        for (prefix, name) in &object.features {
            match prefix {
                b'+' => {
                    used.insert(name.clone());
                }
                b'=' => {
                    used.insert(name.clone());
                    required.insert(name.clone());
                }
                b'-' => {
                    disallowed.insert(name.clone());
                }
                _ => unreachable!(),
            }
        }
    }
    let mut allowed = opts.features.clone().unwrap_or_else(|| used.clone());
    allowed.extend(opts.extra_features.iter().cloned());
    if opts.pic() {
        allowed.insert("mutable-globals".into());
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
        for object in &live {
            for feature in &required {
                ensure!(
                    object
                        .features
                        .iter()
                        .any(|(p, n)| *p != b'-' && n == feature),
                    "missing required target feature {feature} in {}",
                    object.name
                );
            }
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
    Ok(allowed.into_iter().map(|n| (n, b'+')).collect())
}
