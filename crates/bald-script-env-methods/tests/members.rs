use bald_script_env_methods::probe::Distinct;
use bald_script_env_methods::{Hook, Query};
use bald_script_expr::Env;
use std::collections::BTreeSet;

/// Member names declared by `pub trait Env` in bald-script-expr's source.
fn trait_members() -> BTreeSet<String> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../bald-script-expr/src/lib.rs"
    );
    let source = std::fs::read_to_string(path).expect("read bald-script-expr source");
    let start = source.find("pub trait Env {").expect("Env trait");
    let body = &source[start..];
    let end = body.find("\n}\n").expect("end of Env trait");
    body[..end]
        .lines()
        .filter_map(|line| {
            let rest = line.trim_start().strip_prefix("fn ")?;
            Some(rest[..rest.find(['(', '<'])?].to_owned())
        })
        .collect()
}

#[test]
fn every_env_member_is_classified_exactly_once() {
    let mut listed = BTreeSet::new();
    for name in Query::ALL
        .map(Query::member)
        .into_iter()
        .chain(Hook::ALL.map(Hook::member))
    {
        assert!(listed.insert(name.to_owned()), "{name} listed twice");
    }
    assert_eq!(
        listed,
        trait_members(),
        "add new Env members to Query or Hook, then decide them in every adapter"
    );
}

#[test]
fn query_ids_round_trip_and_stay_unique() {
    let mut ids = BTreeSet::new();
    for query in Query::ALL {
        assert!(ids.insert(query.id()));
        assert_eq!(Query::from_id(query.id()), Some(query));
    }
    assert_eq!(Query::from_id(u8::MAX), None);
}

/// Forwards only the members the trait requires, inheriting every default.
struct Required<'a>(&'a Distinct);
impl Env for Required<'_> {
    fn dot(&self) -> u64 {
        self.0.dot()
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        self.0.symbol(name)
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.0.section(name)
    }
    fn headers_size(&self) -> u64 {
        self.0.headers_size()
    }
    fn max_page_size(&self) -> u64 {
        self.0.max_page_size()
    }
    fn common_page_size(&self) -> u64 {
        self.0.common_page_size()
    }
}

#[test]
fn the_probe_exposes_every_inherited_default() {
    let probe = Distinct::default();
    let wrapper = Required(&probe);
    let required = [
        Query::Dot,
        Query::Symbol,
        Query::Section,
        Query::HeadersSize,
        Query::MaxPageSize,
        Query::CommonPageSize,
    ];
    for query in Query::ALL {
        assert_eq!(
            probe.forwards(&wrapper, query),
            required.contains(&query),
            "{query:?}"
        );
    }
    for hook in Hook::ALL {
        assert!(!probe.forwards_hook(&wrapper, hook), "{hook:?}");
        assert!(probe.forwards_hook(&probe, hook), "{hook:?}");
    }
}
