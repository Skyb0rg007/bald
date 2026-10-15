#![forbid(unsafe_code)]
use anyhow::Result;
use bald_wasm_archive::archive::{Lazy, pending::Pending};
use bald_wasm_inputs::inputs::PARSE_MIN_BYTES;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use hashbrown::HashSet;
pub struct Prefetch<'view, 'scope, 'a> {
    pub pool: Option<&'view rayon::ThreadPool>,
    pub scope: Option<&'view rayon::ScopeFifo<'scope>>,
    pub opts: &'scope Options,
    pub lazy: &'view [Lazy<'a>],
    pub needed: &'view HashSet<usize>,
    pub extraction: &'view bald_archive_providers::IdMemberOrder,
    pub selected_member: Option<usize>,
    pub parsed_members: &'view mut Pending<Result<Object<'a>>>,
    pub queue: &'view mut bald_archive_providers::IdProviderQueue,
}
pub fn prefetch<'scope, 'a: 'scope>(input: Prefetch<'_, 'scope, 'a>) {
    let Prefetch {
        pool: parse_pool,
        scope,
        opts,
        lazy,
        needed,
        extraction,
        selected_member,
        parsed_members,
        queue,
    } = input;
    if let Some(pool) = parse_pool.filter(|pool| {
        parsed_members.available() > 1
            && selected_member.is_some_and(|index| {
                !parsed_members.contains_key(&index)
                    || parsed_members.len() <= pool.current_num_threads()
            })
    }) {
        let limit = parsed_members
            .available()
            .min(pool.current_num_threads().saturating_mul(2));
        // The earliest unparsed members unresolved names would select, in
        // input order, without visiting every unresolved name.
        let mut frontier = queue.earliest(
            extraction,
            |id| needed.contains(&id),
            |index| parsed_members.contains_key(&index),
            limit,
        );
        if let Some(index) = selected_member.filter(|index| !parsed_members.contains_key(index))
            && let Err(at) = frontier.binary_search(&index)
        {
            frontier.insert(at, index);
            frontier.truncate(limit);
        }
        let bytes: usize = frontier.iter().map(|&i| lazy[i].bytes.len()).sum();
        if frontier.len() > 1 && bytes >= PARSE_MIN_BYTES {
            // Run larger members first within this bounded frontier.
            // Only serial selection consumes a result or its error.
            frontier.sort_unstable_by_key(|&index| std::cmp::Reverse(lazy[index].bytes.len()));
            let scope = scope.expect("parallel archive scope");
            for i in frontier {
                let name = lazy[i].name;
                let bytes = lazy[i].bytes;
                let inserted = parsed_members.insert(scope, i, move || {
                    bald_wasm_parse::parse::parse_for_link(opts, name.to_owned(), bytes)
                });
                debug_assert!(inserted, "bounded unique parse job");
            }
        }
    }
}
