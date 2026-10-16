//! Entries GNU ld's archive map has already found defined stay skipped.
use crate::MemberSymbols;
use bald_input_types::LazySym;
use bald_resolve_extract_queue::{REAL_DEF, WEAK_DEF};
use bald_resolve_lazy_table::{LazyTable, raise_definition_state};
use bald_resolve_scan_order::Visit;
use rustc_hash::FxHashSet;
use std::sync::atomic::AtomicU8;

#[derive(Default)]
pub struct MapWalk {
    at: Option<(Visit, u32, usize)>,
    skipped: FxHashSet<(usize, usize)>,
    read: usize,
}

impl MapWalk {
    pub fn skipped(&self, key: usize, member: usize) -> bool {
        self.skipped.contains(&(key, member))
    }

    pub fn advance<'a, 'link: 'a, 'table: 'a, M>(
        &mut self,
        lazy: &LazyTable,
        members: &M,
        (visit, sweep, target): (Visit, u32, usize),
        definitions: &[(usize, &AtomicU8, u8)],
    ) where
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        let order = lazy.order();
        let same = self
            .at
            .is_some_and(|(old, pass, _)| old == visit && pass == sweep);
        if !same && let Some((_, _, next)) = self.at {
            let archive = order.archive_start(next - 1);
            for member in (next..order.inputs()).take_while(|&i| order.archive_start(i) == archive)
            {
                self.inspect(members, member);
            }
        }
        while let Some(&(input, state, value)) = definitions.get(self.read)
            && order.read(input) <= visit
        {
            raise_definition_state(state, value);
            self.read += 1;
        }
        let start = if same {
            self.at.unwrap().2
        } else {
            order.archive_start(target)
        };
        for member in start..=target {
            self.inspect(members, member);
        }
        self.at = Some((visit, sweep, target + 1));
    }

    fn inspect<'a, 'link: 'a, 'table: 'a, M>(&mut self, members: &M, member: usize)
    where
        M: Fn(usize) -> Option<MemberSymbols<'a, 'link, 'table>>,
    {
        if let Some((symbols, _, entries)) = members(member) {
            for (symbol, entry) in symbols.iter().zip(entries) {
                if matches!(
                    symbol,
                    LazySym::StrongDef(_) | LazySym::Def(_) | LazySym::Common(_)
                ) && let Some(entry) = entry
                    && matches!(entry.state_and_members().0, WEAK_DEF | REAL_DEF)
                {
                    self.skipped.insert((entry.key(), member));
                }
            }
        }
    }
}
