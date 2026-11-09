//! One-shot LLD glob phase, sharing the original table, queue and read history.
use bald_input_name::NameHashKeys;
use bald_input_storage::LinkStorage;
use bald_resolve_extract_queue::{Cause, QueueEntry};
use bald_resolve_extract_types::{ExtractionInput, WhyReferrer};
use bald_resolve_lazy_table::LazyTable;

#[derive(Default)]
pub struct Scripts<'link, 'table> {
    queue: Vec<QueueEntry<'table>>,
    causes: Vec<Cause<'link>>,
}
impl<'link, 'table> Scripts<'link, 'table> {
    pub fn defer(enabled: bool, queue: &mut Vec<QueueEntry<'table>>, causes: &mut Vec<Cause<'link>>) -> Self {
        let mut scripts = Self::default();
        if !enabled {
            return scripts;
        }
        let names = !causes.is_empty();
        let (mut slot, mut kept) = (0, 0);
        queue.retain(|entry| {
            let late = entry.late_expression;
            if late {
                scripts.queue.push(*entry);
            }
            if names {
                if late {
                    scripts.causes.push(causes[slot]);
                } else {
                    causes[kept] = causes[slot];
                }
            }
            slot += 1;
            kept += usize::from(!late);
            !late
        });
        if names {
            causes.truncate(kept);
        }
        scripts
    }
}

#[expect(clippy::too_many_arguments)]
pub fn stage<'link, 'table, T: ExtractionInput<'link>>(
    storage: &'link LinkStorage,
    keys: &NameHashKeys,
    files: &[T],
    pending: &mut Option<&[String]>,
    scripts: &mut Scripts<'link, 'table>,
    (live, order, frontiers): (&[bool], &[usize], Option<&[usize]>),
    (lazy, queue, causes): (&'table LazyTable, &mut Vec<QueueEntry<'table>>, &mut Vec<Cause<'link>>),
    wrap: &[String],
    want_why: bool,
) -> bool {
    let Some(patterns) = pending.take() else {
        return false;
    };
    let names = bald_resolve_extract_globs::expand_inputs_at_read(
        true,
        &[],
        patterns,
        files,
        Some((live, order, frontiers.unwrap_or(&[]))),
    );
    let wrapped =
        if wrap.is_empty() { Vec::new() } else { bald_resolve_extract_wrap::option_roots(files, &names, wrap) };
    let names = if wrapped.is_empty() { &names } else { &wrapped };
    for name in names {
        let name: &'link [u8] = storage.retain(name.clone().into_bytes());
        if let Some(entry) = lazy.entry_by_name(keys, name) {
            queue.push(QueueEntry::new(lazy, entry, false));
            if want_why {
                causes.push((name, WhyReferrer::CommandLine));
            }
        }
    }
    queue.append(&mut scripts.queue);
    causes.append(&mut scripts.causes);
    true
}
