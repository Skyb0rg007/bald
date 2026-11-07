//! Runtime extraction publishes each member's ordinary closure before the next root.
use crate::Worklist;
use bald_input_name::NameHashKeys;
use bald_input_storage::LinkStorage;
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::Definition;
use bald_script_name::Name;

pub fn seed_next<'link>(
    storage: &'link LinkStorage,
    keys: &NameHashKeys,
    names: &mut std::slice::Iter<'_, Name>,
    want_why: bool,
    worklist: &mut Worklist<'link, '_>,
) -> bool {
    for name in names {
        let Some(entry) = worklist.lazy.entry_by_name(keys, name.as_bytes()) else { continue };
        if entry.definition_state(worklist.lazy) != Definition::None {
            continue;
        }
        worklist.queue.push(QueueEntry::new(worklist.lazy, entry, false));
        if want_why {
            let name: &'link [u8] = storage.retain(name.clone().into_bytes());
            worklist.causes.push((name, WhyReferrer::CommandLine));
        }
        return true;
    }
    false
}
