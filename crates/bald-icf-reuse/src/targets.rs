use bald_icf_types::Target;
use bald_icf_types::target_record::{CompactTarget, TargetContext};

pub(super) fn encode(target: CompactTarget, context: &TargetContext) -> [u64; 6] {
    match target.identity(context) {
        Target::Cand(id, offset) => [0, id.index() as u64, offset, 0, 0, 0],
        Target::Absolute(a, b) => [1, a, b, 0, 0, 0],
        Target::Global(id, offset) => [2, id as u64, offset, 0, 0, 0],
        Target::Section(id, offset) => [
            3,
            id.file().get() as u64,
            id.section().get() as u64,
            offset,
            0,
            0,
        ],
        Target::Merge(namespace, offset, extra) => [4, namespace, offset, extra, 0, 0],
        Target::Indirect(symbol, addend) => [
            6,
            symbol.file.get() as u64,
            symbol.sym.get() as u64,
            addend,
            0,
            0,
        ],
        Target::UnmappedMerge(section, offset, extra) => [
            7,
            section.file().get() as u64,
            section.section().get() as u64,
            offset,
            extra,
            0,
        ],
        Target::Lsda(offset) => [5, offset, 0, 0, 0, 0],
    }
}

#[cfg(test)]
mod tests;
