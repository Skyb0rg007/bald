// Frozen pre-optimization public header-index implementation.
use bald_elf_types::SHF_ALLOC;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
pub fn header_indices(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Vec<u32> {
    let mut indices = vec![0u32; outsecs.len()];
    for (position, &section) in order.iter().enumerate() {
        indices[section.index()] = u32::try_from(position + 1).unwrap_or(u32::MAX);
    }
    let mut by_addr: Vec<(u64, u64, u32)> = order
        .iter()
        .map(|&s| (&outsecs[s.index()], indices[s.index()]))
        .filter(|(o, _)| o.flags & SHF_ALLOC != 0)
        .map(|(o, index)| (o.addr, o.size, index))
        .collect();
    by_addr.sort_unstable();
    for (i, o) in outsecs.iter().enumerate() {
        if indices[i] != 0 || o.flags & SHF_ALLOC == 0 {
            continue;
        }
        let below = by_addr.partition_point(|&(addr, _, _)| addr <= o.addr);
        let around = by_addr[..below]
            .iter()
            .rev()
            .find(|&&(addr, size, _)| o.addr < addr + size.max(1))
            .or_else(|| by_addr[..below].last())
            .or_else(|| by_addr.get(below));
        if let Some(&(_, _, index)) = around {
            indices[i] = index;
        }
    }
    indices
}
