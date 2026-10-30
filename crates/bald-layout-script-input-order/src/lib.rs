//! Stable input ordering, including late-created backend sections.

use anyhow::Result;
use bald_error::InternalErrorExt as _;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_script_types::{
    LinkerMade, ScriptInputKey, ScriptItem, ScriptOrderGroup, ScriptSecPlan, SortedInputs,
};
use bald_script_sort_kind::FileSort;
use bald_script_sort_kind::{SectionOrder, SortKind};
use rustc_hash::{FxHashMap, FxHashSet};

fn source_name<'link>(key: ScriptInputKey, files: &[FileRef<'link>]) -> &'link [u8] {
    match key {
        ScriptInputKey::Input(section) => {
            let file = files[section.file().index()];
            file.section_name(&file.sections[section.section().index()])
        }
        ScriptInputKey::Synthetic(name) => name,
        ScriptInputKey::Other => b"COMMON",
    }
}

fn source_order(key: ScriptInputKey, files: &[FileRef]) -> (usize, usize) {
    match key {
        ScriptInputKey::Input(section) => match files[section.file().index()].common_storage {
            Some(owner) => (owner.get() as usize - 1, usize::MAX - 1),
            None => (section.file().index(), section.section().index()),
        },
        ScriptInputKey::Synthetic(name) => {
            if matches!(
                name,
                b".note.gnu.property"
                    | b".eh_frame"
                    | b".riscv.attributes"
                    | b".ARM.attributes"
                    | b".gnu.attributes"
            ) {
                for (index, file) in files.iter().enumerate() {
                    if let Some(section) = file
                        .sections
                        .iter()
                        .position(|header| file.section_name(header) == name)
                    {
                        return (index, section);
                    }
                }
            }
            (0, usize::MAX)
        }
        ScriptInputKey::Other => (usize::MAX, usize::MAX),
    }
}

/// GNU sorts an archive by its path, then by its member's complete name.
#[inline]
pub fn compare_file_sources(
    sort: FileSort,
    a: Option<FileRef<'_>>,
    b: Option<FileRef<'_>>,
) -> std::cmp::Ordering {
    if sort == FileSort::None {
        return std::cmp::Ordering::Equal;
    }
    let a_native = a.and_then(|file| file.origin.native(file.name));
    let b_native = b.and_then(|file| file.origin.native(file.name));
    fn split<'link>(
        file: Option<FileRef<'link>>,
    ) -> (
        std::borrow::Cow<'link, [u8]>,
        Option<std::borrow::Cow<'link, [u8]>>,
    ) {
        file.map_or((b"".as_slice().into(), None), |file| {
            let (name, member) = file.origin.file_names(file.name);
            (
                bald_input_file_name::decode(name),
                member.map(bald_input_file_name::decode),
            )
        })
    }
    let a_decoded;
    let b_decoded;
    let (an, am) = if let Some(native) = &a_native {
        native.parts()
    } else {
        a_decoded = split(a);
        (a_decoded.0.as_ref(), a_decoded.1.as_deref())
    };
    let (bn, bm) = if let Some(native) = &b_native {
        native.parts()
    } else {
        b_decoded = split(b);
        (b_decoded.0.as_ref(), b_decoded.1.as_deref())
    };
    let order = an.cmp(bn).then_with(|| {
        if am.is_none() && bm.is_none() {
            std::cmp::Ordering::Equal
        } else {
            am.unwrap_or(an).cmp(bm.unwrap_or(bn))
        }
    });
    if sort == FileSort::ByNameReverse {
        order.reverse()
    } else {
        order
    }
}

fn insert_rebuilt(
    items: &mut [ScriptItem],
    group: &mut SortedInputs,
    files: &[FileRef],
    made: &[LinkerMade],
) {
    for input in made.iter().filter(|input| input.size != 0) {
        let Some(from) = group
            .keys
            .iter()
            .position(|key| matches!(key, ScriptInputKey::Synthetic(name) if *name == input.name))
        else {
            continue;
        };
        let key = group.keys[from];
        let source = source_order(key, files);
        let rank = bald_script_linker_made::LINKER_MADE
            .iter()
            .position(|(name, _)| *name == input.name)
            .unwrap_or(usize::MAX);
        let mut to = 0;
        for (index, (item, candidate)) in items.iter().zip(&group.keys).enumerate() {
            if index == from {
                continue;
            }
            let align = match item {
                ScriptItem::DynamicRelocs { align, .. }
                | ScriptItem::Input { align, .. }
                | ScriptItem::Merged { align, .. } => *align,
                ScriptItem::Commons { align, size: 1.. } => *align,
                ScriptItem::Synthetic { name } => {
                    let Some(input) = made
                        .iter()
                        .find(|input| input.name == *name && input.size != 0)
                    else {
                        to += 1;
                        continue;
                    };
                    input.align
                }
                ScriptItem::Align(_)
                | ScriptItem::SetDot { .. }
                | ScriptItem::Advance(_)
                | ScriptItem::Data { .. }
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. }
                | ScriptItem::Commons { .. } => {
                    to += 1;
                    continue;
                }
            };
            let other_source = source_order(*candidate, files);
            let order = compare_file_sources(
                group.files,
                files.get(source.0).copied(),
                files.get(other_source.0).copied(),
            )
            .then_with(|| {
                compare_source_sections(
                    group.kind,
                    (input.name, input.align),
                    (source_name(*candidate, files), align),
                    source,
                    other_source,
                )
            })
            .then_with(|| match candidate {
                ScriptInputKey::Synthetic(name) => rank.cmp(
                    &bald_script_linker_made::LINKER_MADE
                        .iter()
                        .position(|(n, _)| n == name)
                        .unwrap_or(usize::MAX),
                ),
                ScriptInputKey::Input(_) | ScriptInputKey::Other => std::cmp::Ordering::Equal,
            });
            if order.is_lt() {
                break;
            }
            to += 1;
        }
        if to < from {
            items[to..=from].rotate_right(1);
            group.keys[to..=from].rotate_right(1);
        } else if to > from {
            items[from..=to].rotate_left(1);
            group.keys[from..=to].rotate_left(1);
        }
    }
}

/// Rebuilt inputs join their actual wildcard's order once their geometry exists.
#[cold]
pub fn order(
    plans: &mut [ScriptSecPlan],
    files: &[FileRef],
    made: &[LinkerMade],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) -> Result<()> {
    for plan in plans.iter_mut().filter(|plan| plan.input_policy & 64 != 0) {
        for group in &mut plan.order_groups {
            let ScriptOrderGroup::Sorted(group) = group else {
                continue;
            };
            let items = plan
                .items
                .get_mut(group.range.clone())
                .internal_context("internal error: sorted script input range is invalid")?;
            if items.len() != group.keys.len() {
                return Err(bald_error::internal(
                    "internal error: sorted script source keys do not match the body",
                ));
            }
            if group.patterns.is_none()
                && !matches!(
                    group.kind,
                    SortKind::ByInitPriority | SortKind::ByInitPriorityReverse
                )
            {
                insert_rebuilt(items, group, files, made);
                continue;
            }
            let descriptors: Vec<_> = items
                .iter()
                .zip(&group.keys)
                .map(|(item, key)| {
                    let source = source_order(*key, files);
                    let (align, available) = match item {
                        ScriptItem::Synthetic { name } => made
                            .iter()
                            .find(|input| input.name == *name)
                            .map_or((1, false), |input| (input.align, input.size != 0)),
                        ScriptItem::DynamicRelocs { align, .. }
                        | ScriptItem::Input { align, .. }
                        | ScriptItem::Merged { align, .. } => (*align, true),
                        ScriptItem::Commons { align, size } => (*align, *size != 0),
                        ScriptItem::Align(_)
                        | ScriptItem::SetDot { .. }
                        | ScriptItem::Advance(_)
                        | ScriptItem::Data { .. }
                        | ScriptItem::Symbol { .. }
                        | ScriptItem::Fill { .. } => (1, false),
                    };
                    (source_name(*key, files), align, available, source)
                })
                .collect();
            let mut indices: Vec<_> = (0..items.len()).collect();
            indices.sort_by_key(|index| descriptors[*index].3);
            let compare = |a: &usize, b: &usize| {
                let (an, aa, active_a, source_a) = descriptors[*a];
                let (bn, ba, active_b, source_b) = descriptors[*b];
                active_b.cmp(&active_a).then_with(|| {
                    if !active_a {
                        return std::cmp::Ordering::Equal;
                    }
                    compare_file_sources(
                        group.files,
                        files.get(source_a.0).copied(),
                        files.get(source_b.0).copied(),
                    )
                    .then_with(|| {
                        if !group.pattern_order {
                            return std::cmp::Ordering::Equal;
                        }
                        let Some(spec) = &group.patterns else {
                            return std::cmp::Ordering::Equal;
                        };
                        let pattern = |name, source: (usize, usize)| {
                            let source = files
                                .get(source.0)
                                .or_else(|| files.first())
                                .map_or_else(|| "".into(), |file| file.origin.source(file.name));
                            bald_script_pattern_order::index(spec, source, name)
                        };
                        pattern(an, source_a).cmp(&pattern(bn, source_b))
                    })
                    .then_with(|| {
                        let kind = group.patterns.as_ref().map_or(group.kind, |spec| {
                            let source = files
                                .get(source_a.0)
                                .or_else(|| files.first())
                                .map_or_else(|| "".into(), |file| file.origin.source(file.name));
                            if group.pattern_order {
                                bald_script_pattern_order::kind(spec, source, an)
                            } else {
                                bald_script_pattern_order::gnu_kind(spec, source, an)
                            }
                        });
                        compare_source_sections(kind, (an, aa), (bn, ba), source_a, source_b)
                    })
                })
            };
            if group.patterns.is_some()
                || matches!(
                    group.kind,
                    SortKind::ByInitPriority | SortKind::ByInitPriorityReverse
                )
            {
                if !group.pattern_order
                    && let Some(spec) = &group.patterns
                {
                    let ordered = bald_script_pattern_order::gnu_tree::order(
                        spec,
                        indices.len(),
                        group.files != FileSort::None,
                        |index| {
                            let (name, _, _, source) = descriptors[indices[index]];
                            let file = files.get(source.0).or_else(|| files.first());
                            (
                                file.map_or_else(
                                    || "".into(),
                                    |file| file.origin.source(file.name),
                                ),
                                name,
                            )
                        },
                        |kind, a, b| {
                            let (an, aa, active_a, source_a) = descriptors[indices[a]];
                            let (bn, ba, active_b, source_b) = descriptors[indices[b]];
                            if !active_a || !active_b {
                                return source_a.cmp(&source_b);
                            }
                            compare_file_sources(
                                group.files,
                                files.get(source_a.0).copied(),
                                files.get(source_b.0).copied(),
                            )
                            .then_with(|| compare_sections(kind, (an, aa), (bn, ba)))
                            .then_with(|| alignment_tie(kind, source_a, source_b))
                        },
                    );
                    indices = ordered.into_iter().map(|index| indices[index]).collect();
                } else if group.pattern_order {
                    indices.sort_by(compare);
                } else {
                    tree_order(&mut indices, compare);
                }
            } else {
                indices.sort_by(compare);
            }
            let old = items.to_vec();
            let keys = group.keys.clone();
            for (to, from) in indices.into_iter().enumerate() {
                items[to] = old[from].clone();
                group.keys[to] = keys[from];
            }
        }
        if !plan.noload()
            && plan.items.iter().any(|item| {
                matches!(
                    item,
                    ScriptItem::DynamicRelocs { .. }
                        | ScriptItem::Input { .. }
                        | ScriptItem::Merged { .. }
                )
            })
        {
            let mut data = false;
            for item in &plan.items {
                match item {
                    ScriptItem::Data { .. } => data = true,
                    ScriptItem::DynamicRelocs { .. }
                    | ScriptItem::Input { .. }
                    | ScriptItem::Merged { .. }
                    | ScriptItem::Commons { size: 1.., .. } => break,
                    ScriptItem::Synthetic { name }
                        if made
                            .iter()
                            .any(|input| input.name == *name && input.size != 0) =>
                    {
                        if name.starts_with(b".note") && *name != b".note.gnu.property" {
                            outsecs[plan.out_sec].sh_type = if data {
                                bald_elf_types::SHT_PROGBITS
                            } else {
                                bald_elf_types::SHT_NOTE
                            };
                        }
                        break;
                    }
                    ScriptItem::Align(_)
                    | ScriptItem::SetDot { .. }
                    | ScriptItem::Advance(_)
                    | ScriptItem::Symbol { .. }
                    | ScriptItem::Fill { .. }
                    | ScriptItem::Commons { .. }
                    | ScriptItem::Synthetic { .. } => {}
                }
            }
        }
    }
    remember_types(plans, files, made, outsecs);
    Ok(())
}

#[expect(clippy::wildcard_enum_match_arm)]
pub fn merge_types(
    plans: &[ScriptSecPlan],
    files: &[FileRef],
    made: &[LinkerMade],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    script: &bald_script_sections::Sections,
) {
    for plan in plans.iter().filter(|plan| !plan.noload()) {
        let output = &mut outsecs[plan.out_sec];
        if bald_layout_script_types::output_description(script, output)
            .is_some_and(|description| description.sh_type.is_some() || description.nonalloc)
        {
            continue;
        }
        let mut kinds = plan.items.iter().filter_map(|item| match item {
            ScriptItem::DynamicRelocs { section, .. } | ScriptItem::Input { section, .. } => {
                Some(files[section.file().index()].sections[section.section().index()].sh_type)
            }
            ScriptItem::Synthetic { name } => made
                .iter()
                .find(|input| input.name == *name && input.size != 0)
                .map(|input| input.sh_type),
            ScriptItem::Commons { size: 1.., .. } => Some(bald_elf_types::SHT_NOBITS),
            _ => None,
        });
        let Some(first) = kinds.next() else {
            continue;
        };
        let kind = if plan.input_policy & 128 == 0 {
            if first == bald_elf_types::SHT_NOBITS
                && (kinds.any(|kind| kind != first)
                    || plan
                        .items
                        .iter()
                        .any(|item| matches!(item, ScriptItem::Data { .. })))
            {
                bald_elf_types::SHT_PROGBITS
            } else {
                first
            }
        } else {
            kinds.fold(first, |left, right| {
                if left != right && can_merge(left) && can_merge(right) {
                    bald_elf_types::SHT_PROGBITS
                } else {
                    left
                }
            })
        };
        output.sh_type = kind;
    }
}
fn can_merge(kind: u32) -> bool {
    matches!(
        kind,
        bald_elf_types::SHT_PROGBITS
            | bald_elf_types::SHT_NOBITS
            | bald_elf_types::SHT_NOTE
            | bald_elf_types::SHT_INIT_ARRAY
            | bald_elf_types::SHT_FINI_ARRAY
            | bald_elf_types::SHT_PREINIT_ARRAY
            | bald_elf_types::SHT_X86_64_UNWIND
    )
}

fn remember_types(
    plans: &[ScriptSecPlan],
    files: &[FileRef],
    made: &[LinkerMade],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
) {
    for plan in plans.iter().filter(|plan| plan.metadata_input_available()) {
        let output = &mut outsecs[plan.out_sec];
        let mut data = false;
        let kind = plan
            .items
            .iter()
            .enumerate()
            .find_map(|(index, item)| match item {
                ScriptItem::DynamicRelocs { section, .. } | ScriptItem::Input { section, .. } => {
                    Some(files[section.file().index()].sections[section.section().index()].sh_type)
                }
                ScriptItem::Merged { .. } => {
                    let key = plan.order_groups.iter().find_map(|group| match group {
                        ScriptOrderGroup::Sorted(group) if group.range.contains(&index) => {
                            group.keys.get(index - group.range.start)
                        }
                        ScriptOrderGroup::Unsorted(_) | ScriptOrderGroup::Sorted(_) => None,
                    });
                    Some(match key {
                        Some(ScriptInputKey::Input(section)) => {
                            files[section.file().index()].sections[section.section().index()]
                                .sh_type
                        }
                        _ => output.script_input_type().unwrap_or(output.sh_type),
                    })
                }
                ScriptItem::Data { .. } => {
                    data = true;
                    None
                }
                ScriptItem::Synthetic { name } => made
                    .iter()
                    .find(|input| input.name == *name && input.size != 0)
                    .map(|input| {
                        if data {
                            bald_elf_types::SHT_NULL
                        } else {
                            input.sh_type
                        }
                    }),
                ScriptItem::Commons { size: 1.., .. } => Some(bald_elf_types::SHT_NOBITS),
                ScriptItem::Align(_)
                | ScriptItem::SetDot { .. }
                | ScriptItem::Advance(_)
                | ScriptItem::Symbol { .. }
                | ScriptItem::Fill { .. }
                | ScriptItem::Commons { .. } => None,
            });
        output.remember_script_input_type(if plan.noload() {
            Some(output.sh_type)
        } else {
            kind
        });
    }
}

/// The constructor priority in a name like `.init_array.00101` — the sort
/// key `SORT_BY_INIT_PRIORITY` asks for — read as GNU ld reads it: the
/// number after the last dot, counted down from 65535 for `.ctors.N` and
/// `.dtors.N`, whose lists ran backwards. A name with no number has none, and
/// sorts by name instead.
#[inline]
pub fn init_priority_of(name: &[u8]) -> Option<u32> {
    let dot = name.iter().rposition(|&b| b == b'.')?;
    let digits = &name[dot + 1..];
    if !digits.first()?.is_ascii_digit() {
        return None;
    }
    let value: u64 = std::str::from_utf8(digits).ok()?.parse().ok()?;
    let value = if dot == 6 && (name.starts_with(b".ctors") || name.starts_with(b".dtors")) {
        65535u64.wrapping_sub(value)
    } else {
        value
    };
    // GNU ld's 0 is its "no priority": such a name sorts by name too.
    u32::try_from(value)
        .ok()
        .filter(|&v| v != 0 && v <= i32::MAX as u32)
}

fn lld_priority(name: &[u8]) -> i64 {
    let Some(dot) = name.iter().rposition(|&b| b == b'.') else {
        return 65536;
    };
    let Some(value) = std::str::from_utf8(&name[dot + 1..])
        .ok()
        .and_then(|s| s.parse::<i32>().ok())
    else {
        return 65536;
    };
    if dot == 6 && (name.starts_with(b".ctors") || name.starts_with(b".dtors")) {
        65535 - i64::from(value)
    } else {
        i64::from(value)
    }
}
#[inline(always)]
fn compare_source_sections(
    kind: SortKind,
    a: (&[u8], u64),
    b: (&[u8], u64),
    source_a: (usize, usize),
    source_b: (usize, usize),
) -> std::cmp::Ordering {
    compare_sections(kind, a, b)
        .then_with(|| bald_script_sort_policy::tie(kind, source_a.cmp(&source_b)))
}

/// GNU ld's order between two sections one spec matched (its
/// `compare_section`); equal ones keep input order.
#[inline(always)]
pub fn compare_sections(kind: SortKind, a: (&[u8], u64), b: (&[u8], u64)) -> std::cmp::Ordering {
    let by_name = |reverse: bool| {
        if reverse { b.0.cmp(a.0) } else { a.0.cmp(b.0) }
    };
    // Strictest alignment first, which is what packs the section.
    let by_alignment = || b.1.cmp(&a.1);
    let by_priority = |reverse: bool| match (init_priority_of(a.0), init_priority_of(b.0)) {
        (Some(pa), Some(pb)) => {
            if reverse { pb.cmp(&pa) } else { pa.cmp(&pb) }.then_with(|| by_name(reverse))
        }
        _ => by_name(reverse),
    };
    match kind {
        SortKind::None => std::cmp::Ordering::Equal,
        SortKind::ByName => by_name(false),
        SortKind::ByNameReverse => by_name(true),
        SortKind::ByAlignment | SortKind::ByAlignmentWithReverse => by_alignment(),
        SortKind::ByNameThenAlignment => by_name(false).then_with(by_alignment),
        SortKind::ByAlignmentThenName => by_alignment().then_with(|| by_name(false)),
        SortKind::ByNameReverseThenAlignment => by_name(true).then_with(by_alignment),
        SortKind::ByAlignmentThenNameReverse => by_alignment().then_with(|| by_name(true)),
        SortKind::Lld { outer, inner } => {
            let compare = |order| match order {
                SectionOrder::Name => by_name(false),
                SectionOrder::Alignment => by_alignment(),
                SectionOrder::Priority => lld_priority(a.0).cmp(&lld_priority(b.0)),
                SectionOrder::None | SectionOrder::Reverse => std::cmp::Ordering::Equal,
            };
            if outer == SectionOrder::None {
                return std::cmp::Ordering::Equal;
            }
            if outer == SectionOrder::Reverse {
                return inner.map_or(std::cmp::Ordering::Equal, compare).reverse();
            }
            compare(outer).then_with(|| inner.map_or(std::cmp::Ordering::Equal, compare))
        }
        // `.init_array.5` runs before `.init_array.10`: the suffix is a
        // number, and comparing it as text is only right while the compiler
        // zero-pads it.
        SortKind::ByInitPriority => by_priority(false),
        SortKind::ByInitPriorityReverse => by_priority(true),
    }
}

/// Order `items` the way GNU ld does: insert each, in input order, into a
/// binary tree (left when it compares less than a node, right otherwise) and
/// read the tree back in order. For a total order that is a stable sort; ld's
/// constructor-priority comparison is not one once numbered and unnumbered
/// names meet — it falls back to names for those pairs only — and then the
/// tree is what decides.
pub fn tree_order<T: Copy>(items: &mut [T], order: impl Fn(&T, &T) -> std::cmp::Ordering) {
    const NONE: usize = usize::MAX;
    let mut children = vec![(NONE, NONE); items.len()];
    for i in 1..items.len() {
        let mut node = 0;
        loop {
            let less = order(&items[i], &items[node]).is_lt();
            let next = if less {
                &mut children[node].0
            } else {
                &mut children[node].1
            };
            if *next == NONE {
                *next = i;
                break;
            }
            node = *next;
        }
    }
    let mut out = Vec::with_capacity(items.len());
    let mut stack = Vec::new();
    let mut node = if items.is_empty() { NONE } else { 0 };
    while node != NONE || !stack.is_empty() {
        while node != NONE {
            stack.push(node);
            node = children[node].0;
        }
        let Some(top) = stack.pop() else { break };
        out.push(items[top]);
        node = children[top].1;
    }
    items.copy_from_slice(&out);
}

/// Classify each LLD pattern once, then sort compact indices instead of
/// repeatedly matching selectors or moving full contribution records.
pub fn sort_pattern_contributions<'link, T>(
    items: &mut [T],
    spec: &bald_script_sections::InputSpec,
    file_sort: FileSort,
    descriptor: impl Fn(&T) -> (FileRef<'link>, &'link [u8], u64),
) {
    if file_sort == FileSort::None
        && let Some(first) = items.first()
    {
        let pattern = |item: &T| {
            let (file, name, _) = descriptor(item);
            bald_script_pattern_order::index(spec, file.origin.source(file.name), name)
        };
        let first = pattern(first);
        // A multi-pattern description often contributes only one pattern.
        // Keep its direct sort without partition arrays after one policy check.
        let uniform = if first == Some(0) && spec.file.scopes().is_none() {
            bald_script_pattern_order::first_matches_all(
                spec,
                items.iter().map(|item| descriptor(item).1),
            )
        } else {
            items.iter().all(|item| pattern(item) == first)
        };
        if uniform {
            let kind = first
                .and_then(|index| spec.pattern_sorts.get(index))
                .map_or(spec.sort, |&(kind, _)| kind);
            if bald_script_sort_policy::tie(kind, std::cmp::Ordering::Less).is_gt() {
                items.reverse();
            }
            items.sort_by(|a, b| {
                let (_, an, aa) = descriptor(a);
                let (_, bn, ba) = descriptor(b);
                compare_source_sections(kind, (an, aa), (bn, ba), (0, 0), (0, 0))
            });
            return;
        }
    }
    let mut patterns: Vec<usize> = items
        .iter()
        .map(|item| {
            let (file, name, _) = descriptor(item);
            bald_script_pattern_order::index(spec, file.origin.source(file.name), name)
                .unwrap_or(usize::MAX)
        })
        .collect();
    let mut indices: Vec<usize> = (0..items.len()).collect();
    indices.sort_by(|&a, &b| {
        let (af, an, aa) = descriptor(&items[a]);
        let (bf, bn, ba) = descriptor(&items[b]);
        compare_file_sources(file_sort, Some(af), Some(bf))
            .then_with(|| patterns[a].cmp(&patterns[b]))
            .then_with(|| {
                let kind = spec
                    .pattern_sorts
                    .get(patterns[a])
                    .map_or(spec.sort, |&(kind, _)| kind);
                compare_source_sections(kind, (an, aa), (bn, ba), (0, a), (0, b))
            })
    });
    // Reuse the classification array as the inverse permutation, applying
    // it in linear time without a second copy of the large records.
    for (new, &old) in indices.iter().enumerate() {
        patterns[old] = new;
    }
    for i in 0..items.len() {
        while patterns[i] != i {
            let next = patterns[i];
            items.swap(i, next);
            patterns.swap(i, next);
        }
    }
}

/// Compare script contributors while preserving each frontend's pattern policy.
#[inline(always)]
pub fn compare_contributions(
    spec: Option<&bald_script_sections::InputSpec>,
    file_sort: FileSort,
    pattern_order: bool,
    kind: SortKind,
    a: (Option<FileRef<'_>>, &[u8], u64, (usize, usize)),
    b: (Option<FileRef<'_>>, &[u8], u64, (usize, usize)),
) -> std::cmp::Ordering {
    compare_file_sources(file_sort, a.0, b.0)
        .then_with(|| {
            if !pattern_order {
                return std::cmp::Ordering::Equal;
            }
            let spec = spec.unwrap();
            let pattern = |file: Option<FileRef<'_>>, name: &[u8]| {
                let file = file.expect("script contribution owner");
                bald_script_pattern_order::index(spec, file.origin.source(file.name), name)
            };
            pattern(a.0, a.1).cmp(&pattern(b.0, b.1))
        })
        .then_with(|| {
            let kind = spec.map_or(kind, |spec| {
                let file = a.0.expect("script contribution owner");
                if pattern_order {
                    bald_script_pattern_order::kind(spec, file.origin.source(file.name), a.1)
                } else {
                    bald_script_pattern_order::gnu_kind(spec, file.origin.source(file.name), a.1)
                }
            });
            compare_source_sections(kind, (a.1, a.2), (b.1, b.2), a.3, b.3)
        })
}

/// Put a script section's SHF_LINK_ORDER inputs in the order of the sections
/// they point at.
///
/// The script's wildcards collect in file order, which is usually already
/// the order of the text — but a `SORT_BY_NAME(.text.*)` in the same script
/// moves the functions and not the table that describes them, and then entry
/// i no longer belongs to function i. Only the link-order items move, and
/// only among the positions they already occupy, so anything the script
/// interleaved with them (a symbol assignment, a data command) stays where
/// the script put it.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn order_link_order_items(
    files: &[FileRef],
    link_order_inputs: &[InputSectionId],
    plans: &mut [ScriptSecPlan],
) -> Result<()> {
    if link_order_inputs.is_empty() {
        return Ok(());
    }
    let marked: FxHashSet<InputSectionId> = link_order_inputs.iter().copied().collect();
    // Where every input section sits in the plans: the target's position is
    // its place in this order, which is what SHF_LINK_ORDER is about.
    let mut pos: FxHashMap<InputSectionId, (usize, usize)> = FxHashMap::default();
    for (pi, plan) in plans.iter().enumerate() {
        for (ii, item) in plan.items.iter().enumerate() {
            if let ScriptItem::DynamicRelocs { section, .. } | ScriptItem::Input { section, .. } =
                item
            {
                pos.insert(*section, (pi, ii));
            }
        }
    }
    for plan in plans {
        let slots: Vec<(usize, InputSectionId)> = plan
            .items
            .iter()
            .enumerate()
            .filter_map(|(ii, item)| match item {
                ScriptItem::DynamicRelocs { section, .. } | ScriptItem::Input { section, .. }
                    if marked.contains(section) =>
                {
                    Some((ii, *section))
                }
                _ => None,
            })
            .collect();
        if slots.len() < 2 {
            continue;
        }
        let mut moved = Vec::with_capacity(slots.len());
        for &(item_index, section) in &slots {
            let file = section.file().index();
            let section_index = section.section().index();
            let obj = files.get(file).ok_or_else(|| {
                bald_error::internal(format!(
                    "internal error: script link-order item names missing file {file}"
                ))
            })?;
            let link = obj
                .sections
                .get(section_index)
                .ok_or_else(|| {
                    bald_error::internal(format!(
                        "internal error: script link-order item names missing section {file}:{section_index}"
                    ))
                })?
                .sh_link;
            let target = InputSectionId::from_u32(section.file().get(), link);
            let target_position = pos.get(&target).copied();
            let key = (
                target_position.is_none(),
                target_position.unwrap_or_default(),
                section,
            );
            moved.push((plan.items[item_index].clone(), key));
        }
        moved.sort_by_key(|(_, key)| *key);
        for (&(ii, _), (item, _)) in slots.iter().zip(moved) {
            plan.items[ii] = item;
        }
    }
    Ok(())
}
/// Mixed GNU patterns insert every matching pair, rather than choosing one key.
pub fn sort_gnu_contributions<'link, T: Copy>(
    items: &mut [T],
    spec: &bald_script_sections::InputSpec,
    file_sort: FileSort,
    descriptor: impl Fn(&T) -> (FileRef<'link>, &'link [u8], u64, (usize, usize)),
) {
    let order = bald_script_pattern_order::gnu_tree::order(
        spec,
        items.len(),
        file_sort != FileSort::None,
        |index| {
            let (file, name, _, _) = descriptor(&items[index]);
            (file.origin.source(file.name), name)
        },
        |kind, a, b| {
            let (af, an, aa, source_a) = descriptor(&items[a]);
            let (bf, bn, ba, source_b) = descriptor(&items[b]);
            compare_file_sources(file_sort, Some(af), Some(bf))
                .then_with(|| compare_sections(kind, (an, aa), (bn, ba)))
                .then_with(|| alignment_tie(kind, source_a, source_b))
        },
    );
    let old = items.to_vec();
    for (to, from) in order.into_iter().enumerate() {
        items[to] = old[from];
    }
}

// Alignment ties in GNU's mixed tree follow input-file and section order.
fn alignment_tie(kind: SortKind, a: (usize, usize), b: (usize, usize)) -> std::cmp::Ordering {
    if matches!(
        kind,
        SortKind::ByAlignment | SortKind::ByAlignmentWithReverse
    ) {
        a.cmp(&b)
    } else {
        std::cmp::Ordering::Equal
    }
}

/// ld would put the slot tables where their pattern stands —
/// `.got : { *(.got.plt) *(.igot.plt) *(.got) *(.igot) }`, its `-z now`
/// script, leads with the PLT's slots — and bald keeps the slot tables
/// apart instead. `order_groups` index `items` and are kept pointing at the
/// same items.
pub fn own_contents_first(
    items: &mut Vec<ScriptItem>,
    order_groups: &mut [ScriptOrderGroup],
    name: &'static [u8],
) {
    if name == b".eh_frame" {
        return;
    }
    let Some(from) = items
        .iter()
        .position(|item| matches!(item, ScriptItem::Synthetic { name: n } if *n == name))
    else {
        return;
    };
    let to = items
        .iter()
        .position(|item| !matches!(item, ScriptItem::Symbol { .. } | ScriptItem::Fill { .. }))
        .unwrap_or(0);
    if to >= from {
        return;
    }
    let item = items.remove(from);
    items.insert(to, item);
    // Items in `to..from` moved up one.
    for group in order_groups {
        if let ScriptOrderGroup::Sorted(sorted) = group
            && sorted.range.contains(&from)
        {
            sorted.keys.remove(from - sorted.range.start);
        }
        let range = group.range_mut();
        if (to..=from).contains(&range.start) {
            range.start += 1;
        }
        if to < range.end && range.end <= from {
            range.end += 1;
        }
    }
}

pub fn dynamic_inputs(plans: &mut [ScriptSecPlan], dynamic_tables: &FxHashSet<InputSectionId>) {
    for plan in plans {
        for item in &mut plan.items {
            if let ScriptItem::Input {
                section,
                align,
                advance,
                ..
            } = item
                && dynamic_tables.contains(section)
            {
                *item = ScriptItem::DynamicRelocs {
                    section: *section,
                    align: *align,
                    advance: *advance,
                };
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::init_priority_of;

    #[test]
    fn a_zero_priority_is_no_priority() {
        assert_eq!(init_priority_of(b".init_array.00101"), Some(101));
        assert_eq!(init_priority_of(b".ctors.00100"), Some(65435));
        assert_eq!(init_priority_of(b".init_array.0"), None);
        assert_eq!(init_priority_of(b".ctors.65535"), None);
        assert_eq!(init_priority_of(b".ctors.70000"), None);
        assert_eq!(init_priority_of(b".init_array"), None);
    }
}
