//! Speculative draining must extract exactly what the serial drain does.

use bald_input_name::NameHashContext;
use bald_input_types::{FileId, GsymMeta, LazySym, LoadedFile, MemberUnit};
use bald_resolve_extract_chosen::{Chosen, DrainOrder};
use bald_resolve_extract_drain::{DrainState, drain_with_threshold};
use bald_resolve_extract_queue::QueueEntry;
use bald_resolve_extract_types::WhyReferrer;
use bald_resolve_lazy_table::{EntryRef, LazyTable, build_lazy_table};
use bald_resolve_types::{name_confirm, name_hash};

struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        self.0 >> 33
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// A member's symbol kinds by symbol number.
type Member = Vec<(u8, usize)>;
type ReportCause = (usize, Option<usize>);
type Scenario = (Vec<Member>, Vec<(usize, bool)>);
type Outcome = (Vec<bool>, Vec<(usize, Option<ReportCause>)>);

/// Seeds name a symbol and whether an input after its provider read it.
fn scenario(seed: u64, members: usize, symbols: usize) -> (Vec<Member>, Vec<(usize, bool)>) {
    let mut rng = Rng(seed);
    let mut out = Vec::new();
    for _ in 0..members {
        let mut member = Vec::new();
        for _ in 0..1 + rng.below(6) {
            // Many definers per name make conflicts common.
            let kind = if rng.below(3) == 0 { 1 } else { 2 };
            member.push((kind, rng.below(symbols as u64) as usize));
        }
        for _ in 0..rng.below(8) {
            member.push((0, rng.below(symbols as u64) as usize));
        }
        member.sort_unstable_by_key(|&(_, symbol)| symbol);
        member.dedup_by_key(|&mut (_, symbol)| symbol);
        out.push(member);
    }
    let seeds = (0..6000).map(|_| (rng.below(symbols as u64) as usize, rng.below(3) == 0)).collect();
    (out, seeds)
}

fn run(scenario: &(Vec<Member>, Vec<(usize, bool)>), names: &[Vec<u8>], threshold: usize) -> Outcome {
    run_mode(scenario, names, threshold, None, true)
}

fn run_mode(
    scenario: &(Vec<Member>, Vec<(usize, bool)>),
    names: &[Vec<u8>],
    threshold: usize,
    omit_lld_causes: Option<bool>,
    command_line_causes: bool,
) -> Outcome {
    run_referrers(scenario, names, threshold, omit_lld_causes, command_line_causes, None)
}

fn run_referrers(
    scenario: &(Vec<Member>, Vec<(usize, bool)>),
    names: &[Vec<u8>],
    threshold: usize,
    omit_lld_causes: Option<bool>,
    command_line_causes: bool,
    referrers: Option<&[usize]>,
) -> Outcome {
    let context = NameHashContext::default();
    let keys = context.keys();
    let (members, seeds) = scenario;
    let meta_of = |symbol: usize| {
        let name = &names[symbol];
        GsymMeta { len: name.len() as u32, flags: 0, h: name_hash(name), c: name_confirm(keys, name) }
    };
    let syms: Vec<Vec<LazySym>> = members
        .iter()
        .map(|member| {
            member
                .iter()
                .map(|&(kind, symbol)| match kind {
                    0 => LazySym::StrongUndef(&names[symbol]),
                    1 => LazySym::Def(&names[symbol]),
                    3 => LazySym::Common(&names[symbol]),
                    _ => LazySym::StrongDef(&names[symbol]),
                })
                .collect()
        })
        .collect();
    let metas: Vec<Vec<GsymMeta>> =
        members.iter().map(|member| member.iter().map(|&(_, symbol)| meta_of(symbol)).collect()).collect();
    let input_members: Vec<MemberUnit> = syms
        .iter()
        .zip(&metas)
        .map(|(syms, meta)| MemberUnit {
            grouped: false.into(),
            has_deplibs: false,
            name: "member",
            archive_name_len: 0,
            rank: 0,
            read_until: Default::default(),
            data: &[],
            syms,
            meta,
        })
        .collect();
    let files: Vec<LoadedFile> = input_members.iter().map(LoadedFile::Lazy).collect();
    let lazy_metadata: Vec<(&[GsymMeta], usize)> = metas.iter().map(|meta| (meta.as_slice(), meta.len())).collect();
    let mut table: LazyTable = build_lazy_table(keys, &files, &lazy_metadata);
    if omit_lld_causes.is_some() {
        table.choose_as_lld();
    }
    let entry = |symbol: usize| {
        let meta = meta_of(symbol);
        table.entry(meta.h, meta.c, meta.len as usize)
    };
    let resolved: Vec<Vec<Option<EntryRef>>> =
        members.iter().map(|member| member.iter().map(|&(_, symbol)| entry(symbol)).collect()).collect();
    let mut queue: Vec<QueueEntry> = seeds
        .iter()
        .filter_map(|&(symbol, after_provider)| {
            entry(symbol).map(|entry| QueueEntry { after_provider, ..QueueEntry::new(&table, entry, false) })
        })
        .collect();
    let mut causes: Vec<(&[u8], WhyReferrer)> = seeds
        .iter()
        .enumerate()
        .filter_map(|(position, &(symbol, _))| {
            entry(symbol).map(|_| {
                (
                    names[symbol].as_slice(),
                    if command_line_causes {
                        WhyReferrer::CommandLine
                    } else {
                        WhyReferrer::File(FileId::from_usize_unchecked(referrers.map_or(0, |files| files[position])))
                    },
                )
            })
        })
        .collect();
    let mut live = vec![false; members.len()];
    let mut order = Vec::new();
    let member_symbols =
        |index: usize| Some((syms[index].as_slice(), metas[index].as_slice(), resolved[index].as_slice()));
    let mut chosen = Chosen::default();
    if let Some(omit) = omit_lld_causes {
        chosen.order = DrainOrder::LldDepthFirst;
        chosen.lld_omit_member_causes = omit;
    }
    drain_with_threshold(
        &member_symbols,
        &|_: &[u8]| None,
        true,
        DrainState {
            lazy: &table,
            queue: &mut queue,
            causes: &mut causes,
            live: &mut live,
            chosen: &mut chosen,
            own_pool: &std::cell::Cell::new(true),
            read_definitions: &[],
        },
        |member, cause| {
            let cause = cause.map(|(name, referrer)| {
                let symbol = names.iter().position(|n| n.as_slice() == name).unwrap();
                let file = match referrer {
                    WhyReferrer::CommandLine => None,
                    WhyReferrer::File(file) => Some(file.index()),
                };
                (symbol, file)
            });
            order.push((member, cause));
        },
        threshold,
    )
    .unwrap();
    (live, order)
}

#[test]
fn speculative_drains_match_the_serial_drain() {
    for seed in 0..40 {
        let symbols = 400 + (seed as usize % 7) * 150;
        let names: Vec<Vec<u8>> = (0..symbols).map(|index| format!("symbol_{index}").into_bytes()).collect();
        let scenario = scenario(seed, 300 + seed as usize * 13, symbols);
        let serial = run(&scenario, &names, usize::MAX);
        let speculative = run(&scenario, &names, 0);
        assert!(serial.1.len() > 10, "seed {seed} extracts too little to test");
        assert_eq!(serial, speculative, "seed {seed}");
    }
}

#[test]
fn earlier_member_reference_supplies_the_archive_map_reason_for_a_root() {
    let names = vec![b"f1".to_vec(), b"f2".to_vec(), b"f3".to_vec()];
    let scenario = (vec![vec![(2, 0), (0, 1)], vec![(2, 1), (2, 2)]], vec![(0, false), (2, false)]);
    let serial = run(&scenario, &names, usize::MAX);
    let threshold_zero = run(&scenario, &names, 0);
    assert_eq!(serial.1, vec![(0, Some((0, None))), (1, Some((1, Some(0))))]);
    assert_eq!(serial, threshold_zero);
}

#[test]
fn object_causes_keep_speculative_selection_order_and_reasons() {
    for seed in 0..40 {
        let names: Vec<Vec<u8>> = (0..400).map(|i| format!("object_name_{i}").into_bytes()).collect();
        let scenario = scenario(seed, 300, names.len());
        let serial = run_mode(&scenario, &names, usize::MAX, None, false);
        let speculative = run_mode(&scenario, &names, 0, None, false);
        assert!(serial.1.len() > 10, "seed {seed} extracts too little");
        assert_eq!(serial, speculative, "seed {seed}");
    }
}

#[test]
fn lld_cause_reporting_does_not_change_recursive_selection_or_order() {
    for seed in 0..40 {
        let names: Vec<Vec<u8>> = (0..400).map(|i| format!("name_{i}").into_bytes()).collect();
        let scenario = scenario(seed, 300, names.len());
        let with_causes = run_mode(&scenario, &names, usize::MAX, Some(false), true);
        let without_causes = run_mode(&scenario, &names, usize::MAX, Some(true), true);
        assert_eq!(with_causes.0, without_causes.0, "seed {seed}");
        assert_eq!(
            with_causes.1.iter().map(|v| v.0).collect::<Vec<_>>(),
            without_causes.1.iter().map(|v| v.0).collect::<Vec<_>>(),
            "seed {seed}"
        );
    }
}

#[test]
fn single_definition_generated_reference_retains_its_physical_referrer() {
    let names = vec![b"first".to_vec(), b"second".to_vec()];
    let scenario = (vec![vec![(2, 0), (0, 1)], vec![(2, 1)], vec![]], vec![(0, false), (1, false)]);
    let serial = run_referrers(&scenario, &names, usize::MAX, None, false, Some(&[2, 2]));
    let speculative = run_referrers(&scenario, &names, 0, None, false, Some(&[2, 2]));
    assert_eq!(serial.1, vec![(0, Some((0, Some(2)))), (1, Some((1, Some(0))))]);
    assert_eq!(serial, speculative);
}

#[test]
fn common_upgrade_supplies_the_archive_map_reason_before_an_existing_root() {
    let names = vec![b"first".to_vec(), b"common".to_vec(), b"root".to_vec()];
    let scenario = (vec![vec![(2, 0), (3, 1)], vec![(2, 1), (2, 2)]], vec![(0, false), (2, false)]);
    let serial = run(&scenario, &names, usize::MAX);
    let speculative = run(&scenario, &names, 0);
    assert_eq!(serial.1, vec![(0, Some((0, None))), (1, Some((1, Some(0))))]);
    assert_eq!(serial, speculative);
}

/// Every name has one provider, and seeds repeat names from referrers on
/// both sides of it: the references the ordered drain skips as repeats.
fn single_provider_scenario(seed: u64, members: usize) -> (Scenario, Vec<usize>) {
    let mut rng = Rng(seed);
    let symbols = members * 3;
    let out = (0..members)
        .map(|index| {
            let mut member: Member =
                (0..3).map(|part| (if rng.below(3) == 0 { 1 } else { 2 }, index + part * members)).collect();
            for _ in 0..rng.below(8) {
                let symbol = rng.below(symbols as u64) as usize;
                if symbol % members != index {
                    member.push((0, symbol));
                }
            }
            member.sort_unstable_by_key(|&(_, symbol)| symbol);
            member.dedup_by_key(|&mut (_, symbol)| symbol);
            member
        })
        .collect();
    let seeds = (0..2000).map(|_| (rng.below(symbols as u64 / 8) as usize * 8, false)).collect();
    let referrers = (0..2000).map(|_| rng.below(members as u64) as usize).collect();
    ((out, seeds), referrers)
}

#[test]
fn skipping_repeated_lld_references_does_not_change_selection_or_order() {
    for seed in 0..60 {
        let members = 200 + seed as usize * 7;
        let names: Vec<Vec<u8>> = (0..members * 3).map(|i| format!("only_{i}").into_bytes()).collect();
        let (scenario, mut referrers) = single_provider_scenario(seed, members);
        if seed % 2 == 0 {
            // As eager inputs queue them: in input order.
            referrers.sort_unstable();
        }
        // Reporting causes takes every reference up; omitting them skips repeats.
        let all = run_referrers(&scenario, &names, usize::MAX, Some(false), false, Some(&referrers));
        let skipping = run_referrers(&scenario, &names, usize::MAX, Some(true), false, Some(&referrers));
        assert!(all.1.len() > 10, "seed {seed} extracts too little to test");
        assert!(all.1.len() < members, "seed {seed} extracts everything");
        assert_eq!(all.0, skipping.0, "seed {seed}");
        assert_eq!(
            all.1.iter().map(|v| v.0).collect::<Vec<_>>(),
            skipping.1.iter().map(|v| v.0).collect::<Vec<_>>(),
            "seed {seed}"
        );
    }
}
