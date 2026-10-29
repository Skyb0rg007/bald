use bald_dynamic::{DsoRef, DsoRefKind, SharedObject};
use bald_input_name::name_confirm;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_seeds::collect_eager_seeds;
use bald_resolve_extract_shadows::common_names::Names;
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_lazy_table::build_lazy_table;
use bald_resolve_types::name_hash;
enum Input<'a> {
    Summary {
        symbols: &'a [LazySym<'a>],
        metadata: &'a [GsymMeta],
        rank: u32,
        lazy: bool,
    },
    Library(&'a SharedObject<'a>),
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn rank(&self) -> u32 {
        match self {
            Self::Summary { rank, .. } => *rank,
            Self::Library(dso) => dso.rank,
        }
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        match self {
            Self::Summary {
                symbols,
                metadata,
                lazy,
                ..
            } => ExtractionView::Summary {
                name: "input",
                data: &[],
                syms: symbols,
                meta: metadata,
                lazy: *lazy,
            },
            Self::Library(dso) => ExtractionView::Dso(dso),
        }
    }
}
#[test]
fn lld_weak_then_lazy_then_dso_uses_original_input_rank_after_repacking() {
    let storage = LinkStorage::new();
    let keys = storage.name_hash().keys();
    let mut image = [0u8; 64];
    image[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    image[16..18].copy_from_slice(&3u16.to_le_bytes());
    image[18..20].copy_from_slice(&62u16.to_le_bytes());
    image[20..24].copy_from_slice(&1u32.to_le_bytes());
    image[52..54].copy_from_slice(&64u16.to_le_bytes());
    image[58..60].copy_from_slice(&64u16.to_le_bytes());
    let mut library =
        SharedObject::parse(&storage, "library.so".into(), "library.so", &image, false).unwrap();
    library.refs.push(DsoRef {
        symbol_index: 0,
        name: b"hook",
        kind: DsoRefKind::Strong,
        versioned: false,
        variant_cc: false,
        sym_type: 2,
    });
    let weak = [LazySym::WeakUndef(b"hook")];
    let strong = [LazySym::StrongDef(b"hook")];
    let metadata = [GsymMeta {
        h: name_hash(b"hook"),
        c: name_confirm(keys, b"hook"),
        len: 4,
        flags: 0,
    }];
    for dso_rank in [3, 6] {
        library.rank = dso_rank;
        for repacked in [false, true] {
            let w = Input::Summary {
                symbols: &weak,
                metadata: &metadata,
                rank: 2,
                lazy: false,
            };
            let s = Input::Summary {
                symbols: &strong,
                metadata: &metadata,
                rank: 4,
                lazy: true,
            };
            let d = Input::Library(&library);
            let (files, library_index, lazy_metadata) = if repacked {
                (
                    [d, s, w],
                    0,
                    [(&[][..], 0), (&metadata[..], 1), (&[][..], 0)],
                )
            } else {
                (
                    [w, d, s],
                    1,
                    [(&[][..], 0), (&[][..], 0), (&metadata[..], 1)],
                )
            };
            let mut table = build_lazy_table(keys, &files, &lazy_metadata);
            table.choose_as_lld();
            let seeds = collect_eager_seeds(
                keys,
                &files,
                &table,
                &|_| None,
                false,
                true,
                (None, &Names::default()),
            );
            assert_eq!(
                seeds[library_index].queue.len(),
                usize::from(dso_rank > 4),
                "{dso_rank}/{repacked}"
            );
        }
    }
}
