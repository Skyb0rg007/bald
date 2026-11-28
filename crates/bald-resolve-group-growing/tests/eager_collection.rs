use bald_binary_read::endian::{ByteOrder, Le};
use bald_dynamic::SharedObject;
use bald_input_name::{NameHashContext, name_bytes_hash, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView};
use bald_resolve_group_growing::{Event, eager};
use bald_resolve_scan_order::ScanOrder;
use rayon::ThreadPoolBuilder;

enum Source<'a> {
    Summary(&'a [LazySym<'a>], &'a [GsymMeta], bool),
    Dso(&'a SharedObject<'a>),
}
struct Input<'a> {
    source: Source<'a>,
    rank: u32,
    grouped: bool,
    retained: bool,
}
impl<'a> ExtractionInput<'a> for Input<'a> {
    fn group_input_kept(&self) -> bool {
        self.retained
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'a> {
        match self.source {
            Source::Summary(syms, meta, lazy) => {
                ExtractionView::Summary { name: "archive.a(member.o)", data: &[], syms, meta, lazy }
            }
            Source::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
    fn rank(&self) -> u32 {
        self.rank
    }
    fn grouped(&self) -> bool {
        self.grouped
    }
    fn archive_name_len(&self) -> u32 {
        u32::from(matches!(self.source, Source::Summary(_, _, true))) * 9
    }
}

/// One definition and both strengths of undefined symbol, read by the real DSO parser.
fn library_image() -> Vec<u8> {
    let strings = b"\0provider\0hook\0soft\0";
    let symtab = 352;
    let text = symtab + 4 * 24;
    let mut data = vec![0; text + 1];
    data[..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
    Le::put_at(&mut data, 16, 3u16);
    Le::put_at(&mut data, 18, 62u16);
    Le::put_at(&mut data, 20, 1u32);
    Le::put_at(&mut data, 40, 64u64);
    Le::put_at(&mut data, 52, 64u16);
    Le::put_at(&mut data, 58, 64u16);
    Le::put_at(&mut data, 60, 4u16);
    data[320..320 + strings.len()].copy_from_slice(strings);
    data[text] = 0xc3;
    for (section, kind, flags, offset, size, link, entry) in
        [(1, 3u32, 0u64, 320, strings.len(), 0u32, 0u64), (2, 11, 2, symtab, 4 * 24, 1, 24), (3, 1, 6, text, 1, 0, 0)]
    {
        let at = 64 + section * 64;
        Le::put_at::<u32>(&mut data, at + 4, kind);
        Le::put_at::<u64>(&mut data, at + 8, flags);
        Le::put_at(&mut data, at + 24, offset as u64);
        Le::put_at(&mut data, at + 32, size as u64);
        Le::put_at::<u32>(&mut data, at + 40, link);
        Le::put_at(&mut data, at + 48, 1u64);
        Le::put_at::<u64>(&mut data, at + 56, entry);
    }
    for (index, name, binding, section) in [(1, 1u32, 0x12, 3u16), (2, 10, 0x10, 0), (3, 15, 0x20, 0)] {
        let at = symtab + index * 24;
        Le::put_at::<u32>(&mut data, at, name);
        data[at + 4] = binding;
        Le::put_at::<u16>(&mut data, at + 6, section);
    }
    data
}

#[test]
fn serial_and_parallel_collectors_preserve_complete_grouped_wrapped_events() {
    let context = NameHashContext::default();
    let keys = context.keys();
    let image = library_image();
    let storage = Default::default();
    let dso = SharedObject::parse(&storage, "provider.so".into(), "provider.so", &image, true).unwrap();
    assert_eq!((dso.defs.len(), dso.refs.len()), (1, 2));
    let symbols = [
        LazySym::StrongUndef(b"hook"),
        LazySym::WeakUndef(b"soft"),
        LazySym::Common(b"common"),
        LazySym::Def(b"weak"),
        LazySym::StrongDef(b"strong"),
        LazySym::StrongDef(b"hook"),
    ];
    let metadata = [b"hook".as_slice(), b"soft", b"common", b"weak", b"strong", b"hook"].map(|name| GsymMeta {
        len: name.len() as u32,
        flags: 0,
        h: name_bytes_hash(name),
        c: name_confirm(keys, name),
    });
    let rename = |name: &[u8]| match name {
        b"hook" => Some(b"__wrap_hook".as_slice()),
        b"soft" => Some(b"__wrap_soft".as_slice()),
        _ => None,
    };
    let serial = ThreadPoolBuilder::new().num_threads(1).build().unwrap();
    let parallel = ThreadPoolBuilder::new().num_threads(2).build().unwrap();
    for (cached, retained) in [(false, false), (false, true), (true, false), (true, true)] {
        for length in 0..=metadata.len() {
            let files = [
                Input {
                    source: Source::Summary(&symbols, &metadata[..length], false),
                    rank: 8,
                    grouped: false,
                    retained: false,
                },
                Input { source: Source::Summary(&symbols, &[], false), rank: 2, grouped: true, retained: false },
                Input { source: Source::Dso(&dso), rank: 4, grouped: true, retained },
                Input { source: Source::Summary(&symbols, &metadata, true), rank: 2, grouped: true, retained: false },
                Input { source: Source::Summary(&[], &[], false), rank: 6, grouped: false, retained: false },
            ];
            let order = ScanOrder::new(&files);
            let collect = || {
                eager::collect(&files, &order, cached.then_some(keys), &rename)
                    .into_iter()
                    .map(|(visit, name, kind)| (visit, name.bytes.to_vec(), name.confirm, kind))
                    .collect::<Vec<_>>()
            };
            let first = serial.install(collect);
            assert_eq!(first, parallel.install(collect), "keys={cached}, cached prefix={length}");
            assert_eq!(first.len(), if retained { 15 } else { 12 }, "only retained DSOs add eager events");
            let expected_summary = [
                (b"__wrap_hook".as_slice(), Event::StrongReference),
                (b"__wrap_soft".as_slice(), Event::WeakReference),
                (b"common".as_slice(), Event::Common),
                (b"weak".as_slice(), Event::WeakDefinition),
                (b"strong".as_slice(), Event::StrongDefinition),
                (b"hook".as_slice(), Event::StrongDefinition),
            ];
            for input in [0, 1] {
                let actual: Vec<_> = first
                    .iter()
                    .filter(|row| row.0 == order.read(input))
                    .map(|row| (row.1.as_slice(), row.3))
                    .collect();
                assert_eq!(actual, expected_summary);
            }
            let actual_dso: Vec<_> =
                first.iter().filter(|row| row.0 == order.read(2)).map(|row| (row.1.as_slice(), row.3)).collect();
            let expected_dso = [
                (b"__wrap_hook".as_slice(), Event::StrongReference),
                (b"__wrap_soft".as_slice(), Event::WeakReference),
                (b"provider".as_slice(), Event::StrongDefinition),
            ];
            assert_eq!(actual_dso, if retained { &expected_dso[..] } else { &[] });
            assert!(first.windows(2).all(|rows| rows[0].0 <= rows[1].0));
            for (_, name, confirm, _) in &first {
                assert_eq!(*confirm, if cached { name_confirm(keys, name) } else { 0 });
            }
        }
    }
}
