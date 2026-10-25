use bald_wasm_object::object::{Object, Symbol};
use bald_wasm_options::Options;
use bald_wasm_reports::reports::{Bitcode, Referrers};
use std::borrow::Cow;

fn object(name: &str, labels: &[(&'static str, u32)]) -> Object<'static> {
    Object {
        name: name.into(),
        symbols: labels
            .iter()
            .map(|&(name, flags)| Symbol {
                name,
                flags,
                kind: 1,
                index: 0,
                offset: 0,
                size: 0,
                alignment: 0,
            })
            .collect(),
        ..Object::default()
    }
}

#[test]
fn native_and_bitcode_positions_keep_the_first_active_referrer() {
    let objects = [
        object("first.o", &[("target", 0x10), ("weak", 0x11)]),
        object("second.o", &[("target", 0x10)]),
    ];
    let symbols = [(Cow::Borrowed(b"target".as_slice()), 0x400)];
    let inputs = [("middle.bc", symbols.as_slice())];
    let opts = Options::default();
    let mut index = Referrers::default();
    assert_eq!(
        index.first(&objects, &[true, true], &inputs, &[(1, 0)], &opts, "target"),
        "first.o"
    );
    assert_eq!(
        index.first(
            &objects,
            &[false, true],
            &inputs,
            &[(1, 0)],
            &opts,
            "target"
        ),
        "middle.bc"
    );
    assert_eq!(
        index.first(&objects, &[false, true], &[], &[], &opts, "target"),
        "second.o"
    );
    assert_eq!(
        index.first(&objects, &[true, true], &[], &[], &opts, "weak"),
        "<internal>"
    );
}

#[test]
fn option_fallbacks_keep_command_line_precedence() {
    let mut opts = Options {
        entry: Some("target".into()),
        ..Options::default()
    };
    let mut index = Referrers::default();
    assert_eq!(index.first(&[], &[], &[], &[], &opts, "target"), "--entry");
    opts.export_if_defined.push("target".into());
    assert_eq!(index.first(&[], &[], &[], &[], &opts, "target"), "--export");
    opts.exports.push("target".into());
    opts.undefined.push("target".into());
    assert_eq!(
        index.first(&[], &[], &[], &[], &opts, "target"),
        "<internal>"
    );
    assert_eq!(
        index.first(&[], &[], &[], &[], &opts, "absent"),
        "<internal>"
    );
}

/// A scan log, without a symbol hash table or per-symbol reference vectors.
#[derive(Default)]
struct Model {
    native_scanned: usize,
    bitcode_scanned: usize,
    native: Vec<(String, usize)>,
    bitcode: Vec<(String, usize, String)>,
}
impl Model {
    fn first(
        &mut self,
        objects: &[Object<'_>],
        active: &[bool],
        inputs: &[Bitcode<'_, '_>],
        positions: &[(usize, usize)],
        query: &str,
    ) -> String {
        for (i, object) in objects.iter().enumerate().skip(self.native_scanned) {
            for symbol in &object.symbols {
                if symbol.flags & 0x10 != 0 && symbol.flags & 3 != 1 {
                    self.native.push((symbol.name.into(), i));
                }
            }
        }
        self.native_scanned = objects.len();
        for (i, &(file, symbols)) in inputs
            .iter()
            .enumerate()
            .skip(self.bitcode_scanned.min(inputs.len()))
        {
            for (name, flags) in symbols {
                if flags & 0x700 == 0x400 {
                    self.bitcode.push((
                        String::from_utf8_lossy(name).into_owned(),
                        positions.get(i).map_or(objects.len(), |p| p.0),
                        file.into(),
                    ));
                }
            }
        }
        self.bitcode_scanned = inputs.len();
        let native = self
            .native
            .iter()
            .find(|(name, i)| name == query && active[*i])
            .map(|(_, i)| (2 * i + 1, objects[*i].name.as_str()));
        let bitcode = self
            .bitcode
            .iter()
            .find(|(name, _, file)| {
                name == query && inputs.iter().any(|(current, _)| current == file)
            })
            .map(|(_, p, file)| (2 * p, file.as_str()));
        native
            .into_iter()
            .chain(bitcode)
            .min()
            .map_or_else(|| "<internal>".into(), |(_, file)| file.into())
    }
}

#[test]
fn staged_scans_match_a_log_model_through_growth_and_retirement() {
    let objects: Vec<_> = (0..12)
        .map(|i| {
            object(
                &format!("native-{i}.o"),
                &[
                    ("a", if i % 3 == 0 { 0x11 } else { 0x10 }),
                    ("b", 0x10),
                    ("defined", 0),
                ],
            )
        })
        .collect();
    let files: Vec<_> = (0..16)
        .map(|i| format!("library λ/{}-成员.bc", i % 9))
        .collect();
    let symbols: Vec<Vec<(Cow<'_, [u8]>, u32)>> = (0..16)
        .map(|i| {
            (0..24)
                .map(|j| {
                    let name: &[u8] = [
                        b"a".as_slice(),
                        b"b",
                        b"c",
                        b"\xff",
                        b"\0",
                        "λ".as_bytes(),
                        b"\xff\xfe",
                        b"",
                    ][j % 8];
                    (
                        Cow::Borrowed(name),
                        [0x400, 0x500, 0x100, 0x408][(i + j / 8) % 4],
                    )
                })
                .collect()
        })
        .collect();
    let inputs: Vec<_> = files
        .iter()
        .zip(&symbols)
        .map(|(file, symbols)| (file.as_str(), symbols.as_slice()))
        .collect();
    let positions: Vec<_> = (0..16).map(|i| (i % 13, i)).collect();
    let opts = Options::default();
    let mut index = Referrers::default();
    let mut model = Model::default();
    let queries = ["a", "b", "c", "�", "\0", "λ", "��", "", "absent", "defined"];
    let mut seed = 0x572ac913u64;
    for step in 0..300 {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
        let native_count = (step / 8).min(objects.len());
        let bitcode_count = (seed >> 32) as usize % (inputs.len() + 1);
        let active: Vec<_> = (0..native_count).map(|i| (seed >> i) & 1 != 0).collect();
        let objects = &objects[..native_count];
        let inputs = &inputs[..bitcode_count];
        let positions = &positions[..if step % 3 == 0 { 0 } else { bitcode_count }];
        for query in queries {
            assert_eq!(
                index.first(objects, &active, inputs, positions, &opts, query),
                model.first(objects, &active, inputs, positions, query),
                "step={step}, query={query:?}"
            );
        }
    }
}
