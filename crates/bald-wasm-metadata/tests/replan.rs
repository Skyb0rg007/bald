use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_relink_reuse::{Key, Session};
use bald_wasm_metadata::metadata::append;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use std::{collections::BTreeMap, path::Path, sync::Arc};

fn session(path: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let cache = open_for_output(
        &storage,
        &CacheMode::Path(path.to_owned()),
        &path.with_extension("out"),
        1,
        1,
        0,
        true,
    )
    .unwrap();
    Session::open_proven(
        CacheHandles::new(Some(&cache)).commit().read(),
        "metadata-test",
    )
    .unwrap()
}
fn objects() -> Vec<Object<'static>> {
    [
        vec![
            ("language", "compiler", "v1"),
            ("ab", "c", "d"),
            ("language", "compiler", "loser"),
        ],
        vec![("字段\0,[]", "工具\\\"", "版本\n1")],
    ]
    .into_iter()
    .map(|rows| Object {
        producers: rows
            .into_iter()
            .map(|(a, b, c)| (a.into(), b.into(), c.into()))
            .collect(),
        ..Object::default()
    })
    .collect()
}
fn output(
    opts: &Options,
    objects: &[Object],
    active: &[bool],
    features: &BTreeMap<String, u8>,
) -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    append(&mut out, objects, active, features.clone(), opts);
    out
}

#[test]
fn retained_metadata_matches_fresh_after_each_dependency_changes() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cold = session(&path);
    let initial = objects();
    let features: BTreeMap<_, _> = [("feature".into(), b'+')].into();
    let opts = Options {
        replan: Some(cold.clone()),
        ..Options::default()
    };
    let expected = output(&Options::default(), &initial, &[true, true], &features);
    assert_eq!(output(&opts, &initial, &[true, true], &features), expected);
    cold.save();
    let warm = session(&path);
    assert!(warm.warm);
    for change in 0..14 {
        let mut objects = objects();
        let mut active = vec![true, true];
        let mut features = features.clone();
        let mut opts = Options {
            replan: Some(warm.clone()),
            ..Options::default()
        };
        match change {
            0 => {}
            1 => objects[0].producers[0].0.push('x'),
            2 => objects[0].producers[0].1.push('x'),
            3 => objects[0].producers[0].2.push('x'),
            4 => objects[0].producers.reverse(),
            5 => objects.reverse(),
            6 => active[0] = false,
            7 => active.truncate(1),
            8 => objects[0].producers.clear(),
            9 => {
                features.insert("feature".into(), b'-');
            }
            10 => {
                features.insert("other".into(), b'+');
            }
            11 => opts.strip_all = true,
            12 => {
                opts.strip_all = true;
                opts.keep_sections.insert("producers".into());
            }
            _ => objects[0].producers[1] = ("a".into(), "bc".into(), "d".into()),
        }
        let actual = output(&opts, &objects, &active, &features);
        opts.replan = None;
        assert_eq!(
            actual,
            output(&opts, &objects, &active, &features),
            "change {change}"
        );
    }
}

#[test]
fn old_debug_text_key_cannot_replay_a_stale_payload() {
    let temporary = tempfile::tempdir().unwrap();
    let path = temporary.path().join("cache");
    let cold = session(&path);
    let objects = objects();
    let features: BTreeMap<String, u8> = [("feature".into(), b'+')].into();
    let mut key = Key::default();
    key.bytes(b"wasm-metadata-v1");
    key.word(1);
    key.word(1);
    key.bytes(format!("{features:?}").as_bytes());
    for object in &objects {
        key.bytes(format!("{:?}", object.producers).as_bytes());
    }
    cold.record(key.finish(), b"stale v1 payload");
    cold.save();
    let warm = session(&path);
    assert!(warm.warm);
    let opts = Options {
        replan: Some(warm),
        ..Options::default()
    };
    assert_eq!(
        output(&opts, &objects, &[true, true], &features),
        output(&Options::default(), &objects, &[true, true], &features)
    );
}
