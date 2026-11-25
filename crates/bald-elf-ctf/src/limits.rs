use anyhow::{Context, Result, ensure};
use bald_ctf_types::Limits;
use bald_env::Var;

const KEYS: [Var; 5] = [
    Var::InternalCtfMaxBytes,
    Var::InternalCtfMaxStrings,
    Var::InternalCtfMaxTypes,
    Var::InternalCtfMaxReferences,
    Var::InternalCtfMaxDictionaries,
];

fn value(index: usize, text: Option<&str>) -> Result<usize> {
    let name = KEYS[index].name();
    let text = text.with_context(|| format!("{name} must be a positive integer"))?;
    let number = text.parse().with_context(|| format!("{name} must be a positive integer that fits usize"))?;
    ensure!(number != 0, "{name} must be a positive integer");
    Ok(number)
}

fn limits(texts: [Option<Option<&str>>; 5]) -> Result<Limits> {
    let defaults = Limits::default();
    let mut values = [
        defaults.max_bytes,
        defaults.max_strings,
        defaults.max_types,
        defaults.max_references,
        defaults.max_dictionaries,
    ];
    for (index, text) in texts.into_iter().enumerate() {
        if let Some(text) = text {
            values[index] = value(index, text)?;
        }
    }
    let [max_bytes, max_strings, max_types, max_references, max_dictionaries] = values;
    ensure!(max_types < 0x8000_0000, "BALD_INTERNAL_CTF_MAX_TYPES exceeds the CTF type ID range");
    Ok(Limits { max_bytes, max_strings, max_types, max_references, max_dictionaries })
}

pub(super) fn read() -> Result<Limits> {
    let values = KEYS.map(bald_env::get);
    limits([0, 1, 2, 3, 4].map(|index| values[index].as_ref().map(|value| value.to_str())))
}

#[cfg(test)]
mod tests {
    /// Values for the five keys in `KEYS` order; `Some(None)` is non-Unicode.
    fn read(texts: [Option<Option<&str>>; 5]) -> anyhow::Result<bald_ctf_types::Limits> {
        super::limits(texts)
    }

    #[test]
    fn unset_keys_keep_their_defaults() {
        let defaults = bald_ctf_types::Limits::default();
        assert_eq!(read([None; 5]).unwrap().max_types, defaults.max_types);
        let limits =
            read([Some(Some("19")), Some(Some("23")), Some(Some("+17")), Some(Some("29")), Some(Some("31"))]).unwrap();
        assert_eq!(
            [limits.max_types, limits.max_bytes, limits.max_strings, limits.max_references, limits.max_dictionaries],
            [17, 19, 23, 29, 31]
        );
    }

    #[test]
    fn malformed_non_utf8_zero_overflow_and_id_limits_are_rejected() {
        for text in ["", "0", "-1", " 1", "1 ", "bad", "184467440737095516160", "2147483648"] {
            assert!(read([None, None, Some(Some(text)), None, None]).is_err(), "{text}");
        }
        assert!(read([Some(None), None, None, None, None]).is_err());
        assert_eq!(read([None, None, Some(Some("2147483647")), None, None]).unwrap().max_types, 0x7fff_ffff);
    }
}
