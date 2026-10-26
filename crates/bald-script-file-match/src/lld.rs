//! LLD filename matchers retain quoted literals and full archive:member names.
use bald_input_origin::Source;
use bald_symbol_pattern::Pattern;

#[derive(Clone, Debug)]
pub struct LldPattern {
    pattern: Pattern,
    kind: u8,
}

impl LldPattern {
    pub fn new(mut bytes: &[u8], quoted: bool, selector: bool) -> Result<Self, &'static str> {
        let mut kind = 0;
        if !quoted && selector {
            if let Some(prefix) = bytes.strip_suffix(b":") {
                bytes = prefix;
                kind = 1;
            } else if let Some(suffix) = bytes.strip_prefix(b":") {
                bytes = suffix;
                kind = 2;
            }
        }
        let pattern = if quoted {
            Pattern::exact_bytes(bytes)
        } else if bytes.contains(&b'\\') && !bytes.iter().any(|b| matches!(b, b'*' | b'?' | b'[')) {
            let mut literal = Vec::with_capacity(bytes.len());
            let mut at = 0;
            while at < bytes.len() {
                if bytes[at] == b'\\' {
                    at += 1;
                    if at == bytes.len() {
                        return Err("invalid glob pattern: trailing backslash");
                    }
                }
                literal.push(bytes[at]);
                at += 1;
            }
            Pattern::exact_bytes(&literal)
        } else {
            Pattern::parse_bytes(bytes, true)?
        };
        Ok(Self { pattern, kind })
    }
    pub fn named(&self) -> Option<&[u8]> {
        (self.kind == 0)
            .then(|| self.pattern.exact_name())
            .flatten()
    }
    pub fn rename_named(&mut self, bytes: &[u8]) {
        if self.named().is_some() {
            self.pattern = Pattern::exact_bytes(bytes);
        }
    }
    pub fn matches(&self, source: Source<'_>) -> bool {
        let native = source.origin.native(source.name);
        let decoded_archive;
        let decoded_member;
        let (archive, member) = if let Some(native) = &native {
            native.parts()
        } else {
            let (archive, member) = source.origin.file_names(source.name);
            decoded_archive = bald_input_file_name::decode(archive);
            decoded_member = member.map(bald_input_file_name::decode);
            (decoded_archive.as_ref(), decoded_member.as_deref())
        };
        if self.kind == 1 {
            return member.is_some() && self.pattern.matches(archive);
        }
        if self.kind == 2 && member.is_some() {
            return false;
        }
        let Some(member) = member else {
            return self.pattern.matches(archive);
        };
        if let Some(exact) = self.pattern.exact_name() {
            return exact.len() == archive.len() + member.len() + 1
                && exact.starts_with(archive)
                && exact[archive.len()] == b':'
                && &exact[archive.len() + 1..] == member;
        }
        let size = archive.len() + member.len() + 1;
        let mut stack = [0; 1024];
        let mut heap;
        let joined = if size <= stack.len() {
            &mut stack[..size]
        } else {
            heap = vec![0; size];
            &mut heap
        };
        joined[..archive.len()].copy_from_slice(archive);
        joined[archive.len()] = b':';
        joined[archive.len() + 1..].copy_from_slice(member);
        self.pattern.matches(joined)
    }
}

#[cfg(test)]
mod tests {
    use super::LldPattern;
    #[test]
    fn unquoted_filename_escapes_are_glob_escapes() {
        let p = LldPattern::new(br"a\xff.o", false, true).unwrap();
        assert!(p.matches("axff.o".into()));
        assert!(!p.matches(r"a\xff.o".into()));
        assert!(LldPattern::new(b"trailing\\", false, true).is_err());
    }
}
