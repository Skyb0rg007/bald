//! Cold representation for expressions containing bytes outside UTF-8.
#[derive(Debug, Clone)]
pub struct RawPattern {
    pub bytes: Vec<u8>,
    pub exact: bool,
    lld: bool,
    pub display: String,
}
impl RawPattern {
    pub(super) fn new(mut bytes: Vec<u8>, lld: bool, literal: bool) -> Result<Self, &'static str> {
        if lld && !literal {
            bytes = bald_llvm_glob::normalize(&bytes)?.unwrap_or(bytes);
        }
        let mut exact = literal
            || !bytes
                .iter()
                .any(|b| matches!(b, b'*' | b'?' | b'[') || (!lld && *b == b'\\'));
        if !exact && !lld {
            let mut unescaped = Vec::with_capacity(bytes.len());
            let mut i = 0;
            while i < bytes.len() {
                if bytes[i] == b'\\' && i + 1 < bytes.len() {
                    i += 1;
                } else if matches!(bytes[i], b'*' | b'?' | b'[') {
                    break;
                }
                unescaped.push(bytes[i]);
                i += 1;
            }
            if i == bytes.len() {
                bytes = unescaped;
                exact = true;
            }
        }
        let display = String::from_utf8_lossy(&bytes).into_owned();
        Ok(Self {
            bytes,
            exact,
            lld,
            display,
        })
    }
    pub(super) fn needs_locale(&self) -> bool {
        !self.lld && !self.exact && crate::locale_syntax(&self.bytes)
    }
    pub fn matches(&self, name: &[u8]) -> bool {
        if self.exact {
            self.bytes == name
        } else {
            if self.lld {
                crate::glob_match(&self.bytes, name)
            } else {
                crate::gnu_match(&self.bytes, name)
            }
        }
    }
}
