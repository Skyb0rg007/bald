/// The last --pack-dyn-relocs argument, including values that LLD may ignore.
#[derive(Default)]
pub enum PackingFormat {
    #[default]
    None,
    Android,
    Relr,
    AndroidRelr,
    Invalid(String),
}

pub struct ResolvedPacking {
    pub relr: bool,
    pub android: bool,
    pub glibc: bool,
}

impl PackingFormat {
    pub fn set<'a>(&mut self, mode: &'a str, lld: bool) -> Result<(), &'a str> {
        *self = match mode {
            "none" => Self::None,
            "android" => Self::Android,
            "relr" => Self::Relr,
            "android+relr" => Self::AndroidRelr,
            other if lld => Self::Invalid(other.to_owned()),
            other => return Err(other),
        };
        Ok(())
    }

    pub fn resolve(&self, glibc: bool) -> Result<ResolvedPacking, &str> {
        if glibc {
            return Ok(ResolvedPacking { relr: true, android: false, glibc });
        }
        if let Self::Invalid(mode) = self {
            return Err(mode);
        }
        Ok(ResolvedPacking {
            relr: matches!(self, Self::Relr | Self::AndroidRelr),
            android: matches!(self, Self::Android | Self::AndroidRelr),
            glibc,
        })
    }
}
