//! Input-name routing precedes merging; synthetic names are classified separately.
use anyhow::Result;
use bald_macho_core::HeaderOptions;
use rustc_hash::FxHashMap;

pub struct Routing<'a> {
    header: &'a HeaderOptions,
    sections: FxHashMap<(&'a str, &'a str), (&'a str, &'a str)>,
    segments: FxHashMap<&'a str, &'a str>,
}
impl<'a> Routing<'a> {
    pub fn new(header: &'a HeaderOptions) -> Result<Self> {
        let mut sections = FxHashMap::default();
        let mut segments = FxHashMap::default();
        for [from_seg, from_sect, to_seg, to_sect] in &header.section_renames {
            sections.insert((from_seg.as_str(), from_sect.as_str()), (to_seg.as_str(), to_sect.as_str()));
        }
        for (from, to) in &header.segment_renames {
            anyhow::ensure!(from != "__TEXT", "cannot rename __TEXT segment");
            segments.insert(from.as_str(), to.as_str());
        }
        Ok(Self { header, sections, segments })
    }
    #[inline]
    pub fn active(&self) -> bool {
        !self.sections.is_empty() || !self.segments.is_empty()
    }

    /// Classify ordinary inputs before merging, without explicit-rename lookups.
    pub fn unrouted<'b>(&self, segment: &'b str, section: &'b str) -> (&'b str, &'b str) {
        if segment == "__DATA" && const_data(self.header.data_const, self.header.data_const_default, segment, section) {
            ("__DATA_CONST", section)
        } else {
            (segment, section)
        }
    }

    /// A section rename overrides automatic classification; segment renames
    /// see the resulting name, including __DATA_CONST.
    pub fn input<'b>(&'b self, segment: &'b str, section: &'b str) -> (&'b str, &'b str) {
        let (segment, section) = match self.sections.get(&(segment, section)) {
            Some(&names) => names,
            None if const_data(self.header.data_const, self.header.data_const_default, segment, section) => {
                ("__DATA_CONST", section)
            }
            None => (segment, section),
        };
        (self.segments.get(segment).copied().unwrap_or(segment), section)
    }

    /// Rename a synthetic section by its canonical name before classification.
    pub fn synthetic<'b>(&'b self, segment: &'b str, section: &'b str) -> (&'b str, &'b str) {
        if self.active() { self.input(segment, section) } else { (segment, section) }
    }
}

pub fn const_data(data_const: Option<bool>, data_const_default: bool, segment: &str, section: &str) -> bool {
    let name = if section == "__const_objcinfo" { "__const" } else { section };
    segment == "__DATA_CONST"
        || match data_const {
            // As ld64 and ld64.lld: with __DATA_CONST off by default the GOT
            // stays in __DATA too.
            None if !data_const_default => false,
            None | Some(true) => {
                segment == "__DATA"
                    && matches!(
                        name,
                        "__got"
                            | "__auth_got"
                            | "__auth_ptr"
                            | "__nl_symbol_ptr"
                            | "__const"
                            | "__cfstring"
                            | "__mod_init_func"
                            | "__mod_term_func"
                            | "__objc_classlist"
                            | "__objc_nlclslist"
                            | "__objc_catlist"
                            | "__objc_nlcatlist"
                            | "__objc_protolist"
                            | "__objc_imageinfo"
                    )
            }
            Some(false) => false,
        }
}
