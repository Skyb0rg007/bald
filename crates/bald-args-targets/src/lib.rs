//! Target-specific options and the architecture families that accept them.
#[derive(Clone, Copy, Debug)]
pub enum Family {
    Arm,
    Aarch64,
    Riscv,
    Ppc64,
    S390,
    X86,
    X86_64,
}

impl Family {
    pub const fn name(self) -> &'static str {
        match self {
            Self::Arm => "arm",
            Self::Aarch64 => "aarch64",
            Self::Riscv => "riscv",
            Self::Ppc64 => "ppc64",
            Self::S390 => "s390x",
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
        }
    }
}

// A single table expands to a string match, so ordinary options do not scan
// an architecture list on the parsing path.
macro_rules! target_options {
    ($($variant:ident = $name:literal $([$negative:literal])? => $family:ident),* $(,)?) => {
        /// An option with a target policy: a canonical long option or `-z`
        /// keyword name.
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub enum TargetOption {
            $($variant),*
        }
        impl TargetOption {
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name),*
                }
            }
            pub const fn family(self) -> Family {
                match self {
                    $(Self::$variant => Family::$family),*
                }
            }
        }
        /// The option `value` (before any `=`) spells.
        pub fn option(value: &str) -> Option<TargetOption> {
            match value.split('=').next()? {
                $($name => Some(TargetOption::$variant),)*
                _ => None,
            }
        }
        /// A disabling long spelling removes the corresponding active request.
        pub fn negative_option(value: &str) -> Option<TargetOption> {
            match value {
                $($($negative => Some(TargetOption::$variant),)?)*
                _ => None,
            }
        }
    };
}
target_options! {
    S390Pgste = "--s390-pgste" => S390,
    FixCortexA8 = "--fix-cortex-a8" ["--no-fix-cortex-a8"] => Arm,
    Be8 = "--be8" => Arm,
    Be32 = "--be32" => Arm,
    ExecuteOnly = "--execute-only" ["--no-execute-only"] => Aarch64,
    CmseImplib = "--cmse-implib" => Arm,
    FixCortexA53843419 = "--fix-cortex-a53-843419" ["--no-fix-cortex-a53-843419"] => Aarch64,
    FixCortexA53835769 = "--fix-cortex-a53-835769" ["--no-fix-cortex-a53-835769"] => Aarch64,
    RelaxGp = "--relax-gp" ["--no-relax-gp"] => Riscv,
    TocOptimize = "--toc-optimize" ["--no-toc-optimize"] => Ppc64,
    PcrelOptimize = "--pcrel-optimize" ["--no-pcrel-optimize"] => Ppc64,
    ForceBti = "force-bti" => Aarch64,
    PacPlt = "pac-plt" => Aarch64,
    PauthReport = "pauth-report" => Aarch64,
    BtiReport = "bti-report" => Aarch64,
    Gcs = "gcs" => Aarch64,
    GcsReport = "gcs-report" => Aarch64,
    GcsReportDynamic = "gcs-report-dynamic" => Aarch64,
    Zicfilp = "zicfilp" => Riscv,
    Zicfiss = "zicfiss" => Riscv,
    ZicfissReport = "zicfiss-report" => Riscv,
    ZicfilpUnlabeledReport = "zicfilp-unlabeled-report" => Riscv,
    Ibt = "ibt" => X86,
    Ibtplt = "ibtplt" => X86,
    Shstk = "shstk" => X86,
    CetReport = "cet-report" => X86,
    MarkPlt = "mark-plt" => X86,
    NomarkPlt = "nomark-plt" => X86,
    CallNop = "call-nop" => X86,
    X8664Baseline = "x86-64-baseline" => X86,
    X8664V2 = "x86-64-v2" => X86,
    X8664V3 = "x86-64-v3" => X86,
    X8664V4 = "x86-64-v4" => X86,
    IsaLevelReport = "isa-level-report" => X86,
    RewriteEndbr = "rewrite-endbr" => X86_64,
    NorewriteEndbr = "norewrite-endbr" => X86_64,
    IndirectExternAccess = "indirect-extern-access" => X86,
    NoindirectExternAccess = "noindirect-extern-access" => X86,
    NoexternProtectedData = "noextern-protected-data" => X86,
    NorelocOverflow = "noreloc-overflow" => X86_64,
    LamU48 = "lam-u48" => X86_64,
    LamU57 = "lam-u57" => X86_64,
    LamReport = "lam-report" => X86_64,
    LamU48Report = "lam-u48-report" => X86_64,
    LamU57Report = "lam-u57-report" => X86_64,
}
