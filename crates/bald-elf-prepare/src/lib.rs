//! ELF linker-driver orchestration and shared backend dispatch.

use anyhow::Result;
use bald_args_common::IcfArg;
use bald_args_elf::{LinkArgs, OutputKind as ElfOutputKind};
use bald_elf_driver_state::PreparedLink;
use bald_elf_estimate::InputEstimate;
use bald_elf_reports::ExtractionReports;
use bald_input_cache_state as input_cache;
use bald_input_load::InputContext;
use bald_input_materialize as input_materialize;
use bald_input_types as input_types;
use bald_link_lto as lto;
use bald_output_io::{LayoutPrepopulate, OutputTransaction};
use bald_route as route;
use bald_timing::Timer;

/// Invocation-level values used by worker and workload-routing decisions.
#[derive(Clone, Copy)]
pub struct LinkRuntime<'a> {
    pub workers: bald_env::WorkerConfig,
    pub route: &'a route::Config,
    pub riscv64: bool,
}

pub struct PrepareLinkPlan<'a> {
    pub runtime: LinkRuntime<'a>,
    pub input_estimate: InputEstimate,
    pub pool_lifecycle: route::PoolLifecycle,
    pub bootstrap_workers: usize,
    pub workers: usize,
    pub layout_prepopulate: Option<LayoutPrepopulate>,
}

pub fn prepare_link_expanded<'link>(
    input_context: &InputContext<'link>,
    output_transaction: &OutputTransaction,
    args: &LinkArgs<'_, '_>,
    timer: &mut Timer,
    raw: Vec<input_types::RawInput<'link>>,
    plan: PrepareLinkPlan<'_>,
) -> Result<PreparedLink<'link>> {
    let PrepareLinkPlan {
        runtime,
        input_estimate,
        pool_lifecycle,
        bootstrap_workers,
        workers,
        layout_prepopulate,
    } = plan;
    let mut route_record = if timer.captures() {
        timer.exclude(|| {
            let mut command = route::CommandShape::default();
            for input in &args.common.inputs {
                let kind = match input.kind {
                    bald_args_common::InputKind::File(_) => route::CommandInputKind::File,
                    bald_args_common::InputKind::Lib(_) => route::CommandInputKind::Library,
                    bald_args_common::InputKind::Framework(_) => route::CommandInputKind::Framework,
                };
                command.observe(kind, input.whole_archive);
            }
            route::WorkloadRecord::new(
                runtime.route,
                runtime.workers,
                route::RecordOptions {
                    requested_threads: args.common.threads,
                    command,
                    semantics: route::SemanticShape {
                        gc_sections: args.elf.layout.gc_sections,
                        icf: match args.common.icf {
                            IcfArg::None => route::IcfMode::None,
                            IcfArg::Safe => route::IcfMode::Safe,
                            IcfArg::All => route::IcfMode::All,
                        },
                        static_mode: args.elf.linking.static_mode,
                        pie: args.elf.output_kind.is_pie(),
                        shared: args.elf.output_kind.is_shared(),
                        relocatable: args.elf.output_kind.is_relocatable(),
                        incremental: args.elf.linking.incremental,
                        strip_all: args.common.strip_all,
                        strip_debug: args.common.strip_debug,
                        compress_debug: match args.elf.layout.compress_debug {
                            bald_args_elf::DebugCompress::None => route::DebugCompression::None,
                            bald_args_elf::DebugCompress::Zlib => route::DebugCompression::Zlib,
                            bald_args_elf::DebugCompress::Zstd => route::DebugCompression::Zstd,
                        },
                        build_id: args.elf.layout.build_id.is_some(),
                    },
                },
                input_estimate.bytes,
                pool_lifecycle,
                bootstrap_workers,
                workers,
            )
        })
    } else {
        None
    };
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_expanded(&raw));
    }
    let lto_output_kind = match args.elf.output_kind {
        ElfOutputKind::Executable => lto::OutputKind::Executable,
        ElfOutputKind::Pie => lto::OutputKind::Pie,
        ElfOutputKind::Shared => lto::OutputKind::Shared,
        ElfOutputKind::Relocatable => lto::OutputKind::Relocatable,
    };
    let lto::RunOutput {
        raw_inputs: raw,
        plugin: lto,
        excluded_symbols: excluded_lto_symbols,
    } = lto::run(
        input_context,
        raw,
        lto::RunOptions {
            plugin: lto::PluginOptions {
                path: args.elf.linking.plugin.as_deref(),
                arguments: &args.elf.linking.plugin_opts,
                output: &args.common.output,
                kind: lto_output_kind,
                save_temps: args.elf.diagnostics.save_temps,
            },
            symbols: lto::SymbolOptions {
                entry: &args.common.entry,
                undefined: &args.elf.dynamic.undefined,
                wrap: &args.elf.dynamic.wrap,
                defsym_aliases: &args.elf.dynamic.defsym_aliases,
                exclude_libs: &args.elf.dynamic.exclude_libs,
                version_script: args.elf.dynamic.version_script.as_ref(),
                exports_all: args.elf.output_kind.is_shared()
                    || args.elf.linking.export_dynamic
                    || args.elf.output_kind.is_relocatable(),
                dynamic_list: args.elf.dynamic.dynamic_list.as_ref(),
            },
            libraries: lto::LibraryOptions {
                directories: &args.common.lib_dirs,
                link_static: args.elf.linking.static_mode,
            },
        },
    )?;
    if lto.is_some() {
        // An external plugin transformed inputs; don't claim its output can
        // be reproduced by a stat sweep.
        input_cache::veto_null(input_context.cache_recorder());
    }
    if let Some(record) = &mut route_record {
        timer.exclude(|| record.observe_post_lto(&raw));
    }
    timer.phase("lto");
    let archive_options = bald_elf_archive_prepare::PreparationOptions {
        pipelines: bald_elf_archive_prepare::PipelineOptions {
            merge: !args.elf.output_kind.is_relocatable(),
            strip_debug: args.common.strip_debug || args.common.strip_all,
            gc: args.elf.layout.gc_sections && !args.elf.output_kind.is_relocatable(),
        },
        roots: bald_elf_archive_prepare::Roots {
            undefined: &args.elf.dynamic.undefined,
            undefined_glob: &args.elf.dynamic.undefined_glob,
            wrap: &args.elf.dynamic.wrap,
        },
        reports: ExtractionReports {
            why_extract: args.elf.diagnostics.why_extract.as_deref(),
            archive_stats: args.elf.diagnostics.print_archive_stats.as_deref(),
            count_symbols: args.elf.diagnostics.print_symbol_counts.is_some(),
        },
    };
    // A huge sparse archive otherwise pays a serial wide-enum repack for
    // every member before the resolver discards almost all of them. RawInput
    // already implements the exact same extraction view, so keep the compact
    // table through the fixpoint and materialize only selected members. The
    // route is deliberately narrow: below this size the ordinary conversion
    // is cheap, while LTO units need the plugin/fallback materialization path.
    let raw_members = raw
        .iter()
        .filter(|unit| matches!(unit, input_types::RawInput::Member(_)))
        .count();
    let has_lto = raw
        .iter()
        .any(|unit| matches!(unit, input_types::RawInput::Lto(_)));
    if bald_performance_policy::extraction::PRODUCTION.direct_raw_members(raw_members, has_lto) {
        timer.phase("parse");
        return bald_elf_archive_prepare::prepare_raw(
            input_context.storage(),
            input_context.cache_recorder(),
            output_transaction,
            archive_options,
            timer,
            raw,
            lto,
            route_record,
            layout_prepopulate,
        );
    }
    let loaded = input_materialize::materialize_raw(input_context.storage(), raw)?;
    timer.phase("parse");

    bald_elf_archive_prepare::prepare_loaded(
        input_context.storage(),
        input_context.cache_recorder(),
        output_transaction,
        archive_options,
        timer,
        loaded,
        lto,
        excluded_lto_symbols,
        route_record,
        layout_prepopulate,
    )
}
