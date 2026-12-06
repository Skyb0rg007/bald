use bald_args_diagnostics::Diagnostics;
use bald_args_types::Args;
use bald_error_core::ErrorKind;
use bald_native_types::CliFailure;
use bald_output_io::OutputTransaction;
use bald_subprocess as subprocess;

/// Write side reports and the dependency file, publish every output, then
/// release the waiting parent. Any error leaves the generation abandoned.
#[expect(clippy::too_many_arguments, reason = "completion consumes independent reporting and transaction capabilities")]
pub fn complete_link(
    cache_commit: bald_input_cache_state::CacheCommit<'_>,
    diagnostics: &Diagnostics,
    output_transaction: &OutputTransaction,
    args: &Args<'_>,
    named_output: &std::path::Path,
    command: bald_driver_reports::CommandLine<'_>,
    dependencies: &[std::path::PathBuf],
    phases: &[bald_timing::PhaseSample],
    done_fd: Option<i32>,
    redirect: Option<&bald_special_output::Redirect>,
    elf: bool,
) -> bald_error_core::Result<Option<bald_output_retain::snapshot::Snapshot>> {
    use bald_error::ResultExt as _;

    bald_input_cache_state::validate_recording(cache_commit).with_kind(ErrorKind::InternalInvariant)?;
    bald_driver_reports::write_side_reports(diagnostics, output_transaction, args, command, dependencies, phases, elf)
        .with_kind(ErrorKind::Environment)?;
    // Written before the caller is released so the build sees it on completion.
    if let Some(path) = &args.common.dependency_file {
        bald_driver_reports::write_dependency_file(
            path,
            named_output,
            dependencies,
            &args.common.aux_files,
            output_transaction,
        )
        .with_kind(ErrorKind::Environment)?;
    }
    if bald_args_diagnostics::warnings_block_output(
        args.common.fatal_warnings,
        diagnostics.fatal_warnings(),
        elf && !args.elf.linking.ld_lld && args.elf.linking.noinhibit_exec,
    ) {
        return Err(bald_error::fatal_warnings());
    }
    // Rename the finished outputs into place before anything reads them by
    // name, and before the build system is told the link is done.
    output_transaction.publish().with_kind(ErrorKind::Environment)?;
    if let Some(redirect) = redirect {
        redirect.finish(!args.common.relocatable).with_kind(ErrorKind::Environment)?;
    }
    bald_input_cache_store::settle_output_before_release(cache_commit, done_fd.is_some());
    let snapshot = if elf
        && bald_output_retain::driven_by_rustc(args.common.inputs.iter().filter_map(|input| {
            match (&input.kind, input.direct) {
                (bald_args_common::InputKind::File(std::borrow::Cow::Borrowed(path)), true) => Some(*path),
                _ => None,
            }
        })) {
        bald_output_retain::published(cache_commit, done_fd.is_some())
    } else {
        None
    };
    if args.common.stats
        && let Some(snapshot) = &snapshot
    {
        eprintln!("bald: output retention: {}", snapshot.method());
    }
    // What a link in full took, for the patch that would stand in for it
    // next time to be measured against.
    if elf && args.elf.linking.incremental {
        bald_elf_replace_spaced::linked(cache_commit.cache_path());
    }
    if let Some(fd) = done_fd {
        subprocess::notify_parent(fd)
            .map_err(|error| anyhow::Error::new(error).context("cannot signal completed link"))
            .with_kind(ErrorKind::Environment)?;
    }
    if let Some(redirect) = redirect {
        redirect.discard();
    }
    Ok(snapshot)
}

pub fn rollback_output_reporting(
    color: bool,
    transaction: OutputTransaction,
    redirect: Option<&bald_special_output::Redirect>,
) {
    if let Some(redirect) = redirect {
        redirect.discard();
    }
    if let Err(error) = transaction.rollback() {
        report_boundary_error(color, ErrorKind::Environment, error.context("cannot clean up failed output"));
    }
}

/// A fast relink commits cache state as it publishes. When the invocation
/// then fails, that state must not certify the output for the next link.
pub fn disown_failed_commit(cache: bald_input_cache_state::CacheCommit<'_>) {
    if bald_input_cache_state::fast_relink_committed(cache.read()) {
        bald_input_cache_store::disown_output_best_effort(cache);
    }
}

pub fn report_boundary_error(color: bool, default_kind: ErrorKind, error: impl Into<anyhow::Error>) {
    CliFailure::categorized(default_kind, error, 1).with_color(color).report();
}

/// Successful forked links reach this point after stdout/stderr and the
/// parent-completion pipe have been closed. Cleanup must remain off the
/// caller-visible path, and there is deliberately no channel left to report it.
pub fn remove_file_after_success(path: &std::path::Path) {
    let _cleanup_result = std::fs::remove_file(path);
}
