use clap::{Args, CommandFactory, Parser, Subcommand};
use ketodisk::{apfs, bench, engine, scanner, ui};
use std::fs::OpenOptions;
use std::io::{self, IsTerminal, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(
    version,
    disable_help_subcommand = true,
    about = "Reclaim macOS APFS space with lossless compression and cloning."
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Preview the optimization plan without writing files.
    Scan(Common),
    /// Show APFS allocation, clone, compression, and residency diagnostics.
    Inspect {
        /// File or directory to inspect.
        path: PathBuf,
    },
    /// Check the working directory's APFS support, snapshots, and permissions.
    Doctor {
        /// Recover verified orphan stages below PATH. Ambiguous files are retained.
        #[arg(long, value_name = "PATH")]
        clean_temp: Option<PathBuf>,
    },
    /// Apply the plan with SHA-256 verification.
    #[command(
        long_about = "Apply the plan with SHA-256 verification. Each replacement changes inode and ctime, which can trigger backup re-indexing.\n\nUse cold files. Open-file and mapping detection is best effort. Detected changes before swap abort the replacement. Detected changes before cleanup trigger rollback. Existing writable descriptors and mappings can still reach the displaced inode after unlink."
    )]
    Apply(ApplyArgs),
    /// Run five APFS benchmarks with before-and-after SHA-256 audits.
    Bench {
        /// Writable APFS directory for temporary fixtures.
        #[arg(long, default_value = ".", value_name = "DIR")]
        work_dir: PathBuf,
        /// Bound parallel staging workers.
        #[arg(long, default_value = "16")]
        jobs: usize,
        /// Create the four standard workloads in a new directory for CLI review.
        #[arg(long, value_name = "DIR")]
        prepare_dir: Option<PathBuf>,
    },
    /// Show general help or help for a subcommand.
    Help {
        /// Subcommand to describe.
        command: Option<String>,
    },
}

#[derive(Args)]
struct Common {
    /// Files or directories to process.
    #[arg(default_value = ".")]
    paths: Vec<PathBuf>,
    /// Minimum time since the last write, e.g. 300, 5m or 2h.
    #[arg(long, default_value = "5m", value_parser = parse_age)]
    min_age: Duration,
    /// Minimum logical size, in bytes or units such as KiB and MiB.
    #[arg(long, default_value = "1", value_parser = parse_size)]
    min_size: u64,
    /// Minimum logical size for near-duplicate matching.
    #[arg(long, default_value = "4MiB", value_parser = parse_size)]
    near_dup_min_size: u64,
    /// Disable transparent LZFSE compression.
    #[arg(long)]
    no_compress: bool,
    /// Disable exact-duplicate cloning.
    #[arg(long)]
    no_dedupe: bool,
    /// Disable near-duplicate block sharing.
    #[arg(long)]
    no_near_dup: bool,
    /// Include dotfiles and dot-directories eligible for optimization.
    #[arg(long)]
    include_hidden: bool,
    /// Print machine-readable JSON.
    #[arg(long)]
    json: bool,
    /// Show per-path details.
    #[arg(long)]
    verbose: bool,
}

#[derive(Args)]
struct ApplyArgs {
    #[command(flatten)]
    common: Common,
    /// Apply without an interactive confirmation.
    #[arg(long)]
    yes: bool,
    /// Print the plan without applying it.
    #[arg(long)]
    dry_run: bool,
    /// Compatibility flag. SHA-256 verification always runs.
    #[arg(long)]
    verify: bool,
    /// Bound parallel staging workers. Use 0 to select the system default.
    #[arg(long, default_value = "0")]
    jobs: usize,
    /// Write the verified audit report to a new file.
    #[arg(long)]
    report: Option<PathBuf>,
}

fn parse_age(value: &str) -> Result<Duration, String> {
    let seconds = parse_quantity(value, &[("s", 1), ("m", 60), ("h", 3600), ("d", 86400)])?;
    Ok(Duration::from_secs(seconds))
}

fn parse_size(value: &str) -> Result<u64, String> {
    parse_quantity(
        value,
        &[
            ("B", 1),
            ("KB", 1_000),
            ("MB", 1_000_000),
            ("GB", 1_000_000_000),
            ("KiB", 1024),
            ("MiB", 1024 * 1024),
            ("GiB", 1024 * 1024 * 1024),
        ],
    )
}

fn parse_quantity(value: &str, units: &[(&str, u64)]) -> Result<u64, String> {
    let (number, suffix) = value.trim().split_at(
        value
            .trim()
            .find(|c: char| !c.is_ascii_digit())
            .unwrap_or(value.trim().len()),
    );
    let factor = if suffix.is_empty() {
        1
    } else {
        units
            .iter()
            .find_map(|(unit, factor)| suffix.eq_ignore_ascii_case(unit).then_some(*factor))
            .ok_or_else(|| format!("unsupported unit {suffix:?}"))?
    };
    number
        .parse::<u64>()
        .ok()
        .and_then(|n| n.checked_mul(factor))
        .ok_or_else(|| format!("invalid quantity {value:?}"))
}

impl Common {
    fn plan(&self) -> io::Result<(scanner::Scan, engine::Plan)> {
        let scan = scanner::scan(
            &self.paths,
            scanner::Options {
                min_age: self.min_age,
                min_size: self.min_size,
                include_hidden: self.include_hidden,
            },
        )?;
        let plan = engine::plan(
            &scan,
            engine::Options {
                compress: !self.no_compress,
                dedupe: !self.no_dedupe,
                near_dup: !self.no_near_dup,
                near_dup_min_size: self.near_dup_min_size,
            },
        );
        Ok((scan, plan))
    }
}

pub fn run() -> io::Result<()> {
    let Some(command) = Cli::parse().command else {
        if io::stdin().is_terminal() && io::stdout().is_terminal() {
            return ui::interactive::run();
        }
        return Cli::command().print_help();
    };
    match command {
        Command::Help { command } => {
            let mut cli = Cli::command();
            cli.build();
            let help = match command {
                Some(name) => match cli.find_subcommand_mut(&name) {
                    Some(command) => command,
                    None => cli
                        .error(
                            clap::error::ErrorKind::InvalidSubcommand,
                            format!("unrecognized subcommand {name:?}"),
                        )
                        .exit(),
                },
                None => &mut cli,
            };
            help.print_long_help()
        }
        Command::Scan(args) => {
            let (scan, plan) = args.plan()?;
            print_preview(&args, &scan, &plan)
        }
        Command::Bench {
            work_dir,
            jobs,
            prepare_dir,
        } => match prepare_dir {
            Some(path) => {
                let count = bench::prepare(&path)?;
                writeln!(
                    io::stdout().lock(),
                    "Prepared {count} files in {}",
                    path.display()
                )
            }
            None => bench::run(&work_dir, jobs, &mut io::stdout().lock()),
        },
        Command::Doctor { clean_temp: None } => doctor(&mut io::stdout().lock()),
        Command::Doctor {
            clean_temp: Some(path),
        } => {
            let result = engine::recovery::clean_temps(&path)?;
            let mut out = io::stdout().lock();
            writeln!(out, "Recovered stages    {}", result.removed)?;
            for (path, reason) in result.retained {
                writeln!(out, "Retained            {} ({reason})", path.display())?;
            }
            Ok(())
        }
        Command::Apply(args) => apply(args),
        Command::Inspect { path } => {
            let (path, stat, mount) = scanner::inspect(&path)?;
            let mut out = io::stdout().lock();
            let block_bytes = stat.blocks.saturating_mul(512);
            writeln!(out, "Path                {}", path.display())?;
            writeln!(out, "APFS volume         {}", mount.display())?;
            writeln!(out, "Logical size        {} bytes", stat.size)?;
            writeln!(
                out,
                "st_blocks           {} × 512 = {block_bytes} bytes",
                stat.blocks
            )?;
            if let Some(allocation) = stat.allocation {
                writeln!(out, "Private allocation  {} bytes", allocation.private_size)?;
                writeln!(out, "Clone ID            {}", allocation.clone_id)?;
                let shared = match allocation.may_share_blocks {
                    Some(true) => "yes",
                    Some(false) => "no",
                    None => "unknown",
                };
                writeln!(out, "May share blocks    {shared}")?;
            } else {
                writeln!(out, "Private allocation  unavailable")?;
                writeln!(out, "Clone ID            unavailable")?;
                writeln!(out, "May share blocks    unknown")?;
            }
            writeln!(out, "UF_COMPRESSED       {}", stat.is_compressed)?;
            writeln!(out, "SF_DATALESS         {}", stat.is_dataless)?;
            let ratio = if stat.is_compressed && !stat.is_dataless {
                let attr_bytes = apfs::open_read(&path).and_then(|file| {
                    if !apfs::stat_fd(&file)?.same_version(&stat) {
                        return Err(io::Error::from_raw_os_error(libc::ESTALE));
                    }
                    apfs::decmpfs_xattr_size(&file)
                });
                let inline_bytes = match attr_bytes {
                    Ok(bytes) => {
                        writeln!(out, "decmpfs value       {bytes} bytes")?;
                        bytes
                    }
                    Err(error) => {
                        writeln!(out, "decmpfs value       unavailable ({error})")?;
                        0
                    }
                };
                if block_bytes > 0 {
                    format!(
                        "{:.2}× logical / allocated",
                        stat.size as f64 / block_bytes as f64
                    )
                } else if inline_bytes > 0 {
                    format!(
                        "{:.2}× logical / inline",
                        stat.size as f64 / inline_bytes as f64
                    )
                } else {
                    "unavailable".into()
                }
            } else {
                "—".into()
            };
            writeln!(out, "Compression ratio   {ratio}")
        }
    }
}

fn print_preview(args: &Common, scan: &scanner::Scan, plan: &engine::Plan) -> io::Result<()> {
    let mut out = io::stdout().lock();
    let preview = ui::preview(scan, plan);
    if args.json {
        serde_json::to_writer_pretty(&mut out, &preview)?;
        writeln!(out)
    } else {
        let color = out.is_terminal() && std::env::var_os("NO_COLOR").is_none();
        ui::print_preview(&mut out, &preview, scan, plan, args.verbose, color)
    }
}

fn apply(args: ApplyArgs) -> io::Result<()> {
    let (scan, plan) = args.common.plan()?;
    if args.dry_run {
        return print_preview(&args.common, &scan, &plan);
    }
    let preview = ui::preview(&scan, &plan);
    if !args.common.json {
        print_preview(&args.common, &scan, &plan)?;
    } else if !args.yes {
        ui::print_preview(
            &mut io::stderr().lock(),
            &preview,
            &scan,
            &plan,
            args.common.verbose,
            false,
        )?;
    }
    if !args.yes {
        if !io::stdin().is_terminal() {
            return Err(io::Error::other(
                "confirmation requires a terminal or --yes",
            ));
        }
        eprint!("Apply this plan? [y/N] ");
        io::stderr().flush()?;
        let mut answer = String::new();
        io::stdin().read_line(&mut answer)?;
        if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
            return Ok(());
        }
    }
    let mut output = args
        .report
        .map(|path| {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW_ANY)
                .open(path)
        })
        .transpose()?;
    let progress = ui::Progress::new(preview.combined.files, args.common.json);
    let result = engine::apply::execute(&scan, &plan, args.common.min_age, args.jobs, |entry| {
        progress.update(entry)
    });
    progress.finish();
    let report = result?;
    if let Some(file) = &mut output {
        serde_json::to_writer_pretty(&mut *file, &report)?;
        file.write_all(b"\n")?;
        file.sync_all()?;
    }
    if args.common.json {
        serde_json::to_writer_pretty(
            io::stdout().lock(),
            &serde_json::json!({"preview": preview, "report": report}),
        )?;
        println!();
    } else {
        ui::print_report(&mut io::stdout().lock(), &report, args.common.verbose)?;
    }
    if report.files.iter().any(|file| file.status == "failed") {
        return Err(io::Error::other("one or more files could not be optimized"));
    }
    Ok(())
}

fn doctor(out: &mut impl Write) -> io::Result<()> {
    let directory = std::env::current_dir()?;
    let (path, _, mount) = match scanner::inspect(&directory) {
        Ok(result) => result,
        Err(error) if error.raw_os_error() == Some(libc::ENOTSUP) => {
            writeln!(out, "Directory           {}", directory.display())?;
            writeln!(out, "APFS support        unavailable")?;
            return Err(error);
        }
        Err(error) => return Err(error),
    };
    writeln!(out, "Directory           {}", path.display())?;
    writeln!(out, "APFS volume         {}", mount.display())?;
    writeln!(out, "APFS support        available")?;
    for (label, write) in [("Read and search", false), ("Write and search", true)] {
        match apfs::directory_access(&path, write) {
            Ok(true) => writeln!(out, "{label:<20}available")?,
            Ok(false) => writeln!(out, "{label:<20}denied")?,
            Err(error) => writeln!(out, "{label:<20}unknown ({error})")?,
        }
    }
    match apfs::snapshots::local_time_machine_snapshots(&mount) {
        apfs::snapshots::Status::None => writeln!(out, "Local snapshots     none detected"),
        apfs::snapshots::Status::Unknown(reason) => {
            writeln!(out, "Local snapshots     unknown ({reason})")
        }
        apfs::snapshots::Status::Present(names) => {
            writeln!(out, "Local snapshots     {} detected", names.len())?;
            for name in names {
                writeln!(out, "  {name}")?;
            }
            writeln!(out, "Snapshots can pin blocks until macOS thins them.")
        }
    }
}
