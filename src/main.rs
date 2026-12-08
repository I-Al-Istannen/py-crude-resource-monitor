mod export;
mod memory_sampler;
mod resources;
mod samples;
mod stacktraces;
mod symbolicate;
mod tachyon;
mod tracker;
mod types;
mod view;

use crate::export::FirefoxExportArguments;
use crate::stacktraces::StackBackend;
use crate::tracker::{RecordingOptions, Tracker, TrackerError};
use crate::types::NativeCapture;
use crate::view::ViewError;
use clap::builder::Styles;
use clap::builder::styling::AnsiColor;
use clap::{ArgGroup, Args, Parser, Subcommand};
use dialoguer::Confirm;
use dialoguer::theme::ColorfulTheme;
use log::{debug, error, info, warn};
use snafu::{IntoError, Location, NoneError, Report, ResultExt, Snafu, ensure};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use std::{env, thread};

/// Federates the debuginfod servers of most distributions, see
/// <https://sourceware.org/elfutils/Debuginfod.html>
const DEFAULT_DEBUGINFOD_URL: &str = "https://debuginfod.elfutils.org/";

const CLAP_STYLE: Styles = Styles::styled()
    .header(AnsiColor::Red.on_default().bold())
    .usage(AnsiColor::Red.on_default().bold())
    .literal(AnsiColor::Blue.on_default().bold())
    .placeholder(AnsiColor::Green.on_default());

/// A small utility to monitor resource usage of Python processes
#[derive(Parser, Debug)]
#[command(version, about, long_about = None, styles = CLAP_STYLE)]
struct CliArgs {
    #[command(subcommand)]
    command: Subcommands,
}

#[derive(Subcommand, Debug)]
enum Subcommands {
    /// Profile a Python process
    Profile {
        #[command(subcommand)]
        backend: ProfileBackend,
    },
    /// Host a web server to view the profile data
    View {
        /// output directory
        output_dir: PathBuf,
        /// The port to listen on
        #[arg(long, default_value = "3000")]
        port: u16,
        /// The interface to listen on. Use `0.0.0.0` to make the viewer reachable from other
        /// machines.
        #[arg(long, default_value = "127.0.0.1")]
        interface: String,
    },
    /// Exports a captured profile to a single, shareable HTML file
    Export {
        #[command(subcommand)]
        export_subcommand: ExportSubcommand,
    },
    /// Resolves native frames that could not be symbolicated while profiling with debug info
    ///
    /// Native frames in binaries without debug info, e.g. stripped libraries, are recorded with
    /// their binary and address in it. This resolves them with debug info from elsewhere, so the
    /// profiled machine does not need it, and rewrites the profile in place. The debug info must
    /// be of the exact build that was profiled, which is checked with its build id or CRC. For
    /// conda packages, use an environment with the same packages and their `-dbg` packages. Debug
    /// info of binaries with a build id, e.g. from Linux distributions, can also be downloaded
    /// from debuginfod servers.
    Symbolicate {
        /// The directory containing the profile data
        output_dir: PathBuf,
        /// A directory to search for binaries and debug files, e.g. a conda environment, or the
        /// root or `/usr/lib/debug` of a Linux system with debug packages. Can be given multiple
        /// times. Defaults to the active conda environment (`CONDA_PREFIX`).
        #[arg(long = "debug-dir", value_name = "DIR", env = "CONDA_PREFIX")]
        debug_dirs: Vec<PathBuf>,
        /// A debuginfod server to download the debug info of binaries with a build id from, if
        /// the debug directories do not have it, e.g. `https://debuginfod.debian.net`. Can be
        /// given multiple times. Defaults to the servers in `DEBUGINFOD_URLS`, or if it is not
        /// set, the federating server of elfutils, which covers most distributions but is slow.
        #[arg(
            long = "debuginfod",
            value_name = "URL",
            env = "DEBUGINFOD_URLS",
            value_delimiter = ' '
        )]
        debuginfod_urls: Vec<String>,
        /// Do not download debug info from debuginfod servers
        #[arg(long)]
        no_debuginfod: bool,
    },
}

/// The options of `profile` that do not depend on how the stacks are captured
#[derive(Args, Debug)]
#[clap(group(ArgGroup::new("target").required(true).args(&["pid", "command"])))]
struct ProfileArgs {
    /// The PID of the Python process to monitor
    #[arg(short, long)]
    pid: Option<u32>,
    /// The command to execute
    #[clap(conflicts_with = "pid")]
    command: Option<Vec<String>>,
    /// output directory
    #[arg(short, long)]
    output_dir: PathBuf,
    /// Milliseconds between samples
    #[arg(
        short,
        long,
        value_name = "MS",
        default_value_t = 1000,
        alias = "sample-rate",
        short_alias = 's'
    )]
    interval: u64,
    /// Milliseconds between memory measurements taken in between the samples, so short
    /// allocation spikes are not missed. Only changes are stored. 0 disables them.
    #[arg(long, value_name = "MS", default_value_t = 10)]
    memory_interval: u64,
    /// Also record the proportional set size (PSS) of every process, which splits memory
    /// shared between processes, e.g. after a fork, between them. Linux only. Reading it takes
    /// longer the more memory a process uses.
    #[arg(long)]
    pss: bool,
    /// Write the samples as plain JSON lines instead of compressing them with zstd, e.g. to
    /// follow them with `tail -f`. They take up several times as much space.
    #[arg(long)]
    uncompressed: bool,
    /// Delete samples from a previous run in the output directory without asking
    #[arg(short, long)]
    yes: bool,
}

#[derive(Subcommand, Debug)]
enum ProfileBackend {
    /// Capture the Python stacks with py-spy
    #[command(name = "py-spy")]
    PySpy {
        #[command(flatten)]
        args: ProfileArgs,
        /// Do not pause the profiled processes while capturing their stacks. This makes sampling
        /// cheaper for them, but the stacks can be inconsistent, e.g. contain frames that already
        /// returned.
        #[arg(long, conflicts_with = "native")]
        nonblocking: bool,
        #[cfg(feature = "unwind")]
        /// capture native stack traces. If given without a value, defaults to `native-stacks`.
        #[arg(long, default_value_t = NativeCapture::None, default_missing_value = "native-stacks", num_args(0..=1))]
        native: NativeCapture,
        #[cfg(not(feature = "unwind"))]
        /// capture native stack traces (not compiled, enable with `unwind` build feature)
        #[arg(long, default_value_t = NativeCapture::None, default_missing_value = "native-stacks", num_args(0..=1))]
        native: NativeCapture,
    },
    /// Capture the Python stacks with Tachyon, the sampling profiler built into CPython 3.15
    ///
    /// It can only profile processes with the same Python minor version as `--python`. Unlike
    /// py-spy, it records which threads wait for the GIL.
    Tachyon {
        #[command(flatten)]
        args: ProfileArgs,
        /// The Python interpreter Tachyon runs on
        #[arg(long, value_name = "PYTHON", default_value = "python3.15")]
        python: PathBuf,
        /// Pause the profiled processes while capturing their stacks. Otherwise the stacks can be
        /// inconsistent, e.g. contain frames that already returned.
        #[arg(long)]
        pause: bool,
    },
}

#[derive(Subcommand, Debug)]
enum ExportSubcommand {
    /// Exports a captured profile to a single, shareable HTML file
    Html {
        /// The directory containing the profile data
        output_dir: PathBuf,
        /// The output file to write the HTML to
        output_file: PathBuf,
    },
    /// Exports to the Firefox Profiler's processed profile JSON format
    Firefox(FirefoxExportArguments),
}

#[derive(Debug, Snafu)]
enum ApplicationError {
    #[snafu(display("Error running tracker at {location}"))]
    Tracker {
        source: TrackerError,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error while waiting for subprocess"))]
    ChildWait {
        source: tokio::io::Error,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error setting up webserver runtime at {location}"))]
    TokioInit {
        source: tokio::io::Error,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error running view webserver at {location}"))]
    View {
        source: ViewError,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error creating data directory at {location}"))]
    DataDirCreate {
        source: std::io::Error,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error clearing data directory at {location}"))]
    DataDirClearIo {
        source: std::io::Error,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error communicating with user while clearing data dir at {location}"))]
    DataDirClearUser {
        source: dialoguer::Error,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("User cancelled data dir clearing at {location}"))]
    DataDirClearCancel {
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("This binary is missing support for unwinding native frames {location}"))]
    MissingUnwindSupport {
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error starting target process `{command:?}` at {location}"))]
    TargetCommandStart {
        source: std::io::Error,
        command: Vec<String>,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error during single file export at {location}"))]
    Export {
        source: export::ExportError,
        #[snafu(implicit)]
        location: Location,
    },
    #[snafu(display("Error symbolicating the profile at {location}"))]
    Symbolicate {
        source: snafu::Whatever,
        #[snafu(implicit)]
        location: Location,
    },
    #[cfg(target_os = "macos")]
    #[snafu(display(
        "Insufficient permissions on macOS. Please restart the program using `sudo {program_command}`"
    ))]
    InsufficientPermissionsMacOS { program_command: String },
}

#[snafu::report]
fn main() -> Result<(), ApplicationError> {
    env_logger::init_from_env(
        env_logger::Env::default().filter_or("RUST_LOG", "py_crude_resource_monitor=info"),
    );

    let args = CliArgs::parse();

    let res = match args.command {
        Subcommands::Profile { backend } => match backend {
            ProfileBackend::PySpy {
                args,
                nonblocking,
                native,
            } => run_profile(
                args,
                StackBackend::PySpy {
                    native_capture: native,
                    nonblocking,
                },
            )?,
            ProfileBackend::Tachyon {
                args,
                python,
                pause,
            } => run_profile(args, StackBackend::Tachyon { python, pause })?,
        },
        Subcommands::View {
            output_dir,
            interface,
            port,
        } => run_view(output_dir, &interface, port).map(|_| None)?,
        Subcommands::Export { export_subcommand } => match export_subcommand {
            ExportSubcommand::Html {
                output_dir,
                output_file,
            } => export::export_html(&output_dir, &output_file)
                .context(ExportSnafu)
                .map(|_| None)?,
            ExportSubcommand::Firefox(args) => export::export_firefox(args)
                .context(ExportSnafu)
                .map(|_| None)?,
        },
        Subcommands::Symbolicate {
            output_dir,
            debug_dirs,
            debuginfod_urls,
            no_debuginfod,
        } => {
            // Like elfutils, an empty `DEBUGINFOD_URLS` turns debuginfod off, while an unset one
            // gets the default. It may separate its servers by several spaces.
            let debuginfod_urls = if no_debuginfod {
                vec![]
            } else if debuginfod_urls.is_empty() && env::var_os("DEBUGINFOD_URLS").is_none() {
                info!(
                    "Using the federating debuginfod server {DEFAULT_DEBUGINFOD_URL}, set \
                    `DEBUGINFOD_URLS` to your distribution's server for faster downloads"
                );
                vec![DEFAULT_DEBUGINFOD_URL.to_string()]
            } else {
                (debuginfod_urls.into_iter())
                    .filter(|url| !url.is_empty())
                    .collect()
            };
            symbolicate::symbolicate(&output_dir, &debug_dirs, &debuginfod_urls)
        }
        .context(SymbolicateSnafu)
        .map(|_| None)?,
    };

    if let Some(exit_status) = res {
        if let Some(exit_code) = exit_status.code() {
            info!("Program exited with code {exit_code:?}");
            std::process::exit(exit_code);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::ExitStatusExt;
            if let Some(signal) = exit_status.signal() {
                info!("Program was killed by signal {signal:?}");
                // just a bash convention, exit code is 128 + signal number
                std::process::exit(128 + signal);
            }
            // This should not be possible, as we wait for exit without tracing
            assert!(
                exit_status.stopped_signal().is_none(),
                "Program was stopped by signal, but not killed: {exit_status:?}"
            );
        }

        if !exit_status.success() {
            error!("Program exited with unknown status: {exit_status:?}");
            std::process::exit(1);
        }
    }

    Ok(())
}

fn run_profile(
    args: ProfileArgs,
    backend: StackBackend,
) -> Result<Option<ExitStatus>, ApplicationError> {
    let ProfileArgs {
        pid,
        command,
        output_dir,
        interval: interval_millis,
        memory_interval: memory_interval_millis,
        pss: record_pss,
        uncompressed,
        yes: skip_confirmation,
    } = args;
    #[cfg(target_os = "macos")]
    {
        // On macOS, we need to be root to profile processes
        if users::get_effective_uid() != 0 {
            let args = env::args().collect::<Vec<_>>();
            return Err(InsufficientPermissionsMacOSSnafu {
                program_command: shlex::try_join(args.iter().map(|s| s.as_str())).unwrap(),
            }
            .into_error(NoneError));
        }
    }

    if let StackBackend::PySpy { native_capture, .. } = &backend
        && native_capture.anything()
        && !cfg!(feature = "unwind")
    {
        error!("This binary was compiled without support for capturing native stacktraces");
        return Err(MissingUnwindSupportSnafu.into_error(NoneError));
    }

    let sample_sleep_duration = Duration::from_millis(interval_millis);
    // Measuring memory as often as the samples would add nothing
    let memory_interval = (memory_interval_millis > 0 && memory_interval_millis < interval_millis)
        .then(|| Duration::from_millis(memory_interval_millis));
    if record_pss && !cfg!(target_os = "linux") {
        warn!("PSS can only be recorded on Linux, ignoring `--pss`");
    }

    std::fs::create_dir_all(&output_dir).context(DataDirCreateSnafu)?;
    clear_data_dir(&output_dir, skip_confirmation)?;

    let quit_requested = Arc::new(AtomicBool::new(false));
    let quit_requested_clone = quit_requested.clone();
    if let Err(e) = ctrlc::set_handler(move || quit_requested_clone.store(true, Ordering::Release))
    {
        warn!(
            "Could not register the CTRL+C and SIGTERM handler: {}",
            Report::from_error(e)
        );
    }

    let (pid, child) = start_profiling_target_if_necessary(pid, command)?;
    info!("Monitoring process with PID {pid}");

    let mut tracker = Tracker::new(
        pid,
        output_dir.clone(),
        &backend,
        RecordingOptions {
            record_pss,
            memory_interval,
            compress: !uncompressed,
        },
        quit_requested.clone(),
    )
    .context(TrackerSnafu)?;
    info!("Tracking started");
    let mut next_tick = Instant::now();
    let mut tick_result = Ok(());
    while tracker.is_still_tracking() && !quit_requested.load(Ordering::Acquire) {
        tick_result = tracker.tick();
        if tick_result.is_err() {
            break;
        }
        // Sleep until the next scheduled tick, so the time a tick takes doesn't add up over time.
        // If we fall behind, we skip the missed ticks instead of sampling in a burst.
        next_tick += sample_sleep_duration;
        let now = Instant::now();
        if next_tick < now {
            next_tick = now;
        } else {
            thread::sleep(next_tick - now);
        }
    }
    // Wait for all samples to be written. If the writer failed, its error is the root cause of a
    // failed tick, so we report that first.
    tracker.finish().context(TrackerSnafu)?;
    tick_result.context(TrackerSnafu)?;

    let exit_code = if quit_requested.load(Ordering::Acquire) {
        info!("Termination requested, exiting");
        // Explicitly kill the child now
        drop(child);
        None
    } else {
        info!("All processes have exited, exiting");
        if let Some(mut child) = child {
            Some(child.0.wait().context(ChildWaitSnafu)?)
        } else {
            None
        }
    };

    info!(
        "View the profile data by running `{} view {}`",
        env::current_exe()
            .map(|it| it.display().to_string())
            .unwrap_or("<this executable>".to_string()),
        output_dir.display()
    );
    Ok(exit_code)
}

fn start_profiling_target_if_necessary(
    pid: Option<u32>,
    command: Option<Vec<String>>,
) -> Result<(u32, Option<KillOnDrop>), ApplicationError> {
    // We are profiling an existing process by pid, so nothing to do here
    if let Some(pid) = pid {
        return Ok((pid, None));
    }

    let command = command.expect("clap should enforce required pid/cmd");
    // We use the debug display here to correctly chunk arguments with spaces.
    // Alternatively, we would escape and quote these strings ourselves, to allow
    // copy-paste-able arguments.
    info!("Starting process with command {command:?}");
    info!("The output of the process will be displayed below, mixed with profiling log messages");

    start_profiling_target(command)
}

#[cfg(not(target_os = "macos"))]
fn start_profiling_target(
    command: Vec<String>,
) -> Result<(u32, Option<KillOnDrop>), ApplicationError> {
    let child = Command::new(&command[0])
        .args(&command[1..])
        .stderr(Stdio::inherit())
        .stdout(Stdio::inherit())
        .spawn()
        .context(TargetCommandStartSnafu { command })?;

    Ok((child.id(), Some(KillOnDrop(child))))
}

#[cfg(target_os = "macos")]
fn start_profiling_target(
    command: Vec<String>,
) -> Result<(u32, Option<KillOnDrop>), ApplicationError> {
    use std::os::unix::process::CommandExt;
    let child = {
        // On macOS, you need to run the profile subcommand as sudo to get enough permissions.
        // Switch to the executing user in the subprocess as this is what you want almost always.
        let sudo_uid = env::var("SUDO_UID")
            .ok()
            .map(|s| s.parse::<u32>().expect("SUDO_UID is parseable"));
        let sudo_gid = env::var("SUDO_GID")
            .ok()
            .map(|s| s.parse::<u32>().expect("SUDO_GID is parseable"));
        info!("Got sudo_uid={sudo_uid:?} and sudo_gid={sudo_gid:?}");
        let uid = sudo_uid.unwrap_or_else(users::get_effective_uid);
        let gid = sudo_gid.unwrap_or_else(users::get_effective_gid);
        info!("Running subprocess with uid={uid:?} and gid={gid:?}");

        Command::new(&command[0])
            .args(&command[1..])
            .stderr(Stdio::inherit())
            .stdout(Stdio::inherit())
            .uid(uid)
            .gid(gid)
            .spawn()
            .context(TargetCommandStartSnafu { command })?
    };

    Ok((child.id(), Some(KillOnDrop(child))))
}

fn clear_data_dir(dir: &Path, skip_confirmation: bool) -> Result<(), ApplicationError> {
    let mut files = Vec::new();
    for file in std::fs::read_dir(dir).context(DataDirClearIoSnafu)? {
        let file = file.context(DataDirClearIoSnafu)?;
        let name = file.file_name().to_string_lossy().to_string();
        if name.ends_with(".json") || name.ends_with(".json.zst") {
            files.push(file);
        }
    }

    let file_names = files
        .iter()
        .map(|f| f.path().to_string_lossy().to_string())
        .collect::<Vec<_>>();

    if files.is_empty() {
        return Ok(());
    }

    if !skip_confirmation {
        let confirm = Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt(format!(
                "Are you sure you want to delete {}?",
                file_names.join(", ")
            ))
            .default(false)
            .interact()
            .context(DataDirClearUserSnafu)?;

        ensure!(confirm, DataDirClearCancelSnafu);
    }

    for file in files {
        debug!("Removing old file {:?}", file.path());
        std::fs::remove_file(file.path()).context(DataDirClearIoSnafu)?;
    }

    Ok(())
}

fn run_view(output_dir: PathBuf, interface: &str, port: u16) -> Result<(), ApplicationError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context(TokioInitSnafu)?
        .block_on(view::run_view(output_dir, interface, port))
        .context(ViewSnafu)
}

/// How long a spawned child gets to shut down on its own before we kill it
const CHILD_GRACE_PERIOD: Duration = Duration::from_secs(5);

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        // A CTRL+C in the terminal also sends SIGINT to the child and its own children, as they
        // share our process group. Killing the child right away would prevent it from cleaning up,
        // e.g. terminating multiprocessing workers, so we give it some time to exit first.
        let deadline = Instant::now() + CHILD_GRACE_PERIOD;
        let mut logged = false;
        while Instant::now() < deadline {
            match self.0.try_wait() {
                Ok(Some(_)) => return,
                Ok(None) => {
                    if !logged {
                        info!(
                            "Waiting up to {}s for spawned process to exit",
                            CHILD_GRACE_PERIOD.as_secs()
                        );
                        logged = true;
                    }
                    thread::sleep(Duration::from_millis(50))
                }
                Err(_) => break,
            }
        }

        info!("Killing spawned process");
        if let Err(e) = self.0.kill() {
            warn!("Could not kill spawned child process. It might linger around now. Error: {e}")
        }
        // Reap the process, so it does not stay around as a zombie
        let _ = self.0.wait();
    }
}
