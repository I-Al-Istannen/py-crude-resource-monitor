<div align="center">
  <h1>A crude Python resource monitor/profiler</h1>
</div>

`py-crude-resource-monitor` is a Rust application that leverages
[py-spy](https://github.com/benfred/py-spy) to capture snapshots of a target
process (including any subprocesses) at regular intervals.
It correlates the stacktraces with the current CPU and memory usage (RSS) of
each process.
This data can then be graphed over time, to interactively find out which
methods are being executed when your code starts to consume a lot of memory or
CPU.

Existing profilers, like `py-spy`, do not capture memory usage.
Existing memory profilers, like `memray`, attribute 90% of it to `unknown` in
my workload, which was not extremely helpful.

## Installation

You can install the tool using `cargo`:

```bash
cargo install --locked --git https://github.com/I-Al-Istannen/py-crude-resource-monitor.git
```

Or using `pixi`:

```bash
pixi global install py-crude-resource-monitor
```

## Screenshots

![example](./media/example_01.jpg)
![example](./media/example_02.jpg)

## Usage

> [!NOTE]
> On some systems, you might need to run the tool as root to be able to capture the process stack traces.
> If you are using Linux, you can also set the [Yama ptrace
> scope](https://www.kernel.org/doc/html/latest/admin-guide/LSM/Yama.html#ptrace-scope)
> to `0` or `1` instead.
> If you are on macOS, you need root privileges to profile processes.
> When running `sudo py-crude-resource-monitor profile py-spy ... -- my-command`, the subprocess will be invoked by the user invoking `sudo` (by using `$SUDO_UID` and `$SUDO_GID`).

```text
A small utility to monitor resource usage of Python processes

Usage: py-crude-resource-monitor <COMMAND>

Commands:
  profile      Profile a Python process
  view         Host a web server to view the profile data
  export       Exports a captured profile to a single, shareable HTML file
  symbolicate  Resolves native frames that could not be symbolicated while profiling with debug info
  help         Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

```text
Profile a Python process

Usage: py-crude-resource-monitor profile <COMMAND>

Commands:
  py-spy   Capture the Python stacks with py-spy
  tachyon  Capture the Python stacks with Tachyon, the sampling profiler built into CPython 3.15
  help     Print this message or the help of the given subcommand(s)

Options:
  -h, --help  Print help
```

```text
Capture the Python stacks with py-spy

Usage: py-crude-resource-monitor profile py-spy [OPTIONS] --output-dir <OUTPUT_DIR> <--pid <PID>|COMMAND>

Arguments:
  [COMMAND]...  The command to execute

Options:
  -p, --pid <PID>                The PID of the Python process to monitor
  -o, --output-dir <OUTPUT_DIR>  output directory
  -i, --interval <MS>            Milliseconds between samples [default: 1000]
      --memory-interval <MS>     Milliseconds between memory measurements taken in between the
                                 samples, so short allocation spikes are not missed. Only changes
                                 are stored. 0 disables them [default: 10]
      --pss                      Also record the proportional set size (PSS) of every process, which
                                 splits memory shared between processes, e.g. after a fork, between
                                 them. Linux only. Reading it takes longer the more memory a process
                                 uses
      --uncompressed             Write the samples as plain JSON lines instead of compressing them
                                 with zstd, e.g. to follow them with `tail -f`. They take up several
                                 times as much space
  -y, --yes                      Delete samples from a previous run in the output directory without
                                 asking
      --nonblocking              Do not pause the profiled processes while capturing their stacks.
                                 This makes sampling cheaper for them, but the stacks can be
                                 inconsistent, e.g. contain frames that already returned
      --native [<NATIVE>]        capture native stack traces. If given without a value, defaults to
                                 `native-stacks`. [default: none] [possible values: native-stacks,
                                 all, none]
  -h, --help                     Print help (see more with '--help')
```

```text
Capture the Python stacks with Tachyon, the sampling profiler built into CPython 3.15

Usage: py-crude-resource-monitor profile tachyon [OPTIONS] --output-dir <OUTPUT_DIR> <--pid <PID>|COMMAND>

Arguments:
  [COMMAND]...  The command to execute

Options:
  -p, --pid <PID>                The PID of the Python process to monitor
  -o, --output-dir <OUTPUT_DIR>  output directory
  -i, --interval <MS>            Milliseconds between samples [default: 1000]
      --memory-interval <MS>     Milliseconds between memory measurements taken in between the
                                 samples, so short allocation spikes are not missed. Only changes
                                 are stored. 0 disables them [default: 10]
      --pss                      Also record the proportional set size (PSS) of every process, which
                                 splits memory shared between processes, e.g. after a fork, between
                                 them. Linux only. Reading it takes longer the more memory a process
                                 uses
      --uncompressed             Write the samples as plain JSON lines instead of compressing them
                                 with zstd, e.g. to follow them with `tail -f`. They take up several
                                 times as much space
  -y, --yes                      Delete samples from a previous run in the output directory without
                                 asking
      --python <PYTHON>          The Python interpreter Tachyon runs on [default: python3.15]
      --pause                    Pause the profiled processes while capturing their stacks.
                                 Otherwise the stacks can be inconsistent, e.g. contain frames that
                                 already returned
  -h, --help                     Print help (see more with '--help')
```

Tachyon helper startup and each capture have a 30-second deadline. After a stalled capture,
the monitor keeps recording resources and restarts the helper for the next capture. Ctrl+C
and SIGTERM cancel a pending helper request so the monitor can finish writing the sample files.

```text
Host a web server to view the profile data

Usage: py-crude-resource-monitor view [OPTIONS] <OUTPUT_DIR>

Arguments:
  <OUTPUT_DIR>  output directory

Options:
      --port <PORT>            The port to listen on [default: 3000]
      --interface <INTERFACE>  The interface to listen on. Use `0.0.0.0` to make the viewer
                               reachable from other machines [default: 127.0.0.1]
  -h, --help                   Print help
```

```text
Exports a captured profile to a single, shareable HTML file

Usage: py-crude-resource-monitor export html <OUTPUT_DIR> <OUTPUT_FILE>

Arguments:
  <OUTPUT_DIR>   The directory containing the profile data
  <OUTPUT_FILE>  The output file to write the HTML to

Options:
  -h, --help  Print help
```

```text
Exports to the Firefox Profiler's processed profile JSON format

Usage: py-crude-resource-monitor export firefox [OPTIONS] <DATA_DIR> <OUTPUT_FILE>

Arguments:
  <DATA_DIR>     The directory containing the profile data
  <OUTPUT_FILE>  The output file to write the gz-compressed JSON to

Options:
      --bandwidth        Whether to include bandwidth usage in the export
      --gil-waiters      Whether processes whose threads waited for the GIL get a track with the
                         number of waiting threads. Only Tachyon records the waits
      --lanes <LANES>    Whether processes with the same parent and name that never run at the same
                         time share a track. Recreated worker pools otherwise get a track per
                         process [default: auto] [possible values: auto, always, never]
      --memory <MEMORY>  Which memory the memory graphs show [default: rss] [possible values: rss,
                         pss]
  -h, --help             Print help (see more with '--help')
```

### Symbolicating native frames later

Debug info is often much larger than the binaries themselves, e.g. 800 MB for polars, so you might
not want it on the machine you profile. With `--native`, native frames in binaries without debug
info are recorded with their binary and address in it, and `symbolicate` resolves them later with
debug info from elsewhere. It only uses debug info of the exact build that was profiled, which it
checks with the build id of the binary or, for conda-forge packages, the CRC of the debug file it
links to. For example, after profiling in an environment with `polars`:

```bash
# Elsewhere, in an environment with the same packages and their debug info
pixi add polars-runtime-32-dbg
py-crude-resource-monitor symbolicate profile/ --debug-dir .pixi/envs/default
```

Debug info of binaries with a build id, like the system libraries of Linux distributions, is also
downloaded from the [debuginfod](https://sourceware.org/elfutils/Debuginfod.html) servers in
`DEBUGINFOD_URLS`, which many distributions set, and cached where gdb and other tools look for it.
If it is not set, the federating server of elfutils is used, which covers most distributions but is
slow. Set it to the server of the profiled machine's distribution to download faster, e.g.
`https://debuginfod.debian.net`, or turn downloads off with `--no-debuginfod`. Debug packages of
Linux distributions can also be used offline: `--debug-dir` finds their files in
`/usr/lib/debug/.build-id`, given that directory or the root of a system with them installed, e.g.
an extracted container image. conda-forge binaries have no build id, so their debug info has to come
from `--debug-dir`.

```text
Resolves native frames that could not be symbolicated while profiling with debug info

Usage: py-crude-resource-monitor symbolicate [OPTIONS] <OUTPUT_DIR>

Arguments:
  <OUTPUT_DIR>  The directory containing the profile data

Options:
      --debug-dir <DIR>   A directory to search for binaries and debug files, e.g. a conda
                          environment, or the root or `/usr/lib/debug` of a Linux system with debug
                          packages. Can be given multiple times. Defaults to the active conda
                          environment (`CONDA_PREFIX`) [env: CONDA_PREFIX=]
      --debuginfod <URL>  A debuginfod server to download the debug info of binaries with a build id
                          from, if the debug directories do not have it, e.g.
                          `https://debuginfod.debian.net`. Can be given multiple times. Defaults to
                          the servers in `DEBUGINFOD_URLS`, or if it is not set, the federating
                          server of elfutils, which covers most distributions but is slow [env:
                          DEBUGINFOD_URLS=]
      --no-debuginfod     Do not download debug info from debuginfod servers
  -h, --help              Print help (see more with '--help')
```
