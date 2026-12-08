//! Resolves native frames that could not be symbolicated while profiling, e.g. in stripped
//! libraries, with debug info from another machine or environment, e.g. one with the `-dbg`
//! packages of conda-forge installed. While profiling, we record where these frames are in their
//! binary and which exact build it is, so the debug info is checked to be that of this build.

use crate::samples::{
    SampleFile, StackTable, is_compressed, read_sample_file, read_samples, sample_files,
};
use crate::types::{BinaryId, Frame, JsonLine, NativeLocation, StackTrace};
use addr2line::{Loader, Location, demangle_auto};
use debuginfod::CachingClient;
use log::{info, warn};
use object::read::ReadCache;
use object::{Object, ObjectSection, ReadRef};
use snafu::{ResultExt, Whatever, whatever};
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::time::Duration;
use walkdir::WalkDir;

/// Records where the native frames py-spy could not symbolicate are in their binary
#[derive(Default)]
pub struct NativeLocator {
    /// The id of every module, `None` if it has none or cannot be read
    binaries: HashMap<String, Option<BinaryId>>,
}

impl NativeLocator {
    pub fn locate(&mut self, frame: &py_spy::Frame) -> Option<NativeLocation> {
        let (Some(module), Some(address)) = (&frame.module, frame.module_addr) else {
            return None;
        };
        // py-spy names the frames it could not symbolicate after their address
        if !frame.name.starts_with("0x") || frame.line != 0 {
            return None;
        }
        if !self.binaries.contains_key(module) {
            let id = read_ids(Path::new(module)).map(|(id, _)| id);
            self.binaries.insert(module.clone(), id);
        }
        let binary = self.binaries[module].clone()?;
        Some(NativeLocation { binary, address })
    }
}

/// Symbolicates the located native frames in the profile in `profile_dir` with the binaries and
/// debug files in `debug_dirs`, and replaces the sample files.
pub fn symbolicate(
    profile_dir: &Path,
    debug_dirs: &[PathBuf],
    debuginfod_urls: &[String],
) -> Result<(), Whatever> {
    if debug_dirs.is_empty() && debuginfod_urls.is_empty() {
        whatever!("Give a directory with debug info (`--debug-dir`) or a debuginfod server");
    }
    let mut symbolicator = Symbolicator {
        debug_dirs: debug_dirs.to_vec(),
        files: files_by_name(debug_dirs),
        debuginfod: debuginfod_client(debuginfod_urls)?,
        loaders: HashMap::new(),
        cache: HashMap::new(),
    };
    // New files are written here and moved over the old ones, so a failure leaves them intact
    let temp_dir = profile_dir.join(".symbolicate");

    for (name, path) in sample_files(profile_dir).whatever_context("could not list the samples")? {
        let content = read_sample_file(&path)
            .with_whatever_context(|_| format!("could not read `{}`", path.display()))?;
        let mut samples = read_samples(&content)
            .with_whatever_context(|_| format!("could not parse `{}`", path.display()))?;

        let resolved: usize = (samples.iter_mut())
            .flat_map(|sample| &mut sample.stacktraces)
            .map(|trace| symbolicator.symbolicate(trace))
            .sum();
        if resolved == 0 {
            continue;
        }
        write_samples(&temp_dir, &name, &path, samples)
            .with_whatever_context(|_| format!("could not write `{}`", path.display()))?;
        info!("Resolved {resolved} frames in `{}`", path.display());
    }
    if temp_dir.exists() {
        std::fs::remove_dir(&temp_dir).whatever_context("could not remove the temporary dir")?;
    }
    Ok(())
}

/// A client for the debuginfod servers at `urls` that caches the files in the standard place, so
/// other tools like gdb share them
fn debuginfod_client(urls: &[String]) -> Result<Option<CachingClient>, Whatever> {
    // The default 30 s timeout of reqwest includes reading the body, which large debug files exceed
    let http = (debuginfod::reqwest::blocking::Client::builder())
        .connect_timeout(Duration::from_secs(10))
        .timeout(None)
        .build()
        .whatever_context("could not create an HTTP client")?;
    let client = (debuginfod::Client::builder().http_client(http))
        .build(urls.iter().map(String::as_str))
        .map_err(|e| whatever_error(format!("invalid debuginfod server: {e:#}")))?;
    client
        .map(CachingClient::from_env)
        .transpose()
        .map_err(|e| whatever_error(format!("could not set up the debuginfod cache: {e:#}")))
}

fn whatever_error(message: String) -> Whatever {
    snafu::FromString::without_source(message)
}

/// Replaces the sample file `name` at `path` with `samples`
fn write_samples(
    temp_dir: &Path,
    name: &str,
    path: &Path,
    samples: Vec<JsonLine>,
) -> io::Result<()> {
    std::fs::create_dir_all(temp_dir)?;
    let mut file = SampleFile::open(temp_dir, name, is_compressed(path))?;
    let mut stacks = StackTable::default();
    for sample in samples {
        stacks.write_sample(sample, &mut file)?;
    }
    file.close()?;
    std::fs::rename(temp_dir.join(path.file_name().expect("has a name")), path)
}

struct Symbolicator {
    debug_dirs: Vec<PathBuf>,
    /// The files in the debug directories by their name
    files: HashMap<OsString, Vec<PathBuf>>,
    debuginfod: Option<CachingClient>,
    /// `None` if there is no debug info for the binary
    loaders: HashMap<BinaryId, Option<Loader>>,
    /// The frames at every location, `None` if the debug info does not know it
    cache: HashMap<NativeLocation, Option<Vec<Frame>>>,
}

impl Symbolicator {
    /// Replaces the located frames of `trace` with the frames at their location, and returns how
    /// many it replaced.
    fn symbolicate(&mut self, trace: &mut StackTrace) -> usize {
        let mut resolved = 0;
        for frame in std::mem::take(&mut trace.frames) {
            let module = frame.module.as_deref();
            match frame.native.as_ref().and_then(|l| self.resolve(l, module)) {
                Some(frames) => {
                    resolved += 1;
                    trace.frames.extend_from_slice(frames);
                }
                None => trace.frames.push(frame),
            }
        }
        resolved
    }

    fn resolve(&mut self, location: &NativeLocation, module: Option<&str>) -> Option<&[Frame]> {
        if !self.cache.contains_key(location) {
            let (dirs, files) = (&self.debug_dirs, &self.files);
            let debuginfod = self.debuginfod.as_ref();
            let loader = (self.loaders.entry(location.binary.clone()))
                .or_insert_with(|| load(dirs, files, debuginfod, &location.binary, module));
            let frames = (loader.as_ref()).and_then(|l| frames_at(l, location.address, module));
            self.cache.insert(location.clone(), frames);
        }
        self.cache[location].as_deref()
    }
}

fn load(
    dirs: &[PathBuf],
    files: &HashMap<OsString, Vec<PathBuf>>,
    debuginfod: Option<&CachingClient>,
    binary: &BinaryId,
    module: Option<&str>,
) -> Option<Loader> {
    let module = module.unwrap_or("?");
    // Debug info found locally comes first. A stripped binary only has its symbols, without
    // inlined functions or lines, so the debuginfod servers might have something better.
    let local = find_debug_file(dirs, files, binary, module);
    let path = match (local, binary, debuginfod) {
        (Some(local), _, _) if has_dwarf(&local) => local,
        (local, BinaryId::BuildId(build_id), Some(debuginfod)) => {
            info!("Getting debug info for `{module}` ({binary}) from debuginfod or its cache");
            match debuginfod.fetch_debug_info(&debuginfod::BuildId::formatted(build_id.as_str())) {
                Ok(Some(path)) => path,
                Ok(None) => local.or_else(|| {
                    warn!("No debuginfod server has debug info for `{module}` ({binary})");
                    None
                })?,
                Err(e) => local.or_else(|| {
                    warn!("Could not download debug info for `{module}` ({binary}): {e:#}");
                    None
                })?,
            }
        }
        (Some(local), _, _) => local,
        (None, _, _) => {
            warn!("Found no debug info for `{module}` ({binary}), its frames stay unresolved");
            return None;
        }
    };
    info!(
        "Loading debug info for `{module}` from `{}`",
        path.display()
    );
    Loader::new(&path)
        .inspect_err(|e| warn!("Could not load `{}`: {e}", path.display()))
        .ok()
}

/// Whether a file has DWARF debug info
fn has_dwarf(path: &Path) -> bool {
    let Ok(file) = File::open(path) else {
        return false;
    };
    let cache = ReadCache::new(file);
    object::File::parse(&cache).is_ok_and(|object| {
        (object.section_by_name(".debug_info")).is_some_and(|section| section.size() > 0)
    })
}

/// The file with the debug info of `binary`, which was loaded from `module` while profiling
fn find_debug_file(
    dirs: &[PathBuf],
    files: &HashMap<OsString, Vec<PathBuf>>,
    binary: &BinaryId,
    module: &str,
) -> Option<PathBuf> {
    let named = |name: &OsStr| files.get(name).into_iter().flatten();
    match binary {
        BinaryId::DebugLink { file, crc } => named(file.as_ref())
            .find(|path| file_crc(path) == Some(*crc))
            .cloned(),
        BinaryId::BuildId(build_id) => {
            // The same build of the binary, which might link to a separate debug file
            let by_name = (|| {
                let (found, link) = named(Path::new(module).file_name()?).find_map(|path| {
                    let (id, link) = read_ids(path)?;
                    (id == *binary).then_some((path, link))
                })?;
                link.and_then(|link| find_debug_file(dirs, files, &link, module))
                    .or_else(|| Some(found.clone()))
            })();
            // A copy of a stripped binary only has its symbols, so the debug file is better
            match (by_name, build_id_file(dirs, binary, build_id)) {
                (Some(by_name), _) if has_dwarf(&by_name) => Some(by_name),
                (by_name, by_id) => by_id.or(by_name),
            }
        }
    }
}

/// The debug file of `binary` in the `.build-id` directory where Linux distributions put it, e.g.
/// `/usr/lib/debug/.build-id/ab/cdef….debug`. The debug directories can be that directory or a
/// root file system containing it.
fn build_id_file(dirs: &[PathBuf], binary: &BinaryId, build_id: &str) -> Option<PathBuf> {
    let (prefix, rest) = build_id.split_at_checked(2)?;
    let path = Path::new(".build-id")
        .join(prefix)
        .join(format!("{rest}.debug"));
    // Distributions often link these to the debug file, which we follow here
    (dirs.iter())
        .flat_map(|dir| [dir.join(&path), dir.join("usr/lib/debug").join(&path)])
        .find(|path| read_ids(path).is_some_and(|(id, _)| id == *binary))
}

fn files_by_name(dirs: &[PathBuf]) -> HashMap<OsString, Vec<PathBuf>> {
    let mut files: HashMap<OsString, Vec<PathBuf>> = HashMap::new();
    for entry in dirs.iter().flat_map(WalkDir::new) {
        match entry {
            // Symlinks lead to files we see anyway, or outside the directories
            Ok(entry) if entry.file_type().is_file() => {
                let name = entry.file_name().to_owned();
                files.entry(name).or_default().push(entry.into_path());
            }
            Ok(_) => {}
            Err(e) => warn!("Could not search the debug directories: {e}"),
        }
    }
    files
}

/// The frames at `address` in the binary of `loader`, innermost first, as there is one for every
/// function inlined there
fn frames_at(loader: &Loader, address: u64, module: Option<&str>) -> Option<Vec<Frame>> {
    let frame = |name: String, location: Option<Location<'_>>| Frame {
        name,
        filename: (location.as_ref().and_then(|l| l.file).or(module))
            .unwrap_or("?")
            .to_string(),
        module: module.map(str::to_string),
        short_filename: None,
        line: location.and_then(|l| l.line).unwrap_or(0) as i32,
        locals: None,
        is_entry: true,
        native: None,
    };
    let mut frames = Vec::new();
    if let Ok(mut found) = loader.find_frames(address) {
        while let Ok(Some(found)) = found.next() {
            if let Some(name) = found
                .function
                .and_then(|f| f.demangle().ok().map(|n| n.into_owned()))
            {
                frames.push(frame(name, found.location));
            }
        }
    }
    // The outermost frame is the function the code was compiled into. Its symbol has the full
    // path, while debug info might only have the bare name, e.g. `in_worker_cold<…>`.
    let symbol = (loader.find_symbol(address)).map(|s| demangle_auto(s.into(), None).into_owned());
    match (frames.last_mut(), symbol) {
        (Some(outermost), Some(symbol)) => outermost.name = symbol,
        (None, Some(symbol)) => frames.push(frame(symbol, None)),
        (_, None) => {}
    }
    (!frames.is_empty()).then_some(frames)
}

/// Identifies a binary by its build id, or else by the debug file it links to
fn binary_id<'data, R: ReadRef<'data>>(object: &object::File<'data, R>) -> Option<BinaryId> {
    match object.build_id() {
        Ok(Some(id)) => Some(BinaryId::BuildId(
            id.iter().map(|b| format!("{b:02x}")).collect(),
        )),
        _ => debug_link(object),
    }
}

fn debug_link<'data, R: ReadRef<'data>>(object: &object::File<'data, R>) -> Option<BinaryId> {
    let (file, crc) = object.gnu_debuglink().ok()??;
    let file = String::from_utf8_lossy(file).into_owned();
    Some(BinaryId::DebugLink { file, crc })
}

/// The id of the binary at `path`, and the debug file it links to
fn read_ids(path: &Path) -> Option<(BinaryId, Option<BinaryId>)> {
    let cache = ReadCache::new(File::open(path).ok()?);
    let object = object::File::parse(&cache).ok()?;
    Some((binary_id(&object)?, debug_link(&object)))
}

/// The CRC32 of a file, as debug links store it
fn file_crc(path: &Path) -> Option<u32> {
    let mut file = File::open(path).ok()?;
    let mut hasher = crc32fast::Hasher::new();
    let mut buffer = vec![0; 1 << 20];
    loop {
        match file.read(&mut buffer).ok()? {
            0 => return Some(hasher.finalize()),
            read => hasher.update(&buffer[..read]),
        }
    }
}
