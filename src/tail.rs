use crate::{
    config::{Config, InputErrorPolicy},
    metrics::Metrics,
    pipeline::{Pipeline, parse_cri},
    store::{self, Store},
};
use anyhow::{Context, Result, ensure};
use rusqlite::{TransactionBehavior, params};
use std::{
    borrow::Cow,
    collections::{HashMap, HashSet},
    fs::{self, File},
    io::{BufRead, BufReader, Read, Seek, SeekFrom},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime},
};

#[derive(Clone, Copy, PartialEq, Eq)]
struct InvalidRecord {
    offset: u64,
    reason: &'static str,
}

struct Isolation {
    record: InvalidRecord,
    length: u64,
    modified: SystemTime,
    attempted: Instant,
}

struct Input {
    reader: BufReader<File>,
    line: Vec<u8>,
    path: PathBuf,
    absent_since: Option<Instant>,
    isolation: Option<Isolation>,
}

pub struct Tailer {
    inputs: HashMap<String, Input>,
    payload: Vec<u8>,
}

#[derive(Default)]
pub struct Progress {
    pub lines: u64,
    pub emitted: u64,
    pub filtered: u64,
    pub truncated: u64,
    pub full: bool,
    pub blocked_files: u64,
    invalid: Option<InvalidRecord>,
}

impl Default for Tailer {
    fn default() -> Self {
        Self::new()
    }
}

impl Tailer {
    pub fn new() -> Self {
        Self {
            inputs: HashMap::new(),
            payload: Vec::new(),
        }
    }

    pub fn scan(&mut self, config: &Config) -> Result<()> {
        let mut present = HashSet::new();
        for path in glob::glob(&config.input_pattern).context("invalid input glob")? {
            let path = path.context("cannot enumerate input files")?;
            let metadata = match fs::metadata(&path) {
                Ok(metadata) => metadata,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error).context("cannot stat input file"),
            };
            if !metadata.is_file() {
                continue;
            }
            let id = format!("{}:{}", metadata.dev(), metadata.ino());
            present.insert(id.clone());
            if !self.inputs.contains_key(&id) {
                ensure!(
                    self.inputs.len() < config.max_files,
                    "max-files exceeded; narrow the input glob or raise the limit"
                );
                let file = match File::open(&path) {
                    Ok(file) => file,
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(error) => return Err(error).context("cannot open input file"),
                };
                let opened = file.metadata()?;
                if opened.dev() != metadata.dev() || opened.ino() != metadata.ino() {
                    continue;
                }
                self.inputs.insert(
                    id.clone(),
                    Input {
                        reader: BufReader::with_capacity(64 * 1024, file),
                        line: Vec::new(),
                        path: path.clone(),
                        absent_since: None,
                        isolation: None,
                    },
                );
            }
            let input = self
                .inputs
                .get_mut(&id)
                .context("input disappeared from registry")?;
            input.path = path;
            input.absent_since = None;
        }
        for (id, input) in &mut self.inputs {
            if !present.contains(id) {
                input.absent_since.get_or_insert_with(Instant::now);
            }
        }
        Ok(())
    }

    pub fn is_empty(&self) -> bool {
        self.inputs.is_empty()
    }

    pub fn poll(
        &mut self,
        store: &mut Store,
        pipeline: &Pipeline,
        config: &Config,
        metrics: &Metrics,
    ) -> Result<Progress> {
        self.poll_with_notify(store, pipeline, config, metrics, || Ok(()))
    }

    pub fn poll_with_notify(
        &mut self,
        store: &mut Store,
        pipeline: &Pipeline,
        config: &Config,
        metrics: &Metrics,
        mut notify: impl FnMut() -> Result<()>,
    ) -> Result<Progress> {
        let mut total = Progress::default();
        let mut retired = Vec::new();
        for (id, input) in &mut self.inputs {
            if let Some(isolation) = &input.isolation {
                let metadata = input.reader.get_ref().metadata()?;
                if metadata.len() == isolation.length
                    && metadata.modified()? == isolation.modified
                    && isolation.attempted.elapsed() < Duration::from_secs(1)
                {
                    total.blocked_files += 1;
                    continue;
                }
            }
            let progress = read_input(id, input, store, pipeline, config, &mut self.payload)
                .with_context(|| format!("input processing failed for {}", input.path.display()))?;
            if let Some(record) = progress.invalid {
                if input
                    .isolation
                    .as_ref()
                    .is_none_or(|previous| previous.record != record)
                {
                    metrics.invalid_records.fetch_add(1, Ordering::Relaxed);
                    eprintln!(
                        "input isolated: path={}, offset={}, reason={}; record retained in source, other files continue",
                        input.path.display(),
                        record.offset,
                        record.reason
                    );
                }
                let metadata = input.reader.get_ref().metadata()?;
                input.isolation = Some(Isolation {
                    record,
                    length: metadata.len(),
                    modified: metadata.modified()?,
                    attempted: Instant::now(),
                });
                total.blocked_files += 1;
            } else {
                input.isolation = None;
            }
            if progress.emitted > 0 {
                notify()?;
            }
            metrics
                .input_lines
                .fetch_add(progress.lines, Ordering::Relaxed);
            metrics
                .emitted
                .fetch_add(progress.emitted, Ordering::Relaxed);
            metrics
                .filtered
                .fetch_add(progress.filtered, Ordering::Relaxed);
            metrics
                .truncated
                .fetch_add(progress.truncated, Ordering::Relaxed);
            total.lines += progress.lines;
            total.emitted += progress.emitted;
            total.filtered += progress.filtered;
            total.full |= progress.full;
            if let Some(since) = input.absent_since
                && since.elapsed() >= Duration::from_secs(config.rotation_wait_seconds)
                && progress.lines == 0
                && !progress.full
                && progress.invalid.is_none()
            {
                let remaining: u64 = store.connection.query_row(
                    "SELECT count(*) FROM partials WHERE id=?",
                    [id],
                    |row| store::unsigned(row, 0),
                )?;
                if remaining == 0 {
                    retired.push(id.clone());
                }
            }
        }
        for id in retired {
            store
                .connection
                .execute("DELETE FROM cursors WHERE id=?", [&id])?;
            self.inputs.remove(&id);
        }
        if total.full {
            metrics.backpressure_polls.fetch_add(1, Ordering::Relaxed);
        }
        metrics
            .queued_bytes
            .store(store.usage()?, Ordering::Relaxed);
        metrics
            .isolated_files
            .store(total.blocked_files, Ordering::Relaxed);
        Ok(total)
    }
}

fn read_input(
    id: &str,
    input: &mut Input,
    store: &mut Store,
    pipeline: &Pipeline,
    config: &Config,
    payload: &mut Vec<u8>,
) -> Result<Progress> {
    let transaction = store
        .connection
        .transaction_with_behavior(TransactionBehavior::Immediate)?;
    let saved = store::cursor(&transaction, id)?;
    let new_cursor = saved.is_none();
    let length = input.reader.get_ref().metadata()?.len();
    let (mut offset, mut prefix) = saved.unwrap_or_default();
    let mut progress = Progress::default();
    input.reader.seek(SeekFrom::Start(0))?;
    let mut actual_prefix = vec![0; prefix.len().min(length as usize)];
    input.reader.read_exact(&mut actual_prefix)?;
    if length < offset || (!prefix.is_empty() && actual_prefix != prefix) {
        eprintln!("input was truncated or its identity was reused; restarting its cursor");
        transaction.execute("DELETE FROM partials WHERE id=?", [id])?;
        offset = 0;
        prefix.clear();
        progress.truncated += 1;
    }
    if prefix.is_empty() {
        input.reader.seek(SeekFrom::Start(0))?;
        prefix.resize(64.min(length as usize), 0);
        input.reader.read_exact(&mut prefix)?;
    }
    input.reader.seek(SeekFrom::Start(offset))?;
    let mut used: u64 = transaction.query_row("SELECT bytes FROM usage WHERE id=1", [], |row| {
        store::unsigned(row, 0)
    })?;
    let mut partials = HashMap::<String, (String, String)>::new();
    {
        let mut statement = transaction
            .prepare_cached("SELECT stream,timestamp,message FROM partials WHERE id=?")?;
        let mut rows = statement.query([id])?;
        while let Some(row) = rows.next()? {
            partials.insert(row.get(0)?, (row.get(1)?, row.get(2)?));
        }
    }
    let mut scanned_bytes = 0;
    let line = &mut input.line;
    let file_path = input.path.to_string_lossy();
    while progress.lines < config.batch_events as u64 && scanned_bytes < config.batch_bytes {
        line.clear();
        let bytes = input
            .reader
            .by_ref()
            .take(config.max_line_bytes as u64 + 1)
            .read_until(b'\n', line)?;
        if bytes == 0 {
            break;
        }
        if bytes > config.max_line_bytes {
            invalid_record(
                &mut progress,
                config,
                offset,
                "physical CRI line exceeds max-line-bytes",
            )?;
            break;
        }
        if line.last() != Some(&b'\n') {
            break;
        }
        line.pop();
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        let text = match std::str::from_utf8(line) {
            Ok(text) => text,
            Err(_) => {
                invalid_record(&mut progress, config, offset, "CRI line is not UTF-8")?;
                break;
            }
        };
        let record = match parse_cri(text) {
            Ok(record) => record,
            Err(_) => {
                invalid_record(&mut progress, config, offset, "malformed CRI header")?;
                break;
            }
        };
        let previous = partials.remove(record.stream);
        let had_partial = previous.is_some();
        let previous_bytes = previous
            .as_ref()
            .map_or(0, |(_, message)| message.len() as u64);
        let (timestamp, message) = if let Some((timestamp, mut message)) = previous {
            if record.message.len() > config.max_event_bytes.saturating_sub(message.len()) {
                invalid_record(
                    &mut progress,
                    config,
                    offset,
                    "assembled CRI event exceeds max-event-bytes",
                )?;
                break;
            }
            message.push_str(record.message);
            (Cow::Owned(timestamp), Cow::Owned(message))
        } else {
            if record.message.len() > config.max_event_bytes {
                invalid_record(
                    &mut progress,
                    config,
                    offset,
                    "CRI event exceeds max-event-bytes",
                )?;
                break;
            }
            (
                Cow::Borrowed(record.timestamp),
                Cow::Borrowed(record.message),
            )
        };
        if record.partial {
            if Pipeline::parse_timestamp(timestamp.as_ref()).is_err() {
                invalid_record(
                    &mut progress,
                    config,
                    offset,
                    "invalid partial CRI timestamp",
                )?;
                break;
            }
            if message.len() as u64
                > config
                    .max_spool_bytes
                    .saturating_sub(used.saturating_sub(previous_bytes))
            {
                progress.full = true;
                break;
            }
            transaction.prepare_cached(
                "INSERT INTO partials VALUES(?,?,?,?) ON CONFLICT(id,stream) DO UPDATE SET message=excluded.message",
            )?.execute(params![id, record.stream, timestamp.as_ref(), message.as_ref()])?;
            used = used - previous_bytes + message.len() as u64;
            partials.insert(
                record.stream.to_owned(),
                (timestamp.into_owned(), message.into_owned()),
            );
        } else {
            let encoded = match pipeline.encode_record_into(
                timestamp.as_ref(),
                record.stream,
                record.tag,
                message.as_ref(),
                &file_path,
                payload,
            ) {
                Ok(encoded) => encoded,
                Err(error) if error.downcast_ref::<chrono::ParseError>().is_some() => {
                    invalid_record(&mut progress, config, offset, "invalid CRI timestamp")?;
                    break;
                }
                Err(error) => return Err(error),
            };
            if encoded {
                if payload.len() > config.max_event_bytes {
                    invalid_record(
                        &mut progress,
                        config,
                        offset,
                        "encoded HEC event exceeds max-event-bytes",
                    )?;
                    break;
                }
                if payload.len() as u64
                    > config
                        .max_spool_bytes
                        .saturating_sub(used.saturating_sub(previous_bytes))
                {
                    progress.full = true;
                    break;
                }
                transaction
                    .prepare_cached("INSERT INTO queue(payload) VALUES(?)")?
                    .execute([payload.as_slice()])?;
                used = used - previous_bytes + payload.len() as u64;
                progress.emitted += 1;
            } else {
                used -= previous_bytes;
                progress.filtered += 1;
            }
            if had_partial {
                transaction
                    .prepare_cached("DELETE FROM partials WHERE id=? AND stream=?")?
                    .execute(params![id, record.stream])?;
            }
        }
        offset += bytes as u64;
        scanned_bytes += bytes;
        progress.lines += 1;
    }
    if new_cursor || progress.lines > 0 || progress.truncated > 0 {
        store::set_cursor(&transaction, id, offset, &prefix)?;
        transaction.commit()?;
    }
    Ok(progress)
}

fn invalid_record(
    progress: &mut Progress,
    config: &Config,
    offset: u64,
    reason: &'static str,
) -> Result<()> {
    ensure!(
        config.invalid_input != InputErrorPolicy::Fail,
        "{reason} at offset {offset}; cursor has not advanced"
    );
    progress.invalid = Some(InvalidRecord { offset, reason });
    Ok(())
}
