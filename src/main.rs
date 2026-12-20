use anyhow::{Context, Result, ensure};
use clap::Parser;
use fs2::FileExt;
use kube_hec::{
    config::{Config, Metadata},
    hec::{self, Hec},
    metrics::Metrics,
    pipeline::Pipeline,
    store::Store,
    tail::Tailer,
};
use std::{
    fs::{self, OpenOptions},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

fn main() {
    if let Err(error) = run() {
        eprintln!("kube-hec failed: {error:#}");
        std::process::exit(1);
    }
}

fn run() -> Result<()> {
    let config = Config::parse();
    let url = config.validate()?;
    let token = config.token()?;
    let hec = Hec::new(&config, url, &token)?;
    let pipeline = Pipeline::new(Metadata::from_env(&config), &config.include_regex)?;
    fs::create_dir_all(&config.state_dir).context("cannot create state directory")?;
    ensure!(
        config.state_dir.parent().is_some(),
        "state directory must not be a filesystem root"
    );
    fs::set_permissions(&config.state_dir, fs::Permissions::from_mode(0o700))?;
    let lock = OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .mode(0o600)
        .open(config.state_dir.join("process.lock"))?;
    lock.try_lock_exclusive()
        .context("another forwarder is using this state directory")?;
    let path = config.state_dir.join("state.db");
    let mut store = Store::open(&path)?;
    store.bind_profile(&serde_json::to_string(&(
        &config.hec_url,
        &config.input_pattern,
        &config.index,
        &config.sourcetype,
        &config.include_regex,
    ))?)?;
    store.bind_ack_policy(config.indexer_acks)?;
    let metrics = Arc::new(Metrics::default());
    metrics
        .queued_bytes
        .store(store.usage()?, Ordering::Relaxed);
    let stopping = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stopping))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stopping))?;
    let server = Arc::clone(&metrics).serve(&config.metrics_address, Arc::clone(&stopping))?;
    let sender_config = config.clone();
    let sender_path = path.clone();
    let sender_metrics = Arc::clone(&metrics);
    let sender_stopping = Arc::clone(&stopping);
    let (wake_sender, wake_receiver) = mpsc::sync_channel(usize::from(config.workers) + 1);
    let notifications = wake_sender.clone();
    let sender = thread::spawn(move || {
        let result = hec::run_sender(
            &sender_path,
            &sender_config,
            hec,
            Arc::clone(&sender_metrics),
            Arc::clone(&sender_stopping),
            wake_receiver,
            notifications,
        );
        if result.is_err() {
            sender_metrics.fatal.store(true, Ordering::Relaxed);
            sender_stopping.store(true, Ordering::Relaxed);
        }
        result
    });
    let producer_result = (|| -> Result<()> {
        let mut tailer = Tailer::new();
        let started = Instant::now();
        loop {
            if stopping.load(Ordering::Relaxed) {
                break;
            }
            tailer.scan(&config)?;
            ensure!(
                !config.once || !tailer.is_empty(),
                "--once found no input files"
            );
            let progress =
                tailer.poll_with_notify(&mut store, &pipeline, &config, &metrics, || {
                    // Coalesce wakeups; sender failures are reported when joining its thread.
                    if let Err(TrySendError::Disconnected(_)) =
                        wake_sender.try_send(hec::SenderMessage::Wake)
                    {
                        stopping.store(true, Ordering::Relaxed);
                    }
                    Ok(())
                })?;
            if config.once && progress.lines == 0 && !progress.full {
                ensure!(
                    progress.blocked_files == 0,
                    "--once has isolated input files; invalid records retained without advancing their cursors"
                );
                break;
            }
            ensure!(
                !config.once || started.elapsed() < Duration::from_secs(config.shutdown_seconds),
                "--once input deadline exceeded; durable state retained"
            );
            if progress.lines == 0 {
                hec::pause(Duration::from_millis(config.poll_ms), &stopping);
            }
        }
        Ok(())
    })();
    stopping.store(true, Ordering::Relaxed);
    // A full channel already wakes the dispatcher; a disconnected sender is joined below.
    let _ = wake_sender.try_send(hec::SenderMessage::Wake);
    drop(wake_sender);
    let sender_result = sender
        .join()
        .map_err(|_| anyhow::anyhow!("sender panicked"))?;
    server
        .join()
        .map_err(|_| anyhow::anyhow!("metrics server panicked"))?;
    print!("{}", metrics.render());
    producer_result?;
    sender_result?;
    ensure!(
        !metrics.fatal.load(Ordering::Relaxed),
        "metrics server failed"
    );
    let queued = store.queue_count()?;
    let partials: u64 = store
        .connection
        .query_row("SELECT count(*) FROM partials", [], |row| {
            kube_hec::store::unsigned(row, 0)
        })?;
    eprintln!("stopped: queued_events={queued}, pending_partial_streams={partials}");
    ensure!(
        !config.once || queued == 0,
        "--once did not deliver all queued events; durable state retained"
    );
    Ok(())
}
