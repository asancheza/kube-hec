use clap::Parser;
use kube_hec::{
    config::{Config, InputErrorPolicy, Metadata},
    metrics::Metrics,
    pipeline::Pipeline,
    store::Store,
    tail::Tailer,
};
use std::{collections::BTreeMap, fs, io::Write, path::Path};
use tempfile::TempDir;

fn setup(root: &Path) -> (Config, Store, Pipeline) {
    let config = Config::try_parse_from([
        "kube-hec",
        "--hec-url",
        "https://example.invalid/services/collector/event",
        "--index",
        "test",
        "--input-pattern",
        root.join("*.log").to_str().unwrap(),
        "--rotation-wait-seconds",
        "0",
    ])
    .unwrap();
    let store = Store::open(&root.join("state.db")).unwrap();
    let pipeline = Pipeline::new(
        Metadata {
            index: "test".into(),
            sourcetype: "pod".into(),
            source: "test".into(),
            host: "node".into(),
            fields: BTreeMap::new(),
        },
        ".*",
    )
    .unwrap();
    (config, store, pipeline)
}

fn poll(
    tailer: &mut Tailer,
    store: &mut Store,
    pipeline: &Pipeline,
    config: &Config,
) -> kube_hec::tail::Progress {
    tailer.scan(config).unwrap();
    tailer
        .poll(store, pipeline, config, &Metrics::default())
        .unwrap()
}

fn events(store: &Store) -> Vec<serde_json::Value> {
    store
        .batch(100, 1_000_000)
        .unwrap()
        .map_or(Vec::new(), |batch| {
            batch
                .body
                .split(|&byte| byte == b'\n')
                .filter(|line| !line.is_empty())
                .map(|line| serde_json::from_slice(line).unwrap())
                .collect()
        })
}

#[test]
fn checkpoint_and_spool_survive_restart_without_rereading() {
    let root = TempDir::new().unwrap();
    fs::write(
        root.path().join("app.log"),
        "2026-01-01T00:00:00Z stdout F hello\n",
    )
    .unwrap();
    let (config, mut store, pipeline) = setup(root.path());
    assert_eq!(
        poll(&mut Tailer::new(), &mut store, &pipeline, &config).emitted,
        1
    );
    drop(store);
    let mut store = Store::open(&root.path().join("state.db")).unwrap();
    assert_eq!(
        poll(&mut Tailer::new(), &mut store, &pipeline, &config).emitted,
        0
    );
    assert_eq!(events(&store)[0]["event"], "hello");
    let last_id = store.batch(100, 10000).unwrap().unwrap().last_id;
    store.acknowledge(last_id).unwrap();
    assert_eq!(store.usage().unwrap(), 0);
}

#[test]
fn partial_streams_survive_restart_and_do_not_mix() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("app.log");
    fs::write(
        &path,
        "2026-01-01T00:00:00Z stdout P hello \n2026-01-01T00:00:01Z stderr P error \n",
    )
    .unwrap();
    let (config, mut store, pipeline) = setup(root.path());
    assert_eq!(
        poll(&mut Tailer::new(), &mut store, &pipeline, &config).emitted,
        0
    );
    assert_eq!(store.usage().unwrap(), 12);
    drop(store);
    let mut file = fs::OpenOptions::new().append(true).open(path).unwrap();
    write!(
        file,
        "2026-01-01T00:00:02Z stderr F done\n2026-01-01T00:00:03Z stdout F world\n"
    )
    .unwrap();
    let mut store = Store::open(&root.path().join("state.db")).unwrap();
    assert_eq!(
        poll(&mut Tailer::new(), &mut store, &pipeline, &config).emitted,
        2
    );
    let events = events(&store);
    assert_eq!(events[0]["event"], "error done");
    assert_eq!(events[1]["event"], "hello world");
    assert_eq!(events[1]["time"], 1767225600.0);
    let bytes = store.batch(10, 10000).unwrap().unwrap().bytes;
    assert_eq!(store.usage().unwrap(), bytes);
}

#[test]
fn rename_rotation_drains_old_handle_and_reads_new_inode() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("app.log");
    fs::write(&path, "2026-01-01T00:00:00Z stdout F first\n").unwrap();
    let (config, mut store, pipeline) = setup(root.path());
    let mut tailer = Tailer::new();
    poll(&mut tailer, &mut store, &pipeline, &config);
    let mut old = fs::OpenOptions::new().append(true).open(&path).unwrap();
    fs::rename(&path, root.path().join("app.log.1")).unwrap();
    writeln!(old, "2026-01-01T00:00:01Z stdout F old-tail").unwrap();
    fs::write(&path, "2026-01-01T00:00:02Z stdout F new\n").unwrap();
    assert_eq!(poll(&mut tailer, &mut store, &pipeline, &config).emitted, 2);
    let mut messages: Vec<_> = events(&store)
        .into_iter()
        .map(|event| event["event"].as_str().unwrap().to_owned())
        .collect();
    messages.sort();
    assert_eq!(messages, ["first", "new", "old-tail"]);
}

#[test]
fn truncation_and_unterminated_lines_do_not_skip_data() {
    let root = TempDir::new().unwrap();
    let path = root.path().join("app.log");
    fs::write(
        &path,
        "2026-01-01T00:00:00Z stdout F a long original message\n",
    )
    .unwrap();
    let (config, mut store, pipeline) = setup(root.path());
    let mut tailer = Tailer::new();
    poll(&mut tailer, &mut store, &pipeline, &config);
    fs::write(&path, "2026-01-01T00:00:01Z stdout F new").unwrap();
    let progress = poll(&mut tailer, &mut store, &pipeline, &config);
    assert_eq!(progress.emitted, 0);
    fs::OpenOptions::new()
        .append(true)
        .open(path)
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    assert_eq!(poll(&mut tailer, &mut store, &pipeline, &config).emitted, 1);
    assert_eq!(events(&store)[1]["event"], "new");
}

#[test]
fn full_spool_applies_backpressure_without_advancing_rejected_record() {
    let root = TempDir::new().unwrap();
    fs::write(
        root.path().join("app.log"),
        "2026-01-01T00:00:00Z stdout F one\n2026-01-01T00:00:01Z stdout F two\n",
    )
    .unwrap();
    let (mut config, mut store, pipeline) = setup(root.path());
    let payload_size = pipeline
        .encode(
            "2026-01-01T00:00:00Z",
            "stdout",
            "one",
            root.path().join("app.log").to_str().unwrap(),
        )
        .unwrap()
        .unwrap()
        .len();
    config.max_spool_bytes = payload_size as u64 + 1;
    config.max_event_bytes = payload_size + 1;
    let mut tailer = Tailer::new();
    let progress = poll(&mut tailer, &mut store, &pipeline, &config);
    assert_eq!(progress.emitted, 1);
    assert!(progress.full);
    let first = store.batch(10, 10000).unwrap().unwrap();
    store.acknowledge(first.last_id).unwrap();
    assert_eq!(poll(&mut tailer, &mut store, &pipeline, &config).emitted, 1);
    assert_eq!(events(&store)[0]["event"], "two");
}

#[test]
fn malformed_input_rolls_back_the_entire_checkpoint_transaction() {
    let root = TempDir::new().unwrap();
    fs::write(
        root.path().join("app.log"),
        "2026-01-01T00:00:00Z stdout F valid\nmalformed\n",
    )
    .unwrap();
    let (mut config, mut store, pipeline) = setup(root.path());
    config.invalid_input = InputErrorPolicy::Fail;
    let mut tailer = Tailer::new();
    tailer.scan(&config).unwrap();
    assert!(
        tailer
            .poll(&mut store, &pipeline, &config, &Metrics::default())
            .is_err()
    );
    assert_eq!(store.queue_count().unwrap(), 0);
    let cursors: i64 = store
        .connection
        .query_row("SELECT count(*) FROM cursors", [], |row| row.get(0))
        .unwrap();
    assert_eq!(cursors, 0);
}

#[test]
fn destination_change_cannot_reuse_old_checkpoints() {
    let root = TempDir::new().unwrap();
    let (_, store, _) = setup(root.path());
    store.bind_profile("destination-a").unwrap();
    store.bind_profile("destination-a").unwrap();
    assert!(store.bind_profile("destination-b").is_err());
}

#[test]
fn byte_bounded_batches_allow_one_oversized_event_without_skipping_the_next() {
    let root = TempDir::new().unwrap();
    let (_, mut store, _) = setup(root.path());
    for payload in [b"large-event".as_slice(), b"x", b"y"] {
        store
            .connection
            .execute("INSERT INTO queue(payload) VALUES(?)", [payload])
            .unwrap();
    }
    assert_eq!(store.queue_window(2).unwrap(), (2, 14));
    let first = store.batch(10, 4).unwrap().unwrap();
    assert_eq!(first.body, b"large-event\n");
    assert_eq!(first.count, 1);
    store.acknowledge(first.last_id).unwrap();
    let second = store.batch_with_buffer(10, 4, first.body).unwrap().unwrap();
    assert_eq!(second.body, b"x\ny\n");
    assert_eq!(second.count, 2);
    store.acknowledge(second.last_id).unwrap();
    assert_eq!(store.usage().unwrap(), 0);
}

#[test]
fn each_file_commit_notifies_the_sender_only_after_events_are_durable() {
    let root = TempDir::new().unwrap();
    for name in ["first.log", "second.log"] {
        fs::write(
            root.path().join(name),
            "2026-01-01T00:00:00Z stdout F event\n",
        )
        .unwrap();
    }
    let (config, mut store, pipeline) = setup(root.path());
    let observer = Store::open(&root.path().join("state.db")).unwrap();
    let mut tailer = Tailer::new();
    tailer.scan(&config).unwrap();
    let mut notifications = 0;
    let progress = tailer
        .poll_with_notify(&mut store, &pipeline, &config, &Metrics::default(), || {
            notifications += 1;
            assert_eq!(observer.queue_count().unwrap(), notifications);
            Ok(())
        })
        .unwrap();
    assert_eq!(notifications, 2);
    assert_eq!(progress.emitted, 2);
}

#[test]
fn isolated_record_preserves_cursor_and_other_files_continue_then_recovers() {
    let root = TempDir::new().unwrap();
    let first = format!(
        "2026-01-01T00:00:00Z stdout F {}\n",
        "valid-prefix".repeat(10)
    );
    let path = root.path().join("broken.log");
    fs::write(
        &path,
        format!("{first}malformed\n2026-01-01T00:00:02Z stdout F tail\n"),
    )
    .unwrap();
    fs::write(
        root.path().join("healthy.log"),
        "2026-01-01T00:00:00Z stderr F healthy\n",
    )
    .unwrap();
    let (config, mut store, pipeline) = setup(root.path());
    let metrics = Metrics::default();
    let mut tailer = Tailer::new();
    tailer.scan(&config).unwrap();
    let progress = tailer
        .poll(&mut store, &pipeline, &config, &metrics)
        .unwrap();
    assert_eq!(progress.emitted, 2);
    assert_eq!(progress.blocked_files, 1);
    let offsets: Vec<u64> = store
        .connection
        .prepare("SELECT offset FROM cursors ORDER BY offset")
        .unwrap()
        .query_map([], |row| kube_hec::store::unsigned(row, 0))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert!(offsets.contains(&(first.len() as u64)));
    assert_eq!(
        metrics
            .invalid_records
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    assert_eq!(
        tailer
            .poll(&mut store, &pipeline, &config, &metrics)
            .unwrap()
            .blocked_files,
        1
    );
    assert_eq!(
        metrics
            .invalid_records
            .load(std::sync::atomic::Ordering::Relaxed),
        1
    );
    fs::write(
        &path,
        format!(
            "{first}2026-01-01T00:00:01Z stdout F repaired\n2026-01-01T00:00:02Z stdout F tail\n"
        ),
    )
    .unwrap();
    assert_eq!(
        tailer
            .poll(&mut store, &pipeline, &config, &metrics)
            .unwrap()
            .emitted,
        2
    );
    assert_eq!(
        metrics
            .isolated_files
            .load(std::sync::atomic::Ordering::Relaxed),
        0
    );
    assert_eq!(store.queue_count().unwrap(), 4);
    drop(store);
    let mut store = Store::open(&root.path().join("state.db")).unwrap();
    assert_eq!(
        poll(&mut Tailer::new(), &mut store, &pipeline, &config).emitted,
        0
    );
}

#[test]
fn out_of_order_batch_acknowledgement_never_deletes_earlier_unaccepted_events() {
    let root = TempDir::new().unwrap();
    let (_, mut store, _) = setup(root.path());
    for payload in ["first", "second", "third"] {
        store
            .connection
            .execute("INSERT INTO queue(payload) VALUES(?)", [payload.as_bytes()])
            .unwrap();
    }
    let first = store.batch(1, 100).unwrap().unwrap();
    let second = store
        .batch_after(first.last_id, 1, 100, Vec::new())
        .unwrap()
        .unwrap();
    store
        .acknowledge_range(second.first_id, second.last_id)
        .unwrap();
    assert_eq!(store.queue_count().unwrap(), 2);
    assert_eq!(store.batch(1, 100).unwrap().unwrap().body, b"first\n");
    assert_eq!(store.usage().unwrap(), 10);
    store.bind_ack_policy(true).unwrap();
    assert!(store.bind_ack_policy(false).is_err());
    let remaining = store.batch(10, 100).unwrap().unwrap();
    store
        .acknowledge_range(remaining.first_id, remaining.last_id)
        .unwrap();
    store.bind_ack_policy(false).unwrap();
}
