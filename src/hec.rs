use crate::{
    config::Config,
    metrics::Metrics,
    store::{Batch, Store},
};
use anyhow::{Context, Result, bail, ensure};
use bytes::Bytes;
use flate2::{Compression, write::GzEncoder};
use reqwest::{
    Url,
    blocking::Client,
    header::{AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, HeaderValue, RETRY_AFTER},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    path::Path,
    sync::{
        Arc, OnceLock,
        atomic::{AtomicBool, Ordering},
        mpsc::{self, Receiver, RecvTimeoutError, SyncSender},
    },
    thread,
    time::{Duration, Instant},
};

#[derive(Clone)]
pub struct Hec {
    client: Client,
    url: Url,
    authorization: HeaderValue,
    gzip: bool,
    compression: Compression,
    ack_url: Option<Url>,
    channel: Option<HeaderValue>,
}

#[derive(Debug, PartialEq)]
pub enum Delivery {
    Accepted,
    Retry(Option<Duration>),
    PendingAck(u64),
}

pub enum AckStatus {
    Confirmed,
    Pending,
    Retry(Option<Duration>),
}

#[derive(Deserialize)]
struct Response {
    code: i64,
    #[serde(rename = "ackId")]
    ack_id: Option<u64>,
}

#[derive(Serialize)]
struct AckRequest {
    acks: [u64; 1],
}

#[derive(Deserialize)]
struct AckResponse {
    acks: BTreeMap<u64, bool>,
    code: Option<i64>,
}

impl Hec {
    pub fn new(config: &Config, url: Url, token: &str) -> Result<Self> {
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(config.http_timeout_seconds))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(path) = &config.ca_file {
            for certificate in reqwest::Certificate::from_pem_bundle(
                &std::fs::read(path).context("cannot read HEC CA file")?,
            )
            .context("invalid HEC CA bundle")?
            {
                builder = builder.add_root_certificate(certificate);
            }
        }
        let client = builder.build()?;
        let mut authorization = HeaderValue::from_str(&format!("Splunk {token}"))
            .map_err(|_| anyhow::anyhow!("invalid HEC token header"))?;
        authorization.set_sensitive(true);
        let (ack_url, channel) = if config.indexer_acks {
            let mut ack_url = url.clone();
            ack_url.set_path("/services/collector/ack");
            (
                Some(ack_url),
                Some(HeaderValue::from_str(&uuid::Uuid::new_v4().to_string())?),
            )
        } else {
            (None, None)
        };
        Ok(Self {
            client,
            url,
            authorization,
            gzip: !config.no_gzip,
            compression: Compression::new(config.gzip_level),
            ack_url,
            channel,
        })
    }

    pub fn encode(&self, body: &mut Vec<u8>) -> Result<Bytes> {
        if !self.gzip {
            return Ok(Bytes::from(std::mem::take(body)));
        }
        let mut encoder = GzEncoder::new(Vec::new(), self.compression);
        encoder.write_all(body)?;
        Ok(Bytes::from(encoder.finish()?))
    }

    pub fn send(&self, body: &Bytes) -> Result<Delivery> {
        let mut request = self
            .client
            .post(self.url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/json");
        if self.gzip {
            request = request.header(CONTENT_ENCODING, "gzip");
        }
        if let Some(channel) = &self.channel {
            request = request.header("X-Splunk-Request-Channel", channel.clone());
        }
        let response = match request.body(body.clone()).send() {
            Ok(response) => response,
            Err(error) => {
                eprintln!(
                    "HEC transport failure (timeout={}, connect={}); batch retained",
                    error.is_timeout(),
                    error.is_connect()
                );
                return Ok(Delivery::Retry(None));
            }
        };
        let status = response.status();
        if status.as_u16() == 429 || status.is_server_error() {
            eprintln!("HEC returned HTTP {}; batch retained", status.as_u16());
            return Ok(Delivery::Retry(drain_retry(response)));
        }
        ensure!(
            status.is_success(),
            "HEC returned non-retryable HTTP {}; queued events retained",
            status.as_u16()
        );
        let mut text = Vec::new();
        if response.take(65537).read_to_end(&mut text).is_err() {
            eprintln!("HEC response interrupted; batch retained");
            return Ok(Delivery::Retry(None));
        }
        ensure!(
            text.len() <= 65536,
            "HEC response exceeded 64 KiB; batch retained"
        );
        let response: Response =
            serde_json::from_slice(&text).context("HEC returned invalid JSON; batch retained")?;
        match response.code {
            0 if self.ack_url.is_some() => Ok(Delivery::PendingAck(response.ack_id.context(
                "HEC did not return the required indexer acknowledgement ID; batch retained",
            )?)),
            0 => {
                ensure!(
                    response.ack_id.is_none(),
                    "indexer acknowledgements require --indexer-acks; queued events retained"
                );
                Ok(Delivery::Accepted)
            }
            8 | 9 => {
                eprintln!(
                    "HEC returned retryable code {}; batch retained",
                    response.code
                );
                Ok(Delivery::Retry(None))
            }
            code => bail!("HEC rejected batch with code {code}; queued events retained"),
        }
    }

    pub fn query_ack(&self, ack: u64) -> Result<AckStatus> {
        let url = self
            .ack_url
            .as_ref()
            .context("indexer acknowledgements are disabled")?;
        let channel = self
            .channel
            .as_ref()
            .context("indexer acknowledgement channel missing")?;
        let response = match self
            .client
            .post(url.clone())
            .header(AUTHORIZATION, self.authorization.clone())
            .header(CONTENT_TYPE, "application/json")
            .header("X-Splunk-Request-Channel", channel.clone())
            .body(serde_json::to_vec(&AckRequest { acks: [ack] })?)
            .send()
        {
            Ok(response) => response,
            Err(error) => {
                eprintln!(
                    "HEC ACK transport failure (timeout={}, connect={}); batch retained",
                    error.is_timeout(),
                    error.is_connect()
                );
                return Ok(AckStatus::Retry(None));
            }
        };
        let status = response.status();
        if status.as_u16() == 429 || status.is_server_error() {
            eprintln!("HEC ACK returned HTTP {}; batch retained", status.as_u16());
            return Ok(AckStatus::Retry(drain_retry(response)));
        }
        ensure!(
            status.is_success(),
            "HEC ACK returned HTTP {}; batch retained",
            status.as_u16()
        );
        let mut text = Vec::new();
        if response.take(65537).read_to_end(&mut text).is_err() {
            eprintln!("HEC ACK response interrupted; batch retained");
            return Ok(AckStatus::Retry(None));
        }
        ensure!(
            text.len() <= 65536,
            "HEC ACK response exceeded 64 KiB; batch retained"
        );
        let response: AckResponse =
            serde_json::from_slice(&text).context("invalid HEC ACK JSON; batch retained")?;
        ensure!(
            response.code.is_none_or(|code| code == 0),
            "HEC ACK rejected query; batch retained"
        );
        match response.acks.get(&ack) {
            Some(true) => Ok(AckStatus::Confirmed),
            Some(false) => Ok(AckStatus::Pending),
            None => bail!("HEC ACK response omitted the requested ID; batch retained"),
        }
    }
}

fn drain_retry(response: reqwest::blocking::Response) -> Option<Duration> {
    let delay = response
        .headers()
        .get(RETRY_AFTER)
        .and_then(|header| header.to_str().ok())
        .and_then(|text| text.parse::<u64>().ok())
        .map(Duration::from_secs);
    let mut discarded = Vec::new();
    if response.take(65537).read_to_end(&mut discarded).is_err() {
        eprintln!("HEC retry response interrupted; connection cannot be reused");
    } else if discarded.len() > 65536 {
        eprintln!("HEC retry response exceeded 64 KiB; connection cannot be reused");
    }
    delay
}

pub enum SenderMessage {
    Wake,
    Completed {
        slot: usize,
        batch: Batch,
        result: Result<bool>,
    },
}

struct Work {
    batch: Batch,
    body: Bytes,
}

pub fn run_sender(
    path: &Path,
    config: &Config,
    hec: Hec,
    metrics: Arc<Metrics>,
    stopping: Arc<AtomicBool>,
    wake: Receiver<SenderMessage>,
    notifications: SyncSender<SenderMessage>,
) -> Result<()> {
    let mut store = Store::open(path)?;
    let stop_seen = Arc::new(OnceLock::new());
    let aborting = Arc::new(AtomicBool::new(false));
    let mut last_flush = Instant::now();
    let flush_interval = Duration::from_millis(config.flush_ms);
    let workers = usize::from(config.workers);
    thread::scope(|scope| {
        let mut inputs = Vec::new();
        let mut handles = Vec::new();
        if workers > 1 {
            for slot in 0..workers {
                let (sender, receiver) = mpsc::sync_channel::<Work>(0);
                inputs.push(sender);
                let hec = hec.clone();
                let notifications = notifications.clone();
                let metrics = Arc::clone(&metrics);
                let stopping = Arc::clone(&stopping);
                let stop_seen = Arc::clone(&stop_seen);
                let aborting = Arc::clone(&aborting);
                handles.push(scope.spawn(move || {
                    while let Ok(work) = receiver.recv() {
                        let result = deliver_batch(
                            &hec, &work.body, config, &metrics, &stopping, &stop_seen, &aborting,
                        );
                        if notifications
                            .send(SenderMessage::Completed {
                                slot,
                                batch: work.batch,
                                result,
                            })
                            .is_err()
                        {
                            break;
                        }
                    }
                }));
            }
        }
        let result = (|| -> Result<()> {
            let mut busy = vec![false; workers];
            let mut buffers: Vec<Vec<u8>> = (0..workers).map(|_| Vec::new()).collect();
            let mut after = 0;
            let mut message = None;
            loop {
                if let Some(SenderMessage::Completed {
                    slot,
                    batch,
                    result,
                }) = message.take()
                {
                    if !result? {
                        break;
                    }
                    // Delete only this accepted batch, never an unaccepted prefix.
                    store.acknowledge_range(batch.first_id, batch.last_id)?;
                    metrics
                        .sent
                        .fetch_add(batch.count as u64, Ordering::Relaxed);
                    metrics
                        .queued_bytes
                        .store(store.usage()?, Ordering::Relaxed);
                    buffers[slot] = batch.body;
                    busy[slot] = false;
                    if last_flush.elapsed() >= flush_interval {
                        last_flush = Instant::now();
                    }
                }
                ensure!(
                    !handles.iter().any(|handle| handle.is_finished()),
                    "delivery worker stopped unexpectedly; queued events retained"
                );
                if expired(&stopping, &stop_seen, config.shutdown_seconds) {
                    break;
                }
                let Some(slot) = busy.iter().position(|&value| !value) else {
                    message = receive(&wake, Duration::from_millis(100), &stopping)?;
                    continue;
                };
                let (count, queued_bytes) = store.queue_window_after(after, config.batch_events)?;
                if count == 0 {
                    if !busy.iter().any(|&value| value) {
                        if stopping.load(Ordering::Relaxed) {
                            break;
                        }
                        message = Some(
                            wake.recv()
                                .context("input notifier disconnected unexpectedly")?,
                        );
                    } else {
                        message = receive(&wake, Duration::from_millis(100), &stopping)?;
                    }
                    continue;
                }
                if !stopping.load(Ordering::Relaxed)
                    && count < config.batch_events as u64
                    && queued_bytes < config.batch_bytes as u64
                    && last_flush.elapsed() < flush_interval
                {
                    let wait = (flush_interval / 2)
                        .min(flush_interval.saturating_sub(last_flush.elapsed()));
                    message = receive(&wake, wait, &stopping)?;
                    if message.is_some() {
                        continue;
                    }
                }
                let mut batch = store
                    .batch_after(
                        after,
                        config.batch_events,
                        config.batch_bytes,
                        std::mem::take(&mut buffers[slot]),
                    )?
                    .context("queue changed without a sender")?;
                after = batch.last_id;
                busy[slot] = true;
                metrics
                    .batch_input_bytes
                    .fetch_add(batch.body.len() as u64, Ordering::Relaxed);
                let body = hec.encode(&mut batch.body)?;
                if workers == 1 {
                    let result = deliver_batch(
                        &hec, &body, config, &metrics, &stopping, &stop_seen, &aborting,
                    );
                    message = Some(SenderMessage::Completed {
                        slot,
                        batch,
                        result,
                    });
                } else {
                    inputs[slot]
                        .send(Work { batch, body })
                        .context("delivery worker disconnected; batch retained")?;
                }
            }
            Ok(())
        })();
        aborting.store(true, Ordering::Relaxed);
        drop(wake);
        drop(inputs);
        for handle in handles {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("delivery worker panicked; queued events retained"))?;
        }
        result
    })
}

fn receive(
    wake: &Receiver<SenderMessage>,
    wait: Duration,
    stopping: &AtomicBool,
) -> Result<Option<SenderMessage>> {
    match wake.recv_timeout(wait) {
        Ok(message) => Ok(Some(message)),
        Err(RecvTimeoutError::Timeout) => Ok(None),
        Err(RecvTimeoutError::Disconnected) => {
            ensure!(
                stopping.load(Ordering::Relaxed),
                "input notifier disconnected unexpectedly"
            );
            Ok(None)
        }
    }
}

fn deliver_batch(
    hec: &Hec,
    body: &Bytes,
    config: &Config,
    metrics: &Metrics,
    stopping: &AtomicBool,
    seen: &OnceLock<Instant>,
    aborting: &AtomicBool,
) -> Result<bool> {
    let mut backoff = Duration::from_millis(250);
    loop {
        if aborting.load(Ordering::Relaxed) || expired(stopping, seen, config.shutdown_seconds) {
            return Ok(false);
        }
        metrics.requests.fetch_add(1, Ordering::Relaxed);
        metrics
            .request_body_bytes
            .fetch_add(body.len() as u64, Ordering::Relaxed);
        let delay = match hec.send(body)? {
            Delivery::Accepted => return Ok(true),
            Delivery::PendingAck(ack) => {
                metrics.pending_acks.fetch_add(1, Ordering::Relaxed);
                let result = wait_for_ack(hec, ack, config, metrics, stopping, seen, aborting);
                metrics.pending_acks.fetch_sub(1, Ordering::Relaxed);
                return result;
            }
            Delivery::Retry(delay) => {
                metrics.retried.fetch_add(1, Ordering::Relaxed);
                delay
                    .unwrap_or(backoff)
                    .min(Duration::from_secs(config.retry_max_seconds))
            }
        };
        wait_sender(delay, stopping, seen, aborting, config.shutdown_seconds);
        backoff = (backoff * 2).min(Duration::from_secs(config.retry_max_seconds));
    }
}

fn wait_for_ack(
    hec: &Hec,
    ack: u64,
    config: &Config,
    metrics: &Metrics,
    stopping: &AtomicBool,
    seen: &OnceLock<Instant>,
    aborting: &AtomicBool,
) -> Result<bool> {
    let started = Instant::now();
    loop {
        if aborting.load(Ordering::Relaxed) || expired(stopping, seen, config.shutdown_seconds) {
            return Ok(false);
        }
        ensure!(
            started.elapsed() < Duration::from_secs(config.ack_timeout_seconds),
            "indexer acknowledgement deadline exceeded; batch retained"
        );
        metrics.ack_requests.fetch_add(1, Ordering::Relaxed);
        let delay = match hec.query_ack(ack)? {
            AckStatus::Confirmed => {
                metrics.confirmed_acks.fetch_add(1, Ordering::Relaxed);
                return Ok(true);
            }
            AckStatus::Pending => Duration::from_millis(config.ack_poll_ms),
            AckStatus::Retry(delay) => {
                metrics.retried.fetch_add(1, Ordering::Relaxed);
                delay
                    .unwrap_or(Duration::from_millis(config.ack_poll_ms))
                    .min(Duration::from_secs(config.retry_max_seconds))
            }
        };
        wait_sender(
            delay.min(
                Duration::from_secs(config.ack_timeout_seconds).saturating_sub(started.elapsed()),
            ),
            stopping,
            seen,
            aborting,
            config.shutdown_seconds,
        );
    }
}

fn wait_sender(
    duration: Duration,
    stopping: &AtomicBool,
    seen: &OnceLock<Instant>,
    aborting: &AtomicBool,
    seconds: u64,
) {
    let started = Instant::now();
    while started.elapsed() < duration
        && !aborting.load(Ordering::Relaxed)
        && !expired(stopping, seen, seconds)
    {
        thread::sleep(Duration::from_millis(50).min(duration.saturating_sub(started.elapsed())));
    }
}

fn expired(stopping: &AtomicBool, seen: &OnceLock<Instant>, seconds: u64) -> bool {
    stopping.load(Ordering::Relaxed)
        && seen.get_or_init(Instant::now).elapsed() >= Duration::from_secs(seconds)
}

pub fn pause(duration: Duration, stopping: &AtomicBool) {
    let start = Instant::now();
    while start.elapsed() < duration {
        if stopping.load(Ordering::Relaxed) {
            break;
        }
        thread::sleep(Duration::from_millis(50).min(duration.saturating_sub(start.elapsed())));
    }
}
