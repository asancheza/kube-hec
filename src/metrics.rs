use anyhow::{Context, Result};
use std::{
    io::{Read, Write},
    net::TcpListener,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

#[derive(Default)]
pub struct Metrics {
    pub input_lines: AtomicU64,
    pub emitted: AtomicU64,
    pub filtered: AtomicU64,
    pub sent: AtomicU64,
    pub retried: AtomicU64,
    pub truncated: AtomicU64,
    pub queued_bytes: AtomicU64,
    pub requests: AtomicU64,
    pub request_body_bytes: AtomicU64,
    pub batch_input_bytes: AtomicU64,
    pub backpressure_polls: AtomicU64,
    pub invalid_records: AtomicU64,
    pub isolated_files: AtomicU64,
    pub ack_requests: AtomicU64,
    pub pending_acks: AtomicU64,
    pub confirmed_acks: AtomicU64,
    pub fatal: AtomicBool,
}

impl Metrics {
    pub fn render(&self) -> String {
        let mut output = String::new();
        for (name, metric, kind) in [
            ("input_lines_total", &self.input_lines, "counter"),
            ("enqueued_events_total", &self.emitted, "counter"),
            ("filtered_events_total", &self.filtered, "counter"),
            ("sent_events_total", &self.sent, "counter"),
            ("retry_requests_total", &self.retried, "counter"),
            ("input_resets_total", &self.truncated, "counter"),
            ("queue_payload_bytes", &self.queued_bytes, "gauge"),
            ("requests_total", &self.requests, "counter"),
            (
                "request_body_bytes_total",
                &self.request_body_bytes,
                "counter",
            ),
            (
                "batch_input_bytes_total",
                &self.batch_input_bytes,
                "counter",
            ),
            (
                "backpressure_polls_total",
                &self.backpressure_polls,
                "counter",
            ),
            ("invalid_records_total", &self.invalid_records, "counter"),
            ("isolated_files", &self.isolated_files, "gauge"),
            ("ack_requests_total", &self.ack_requests, "counter"),
            ("pending_acks", &self.pending_acks, "gauge"),
            (
                "confirmed_ack_batches_total",
                &self.confirmed_acks,
                "counter",
            ),
        ] {
            output.push_str(&format!(
                "# TYPE kube_hec_{name} {kind}\nkube_hec_{name} {}\n",
                metric.load(Ordering::Relaxed)
            ));
        }
        output
    }

    pub fn serve(
        self: Arc<Self>,
        address: &str,
        stopping: Arc<AtomicBool>,
    ) -> Result<JoinHandle<()>> {
        let listener = TcpListener::bind(address).context("cannot bind metrics listener")?;
        listener.set_nonblocking(true)?;
        Ok(thread::spawn(move || {
            while !stopping.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let result = (|| -> std::io::Result<()> {
                            stream.set_read_timeout(Some(Duration::from_secs(1)))?;
                            stream.set_write_timeout(Some(Duration::from_secs(1)))?;
                            let mut request = [0; 2048];
                            let count = stream.read(&mut request)?;
                            let request = String::from_utf8_lossy(&request[..count]);
                            let (status, body, content_type) =
                                if request.starts_with("GET /metrics ") {
                                    ("200 OK", self.render(), "text/plain; version=0.0.4")
                                } else if request.starts_with("GET /healthz ") {
                                    if self.fatal.load(Ordering::Relaxed) {
                                        ("503 Service Unavailable", "fatal\n".into(), "text/plain")
                                    } else {
                                        ("200 OK", "ok\n".into(), "text/plain")
                                    }
                                } else {
                                    ("404 Not Found", "not found\n".into(), "text/plain")
                                };
                            write!(
                                stream,
                                "HTTP/1.1 {status}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                        })();
                        if let Err(error) = result {
                            eprintln!("metrics connection failed: {error}");
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(100))
                    }
                    Err(error) => {
                        eprintln!("metrics listener failed: {error}");
                        self.fatal.store(true, Ordering::Relaxed);
                        stopping.store(true, Ordering::Relaxed);
                        break;
                    }
                }
            }
        }))
    }
}
