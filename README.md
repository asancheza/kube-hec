# kube-hec

A small Rust forwarder for one pipeline: **CRI container logs -> Splunk HEC**.
MIT licensed. This is a prototype for evaluation, not a complete Fluent Bit
replacement or a production-approved logging agent. No corporate endpoints,
tokens, policies, or private implementation code are included.

## Why kube-hec instead of Vector or Fluent Bit?

**Choose specialization, not a supposedly faster language.** kube-hec targets
one sidecar contract: CRI files to one Splunk HEC destination, with fixed
metadata, message selection, redaction and explicit local recovery semantics.
Vector is also written in Rust, and Fluent Bit is already a lightweight C
collector. Neither needs a rewrite merely because of its implementation language.
Fluent Bit and Fluentd are different projects: **Fluentd was not benchmarked**.

| Dimension | kube-hec | Vector | Fluent Bit |
|---|---|---|---|
| Scope | Specialized CRI-to-HEC prototype | General-purpose sources, transforms and sinks | General-purpose input, filter and output plugins |
| Transformation model | Fixed Rust pipeline and configurable selection regex | Configurable pipelines and VRL | Parsers, filters, Lua and plugins |
| Kubernetes metadata | Supplied through environment/Downward API; no discovery client | Kubernetes sources/enrichment available; not used in this benchmark | Kubernetes filter available; not used in this benchmark |
| Local buffering in this comparison | SQLite FULL transaction covering offsets, unfinished fragments and outbound events | Disk buffer and separate source checkpoints; benchmark reduce fragments are in memory | Tail offset DB and filesystem chunks; separate persistence mechanisms |
| HEC confirmation | Acceptance by default; optional strict indexer ACK before deleting a batch | Native HEC sink supports indexer ACK; disabled in this benchmark | Benchmark uses HEC acceptance; indexer-ACK behavior was not evaluated |
| Invalid input | Retain the offending cursor, isolate its file and continue healthy files | Configurable transform/error handling; fault equivalence not evaluated here | Configurable parser/tail handling; fault equivalence not evaluated here |
| Broader requirements | Journald, Docker JSON, application multiline and multiple destinations are not implemented | Prefer when flexible transformations, enrichment or multiple destinations are required | Prefer when existing parsers/plugins and broader collection profiles are required |

The implementation concentrates effort on safely cached JSON metadata, reusable
buffers, borrowed SQLite payloads, bounded batches and commit-driven wakeups.
These are concrete design choices, **not proof that each individually beats
the reference implementations**. TLS, gzip, retries and buffering are not unique
advantages; Vector already provides native HEC indexer acknowledgements too.

### Measured benefit, with limits

In the [recorded 50,000-event comparison](#current-native-macos-comparison),
kube-hec used approximately **68% less CPU and 88% less peak RSS than Vector**,
and **69% less CPU and 50% less peak RSS than Fluent Bit**. These are medians
of three native macOS runs using synthetic mixed CRI input, complete P/F
sequences, twelve metadata fields, verified TLS and gzip. Vector used two
processing threads and a tuned byte budget; both kube-hec and Vector sent
13 requests and stayed below 4 MiB of uncompressed HEC payload per request.
The reference versions were Vector 0.64.0 and Fluent Bit 5.2.0.

This is a promising **evaluation result for this workload**, not a fleet cost
estimate, a universal speed ranking or an equal-durability certification.
Reference crash/replay behavior was not tested; indexer ACK was disabled in
the performance comparison. With a slow receiver, ordered kube-hec did not
beat Fluent Bit's completion time or Vector's P95. Two optional workers improved
kube-hec completion time but consumed more memory and relaxed delivery ordering.
Linux/cgroup performance and real Kubernetes/Splunk integration remain unverified.

### Adoption decision

Evaluate kube-hec when the complete requirement is one confirmed CRI-to-HEC
sidecar profile and lower resource use is worth maintaining a specialized agent.
Keep Vector or Fluent Bit when their broader inputs, transformations, enrichment
or outputs are needed. Do not replace either solely on this benchmark: first
approve payload/time/metadata compatibility, redaction policy, rotation/restart
behavior, outage recovery and operational ownership. Local durability still
depends on retaining both unread source files and the state volume.

References: [Vector native Splunk HEC sink](https://vector.dev/docs/reference/configuration/sinks/splunk_hec_logs/)
and [Fluent Bit Splunk output](https://docs.fluentbit.io/manual/data-pipeline/outputs/splunk).
Product capabilities depend on version/configuration; the table distinguishes
them from what the benchmark actually exercised.

## Implemented contract

- Tail a file glob, starting at the beginning of new files.
- Reassemble CRI `P` fragments independently for stdout and stderr; `F`/`E`
  completes an event. Preserve the first fragment's timestamp.
- Ignore whitespace-only events. Select messages using `LOGGING_SPLUNK_REGEX`.
  Messages containing `response_flags` bypass that selector and use the
  `<sourcetype>-access-log` sourcetype. Regexes use Rust's regex syntax;
  backreferences and look-around are not supported.
- Emit HEC `time`, `event` (a string), `host`, `index`, `source`, `sourcetype`
  and indexed `fields`. Preserve the final CRI `F`/`E` tag. Do not allow message
  JSON to override HEC metadata. This targets the selected CRI sidecar profile,
  not the generic Fluent Bit profile with a nested object event. Numeric HEC
  time is intentional; parity with the legacy timestamp Lua/plugin still needs
  captured, sanitized golden events.
- Redact standalone, Luhn-valid payment-card candidates beginning with 2-6
  and containing 13-19 digits. This is a conservative filter, **not a PCI
  compliance guarantee or a complete sensitive-data detector**. Unlike some
  Lua pipelines, it operates on the actual log message, including assembled
  fragments.
- Batch, gzip, verify TLS, reuse connections, retry transient failures and
  retain rejected events. Permanent HTTP/HEC errors terminate the process
  with a nonzero status; they do not discard the queue.
- Default batches are bounded by 4,096 events or 4 MiB, with a 500-ms
  maximum flush interval. Reaching either limit triggers a send; quiet
  partial batches can flush after half the interval without new input.
  Full batches do not postpone the maximum timer. A single larger event
  can exceed the batch byte target.
- Wake the sender after each durable file commit, coalescing notifications
  instead of periodically polling an empty queue. Reuse ingestion, event
  serialization and batch buffers; borrow SQLite payloads and share immutable
  HTTP bodies across retries. Consume bounded transient-error responses to
  preserve keep-alive connections.
- Safely pre-serialize fixed metadata and HEC header fragments once. Parse
  canonical UTC timestamps with checked calendar/time constructors and retain
  the RFC 3339 fallback for other formats.
- Use the pure-Rust zlib-rs gzip backend at level 6 by default.
  `--gzip-level 0` through `9` trades CPU for compression; `--no-gzip`
  disables compression. `cargo build --release --no-default-features --locked`
  selects the alternative miniz backend.
- Expose `/healthz` and `/metrics` on port 2020.

## Delivery and bounds

One SQLite WAL transaction atomically commits input offsets, unfinished CRI
fragments and outbound events. `synchronous=FULL` is used. The sender deletes
events only after **HTTP success and HEC `code: 0`** by default. A crash between
acceptance and local deletion can duplicate events: delivery is **at least once
to HEC acceptance**, not exactly once or guaranteed durable indexing.

`--indexer-acks` requires a Splunk token configured for indexer acknowledgements.
The client sends a per-process UUID channel, requires `ackId`, and polls
`/services/collector/ack` until that ID is explicitly confirmed. Only then is the
batch deleted. Missing/malformed responses, permanent rejection or ACK expiry
retain the queue and fail; there is no fallback to acceptance. Defaults are
`--ack-timeout-seconds 60` and `--ack-poll-ms 250`. ACK IDs/channels are not
persistent: restart replays retained batches and can duplicate them. Disabling
ACK with an ACK-bound nonempty queue is rejected. Without this option, an
unexpected `ackId` is still rejected.

The configured buffer limit covers queued payloads **and unfinished fragments**.
Database indexes, page overhead, WAL and runtime memory are additional. A full
buffer pauses ingestion without committing the blocked record. Files must remain
available long enough to be read; external rotation/deletion can still lose
unread data. Keep the state volume across container replacements.

The tailer retains open files across rename rotation and detects observable
copy-truncation or changed file prefixes. Truncate-and-regrow between scans
with the same prefix cannot always be detected. After a process restart,
rotated files outside the configured glob cannot be recovered unless they
were already spooled. Incomplete physical lines wait for a newline; incomplete
CRI streams remain persistent until a final fragment arrives. There is no
multiline timeout or application-stack-trace parser.

The default `--workers 1` preserves queue delivery order. `--workers 2` through
`16` requires `--allow-unordered-delivery`: bounded batches can then complete
out of order. Each successful batch deletes only its own ID range, never an
unaccepted earlier prefix. In-flight batches reuse independent buffers.

The default `--invalid-input isolate-file` retains the offending cursor for
malformed, non-UTF-8 or oversized records, commits preceding valid records, and
continues healthy files. It retries after file changes or periodically, without
copying the rejected message into a quarantine. Diagnostics identify file,
offset and reason, not message contents. `--once` fails if files remain isolated
even after draining valid work. `--invalid-input fail` restores process-wide
input failure. Storage/filesystem failures remain fatal. There is a maximum
number of tracked files; use separate instances/state directories for
independent source/destination streams.

The batch byte target must fit within the spool capacity. Spool limits are not
RSS limits: reusable buffers, compression state and SQLite caches also consume
memory. Larger batches and more workers can increase RSS; size the container
budget for the selected settings.

Redaction precedes outbound event storage, but unfinished fragments and the
first 64 bytes used for file-prefix detection can still contain original input.
The state directory/database have restrictive permissions, not encryption.
This is not complete at-rest redaction or a complete sensitive-data policy.

## Website and interface

The [project website](https://asancheza.github.io/kube-hec/) is a static,
Linear-inspired landing page in [`docs/index.html`](docs/index.html). It includes
light/dark mode, architecture, recorded CPU/RSS/delivery comparisons, copyable
build/configuration commands and explicit adoption limits. CSS, JavaScript and
the SVG mark are local assets: no build system, CDNs, analytics or runtime
dependencies are required. The page works without JavaScript; theme controls,
metric switching and clipboard buttons progressively enhance it.

GitHub Pages publishes `main` / `/docs`; `.nojekyll` keeps the assets static.
To preview locally, run `python3 -m http.server 8080 --directory docs` and open
`http://localhost:8080`. Run `python3 tests/site.py` for structural and benchmark
consistency checks.

This is a project website, **not a local agent dashboard**. kube-hec remains a
headless command-line agent. Its HTTP endpoints serve health status (`/healthz`)
and Prometheus metrics (`/metrics`), not an interactive application. The website
does not connect to clusters, read credentials or perform logging operations.

## Build and run

```sh
cargo build --release --locked
export SPLUNK_HEC_URL=https://hec.example.invalid/services/collector/event
export SPLUNK_INDEX=application-logs
export SPLUNK_TOKEN_FILE=/run/secrets/hec-token
./target/release/kube-hec \
  --input-pattern '/logging-volume/*.log' \
  --state-dir /var/lib/kube-hec
```

`SPLUNK_TOKEN` is also supported, but a mounted secret file is preferred. Never
put the token in command-line arguments. `SPLUNK_CA_FILE` accepts a PEM CA bundle.
HTTPS verification cannot be disabled; HTTP requires `--allow-insecure-http`
and is intended for local testing only. Tokens are read at startup: restart the
process after token rotation. Redirects are not followed.

Use `--help` for limits, batch sizes, flush interval and shutdown settings.
`--once` reads currently available complete lines and attempts to drain the
queue; delivery/input deadline failures return nonzero and retain state.
SIGTERM stops ingestion and allows the sender a bounded drain period. Remaining
queued events and incomplete streams are reported explicitly.
An in-flight HTTP request can extend shutdown by one HTTP timeout.

### Metadata

`SPLUNK_SOURCETYPE` defaults to `pod`; `POD_NAME` supplies `source`, and
`NODE_IP` supplies `host`. If unset, source is the input path and host is empty.
Indexed fields include `stream`, `tag`, `file_path` and nonempty values from:

| Environment variable | Indexed field |
|---|---|
| `POD_NAME`, `POD_IP`, `POD_NAMESPACE` | `pod_name`, `pod_ip`, `namespace` |
| `POD_UID_FLUENT_BIT` | `pod_uid` |
| `NODE_NAME`, `NODE_IP` | `node_name`, `node_ip` |
| `CONTAINER_ID`, `CLOUD_TYPE`, `REGION` | `container_id`, `cloud_type`, `region` |
| `DEPLOYMENT_VERSION`, `SERVICE_GIT_SHA` | `deployment_version`, `service_git_sha` |
| `ETHOS_CLUSTER` | `ethos_cluster` (optional compatibility field) |

There is no Kubernetes API client or metadata discovery. Supply these fields
through the Downward API in a sidecar. A node-wide deployment would need an
additional metadata discovery implementation.

## Validation and performance

```sh
cargo test --locked
cargo clippy --all-targets --locked -- -D warnings
cargo build --locked
python3 tests/e2e.py -v
cargo build --release --locked
KUBE_HEC_BINARY="$PWD/target/release/kube-hec" python3 tests/e2e.py -v
python3 bench/compare.py --engines kube-hec fluent-bit vector \
  --events 50000 --runs 3 --profile mixed --cri-partials \
  --metadata-profile full --tls --vector-threads 2 \
  --vector-batch-bytes 16777216 --reference-flush-ms 500
```

The benchmark needs the selected `fluent-bit`/`vector` executables; `--tls`
also needs OpenSSL. Vector uses the native `splunk_hec_logs` sink, text encoding,
CRI parsing/reassembly and a synthetic Luhn filter, not a generic HTTP sink.
It uses synthetic records and a loopback HEC fixture with gzip, metadata and
persistent buffering. TLS generates a temporary CA and signed server certificate
and enables certificate/hostname verification in every engine.
It measures delivery time, child-process CPU
and peak RSS, input-to-acceptance latency percentiles, requests, body bytes and
estimated HTTP header bytes. It checks counts, an order-independent message checksum and
metadata/timestamp samples, not equivalence of arbitrary Fluent Bit
configurations. Lua/VRL redaction is intentionally limited to the synthetic
workload; it is not a production policy. `--cri-partials` splits every tenth
event into a complete P/F sequence; it does not test restart recovery of
unfinished reference-agent fragments. Fixed Vector metadata uses compiled
literals rather than per-event environment lookups.

`--baseline-binary /path/to/previous/kube-hec` includes the previous executable.
`--rust-binary` selects a separately built backend, and `--engines kube-hec`
limits a tuning run to it. Batch sizes, gzip level, and flush intervals are
recorded in the output along with binary SHA-256 hashes and reference configs.
Published JSON replaces local user paths, temporary TLS directories and host
names with placeholders. Measurements are unchanged; recorded configuration
hashes describe the original run, before publication redaction.
Defaults leave Fluent Bit and the previous binary at 1,000 ms, versus 500 ms
for kube-hec and Vector; set `--reference-flush-ms 500` for equal flush budgets.
`--vector-threads` defaults to two processing threads and is independent of
`--concurrency`, which controls requests/workers. Vector's native encoder
truncates sub-millisecond timestamps, so all engines receive identical
millisecond input; nanosecond comparisons including Vector are rejected.
`--rate` produces
finite paced input, not an hours-long steady-state or saturation test.

Vector's pre-encoding batch byte accounting differs from the encoded HEC target.
The command above uses a 16-MiB Vector budget to obtain 4,096-event batches,
matching kube-hec for this corpus. The receiver records actual maximum
uncompressed request bytes: both remained below 4 MiB. This override is not a
general 4-MiB wire-size guarantee for other distributions. Fluent Bit's chunk
sizes/workers do not implement the same batch/in-flight limits.

Vector disk synchronization and source checkpoints are not the prototype's
atomic SQLite FULL offset/partial/outbox transaction; its reduce partials are
in memory with a 30-second expiry. Reference crash/replay/ACK guarantees were
not tested. Benchmark indexer ACK is explicitly disabled in every engine:
results measure HEC acceptance, not confirmed indexing.

### Current native macOS comparison

`bench/vector-tuned-*-macos.json` records three runs per scenario with mixed
records, complete CRI partials, all twelve metadata fields, verified TLS,
gzip and 500-ms flush budgets. Fluent Bit is 5.2.0; Vector is 0.64.0 with two
processing threads. Values are medians; CPU includes startup/shutdown but
excludes the receiver. Current binary SHA-256:
`28e221e5199a46c55a1b6344c666b4d5e5843cd523df8e8628901dcbc4c9197c`.

| 50k burst agent | CPU seconds | Peak RSS MiB | Delivery seconds | HEC requests |
|---|---|---|---|---|
| Previous kube-hec, before these changes | 0.6427 | 20.64 | 1.0290 | 13 |
| Current kube-hec | 0.6146 | 20.75 | 1.0358 | 13 |
| Fluent Bit | 1.9743 | 41.67 | 1.6949 | 21 |
| Vector, two processing threads | 1.9127 | 173.67 | 1.5989 | 13 |
| Vector, one processing thread | 1.9010 | 138.27 | 2.3553 | 13 |

In this burst, current kube-hec used about 68% less CPU and 88% less peak RSS
than two-thread Vector. Relative to the previous kube-hec binary, CPU was about
4% lower while RSS and completion time were essentially unchanged; these
measurements do not isolate contributions from individual optimizations.

| Scenario | Agent | Delivery seconds | Latency P95 seconds | Peak RSS MiB |
|---|---|---|---|---|
| 50k, 50-ms receiver delay | kube-hec, one ordered worker | 1.7529 | 1.4086 | 20.36 |
| 50k, 50-ms receiver delay | Fluent Bit, one output worker | 1.7408 | 1.7239 | 40.33 |
| 50k, 50-ms receiver delay | Vector, one concurrent request | 1.8030 | 1.3977 | 180.53 |
| 50k, 50-ms receiver delay | kube-hec, two unordered workers | 1.3174 | 0.9639 | 24.03 |
| 50k, 50-ms receiver delay | Fluent Bit, two output workers | 1.6770 | 1.6720 | 44.70 |
| 50k, 50-ms receiver delay | Vector, two concurrent requests | 1.6568 | 1.1914 | 174.09 |
| 10k at 2k events/s | kube-hec | 5.2459 | 0.6223 | 13.81 |
| 10k at 2k events/s | Fluent Bit | 5.5869 | 2.4640 | 24.80 |
| 10k at 2k events/s | Vector | 5.2848 | 0.6580 | 105.28 |

Two kube-hec workers reduced slow-receiver completion time by about 25%, with
about 18% more peak RSS and no global delivery ordering. The ordered version
did not beat Fluent Bit's completion time or Vector's P95 in that scenario.
At the paced rate Vector made nine requests versus kube-hec's ten.
All recorded runs delivered the expected count/checksum and passed sampled
payload checks; this does not prove arbitrary pipeline parity.

`bench/vector-full-*`, `vector-matched-*`, and the other non-tuned `vector-*`
results preserve earlier trials with Vector's host-default thread count or
different batch accounting. Do not treat their higher RSS/request counts as
the tuned reference results.

### Earlier optimization measurements (historical)

`bench/optimized-*-macos.json` contains three runs per scenario against the
previous executable and Fluent Bit 5.2.0. All use gzip and persistent buffering.
Messages are synthetic; the mixed profile varies message lengths and entropy,
streams, fields, and synthetic payment-card candidates. Values below are medians.
The main comparisons use the new 500-ms budget and the references' 1,000 ms.
Here **Current** means the earlier optimized executable, before the ACK,
concurrency and isolation changes above; **Previous** means its original
1,024-event baseline. These are not measurements of the current binary.

| Scenario | Agent | CPU seconds | Peak RSS MiB | Delivery seconds | HEC requests | Compressed body bytes |
|---|---|---|---|---|---|---|
| 200k repeated | Previous kube-hec | 1.3173 | 13.53 | 2.1394 | 196 | 1,029,683 |
| 200k repeated | Current kube-hec | 1.2077 | 17.11 | 1.9018 | 49 | 989,430 |
| 200k repeated | Fluent Bit | 4.1015 | 56.03 | 4.0642 | 53 | 990,075 |
| 200k mixed | Previous kube-hec | 2.8817 | 15.25 | 4.1684 | 196 | 34,766,970 |
| 200k mixed | Current kube-hec | 2.2549 | 18.11 | 2.8639 | 49 | 31,951,446 |
| 200k mixed | Fluent Bit | 5.7559 | 69.78 | 4.3284 | 62 | 35,041,334 |

For the mixed burst, current kube-hec makes 75% fewer requests and uses about
22% less CPU and 8% fewer compressed bytes than the previous executable.
It uses about 19% more RSS due to larger batches. This is a tradeoff, not a
claim that every dimension improves.

| Additional scenario | Agent | Delivery seconds | Latency P95 seconds | HEC requests |
|---|---|---|---|---|
| 10k mixed at 2k events/s | Previous kube-hec | 5.4369 | 0.7026 | 11 |
| 10k mixed at 2k events/s | Current kube-hec | 5.2438 | 0.6349 | 10 |
| 10k mixed at 2k events/s | Fluent Bit | 6.0804 | 2.7719 | 8 |
| 50k mixed, 50-ms sink delay/request | Previous kube-hec | 4.4741 | 3.7079 | 49 |
| 50k mixed, 50-ms sink delay/request | Current kube-hec | 1.8418 | 1.4902 | 13 |
| 50k mixed, 50-ms sink delay/request | Fluent Bit | 1.5408 | 1.5378 | 16 |
| 50k mixed, all flush budgets 500 ms | Previous kube-hec | 1.1877 | 0.9325 | 49 |
| 50k mixed, all flush budgets 500 ms | Current kube-hec | 1.0670 | 0.7822 | 13 |
| 50k mixed, all flush budgets 500 ms | Fluent Bit | 1.2159 | 1.2124 | 16 |

Fluent Bit still delivers the complete burst sooner in the slow-sink scenario.
At the paced rate kube-hec still makes more requests than Fluent Bit, although
fewer than its previous executable. That historical version had one ordered
sender; the optional current worker mode is measured separately above.

`bench/tuning-macos.json` preserves preliminary backend/level/batch experiments
from before the final event-buffer reuse and shorter flush budget. Those are
not measurements of the final binary. They informed the zlib-rs level-6 and
4,096-event choice. The earlier `bench/results-macos*.json` files also describe
the previous 1,024-event / 1-MiB implementation, not current defaults.

HTTP byte estimates exclude TLS and TCP overhead. The fixture uses indexed
JSON decoding and disables server-side Nagle buffering to avoid quadratic
parsing and delayed-response artifacts. Latency means input availability to
fixture acceptance, not durable Splunk indexing.

Metrics include `kube_hec_requests_total`, `kube_hec_request_body_bytes_total`,
`kube_hec_batch_input_bytes_total`, and `kube_hec_backpressure_polls_total`.
Request/body counters include attempted retries, not measured network packets.
They exclude ACK traffic, which has `kube_hec_ack_requests_total`,
`kube_hec_pending_acks` and `kube_hec_confirmed_ack_batches_total`.
Alert on `kube_hec_invalid_records_total` and `kube_hec_isolated_files`;
`/healthz` reports agent fatal state, not successful delivery of every file.

Validation used native macOS builds and local fixtures. The Docker image,
Linux performance, live Kubernetes deployment and real Splunk integration
were not validated; no local Linux/container runtime was available.

**Rust is not inherently faster than Fluent Bit's C core.** A finite burst
benchmark is not evidence of steady-state throughput, production savings or
full pipeline equivalence. Compare real distributions, failures, rotation,
slow sinks, CPU limits and the deployed Fluent Bit version before any rollout.
For payload parity, use golden events and the local HEC fixture, not real logs
or credentials.

## Explicitly not implemented

Journald, Docker JSON input, audit-log JSON interpretation, application multiline
rules, S3 outputs, multiple destinations, PlatformLog CRD reconciliation,
arbitrary Lua/plugins, dynamic configuration, automatic token reload and a
node-wide Kubernetes metadata cache.

`deploy/sidecar.yaml` is an illustrative manifest. Build/push your image and
create its Secret and PVC yourself. Its default is one ordered worker and
file isolation; enable indexer ACK only with a correspondingly configured
endpoint/token. Do not replace existing logging agents until
payload compatibility, redaction policy and operational requirements have
been approved and a controlled comparison has succeeded.

