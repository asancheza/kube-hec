"""Reproducible local CRI -> gzip HEC benchmark, using synthetic data only."""

import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests"))
from hec_fixture import HecFixture

ROOT = Path(__file__).resolve().parents[1]

ENV_FIELDS = {
    "pod_name": "POD_NAME", "node_ip": "NODE_IP", "cloud_type": "CLOUD_TYPE",
    "container_id": "CONTAINER_ID", "deployment_version": "DEPLOYMENT_VERSION",
    "ethos_cluster": "ETHOS_CLUSTER", "pod_uid": "POD_UID_FLUENT_BIT",
    "pod_ip": "POD_IP", "namespace": "POD_NAMESPACE", "node_name": "NODE_NAME",
    "region": "REGION", "service_git_sha": "SERVICE_GIT_SHA",
}


def metadata_fields(args):
    keys = ENV_FIELDS if args.metadata_profile == "full" else ("pod_name", "node_ip")
    return {key: "benchmark" for key in keys}

LUA = r"""
function redact(tag, timestamp, record)
    record.time = timestamp
    record.sourcetype = record.log:find("response_flags", 1, true) and "pod-access-log" or "pod"
    record.log = record.log:gsub("[2-6]%d[%d %-]+", function(candidate)
        local digits = candidate:gsub("[ %-]", "")
        if #digits < 13 or #digits > 19 then return candidate end
        local sum = 0
        for i = #digits, 1, -1 do
            local digit = tonumber(digits:sub(i,i))
            if (#digits-i) % 2 == 1 then
                digit = digit * 2
                if digit > 9 then digit = digit - 9 end
            end
            sum = sum + digit
        end
        if sum % 10 == 0 then return "<POSSIBLE_CREDIT_CARD_NUMBER>" end
        return candidate
    end)
    return 1, timestamp, record
end
"""


def fluent_config(root, log, hec, flush_ms, concurrency=1, cri_partials=False, metadata=None):
    state = root / "fluent-state"
    state.mkdir()
    lua = root / "redact.lua"
    # Fluent Bit retains the first P marker after assembling P/F. The optional
    # synthetic profile emits only completed P/F pairs, whose sidecar tag is F.
    lua.write_text(LUA.replace("record.time = timestamp",
                              'record.time = timestamp\n'
                              '    if record._p == "P" then record._p = "F" end')
                   if cri_partials else LUA)
    config = root / "fluent-bit.conf"
    metadata = metadata or {"pod_name": "benchmark", "node_ip": "benchmark"}
    additions = "\n".join(f"    Add {key} {value}" for key, value in metadata.items())
    wildcards = "\n".join(f"    Wildcard {key}" for key in metadata)
    tls_options = (f"    TLS On\n    TLS.Verify On\n    TLS.Verify_Hostname On\n"
                   f"    TLS.CA_File {hec.cert_file}") if hec.tls else "    TLS Off"
    config.write_text(f"""
[SERVICE]
    Flush {flush_ms / 1000:g}
    Grace 1
    Log_Level error
    storage.path {state / 'chunks'}
    storage.sync full
    storage.checksum on
[INPUT]
    Name tail
    Tag logs
    Path {log}
    DB {state / 'offsets.db'}
    DB.Sync Full
    Read_From_Head On
    multiline.parser cri
    Path_Key file_path
    Buffer_Max_Size 1M
    storage.type filesystem
[FILTER]
    Name grep
    Match *
    Regex log \\S+
[FILTER]
    Name lua
    Match *
    Script {lua}
    Call redact
[FILTER]
    Name modify
    Match *
    Rename log event
    Rename _p tag
    Add index test
    Add source benchmark
    Add host benchmark
    Add sourcetype pod
{additions}
[FILTER]
    Name nest
    Match *
    Operation nest
    Wildcard stream
    Wildcard tag
    Wildcard file_path
{wildcards}
    Nest_under fields
[OUTPUT]
    Name splunk
    Match *
    Host 127.0.0.1
    Port {hec.server.server_port}
    Splunk_Token local-test-only
    Splunk_Send_Raw On
{tls_options}
    Compress gzip
    Workers {concurrency}
    Retry_Limit False
    storage.total_limit_size 256M
""")
    return config


def vector_config(root, log, hec, args):
    """Sidecar file source: no Kubernetes API, enrichment, or daemonset."""
    state = root / "vector-state"
    state.mkdir()
    parse = r'''
cri = parse_regex!(string!(.message), r'^(?P<time>\S+) (?P<stream>stdout|stderr) (?P<tag>[PFE]) (?P<message>.*)$')
. = {"message": cri.message, "timestamp": parse_timestamp!(cri.time, "%+"),
     "stream": cri.stream, "tag": cri.tag, "file_path": .file}
'''
    redact = r'''
text = string!(.message)
if !match(text, r'\S') { abort }
candidates = parse_regex_all!(text, r'(?P<card>[2-6]\d[\d -]+)')
for_each(candidates) -> |_index, candidate| {
    digits = replace(string!(candidate.card), r'[ -]', "")
    count = length(digits)
    if count >= 13 && count <= 19 {
        sum = 0
        for_each(split(digits, "")) -> |index, part| {
            if part != "" {
                digit = to_int!(part)
                if mod(count - index, 2) == 1 {
                    digit = digit * 2
                    if digit > 9 { digit = digit - 9 }
                }
                sum = sum + digit
            }
        }
        if mod(sum, 10) == 0 {
            text = replace(text, string!(candidate.card), "<POSSIBLE_CREDIT_CARD_NUMBER>")
        }
    }
}
.message = text
.host = "benchmark"
.sourcetype_suffix = ""
if contains(text, "response_flags") {
    .sourcetype_suffix = "-access-log"
}
'''
    redact += "\n".join(f'.{key} = {json.dumps(value)}'
                        for key, value in metadata_fields(args).items())
    transforms = {
        "cri": {"type": "remap", "inputs": ["logs"], "source": parse,
                "drop_on_error": True},
        "partials": {
            "type": "reduce", "inputs": ["cri"], "group_by": ["file_path", "stream"],
            "ends_when": '.tag != "P"',
            "expire_after_ms": 30_000,
            "merge_strategies": {"message": "concat_raw", "timestamp": "discard", "tag": "retain"},
        },
        "sidecar": {"type": "remap", "inputs": ["partials"], "source": redact,
                    "drop_on_error": True, "drop_on_abort": True},
    }
    config = {
        "data_dir": str(state),
        "sources": {"logs": {
            "type": "file", "include": [str(log)], "read_from": "beginning",
            "max_line_bytes": 1_048_576, "glob_minimum_cooldown_ms": 200,
            "fingerprint": {"strategy": "device_and_inode"},
        }},
        "transforms": transforms,
        "sinks": {"hec": {
            "type": "splunk_hec_logs", "inputs": ["sidecar"],
            "endpoint": hec.url.split("/services/")[0], "default_token": "local-test-only",
            "endpoint_target": "event", "encoding": {"codec": "text"},
            "host_key": "host", "index": "test", "source": "benchmark",
            "sourcetype": "pod{{ sourcetype_suffix }}", "timestamp_key": "timestamp",
            "indexed_fields": ["stream", "tag", "file_path", *metadata_fields(args)],
            "request": {"concurrency": args.concurrency},
            "compression": {"algorithm": "gzip", "level": args.gzip_level},
            "batch": {"max_events": args.batch_events, "max_bytes": args.vector_batch_bytes,
                      "timeout_secs": args.flush_ms / 1000},
            "buffer": {"type": "disk", "max_size": 268_435_488, "when_full": "block"},
            "acknowledgements": {"enabled": False, "indexer_acknowledgements_enabled": False},
            "healthcheck": {"enabled": False},
        }},
    }
    if hec.tls:
        config["sinks"]["hec"]["tls"] = {
            "ca_file": hec.cert_file, "verify_certificate": True, "verify_hostname": True,
        }
    path = root / "vector.json"
    path.write_text(json.dumps(config, indent=2))
    return path


def message(index, size, profile):
    if profile == "repeated":
        return f"event {index} " + "x" * size
    alphabet = str.maketrans("0123456789abcdef", "abcdefghijklmnop")
    target = max(32, size * (1 + index % 3) // 2)
    padding = "".join(
        hashlib.sha256(f"{index}:{part}".encode()).hexdigest().translate(alphabet)
        for part in range((target + 63) // 64)
    )[:target]
    return json.dumps({
        "id": index,
        "level": "error" if index % 17 == 0 else "info",
        "route": f"/api/items/{index % 97}",
        "duration_ms": index % 1000,
        "message": "card=4242424242424242" if index % 101 == 0 else "request completed",
        "padding": padding,
    }, separators=(",", ":"))


def expected_message(index, args):
    return message(index, args.message_bytes, args.profile).replace(
        "4242424242424242", "<POSSIBLE_CREDIT_CARD_NUMBER>"
    )


def record(index, args):
    stream = "stderr" if args.profile == "mixed" and index % 17 == 0 else "stdout"
    text = message(index, args.message_bytes, args.profile)
    timestamp = ("2026-01-01T00:00:00.123Z" if args.timestamp_precision == "milliseconds"
                 else "2026-01-01T00:00:00.123456789Z")
    prefix = f"{timestamp} {stream}"
    if args.cri_partials and index % 10 == 0:
        split = len(text) // 2
        return f"{prefix} P {text[:split]}\n{prefix} F {text[split:]}\n"
    return f"{prefix} F {text}\n"


def emit(log, args, fixture, started, stopping):
    chunk = max(1, args.rate // 10)
    try:
        with log.open("a") as output:
            for begin in range(0, args.events, chunk):
                if stopping.wait(max(0, started + begin / args.rate - time.monotonic())):
                    return
                end = min(args.events, begin + chunk)
                lines = [record(index, args) for index in range(begin, end)]
                emitted = time.monotonic()
                with fixture.condition:
                    fixture.emitted_at.update((index, emitted) for index in range(begin, end))
                    fixture.last_emitted = emitted
                output.writelines(lines)
                output.flush()
    except Exception as error:
        with fixture.condition:
            fixture.error = error
            fixture.condition.notify_all()


def percentile(values, fraction):
    return round(values[max(0, math.ceil(len(values) * fraction) - 1)], 4)


def measure(command, env, fixture, log, args):
    started = time.monotonic()
    stopping = threading.Event()
    writer = None
    with tempfile.TemporaryFile(dir=log.parent) as stdout, tempfile.TemporaryFile(dir=log.parent) as stderr:
        if not args.rate:
            fixture.burst_started = started
            fixture.last_emitted = started
        process = subprocess.Popen(command, env=env, stdout=stdout, stderr=stderr)
        def send_signal(number):
            # Popen.send_signal polls/reaps exited children, consuming wait4's
            # rusage and hiding configuration errors behind ChildProcessError.
            try:
                os.kill(process.pid, number)
            except ProcessLookupError:
                pass
        if args.rate:
            writer = threading.Thread(target=emit, args=(log, args, fixture, started, stopping))
            writer.start()
        error = None
        try:
            fixture.wait(args.events, args.timeout)
            delivered_seconds = time.monotonic() - started
            send_signal(signal.SIGTERM)
        except Exception as caught:
            error = caught
            send_signal(signal.SIGKILL)
            delivered_seconds = time.monotonic() - started
        finally:
            stopping.set()
            if writer is not None:
                writer.join()
        watchdog = threading.Timer(10, send_signal, args=(signal.SIGKILL,))
        watchdog.daemon = True
        watchdog.start()
        try:
            _, status, usage = os.wait4(process.pid, 0)
        finally:
            watchdog.cancel()
        process.returncode = os.waitstatus_to_exitcode(status)
        stderr.seek(0)
        diagnostic = stderr.read().decode(errors="replace")
        if error or process.returncode != 0:
            raise RuntimeError(f"{error or 'process failed'}\n{diagnostic}")
    if fixture.count != args.events or not fixture.compressed or len(fixture.latencies) != args.events:
        raise RuntimeError("benchmark delivery count or compression differs")
    latencies = sorted(fixture.latencies)
    return {
        "events": fixture.count,
        "requests": fixture.requests,
        "http_connections": fixture.connections,
        "compressed_body_bytes": fixture.wire_bytes,
        "uncompressed_body_bytes": fixture.uncompressed_bytes,
        "max_uncompressed_request_bytes": fixture.max_uncompressed_request_bytes,
        "http_request_bytes_estimate": fixture.wire_bytes + fixture.header_bytes,
        "delivery_seconds": round(delivered_seconds, 4),
        "events_per_second": round(args.events / delivered_seconds),
        "input_seconds": round(fixture.last_emitted - started, 4),
        "drain_seconds": round(fixture.last_accepted - fixture.last_emitted, 4),
        "latency_p50_seconds": percentile(latencies, 0.5),
        "latency_p95_seconds": percentile(latencies, 0.95),
        "latency_p99_seconds": percentile(latencies, 0.99),
        "cpu_seconds": round(usage.ru_utime + usage.ru_stime, 4),
        "peak_rss_mib": round(usage.ru_maxrss / (1024**2 if sys.platform == "darwin" else 1024), 2),
    }


def main():
    parser = argparse.ArgumentParser(
        __doc__, epilog="Vector uses native splunk_hec_logs with indexer ACK disabled. "
        "The default scenario writes identical millisecond timestamps for all engines; "
        "native Vector truncates sub-millisecond timestamps. See guarantee_differences in JSON. "
        "Use --reference-flush-ms equal to --flush-ms for equal-budget comparisons. "
        "CPU/RSS come from native child wait4 on the reported host, not an emulated Linux label."
    )
    parser.add_argument("--events", type=int, default=50000)
    parser.add_argument("--message-bytes", type=int, default=256)
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--timeout", type=int, default=60)
    parser.add_argument("--fluent-bit", default=shutil.which("fluent-bit"))
    parser.add_argument("--vector", default=shutil.which("vector"), help="optional Vector binary")
    parser.add_argument("--vector-threads", type=int, default=2,
                        help="Vector processing threads; bounded independently of HTTP concurrency")
    parser.add_argument("--concurrency", type=int, default=1, help="maximum concurrent HTTP requests/workers")
    parser.add_argument("--cri-partials", action="store_true", help="split every tenth event into CRI P/F")
    parser.add_argument("--tls", action="store_true", help="verify a generated local TLS certificate in every engine")
    parser.add_argument("--metadata-profile", choices=["minimal", "full"], default="minimal")
    parser.add_argument("--timestamp-precision", choices=["milliseconds", "nanoseconds"],
                        default="milliseconds", help="precision of actual CRI input for every engine")
    parser.add_argument("--rust-binary", type=Path, default=ROOT / "target/release/kube-hec")
    parser.add_argument("--baseline-binary", type=Path)
    parser.add_argument("--engines", nargs="+", choices=["kube-hec", "kube-hec-before", "fluent-bit", "vector"])
    parser.add_argument("--profile", choices=["repeated", "mixed"], default="repeated")
    parser.add_argument("--rate", type=int, default=0, help="events/s; zero means a prewritten burst")
    parser.add_argument("--sink-delay-ms", type=int, default=0)
    parser.add_argument("--batch-events", type=int, default=4096)
    parser.add_argument("--batch-bytes", type=int, default=4_194_304)
    parser.add_argument("--vector-batch-bytes", type=int,
                        help="override Vector's pre-encoding byte budget; record actual HTTP payload bounds")
    parser.add_argument("--gzip-level", type=int, default=6)
    parser.add_argument("--flush-ms", type=int, default=500)
    parser.add_argument("--reference-flush-ms", type=int, default=1000)
    args = parser.parse_args()
    if args.vector_batch_bytes is None:
        args.vector_batch_bytes = args.batch_bytes
    engines = args.engines or (
        ["kube-hec-before", "kube-hec", "fluent-bit"] if args.baseline_binary
        else ["kube-hec", "fluent-bit"]
    )
    if "fluent-bit" in engines and not args.fluent_bit:
        parser.error("Fluent Bit is required for an actual comparison")
    if "vector" in engines and not args.vector:
        parser.error("Vector is required when selected; install vectordotdev/brew/vector or pass --vector")
    if "vector" in engines and args.timestamp_precision != "milliseconds":
        parser.error("native Vector truncates sub-millisecond time; use --timestamp-precision milliseconds")
    if args.concurrency != 1 and "kube-hec-before" in engines:
        parser.error("kube-hec-before has no comparable concurrency option")
    if not hasattr(os, "wait4") or not (sys.platform == "darwin" or sys.platform.startswith("linux")):
        parser.error("native resource measurement requires Linux or macOS os.wait4")
    if args.concurrency != 1 and "kube-hec" in engines:
        help_text = subprocess.check_output([str(args.rust_binary), "--help"], text=True)
        if not {"--workers", "--allow-unordered-delivery"}.issubset(help_text.split()):
            parser.error("selected kube-hec binary lacks --workers/--allow-unordered-delivery; rebuild "
                         "or use --concurrency 1")
    if "kube-hec-before" in engines and args.baseline_binary is None:
        parser.error("--baseline-binary is required for kube-hec-before")
    if min(args.events, args.message_bytes, args.runs, args.timeout, args.batch_events, args.batch_bytes,
           args.vector_batch_bytes, args.vector_threads,
           args.flush_ms, args.reference_flush_ms, args.concurrency) <= 0:
        parser.error("all benchmark sizes and timeouts must be positive")
    if min(args.rate, args.sink_delay_ms) < 0 or not 0 <= args.gzip_level <= 9:
        parser.error("rates/delays must be nonnegative and gzip level must be 0-9")
    env = os.environ.copy()
    for key in [
        "CLOUD_TYPE", "CONTAINER_ID", "DEPLOYMENT_VERSION", "ETHOS_CLUSTER",
        "POD_UID_FLUENT_BIT", "POD_IP", "POD_NAMESPACE", "NODE_NAME",
        "REGION", "SERVICE_GIT_SHA", "SPLUNK_CA_FILE", "SPLUNK_TOKEN_FILE",
        "LOGGING_SPLUNK_REGEX",
        "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "http_proxy", "https_proxy", "all_proxy",
    ]:
        env.pop(key, None)
    env.update(SPLUNK_TOKEN="local-test-only", POD_NAME="benchmark", NODE_IP="benchmark")
    env.update({ENV_FIELDS[key]: value for key, value in metadata_fields(args).items()})
    results = []
    for run in range(args.runs):
        with tempfile.TemporaryDirectory(prefix=".kube-hec-bench-", dir=ROOT / "bench") as temporary:
            root = Path(temporary)
            log = root / "app.log"
            expected_digest = sum(
                int.from_bytes(hashlib.sha256(expected_message(index, args).encode()).digest(), "big")
                for index in range(args.events)
            )
            # Rotate engine order between runs to reduce ordering bias.
            order = engines[run % len(engines):] + engines[:run % len(engines)]
            for engine in order:
                with log.open("w") as output:
                    if not args.rate:
                        output.writelines(record(index, args) for index in range(args.events))
                with HecFixture(
                    capture=False, delay_seconds=args.sink_delay_ms / 1000, measure_latency=True, tls=args.tls
                ) as hec:
                    config = None
                    if engine in ("kube-hec", "kube-hec-before"):
                        binary = args.rust_binary if engine == "kube-hec" else args.baseline_binary
                        command = [
                            str(binary),
                            "--input-pattern", str(log),
                            "--state-dir", str(root / f"{engine}-state"),
                            "--hec-url", hec.url,
                            "--allow-insecure-http",
                            "--index", "test",
                            "--sourcetype", "pod",
                            "--metrics-address", "127.0.0.1:0",
                            "--shutdown-seconds", str(args.timeout),
                        ]
                        if hec.tls:
                            command.extend(["--ca-file", hec.cert_file])
                        if engine == "kube-hec":
                            command.extend([
                                "--batch-events", str(args.batch_events),
                                "--batch-bytes", str(args.batch_bytes),
                                "--gzip-level", str(args.gzip_level),
                                "--flush-ms", str(args.flush_ms),
                            ])
                            if args.concurrency != 1:
                                command.extend(["--workers", str(args.concurrency),
                                                "--allow-unordered-delivery"])
                        else:
                            command.extend(["--flush-ms", str(args.reference_flush_ms)])
                    elif engine == "fluent-bit":
                        config = fluent_config(root, log, hec, args.reference_flush_ms,
                                               args.concurrency, args.cri_partials, metadata_fields(args))
                        command = [args.fluent_bit, "-c", str(config)]
                    else:
                        config = vector_config(root, log, hec, args)
                        command = [args.vector, "--config", str(config), "--quiet",
                                   "--threads", str(args.vector_threads)]
                    result = measure(command, env, hec, log, args)
                    if hec.message_digest != expected_digest:
                        raise RuntimeError(f"{engine} changed, lost or duplicated messages")
                    for sample in hec.samples:
                        text = sample["event"]
                        index = int(text.split(" ", 2)[1]) if args.profile == "repeated" else json.loads(text)["id"]
                        expected_fields = {
                            "file_path": str(log), **metadata_fields(args),
                            "stream": "stderr" if args.profile == "mixed" and index % 17 == 0 else "stdout",
                            "tag": "F",
                        }
                        if sample["fields"] != expected_fields or any(
                            sample[key] != value for key, value in [
                                ("host", "benchmark"), ("index", "test"),
                                ("source", "benchmark"), ("sourcetype", "pod"),
                            ]
                        ):
                            raise RuntimeError(f"{engine} changed sample metadata: {sample!r}; "
                                               f"expected fields {expected_fields!r}")
                        expected_time = (1767225600.123 if args.timestamp_precision == "milliseconds"
                                         else 1767225600.1234567)
                        if sample["time"] != expected_time:
                            raise RuntimeError(f"{engine} changed sample timestamps: {sample['time']!r}")
                    result.update(engine=engine, run=run + 1)
                    result["command"] = command
                    if config:
                        result["config"] = config.read_text()
                        result["config_sha256"] = hashlib.sha256(config.read_bytes()).hexdigest()
                        if engine == "fluent-bit":
                            result["redaction_script"] = (root / "redact.lua").read_text()
                    results.append(result)
    version = (
        subprocess.check_output([args.fluent_bit, "--version"], text=True).strip()
        if "fluent-bit" in engines else None
    )
    print(json.dumps({
        "platform": sys.platform,
        "host_uname": list(os.uname()),
        "engine_versions": {
            engine: subprocess.check_output([str(binary), "--version"], text=True).strip()
            for engine, binary in [("kube-hec", args.rust_binary), ("kube-hec-before", args.baseline_binary),
                                   ("vector", args.vector), ("fluent-bit", args.fluent_bit)]
            if engine in engines
        },
        "fluent_bit": version,
        "vector": subprocess.check_output([args.vector, "--version"], text=True).strip()
        if "vector" in engines else None,
        "resource_measurement": {
            "method": "os.wait4 child rusage (kernel getrusage/wait4)",
            "cpu": "child user + system seconds including startup and shutdown; excludes receiver",
            "peak_rss_native_unit": "bytes" if sys.platform == "darwin" else "KiB",
            "linux_measurement": sys.platform.startswith("linux"),
        },
        "concurrency": args.concurrency,
        "vector_processing_threads": args.vector_threads,
        "tls": args.tls,
        "metadata_profile": args.metadata_profile,
        "delivery_order": {
            "kube_hec": "ordered" if args.concurrency == 1 else "explicitly unordered",
            "kube_hec_concurrent_flags": ["--workers", str(args.concurrency),
                                        "--allow-unordered-delivery"] if args.concurrency > 1 else [],
            "indexer_acks": False,
            "comparison_target": "HEC acceptance, not indexer-acknowledged delivery",
        },
        "cri_partials": args.cri_partials,
        "timestamp_scenario": {
            "input_precision": args.timestamp_precision,
            "cri_timestamp": ("2026-01-01T00:00:00.123Z" if args.timestamp_precision == "milliseconds"
                              else "2026-01-01T00:00:00.123456789Z"),
            "all_engines_receive_identical_timestamp": True,
            "comparison": "exact numeric equality; no rounding or tolerance",
            "limitation": "native Vector HEC encoder truncates sub-millisecond timestamps; this "
                          "comparison does not demonstrate Vector nanosecond preservation",
        },
        "guarantee_differences": {
            "vector": "disk buffer with block backpressure; documented disk synchronization every "
                      "500ms, not per-event FULL; disk sync/checkpoints are not SQLite FULL "
                      "nor atomic file-offset + outbox transactions; reduce partials are in memory "
                      "with 30s expiration. Native splunk_hec_logs sink; indexer ACK disabled for "
                      "HEC acceptance comparison, not indexed delivery. Native timestamps have "
                      "millisecond precision; every engine receives identical millisecond CRI input. "
                      "no crash/replay/ACK guarantee tested. gzip uses the recorded --gzip-level. "
                      "Batch byte accounting differs between engines.",
            "fluent-bit": "DB.Sync Full and storage.sync full; filesystem chunks, not atomic "
                          "offset + outbox transactions; gzip default level; Workers sets output workers "
                          "rather than a strict global in-flight request cap; reference flush used. "
                          "Optional synthetic P/F profile normalizes retained initial P marker to F; "
                          "not a test of unterminated partials.",
            "kube-hec": "SQLite FULL durable outbox; benchmark validates successful delivery only, "
                        "not power-loss durability or indexer ACK.",
        },
        "vector_documentation": [
            "https://vector.dev/docs/reference/configuration/sinks/splunk_hec_logs/",
            "https://vector.dev/docs/reference/configuration/transforms/reduce/",
        ] if "vector" in engines else [],
        "message_padding_bytes": args.message_bytes,
        "profile": args.profile,
        "rate_events_per_second": args.rate,
        "sink_delay_ms": args.sink_delay_ms,
        "optimized_batch_events": args.batch_events,
        "optimized_batch_bytes": args.batch_bytes,
        "vector_batch_bytes": args.vector_batch_bytes,
        "optimized_gzip_level": args.gzip_level,
        "optimized_flush_ms": args.flush_ms,
        "reference_flush_ms": args.reference_flush_ms,
        "binary_sha256": {
            engine: hashlib.sha256(Path(binary).read_bytes()).hexdigest()
            for engine, binary in [("kube-hec", args.rust_binary), ("kube-hec-before", args.baseline_binary),
                                   ("vector", args.vector), ("fluent-bit", args.fluent_bit)]
            if engine in engines
        },
        "sample_payload_parity": True,
        "scenario": "finite synthetic CRI input, continuously running agents, recorded flush intervals, "
                    f"gzip, persistent buffering, local {'HTTPS' if args.tls else 'HTTP'} HEC; "
                    "latency is input availability to acceptance; HTTP byte estimates exclude TLS "
                    "and TCP; not fleet performance",
        "results": results,
    }, indent=2))


if __name__ == "__main__":
    main()

