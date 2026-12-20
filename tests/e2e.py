"""Exercise the actual executable against a local HEC endpoint."""

import os
from pathlib import Path
import sqlite3
import subprocess
import tempfile
import time
import unittest
from urllib.request import urlopen

from hec_fixture import HecFixture

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("KUBE_HEC_BINARY", ROOT / "target/debug/kube-hec"))


class EndToEnd(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="kube-hec-e2e-")
        self.root = Path(self.temp.name)
        self.log = self.root / "app.log"
        self.log.write_text("2026-01-01T00:00:00.123456789Z stdout F hello\n")
        self.env = os.environ.copy()
        self.env.update(SPLUNK_TOKEN="local-test-only", NODE_IP="node", POD_NAME="app")

    def tearDown(self):
        self.temp.cleanup()

    def command(self, hec, *extra):
        return [
            str(BINARY),
            "--input-pattern", str(self.root / "*.log"),
            "--state-dir", str(self.root / "state"),
            "--hec-url", hec.url,
            "--allow-insecure-http",
            "--index", "test",
            "--metrics-address", "127.0.0.1:0",
            "--http-timeout-seconds", "1",
            "--shutdown-seconds", "2",
            *extra,
        ]

    def run_once(self, hec, *extra):
        return subprocess.run(
            self.command(hec, "--once", *extra),
            env=self.env,
            capture_output=True,
            text=True,
            timeout=10,
        )

    def queued(self):
        with sqlite3.connect(self.root / "state/state.db") as db:
            return db.execute("SELECT count(*) FROM queue").fetchone()[0]

    def test_gzip_hec_shape_and_restart_checkpoint(self):
        with HecFixture() as hec:
            first = self.run_once(hec)
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertTrue(hec.compressed)
            self.assertEqual(hec.events[0]["event"], "hello")
            self.assertEqual(hec.events[0]["fields"]["pod_name"], "app")
            self.assertEqual(self.queued(), 0)
            second = self.run_once(hec)
            self.assertEqual(second.returncode, 0, second.stderr)
            self.assertEqual(hec.count, 1)

    def test_transient_http_failures_and_hec_busy_are_retried(self):
        with HecFixture([
            (503, {"code": 8}),
            (429, {"code": 9}),
            (200, {"code": 9}),
        ]) as hec:
            result = self.run_once(hec, "--shutdown-seconds", "5")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(hec.requests, 4)
            self.assertEqual(hec.connections, 1)
            self.assertEqual(hec.count, 1)
            self.assertEqual(self.queued(), 0)
            self.assertIn("kube_hec_requests_total 4\n", result.stdout)
            self.assertIn(f"kube_hec_request_body_bytes_total {hec.wire_bytes}\n", result.stdout)

    def test_successful_http_with_rejected_hec_payload_retains_queue(self):
        with HecFixture([(200, {"code": 7})]) as hec:
            result = self.run_once(hec)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("code 7", result.stderr)
            self.assertEqual(self.queued(), 1)
            recovered = self.run_once(hec)
            self.assertEqual(recovered.returncode, 0, recovered.stderr)
            self.assertEqual(hec.count, 1)

    def test_permanent_http_failure_retains_queue(self):
        with HecFixture([(403, {"code": 2})]) as hec:
            result = self.run_once(hec)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("HTTP 403", result.stderr)
            self.assertEqual(self.queued(), 1)

    def test_indexer_ack_is_not_mistaken_for_durable_delivery(self):
        with HecFixture([(200, {"code": 0, "ackId": 1})]) as hec:
            result = self.run_once(hec)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("indexer acknowledgements", result.stderr)
            self.assertEqual(self.queued(), 1)

    def test_crash_during_outage_recovers_spool_and_partial_stream(self):
        self.log.write_text(
            "2026-01-01T00:00:00Z stdout F complete\n"
            "2026-01-01T00:00:01Z stderr P partial \n"
        )
        with HecFixture([(503, {"code": 8})] * 100) as hec:
            process = subprocess.Popen(
                self.command(hec), env=self.env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    if (self.root / "state/state.db").exists():
                        try:
                            if self.queued() == 1:
                                break
                        except sqlite3.OperationalError:
                            pass  # The child is still creating its schema.
                    time.sleep(0.02)
                else:
                    self.fail("spool did not become durable")
                process.kill()
                process.communicate(timeout=5)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
            with hec.condition:
                hec.responses.clear()
            with self.log.open("a") as log:
                log.write("2026-01-01T00:00:02Z stderr F end\n")
            result = self.run_once(hec)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([event["event"] for event in hec.events], ["complete", "partial end"])
            self.assertEqual(self.queued(), 0)

    def test_invalid_input_does_not_get_silently_dropped(self):
        self.log.write_text("not a CRI record\n")
        with HecFixture() as hec:
            result = self.run_once(hec, "--invalid-input", "fail")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(hec.count, 0)
            with sqlite3.connect(self.root / "state/state.db") as db:
                self.assertEqual(db.execute("SELECT count(*) FROM cursors").fetchone()[0], 0)

    def test_isolated_bad_file_does_not_block_healthy_files_or_report_once_success(self):
        self.log.write_text("sensitive invalid input\n")
        (self.root / "healthy.log").write_text("2026-01-01T00:00:00Z stdout F healthy\n")
        with HecFixture() as hec:
            result = self.run_once(hec)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual([event["event"] for event in hec.events], ["healthy"])
            self.assertIn("input isolated", result.stderr)
            self.assertNotIn("sensitive invalid input", result.stderr)
            self.assertIn("kube_hec_isolated_files 1\n", result.stdout)
            self.assertIn("kube_hec_invalid_records_total 1\n", result.stdout)
            with sqlite3.connect(self.root / "state/state.db") as db:
                self.assertIn(0, [row[0] for row in db.execute("SELECT offset FROM cursors")])

    def test_oversized_and_non_utf8_inputs_are_isolated_without_discarding_them(self):
        for index, (data, options) in enumerate([
            (b"2026-01-01T00:00:00Z stdout F \xff\n", ()),
            (b"2026-01-01T00:00:00Z stdout F " + b"x" * 100 + b"\n", ("--max-line-bytes", "64")),
            (b"2026-01-01T00:00:00Z stdout F " + b"x" * 100 + b"\n", ("--max-event-bytes", "64")),
        ]):
            with self.subTest(data=data[:30], options=options), HecFixture() as hec:
                self.log.write_bytes(data)
                state = self.root / f"invalid-state-{index}"
                result = self.run_once(hec, "--state-dir", str(state), *options)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("input isolated", result.stderr)
                self.assertEqual(hec.count, 0)
                with sqlite3.connect(state / "state.db") as db:
                    self.assertEqual(db.execute("SELECT offset FROM cursors").fetchone()[0], 0)

    def test_indexer_ack_waits_for_confirmation_without_resending_accepted_batch(self):
        with HecFixture(indexer_ack=True, ack_responses=[
            (200, {"acks": {"1": False}}), (503, {"code": 9}),
        ]) as hec:
            process = subprocess.Popen(
                self.command(hec, "--once", "--indexer-acks", "--ack-poll-ms", "200",
                             "--shutdown-seconds", "5"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                with hec.condition:
                    deadline = time.monotonic() + 5
                    while hec.ack_requests < 1:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            self.fail("ACK query not observed")
                        hec.condition.wait(remaining)
                self.assertEqual(self.queued(), 1)
                out, err = process.communicate(timeout=10)
                self.assertEqual(process.returncode, 0, err.decode())
                self.assertEqual(hec.requests, 1)
                self.assertEqual(hec.ack_requests, 3)
                self.assertEqual(self.queued(), 0)
                self.assertIn(b"kube_hec_confirmed_ack_batches_total 1\n", out)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_tls_verification_and_concurrent_indexer_ack_delivery(self):
        self.log.write_text("".join(
            f"2026-01-01T00:00:00Z stdout F event {i}\n" for i in range(12)
        ))
        with HecFixture(indexer_ack=True, tls=True) as hec:
            untrusted = self.run_once(hec, "--shutdown-seconds", "1")
            self.assertNotEqual(untrusted.returncode, 0)
            self.assertEqual(hec.requests, 0)
            self.assertEqual(self.queued(), 12)
            process = subprocess.Popen(
                self.command(hec, "--indexer-acks", "--workers", "3",
                             "--allow-unordered-delivery", "--batch-events", "2",
                             "--flush-ms", "10", "--poll-ms", "10",
                             "--ca-file", hec.cert_file, "--shutdown-seconds", "5"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                hec.wait(12)
                deadline = time.monotonic() + 2
                while self.queued() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertEqual(self.queued(), 0)
                with self.log.open("a") as log:
                    log.write("".join(
                        f"2026-01-01T00:00:01Z stdout F event {i}\n" for i in range(12, 16)
                    ))
                hec.wait(16)
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()
            self.assertEqual(sorted(event["event"] for event in hec.events),
                             sorted(f"event {i}" for i in range(16)))
            self.assertEqual(self.queued(), 0)
            self.assertEqual(hec.requests, 8)
            self.assertEqual(hec.ack_requests, 8)

    def test_invalid_missing_and_expired_indexer_acks_never_delete_the_queue(self):
        cases = [
            ([(200, "invalid JSON")], True, "invalid HEC ACK JSON"),
            ([(200, {"acks": {}})], True, "omitted"),
            ([], False, "deadline exceeded"),
        ]
        for index, (responses, confirm, expected) in enumerate(cases):
            with self.subTest(expected=expected), HecFixture(
                indexer_ack=True, ack_responses=responses, ack_confirm=confirm,
            ) as hec:
                state = self.root / f"ack-state-{index}"
                result = self.run_once(hec, "--state-dir", str(state), "--indexer-acks",
                                       "--ack-timeout-seconds", "1", "--ack-poll-ms", "50",
                                       "--shutdown-seconds", "5")
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(expected, result.stderr)
                self.assertEqual(hec.requests, 1)
                with sqlite3.connect(state / "state.db") as db:
                    self.assertEqual(db.execute("SELECT count(*) FROM queue").fetchone()[0], 1)
                self.assertEqual(hec.count, 0)

    def test_concurrency_requires_explicit_opt_in_and_acknowledges_only_accepted_ranges(self):
        self.log.write_text(
            "2026-01-01T00:00:00Z stdout F first\n"
            "2026-01-01T00:00:01Z stdout F second\n"
        )
        def respond(events):
            if events[0]["event"] == "first":
                deadline = time.monotonic() + 5
                while time.monotonic() < deadline:
                    with sqlite3.connect(self.root / "state/state.db") as db:
                        pending = [row[0] for row in db.execute("SELECT payload FROM queue")]
                    if len(pending) == 1:
                        return 403, {"code": 2}
                    time.sleep(0.02)
                raise TimeoutError("later batch was not independently acknowledged")
            return 200, {"code": 0}
        with HecFixture(response_for=respond) as hec:
            rejected = self.run_once(hec, "--workers", "2")
            self.assertNotEqual(rejected.returncode, 0)
            self.assertEqual(hec.requests, 0)
            result = self.run_once(hec, "--workers", "2", "--allow-unordered-delivery",
                                   "--batch-events", "1", "--shutdown-seconds", "8")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual([event["event"] for event in hec.events], ["second"])
            with sqlite3.connect(self.root / "state/state.db") as db:
                pending = db.execute("SELECT payload FROM queue").fetchall()
            self.assertEqual(len(pending), 1)
            self.assertIn(b'"event":"first"', pending[0][0])

    def test_redaction_happens_after_partial_reassembly(self):
        self.log.write_text(
            "2026-01-01T00:00:00Z stdout P card=42424242\n"
            "2026-01-01T00:00:01Z stdout F 42424242\n"
        )
        with HecFixture() as hec:
            result = self.run_once(hec)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(hec.events[0]["event"], "card=<POSSIBLE_CREDIT_CARD_NUMBER>")

    def test_selection_and_envoy_sourcetype_match_the_selected_contract(self):
        self.log.write_text(
            "2026-01-01T00:00:00Z stdout F selected application\n"
            "2026-01-01T00:00:01Z stdout F ignored\n"
            '2026-01-01T00:00:02Z stdout F {"response_flags":"-"}\n'
            "2026-01-01T00:00:03Z stdout F    \n"
        )
        with HecFixture() as hec:
            result = self.run_once(hec, "--include-regex", "^selected")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(hec.count, 2)
            self.assertEqual([event["sourcetype"] for event in hec.events], ["pod", "pod-access-log"])

    def test_two_processes_cannot_share_checkpoint_state(self):
        with HecFixture() as hec:
            first = subprocess.Popen(
                self.command(hec), env=self.env,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                hec.wait(1)
                second = self.run_once(hec)
                self.assertNotEqual(second.returncode, 0)
                self.assertIn("another forwarder", second.stderr)
            finally:
                first.terminate()
                first.communicate(timeout=5)

    def test_full_batches_do_not_postpone_the_partial_batch_flush(self):
        self.log.write_text("2026-01-01T00:00:00Z stdout F first\n" * 2)
        with HecFixture() as hec:
            process = subprocess.Popen(
                self.command(hec, "--batch-events", "2", "--flush-ms", "2000"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                hec.wait(2)
                time.sleep(1)
                with self.log.open("a") as log:
                    log.write("2026-01-01T00:00:01Z stdout F next\n" * 3)
                hec.wait(4)
                hec.wait(5, timeout=1.4)
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_byte_limit_flushes_without_waiting_for_event_count_or_timer(self):
        with HecFixture() as hec:
            process = subprocess.Popen(
                self.command(hec, "--batch-events", "100", "--batch-bytes", "1", "--flush-ms", "3000"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                hec.wait(1, timeout=1.5)
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_quiet_partial_batch_flushes_before_the_maximum_deadline(self):
        with HecFixture() as hec:
            process = subprocess.Popen(
                self.command(hec, "--flush-ms", "2000"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                hec.wait(1, timeout=1.5)
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_uncompressed_delivery_and_gzip_levels_preserve_payloads(self):
        for flag, level in [("--no-gzip", None), ("--gzip-level", "0"), ("--gzip-level", "1"), ("--gzip-level", "9")]:
            with self.subTest(flag=flag, level=level), HecFixture() as hec:
                extra = (flag,) if level is None else (flag, level)
                result = self.run_once(hec, "--state-dir", str(self.root / f"{flag[2:]}-{level}"), *extra)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(hec.events[0]["event"], "hello")
                self.assertEqual(hec.compressed, flag != "--no-gzip")
        with HecFixture() as hec:
            result = self.run_once(hec, "--gzip-level", "10")
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(hec.requests, 0)

    def test_slow_sink_preserves_order_and_durable_acknowledgement(self):
        self.log.write_text("".join(
            f"2026-01-01T00:00:00Z stdout F event {i}\n" for i in range(12)
        ))
        with HecFixture(delay_seconds=0.05) as hec:
            result = self.run_once(hec, "--batch-events", "2", "--shutdown-seconds", "5")
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual([event["event"] for event in hec.events], [f"event {i}" for i in range(12)])
            self.assertEqual(self.queued(), 0)

    def test_full_buffer_during_outage_resumes_without_losing_records(self):
        self.log.write_text("".join(
            f"2026-01-01T00:00:00Z stdout F event {i}\n" for i in range(50)
        ))
        with HecFixture([(503, {"code": 8})] * 100) as hec:
            process = subprocess.Popen(
                self.command(hec, "--max-spool-bytes", "2048", "--max-event-bytes", "1024",
                             "--batch-bytes", "1024"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                with hec.condition:
                    deadline = time.monotonic() + 5
                    while hec.requests == 0:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            self.fail("outage request was not observed")
                        hec.condition.wait(remaining)
                with sqlite3.connect(self.root / "state/state.db") as db:
                    self.assertLessEqual(db.execute("SELECT bytes FROM usage").fetchone()[0], 2048)
                    self.assertLess(db.execute("SELECT offset FROM cursors").fetchone()[0], self.log.stat().st_size)
                with hec.condition:
                    hec.responses.clear()
                hec.wait(50)
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
                self.assertEqual([event["event"] for event in hec.events], [f"event {i}" for i in range(50)])
                self.assertEqual(self.queued(), 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()

    def test_metrics_and_health_are_responsive_without_logs(self):
        self.log.write_text("")
        import socket
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        with HecFixture() as hec:
            process = subprocess.Popen(
                self.command(hec, "--metrics-address", f"127.0.0.1:{port}"),
                env=self.env, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            )
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        with urlopen(f"http://127.0.0.1:{port}/healthz", timeout=1) as response:
                            self.assertEqual(response.read(), b"ok\n")
                        break
                    except OSError:
                        if time.monotonic() >= deadline:
                            raise
                        time.sleep(0.02)
                with urlopen(f"http://127.0.0.1:{port}/metrics", timeout=1) as response:
                    self.assertIn(b"kube_hec_queue_payload_bytes", response.read())
                process.terminate()
                _, stderr = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 0, stderr.decode())
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    unittest.main()

