"""Local-only HEC fixture. No credentials or network services are needed."""

import gzip
import hashlib
import json
import re
import socket
import ssl
import subprocess
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class HecFixture:
    def __init__(self, responses=None, capture=True, delay_seconds=0, measure_latency=False,
                 response_for=None, indexer_ack=False, ack_responses=None, ack_confirm=True, tls=False):
        self.responses = list(responses or [])
        self.response_for = response_for
        self.indexer_ack = indexer_ack
        self.ack_responses = list(ack_responses or [])
        self.ack_confirm = ack_confirm
        self.ack_requests = 0
        self.pending = {}
        self.next_ack = 1
        self.capture = capture
        self.events = []
        self.samples = []
        self.count = 0
        self.requests = 0
        self.connections = 0
        self.wire_bytes = 0
        self.uncompressed_bytes = 0
        self.max_uncompressed_request_bytes = 0
        self.message_digest = 0
        self.compressed = False
        self.error = None
        self.delay_seconds = delay_seconds
        self.measure_latency = measure_latency
        self.emitted_at = {}
        self.burst_started = None
        self.latencies = []
        self.header_bytes = 0
        self.first_accepted = None
        self.last_accepted = None
        self.last_emitted = None
        self.condition = threading.Condition()
        self.tls = tls
        self.cert_file = None
        self.tls_directory = None
        fixture = self
        event_id = re.compile(r'^(?:event (\d+) |{"id":(\d+),)')

        class Server(ThreadingHTTPServer):
            tls_context = None

            def get_request(self):
                connection, address = super().get_request()
                try:
                    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                    if self.tls_context is not None:
                        connection = self.tls_context.wrap_socket(connection, server_side=True)
                    return connection, address
                except OSError:
                    connection.close()
                    raise

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def setup(self):
                super().setup()
                with fixture.condition:
                    fixture.connections += 1

            def handle(self):
                try:
                    super().handle()
                except ConnectionResetError:
                    # Crash/restart tests deliberately reset keep-alive sockets.
                    self.close_connection = True

            def do_POST(self):
                try:
                    if self.headers.get("Authorization") != "Splunk local-test-only":
                        raise ValueError("unexpected test authorization")
                    if self.path == "/services/collector/ack":
                        self.acknowledge()
                        return
                    if self.path != "/services/collector/event":
                        raise ValueError("unexpected HEC path")
                    body = self.rfile.read(int(self.headers["Content-Length"]))
                    wire_bytes = len(body)
                    compressed = self.headers.get("Content-Encoding") == "gzip"
                    if compressed:
                        body = gzip.decompress(body)
                    decoder = json.JSONDecoder()
                    text = body.decode()
                    events = []
                    offset = 0
                    while offset < len(text):
                        if text[offset].isspace():
                            offset += 1
                            continue
                        event, offset = decoder.raw_decode(text, offset)
                        if not set(event).issubset({"time", "event", "host", "index", "source", "sourcetype", "fields"}):
                            raise ValueError("unexpected top-level HEC field")
                        if not isinstance(event["time"], (int, float)):
                            raise ValueError("HEC time must be numeric")
                        events.append(event)
                    if fixture.delay_seconds:
                        time.sleep(fixture.delay_seconds)
                    selected = fixture.response_for(events) if fixture.response_for else None
                    with fixture.condition:
                        fixture.requests += 1
                        fixture.wire_bytes += wire_bytes
                        fixture.uncompressed_bytes += len(body)
                        fixture.max_uncompressed_request_bytes = max(
                            fixture.max_uncompressed_request_bytes, len(body)
                        )
                        fixture.header_bytes += len(self.raw_requestline) + 2 + sum(
                            len(f"{key}: {value}\r\n".encode("latin-1"))
                            for key, value in self.headers.items()
                        )
                        fixture.compressed |= compressed
                        status, response = selected or (
                            fixture.responses.pop(0)
                            if fixture.responses
                            else (200, {"code": 0})
                        )
                        if status == 200 and isinstance(response, dict) and response.get("code") == 0:
                            if fixture.indexer_ack:
                                channel = self.headers.get("X-Splunk-Request-Channel")
                                if not channel:
                                    raise ValueError("indexer ACK channel missing")
                                ack = fixture.next_ack
                                fixture.next_ack += 1
                                fixture.pending[ack] = (channel, events)
                                response = dict(response, ackId=ack)
                            else:
                                self.capture_events(events)
                        fixture.condition.notify_all()
                    self.respond(status, response)
                except Exception as error:
                    with fixture.condition:
                        fixture.error = error
                        fixture.condition.notify_all()
                    self.close_connection = True

            def capture_events(self, events):
                accepted = time.monotonic()
                if fixture.first_accepted is None:
                    fixture.first_accepted = accepted
                fixture.last_accepted = accepted
                fixture.count += len(events)
                fixture.message_digest += sum(
                    int.from_bytes(hashlib.sha256(event["event"].encode()).digest(), "big")
                    for event in events
                )
                fixture.samples.extend(events[: max(0, 8 - len(fixture.samples))])
                if fixture.measure_latency:
                    for event in events:
                        match = event_id.match(event["event"])
                        if match is None:
                            raise ValueError("benchmark event ID missing")
                        index = int(match.group(1) or match.group(2))
                        emitted = fixture.burst_started
                        if emitted is None:
                            emitted = fixture.emitted_at[index]
                        fixture.latencies.append(accepted - emitted)
                if fixture.capture:
                    fixture.events.extend(events)

            def acknowledge(self):
                request = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                channel = self.headers.get("X-Splunk-Request-Channel")
                with fixture.condition:
                    fixture.ack_requests += 1
                    for ack in request["acks"]:
                        if fixture.pending.get(ack, (None,))[0] != channel:
                            raise ValueError("unexpected indexer ACK channel or ID")
                    status, response = (
                        fixture.ack_responses.pop(0) if fixture.ack_responses else
                        (200, {"acks": {str(ack): fixture.ack_confirm for ack in request["acks"]}})
                    )
                    if status == 200 and isinstance(response, dict) and response.get("code", 0) == 0:
                        for ack in request["acks"]:
                            if response.get("acks", {}).get(str(ack)) is True:
                                _, events = fixture.pending.pop(ack)
                                self.capture_events(events)
                    fixture.condition.notify_all()
                self.respond(status, response)

            def respond(self, status, response):
                encoded = response.encode() if isinstance(response, str) else json.dumps(response).encode()
                self.send_response(status)
                if status == 429:
                    self.send_header("Retry-After", "1")
                self.send_header("Content-Length", str(len(encoded)))
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(encoded)

            def log_message(self, *_):
                pass

        self.server = Server(("127.0.0.1", 0), Handler)
        if tls:
            self.tls_directory = tempfile.TemporaryDirectory(prefix="kube-hec-tls-")
            self.cert_file = self.tls_directory.name + "/certificate.pem"
            ca_key = self.tls_directory.name + "/ca-key.pem"
            key = self.tls_directory.name + "/key.pem"
            request = self.tls_directory.name + "/request.pem"
            certificate = self.tls_directory.name + "/server.pem"
            extensions = self.tls_directory.name + "/extensions.cnf"
            try:
                with open(extensions, "w") as output:
                    output.write("basicConstraints=critical,CA:FALSE\n"
                                 "keyUsage=critical,digitalSignature,keyEncipherment\n"
                                 "extendedKeyUsage=serverAuth\n"
                                 "subjectAltName=DNS:localhost,IP:127.0.0.1\n")
                commands = [
                    ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
                     "-keyout", ca_key, "-out", self.cert_file, "-subj", "/CN=kube-hec-test-ca",
                     "-addext", "basicConstraints=critical,CA:TRUE",
                     "-addext", "keyUsage=critical,keyCertSign,cRLSign"],
                    ["openssl", "req", "-new", "-newkey", "rsa:2048", "-nodes",
                     "-keyout", key, "-out", request, "-subj", "/CN=localhost"],
                    ["openssl", "x509", "-req", "-in", request, "-CA", self.cert_file,
                     "-CAkey", ca_key, "-set_serial", "1", "-days", "1",
                     "-out", certificate, "-extfile", extensions],
                ]
                for command in commands:
                    subprocess.run(command, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
                context.load_cert_chain(certificate, key)
                self.server.tls_context = context
            except Exception:
                self.server.server_close()
                self.tls_directory.cleanup()
                raise
        self.server.daemon_threads = True
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)

    @property
    def url(self):
        return f"{'https' if self.tls else 'http'}://127.0.0.1:{self.server.server_port}/services/collector/event"

    def wait(self, count, timeout=10):
        deadline = time.monotonic() + timeout
        with self.condition:
            while self.count < count and self.error is None:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError(f"HEC received {self.count}/{count} events")
                self.condition.wait(remaining)
            if self.error:
                raise self.error

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *_):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join()
        if self.tls_directory is not None:
            self.tls_directory.cleanup()

