# SPDX-License-Identifier: GPL-3.0-or-later
"""Arguments and loopback request capture for the wyctl route coverage gate."""

from __future__ import annotations

from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import threading


class ProbeError(Exception):
    pass


@dataclass(frozen=True)
class Probe:
    options: str = ""
    first_response: dict | None = None
    stdin: str = ""


def guarded(*options: str) -> tuple[Probe, ...]:
    return tuple(Probe(f"{option} --access-token-file {{token}} "
                       "--guard-timestamp 123 --guard-loc-class trusted "
                       "--guard-risk 0") for option in options)


TENANT = "--tenant probe"
GRAPH = f"{TENANT} --graph graph"
RELATION = f"{GRAPH} --namespace ns --relation rows"
SCHEMA = f"{RELATION} --schema-version 1"
BATCH = "--batch-id batch --idempotency-key key --format tsv"
ERASE = "--batch-id batch --operator operator --reason probe --confirm"
DIGEST = "a" * 64
REQUEST_ID = "222222222222222222222222222"
DATA_CREDENTIAL_ID = "wdc_0ujtsYcgvSTl8PAuAdqWYSMnLOv"
CREDENTIAL_ID = "wlc_0ujtsYcgvSTl8PAuAdqWYSMnLOv"
RESTORE = f"{GRAPH} --scope graph"
BUNDLE = f"--bundle {{bundle}} --trusted-sha256 {DIGEST}"
OPERATION = "--uuid 11111111-1111-7111-8111-111111111111"
AUTH_FILES = f"{TENANT} --token-file {{token}} --refresh-token-file {{refresh}}"
PERMISSION = "--subject probe-user --perm wr.audit.read --scope tenant/probe"
ROLE = "--subject probe-user --role auditor --scope tenant/probe"

# Keys are wyctl commands. Each case supplies concrete input for a request,
# including a synthetic first response where the command needs a follow-up.
PROBES: dict[str, tuple[Probe, ...]] = {
    "fact quota physical recompute": guarded(GRAPH),
    "user create": guarded("--subject probe-user"),
    "status": (Probe(), Probe("--readiness")),
    "profile status": (Probe(),),
    "fact status": (Probe(),),
    "fact verify": guarded(GRAPH),
    "fact quota configure": guarded(f"{TENANT} --dimension graph_count --limit 4"),
    "fact quota operation-status": guarded(
        f"{GRAPH} --batch-id batch --operation-id key --payload-digest {DIGEST}"),
    "fact schema register": guarded(f"{SCHEMA} --columns value:string"),
    "fact schema status": guarded(RELATION),
    "fact rule-pack register": guarded(f"{GRAPH} --file {{rules}}"),
    "fact restore dry-run": guarded(f"{RESTORE} {BUNDLE}"),
    "fact restore begin": guarded(f"{RESTORE} {BUNDLE} {OPERATION} --confirm"),
    "fact restore prepare": guarded(f"{RESTORE} {BUNDLE} {OPERATION} --revision 1"),
    "fact restore commit": guarded(
        f"{RESTORE} {BUNDLE} {OPERATION} --revision 1 --confirm"),
    "fact restore resume": guarded(f"{RESTORE} {OPERATION} --revision 1"),
    "fact restore abort": guarded(f"{RESTORE} {OPERATION} --revision 1 --confirm"),
    "fact restore force-clear": guarded(
        f"{TENANT} --scope tenant {OPERATION} --revision 1 --confirm"),
    "fact restore status": guarded(f"{RESTORE} {OPERATION}"),
    "fact put": guarded(f"{SCHEMA} {BATCH} --input {{rows}}"),
    "fact retract": guarded(f"{SCHEMA} {BATCH} --input {{rows}}"),
    "fact update": guarded(f"{SCHEMA} {BATCH} --input {{update}}",
                           f"{GRAPH} --namespace ns {BATCH} --input {{multi_update}}"),
    "fact forget": guarded(f"{SCHEMA} {ERASE}"),
    "fact repair": guarded(f"{SCHEMA} {ERASE}"),
    "datalog query": guarded(f"{GRAPH} --query rows()"),
    "auth login": (Probe(
        f"{TENANT} --subject probe-user --token-output {{output}} "
        "--refresh-token-output {refresh_output}",
        {"session_token": "probe-session", "username": "probe-user",
         "tenant": "probe", "principal_state": "mfa_required",
         "session_state": "active"},
        "123456\n"),
    ),
    "mfa enroll": (Probe(
        "--subject probe-user --access-token-file {token}",
        {"challenge": "probe-challenge", "otpauth_uri": "otpauth://totp/probe",
         "secret_base32": "JBSWY3DPEHPK3PXP"},
        "123456\n"),
    ),
    "auth refresh": (Probe(AUTH_FILES),),
    "auth logout": (Probe(AUTH_FILES),),
    "tenant list": guarded(""),
    "tenant create": guarded("--name probe"),
    "tenant show": guarded("--name probe"),
    "tenant transfer-owner": guarded(f"--name probe --to probe-user --request-id {REQUEST_ID}"),
    "tenant seal": guarded(f"--name probe --request-id {REQUEST_ID} --confirm"),
    "tenant unseal": guarded("--name probe"),
    "tenant delete": guarded(f"--name probe --request-id {REQUEST_ID}"),
    "tenant data-credential list": guarded(TENANT),
    "tenant data-credential issue": guarded(
        f"{TENANT} --ops query --all-graphs --expires-in 1h --output {{output}}"),
    "tenant data-credential rotate": guarded(f"{TENANT} --id {DATA_CREDENTIAL_ID} --output {{output}}"),
    "tenant data-credential revoke": guarded(f"{TENANT} --id {DATA_CREDENTIAL_ID}"),
    "graph create": guarded(GRAPH),
    "graph list": guarded(TENANT),
    "graph seal": guarded(f"{GRAPH} --confirm"),
    "graph reconcile": guarded(GRAPH),
    "policy check": guarded("--user probe-user --permission wr.audit.read --resource probe"),
    "policy permission-grant": guarded(PERMISSION),
    "policy permission-revoke": guarded(PERMISSION),
    "policy permission-transition": guarded(f"{PERMISSION} --event revoke"),
    "policy role-grant": guarded(ROLE),
    "policy role-revoke": guarded(ROLE),
    "audit query": guarded(""),
    "service-principal create": guarded("--tenant __wr_default --subject svc:probe:worker --display-name worker"),
    "service-credential revoke": guarded(f"{TENANT} --credential-id {CREDENTIAL_ID}"),
    "service-credential status": guarded(TENANT),
    "service-credential recover": guarded(f"{TENANT} --request-id {REQUEST_ID}"),
    "service-credential reconcile": guarded(
        f"{TENANT} --request-id {REQUEST_ID} --operation issue --subject svc:probe:worker"),
    "auth service-token": (Probe("--credential-file {credential} --token-output {output}"),),
    "service-management arm": guarded(""),
}


class RequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def capture(self):
        method, target, _ = self.requestline.split()
        path = target.partition("?")[0]
        if not path.startswith("/") or path.startswith("//") or "#" in target:
            raise ProbeError("wyctl sent a target outside HTTP origin form")
        length = int(self.headers.get("Content-Length", "0"))
        if not 0 <= length <= 65536 or self.headers.get("Transfer-Encoding"):
            raise ProbeError("invalid request framing in the wyctl probe")
        if len(self.rfile.read(length)) != length:
            raise ProbeError("truncated request body in the wyctl probe")

        server = self.server
        first_response = server.first_response if not server.requests else None
        server.requests.append((method, path))
        if first_response is not None:
            status, data = 200, first_response
        else:
            status, data = 400, {"error": "route_coverage_probe"}
        body = json.dumps(data, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    do_GET = do_POST = do_PUT = do_DELETE = do_PATCH = do_HEAD = capture

    def log_message(self, _format, *_args):
        pass


class RequestCapture(HTTPServer):
    def __init__(self, first_response):
        super().__init__(("127.0.0.1", 0), RequestHandler)
        self.first_response = first_response
        self.requests = []
        self.errors = []

    def get_request(self):
        sock, address = super().get_request()
        sock.settimeout(2)
        return sock, address

    def handle_error(self, _request, _client_address):
        self.errors.append(str(sys.exc_info()[1]))


def fixture_files(directory: Path) -> dict[str, Path]:
    inputs = {
        "token": "fake-access-token\n",
        "refresh": "fake-refresh-token\n",
        "credential": json.dumps({"version": 1, "credential_id": CREDENTIAL_ID,
                                  "credential_secret": "a" * 43}, separators=(",", ":")) + "\n",
        "rows": "value\nx\n",
        "update": "assert\tx\n",
        "multi_update": "assert\trows\t1\tx\n",
        "rules": "probe(X) :- rows(X).\n",
    }
    paths = {}
    for name, value in inputs.items():
        path = directory / name
        path.write_text(value, encoding="utf-8")
        path.chmod(0o600)
        paths[name] = path
    for name in ("output", "refresh_output", "bundle"):
        paths[name] = directory / name
    return paths


def observe(executable: Path, command: tuple[str, ...]) -> list[tuple[str, str]]:
    name = " ".join(command)
    cases = PROBES.get(name)
    if not cases:
        raise ProbeError(f"no request probe for wyctl {name}")
    env = {key: value for key, value in os.environ.items()
           if not key.lower().endswith("_proxy")}
    env.update(WYCTL_DISABLE_GSETTINGS="1", GIO_USE_PROXY_RESOLVER="dummy",
               GSETTINGS_BACKEND="memory")
    observed = []
    for case in cases:
        with tempfile.TemporaryDirectory(prefix="wyctl-route-") as scratch:
            directory = Path(scratch).resolve()
            files = fixture_files(directory)
            options = [word.format_map(files) for word in case.options.split()]
            with RequestCapture(case.first_response) as server:
                url = f"http://127.0.0.1:{server.server_port}"
                thread = threading.Thread(target=server.serve_forever,
                                          kwargs={"poll_interval": 0.01})
                thread.start()
                try:
                    result = subprocess.run(
                        [str(executable), "--daemon-url", url, "--timeout-ms",
                         "1500", *command, *options],
                        cwd=directory, env={**env, "TMPDIR": str(directory)},
                        input=case.stdin, text=True,
                        encoding="utf-8", errors="replace", capture_output=True,
                        timeout=8,
                    )
                except subprocess.TimeoutExpired as error:
                    raise ProbeError(f"wyctl {name} timed out") from error
                finally:
                    server.shutdown()
                    thread.join()
            if server.errors:
                raise ProbeError(f"wyctl {name}: HTTP capture failed: {server.errors[0]}")
            expected_requests = 2 if case.first_response is not None else 1
            if result.returncode < 0 or len(server.requests) < expected_requests:
                detail = result.stderr.strip().splitlines()
                raise ProbeError(f"wyctl {name} {case.options}: "
                                 f"exit {result.returncode}, captured "
                                 f"{len(server.requests)} request(s), "
                                 f"expected at least {expected_requests}"
                                 + (f": {detail[-1][:300]}" if detail else ""))
            observed.extend(server.requests)
    return observed
