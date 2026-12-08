#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise authenticated wyctl workflows on every remote human listener."""
import base64
from contextlib import contextmanager
from functools import partial
import hashlib
import hmac
import http.client
import http.server
import ipaddress
import json
import os
from pathlib import Path
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time

from e2e_daemon import stop_daemon


DEFAULT_TENANT = '__wr_default'
HOST, PORT = 0, 1


def remote_address():
    override = os.environ.get('WYL_TEST_REMOTE_IPV4')
    if override:
        return override
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
            route.connect(('192.0.2.1', 9))
            ip = ipaddress.ip_address(route.getsockname()[HOST])
    except OSError:
        return None
    return str(ip) if ip.is_private and not ip.is_loopback else None


def free_port(address):
    with socket.socket() as probe:
        probe.bind((address, 0))
        return probe.getsockname()[PORT]


def certificates(root, address):
    def openssl(*args):
        subprocess.run(['openssl', *args], check=True, cwd=root,
                       capture_output=True, timeout=20)

    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=Wyrelog test CA', '-keyout', 'ca.key', '-out', 'ca.pem',
            '-addext', 'keyUsage=critical,keyCertSign,cRLSign')
    for name, ext in (
        ('server', f'subjectAltName=IP:{address}\nextendedKeyUsage=serverAuth\n'),
        ('proxy', 'extendedKeyUsage=clientAuth\n'),
        ('other', 'extendedKeyUsage=clientAuth\n'),
    ):
        (root / 'extensions').write_text(
            ext + 'basicConstraints=critical,CA:FALSE\n'
            'authorityKeyIdentifier=keyid:always\nsubjectKeyIdentifier=hash\n',
            encoding='ascii')
        openssl('req', '-newkey', 'rsa:2048', '-nodes', '-subj', f'/CN={name}',
                '-keyout', f'{name}.key', '-out', f'{name}.csr')
        openssl('x509', '-req', '-days', '1', '-in', f'{name}.csr', '-CA', 'ca.pem',
                '-CAkey', 'ca.key', '-CAcreateserial', '-extfile', 'extensions',
                '-out', f'{name}.pem')


def request(connection, path, method='GET', *, body=None, headers=None):
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        return response.status, response.read()
    finally:
        connection.close()


class UnixHTTP(http.client.HTTPConnection):
    def __init__(self, path):
        super().__init__('localhost', timeout=10)
        self.path = str(path)

    def connect(self):
        self.sock = socket.socket(socket.AF_UNIX)
        self.sock.settimeout(self.timeout)
        self.sock.connect(self.path)


@contextmanager
def serve(address, handler, certs=None):
    with http.server.ThreadingHTTPServer((address, 0), handler) as server:
        if certs:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(certs / 'server.pem', certs / 'server.key')
            server.socket = context.wrap_socket(server.socket, server_side=True)
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            yield server.server_address[PORT]
        finally:
            server.shutdown()
            worker.join()


class QuietHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass


def frontend(address, certs, upstream):
    """HTTPS-only proxy fixture, with protected Unix or verified TLS upstream."""
    class Proxy(QuietHandler):
        def forward(self):
            headers = {key: value for key, value in self.headers.items()
                       if key.lower() in ('authorization', 'content-type', 'x-request-id')}
            headers['X-Forwarded-Proto'] = 'https'
            size = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(size) if size else None
            status, response = request(upstream(), self.path, self.command,
                                       body=body, headers=headers)
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(response)))
            self.end_headers()
            self.wfile.write(response)

        do_GET = do_POST = forward

    return serve(address, Proxy, certs)


def check_client_tls(root, cli, address):
    hits = []
    source_hits = []

    class Receiver(QuietHandler):
        def do_POST(self):
            hits.append('unexpected request')
            self.send_error(400)

    with serve(address, Receiver) as receiver:
        class Redirect(QuietHandler):
            def do_POST(self):
                source_hits.append(self.path)
                self.send_response(307)
                self.send_header('Location', f'http://{address}:{receiver}/auth/login')
                self.send_header('Content-Length', '0')
                self.end_headers()

        with serve(address, Redirect, root) as source:
            cli = os.environ.get('WYL_TEST_REMOTE_WYCTL', cli)
            remote = Workflow(root, cli, f'https://{address}:{source}',
                              ['--ca-file', str(root / 'ca.pem')])
            failure = remote.run('auth', 'login', '--subject', 'redirect-test',
                                 '--tenant', DEFAULT_TENANT, '--token-output',
                                 str(root / 'redirect.access'), '--refresh-token-output',
                                 str(root / 'redirect.refresh'), ok=False)
            assert 'login failed' in failure.stderr
    assert len(source_hits) == 1 and source_hits[0].startswith('/auth/login?')
    assert not hits, hits

    # The certificate only has the non-loopback fixture address in its SAN.
    # Exercise wyctl itself and require the rejected handshake to send no POST.
    with serve('127.0.0.1', Receiver, root) as wrong_name:
        mismatch = Workflow(root, cli, f'https://127.0.0.1:{wrong_name}',
                            ['--ca-file', str(root / 'ca.pem')])
        mismatch.login('wrong-name-test', None, ok=False)
    assert not hits, hits


class Totp:
    def __init__(self, text):
        self.secret = base64.b32decode(text + '=' * (-len(text) % 8))
        self.last = -1

    def next(self):
        now = int(time.time()) // 30
        step = max(now, self.last + 1)
        while step > now + 1:
            time.sleep(0.1)
            now = int(time.time()) // 30
            step = max(now, self.last + 1)
        self.last = step
        digest = hmac.new(self.secret, struct.pack('>Q', step), hashlib.sha1).digest()
        offset = digest[-1] & 15
        value = struct.unpack_from('>I', digest, offset)[0] & 0x7fffffff
        return f'{value % 1000000:06d}\n'


def protected_file(path, content):
    path.touch(mode=0o600)
    path.write_text(content, encoding='ascii')
    return path


class Workflow:
    def __init__(self, root, cli, url, options):
        self.root = root
        self.command = [cli, '--daemon-url', url, '--timeout-ms', '10000', *options]

    def run(self, *args, token=None, input_text='', ok=True):
        wire_args = list(args)
        if token:
            wire_args += ['--access-token-file', str(token), '--guard-timestamp',
                          str(time.time_ns() // 1000), '--guard-loc-class', 'trusted',
                          '--guard-risk', '0']
        result = subprocess.run(self.command + wire_args, input=input_text,
                                capture_output=True, encoding='utf-8', timeout=25)
        assert (result.returncode == 0) == ok, (args, result.returncode, result.stderr)
        return result

    def login(self, subject, totp, tenant=DEFAULT_TENANT, *, ok=True, suffix=''):
        access = self.root / f'{subject}-{tenant}{suffix}.access'
        refresh = access.with_suffix('.refresh')
        self.run('auth', 'login', '--subject', subject, '--tenant', tenant,
                 '--token-output', str(access), '--refresh-token-output', str(refresh),
                 input_text=totp.next() if ok else '', ok=ok)
        return access, refresh

    def enroll(self, subject, actor):
        command = self.command + ['mfa', 'enroll', '--subject', subject,
                                  '--access-token-file', str(actor)]
        with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, text=True) as process:
            try:
                uri = process.stdout.readline()
                if not uri.startswith('otpauth_uri=otpauth://totp/'):
                    _, error = process.communicate(input='', timeout=20)
                    raise AssertionError(f'MFA enrollment did not start: {error}')
                secret = process.stdout.readline().strip()
                assert secret.startswith('secret_base32=')
                totp = Totp(secret.split('=', maxsplit=1)[1])
                _, error = process.communicate(input=totp.next(), timeout=20)
                assert process.returncode == 0, error
                return totp
            finally:
                if process.poll() is None:
                    process.kill()

    def session(self, command, pair, tenant=DEFAULT_TENANT, **kwargs):
        return self.run('auth', command, '--tenant', tenant, '--token-file',
                        str(pair[0]), '--refresh-token-file', str(pair[1]), **kwargs)

    def arm(self, permission, scope, actor):
        self.run('policy', 'permission-transition', '--subject', 'alice',
                 '--perm', permission, '--scope', scope, '--event', 'grant',
                 token=actor)

    def verify_tenant_mutations(self, tenant, admin, alice, scoped):
        self.run('user', 'create', '--subject', 'bob', token=admin)
        bob = self.login('bob', self.enroll('bob', admin))[0]
        target = ('--name', tenant)

        def refused(error, *args, token):
            result = self.run('tenant', *args, token=token, ok=False)
            assert f'failed: {error}' in result.stderr, result.stderr

        transfer = ('transfer-owner', *target, '--to', 'bob')
        for operation, error in ((transfer, 'tenant_transfer_denied'),
                                 (('unseal', *target), 'tenant_denied'),
                                 (('delete', *target), 'tenant_denied')):
            refused(error, *operation, token=bob)
            refused('tenant_denied', *operation, token=scoped)

        receipt = self.run('tenant', *transfer, token=alice).stdout
        assert 'changed=true' in receipt, receipt
        request_id = receipt.strip().split(' request_id=')[1]
        status = self.run('tenant', 'show', *target, token=bob).stdout
        assert 'owner=bob ' in status, status
        replay = self.run('tenant', *transfer, '--request-id', request_id, token=alice)
        assert replay.stdout == receipt, replay.stdout
        refused('tenant_transfer_denied', *transfer, token=alice)
        retained = self.run('datalog', 'query', '--tenant', tenant, '--graph', 'demo',
                            '--query', 'reachable(X,Y)', '--output', 'json', token=scoped)
        assert json.loads(retained.stdout)['rows'] == [{'X': 'a', 'Y': 'b'}], retained.stdout

        # The previous owner's grants still count as holders for Bob's deletion.
        self.run('tenant', 'seal', *target, '--confirm', token=bob)
        refused('tenant_delete_in_use', 'delete', *target, token=bob)
        self.run('tenant', 'unseal', *target, token=bob)
        self.run('tenant', 'transfer-owner', *target, '--to', 'alice', token=bob)

        disposable = ('--name', 'alice-delete')
        self.run('tenant', 'create', *disposable, token=alice)
        refused('tenant_not_sealed', 'delete', *disposable, token=alice)
        self.run('policy', 'permission-transition', '--subject', 'admin',
                 '--perm', 'wr.tenant.manage', '--scope', DEFAULT_TENANT,
                 '--event', 'grant', token=admin)
        refused('tenant_builtin', 'delete', '--name', DEFAULT_TENANT, token=admin)
        self.run('tenant', 'seal', *disposable, '--confirm', token=admin)
        refused('tenant_denied', 'unseal', *disposable, token=alice)
        self.run('tenant', 'unseal', *disposable, token=admin)

        self.run('tenant', 'seal', *disposable, '--confirm', token=alice)
        unsealed = self.run('tenant', 'unseal', *disposable, token=alice).stdout
        assert 'changed=true' in unsealed, unsealed
        refused('tenant_not_sealed', 'delete', *disposable, token=alice)
        self.run('tenant', 'seal', *disposable, '--confirm', token=alice)
        receipt = self.run('tenant', 'delete', *disposable, token=alice).stdout
        assert 'deleted=true' in receipt, receipt
        request_id = receipt.strip().split(' request_id=')[1]
        replay = self.run('tenant', 'delete', *disposable, '--request-id', request_id, token=alice)
        assert replay.stdout == receipt, replay.stdout
        listing = self.run('tenant', 'list', token=admin).stdout
        assert 'tenant=alice-delete ' not in listing, listing

    def verify_lifecycle(self, admin_totp):
        admin = self.login('admin', admin_totp)
        self.session('refresh', admin)
        self.run('user', 'create', '--subject', 'alice', token=admin[0])
        code = self.enroll('alice', admin[0])
        self.run('policy', 'permission-grant', '--subject', 'alice', '--perm',
                 'wr.tenant.create', '--scope', DEFAULT_TENANT, token=admin[0])
        self.arm('wr.tenant.create', DEFAULT_TENANT, admin[0])
        alice = self.login('alice', code)
        denied = self.run('user', 'list', token=alice[0], ok=False)
        assert 'remote_human_auth_required' not in denied.stderr
        tenant, graph = 'alice-tenant', 'demo'
        self.run('tenant', 'create', '--name', tenant, token=alice[0])
        for permission in ('wr.graph.manage', 'wr.schema.manage', 'wr.fact.append',
                           'wr.datalog.query', 'wr.datalog.infer'):
            self.arm(permission, tenant, alice[0])
        scoped = self.login('alice', code, tenant)
        target = ('--tenant', tenant, '--graph', graph)
        self.run('graph', 'create', *target, token=scoped[0])
        for relation in ('edge', 'reachable'):
            self.run('fact', 'schema', 'register', *target, '--namespace', 'demo',
                     '--relation', relation, '--schema-version', '1',
                     '--columns', 'src:symbol,dst:symbol', token=scoped[0])
        data = self.root / 'edges.tsv'
        data.write_text('src\tdst\na\tb\nb\tc\n', encoding='ascii')
        self.run('fact', 'put', *target, '--namespace', 'demo', '--relation',
                 'edge', '--schema-version', '1', '--batch-id', 'alice-edges',
                 '--idempotency-key', 'alice-edges', '--format', 'tsv',
                 '--input', str(data), token=scoped[0])
        rules = self.root / 'rules'
        rules.write_text('reachable(X,Y) :- edge(X,Y).\n'
                         'reachable(X,Z) :- reachable(X,Y), edge(Y,Z).\n',
                         encoding='ascii')
        self.run('fact', 'rule-pack', 'register', *target, '--file', str(rules),
                 token=scoped[0])
        result = self.run('datalog', 'query', *target, '--query', 'reachable(X,Y)',
                          '--output', 'json', '--limit', '10', token=scoped[0])
        rows = {(row['X'], row['Y']) for row in json.loads(result.stdout)['rows']}
        assert rows == {('a', 'b'), ('b', 'c'), ('a', 'c')}, rows
        retract = self.root / 'retract.tsv'
        retract.write_text('src\tdst\nb\tc\n', encoding='ascii')
        retract_args = ('fact', 'retract', *target, '--namespace', 'demo', '--relation',
                        'edge', '--schema-version', '1', '--batch-id', 'alice-retract',
                        '--idempotency-key', 'alice-retract', '--format', 'tsv',
                        '--input', str(retract))
        denied = self.run(*retract_args, token=scoped[0], ok=False)
        assert 'fact_denied' in denied.stderr, denied.stderr
        self.arm('wr.fact.retract', tenant, alice[0])
        self.run(*retract_args, token=scoped[0])
        for relation in ('edge', 'reachable'):
            result = self.run('datalog', 'query', *target, '--query', f'{relation}(X,Y)',
                              '--output', 'json', '--limit', '10', token=scoped[0])
            rows = {(row['X'], row['Y']) for row in json.loads(result.stdout)['rows']}
            assert rows == {('a', 'b')}, (relation, rows)
        self.verify_tenant_mutations(tenant, admin[0], alice[0], scoped[0])
        self.run('tenant', 'seal', '--name', tenant, '--confirm', token=alice[0])
        self.run('user', 'delete', '--subject', 'alice', '--yes', token=admin[0])
        denied = self.run('tenant', 'list', token=alice[0], ok=False)
        assert 'remote_human_auth_required' in denied.stderr, denied.stderr
        self.login('alice', code, ok=False, suffix='-deleted')
        prior = protected_file(self.root / 'admin-logged-out', admin[0].read_text(encoding='ascii'))
        self.session('logout', admin)
        self.run('user', 'list', token=prior, ok=False)


@contextmanager
def disposable_daemon(daemon, templates, root, mode, mode_args, port):
    key = root / 'policy.key'
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    facts = root / 'facts'
    facts.mkdir(mode=0o700)
    args = [daemon, '--listen-port', str(port), '--template-dir', templates,
            '--policy-db', str(root / 'policy.sqlite'),
            '--policy-keyprovider', 'file:' + str(key),
            '--audit-db', str(root / 'audit.duckdb'), '--fact-root', str(facts),
            '--bootstrap-admin-subject', 'admin', '--bootstrap-admin-allow-skip-mfa',
            '--remote-human-mode', mode, *mode_args]
    log = root / 'daemon.log'
    if mode == 'dev-http':
        conf = root / 'production.conf'
        conf.write_text('[daemon]\nproduction=true\n', encoding='ascii')
        for production in (['--production'], ['--config', str(conf)]):
            failed = subprocess.run(args + production, capture_output=True, timeout=10)
            assert failed.returncode and b'incompatible with production' in failed.stderr
        assert not (root / 'policy.sqlite').exists()
    else:
        args += ['--production']
        if mode == 'tls':
            bad = args.copy()
            for invalid_key in (root / 'missing-key', root.parent / 'other.key'):
                bad[bad.index('--remote-human-key') + 1] = str(invalid_key)
                failed = subprocess.run(bad, capture_output=True, timeout=10)
                assert failed.returncode != 0
                assert not (root / 'policy.sqlite').exists()
    with log.open('wb') as output:
        process = subprocess.Popen(args, stdout=output, stderr=output)
        try:
            for _ in range(200):
                assert process.poll() is None, log.read_text(encoding='utf-8')
                try:
                    if request(http.client.HTTPConnection('127.0.0.1', port,
                                                          timeout=1), '/healthz')[0] == 200:
                        break
                except OSError:
                    time.sleep(0.05)
            else:
                raise AssertionError('daemon startup timed out')
            yield
        finally:
            stop_daemon(process, primary_error=sys.exc_info()[1])


def exercise(mode, daemon, cli, templates, root, certs, address):
    local_port = free_port('127.0.0.1')
    backend_port = free_port(address)
    backend_socket = root / 'upstream.sock'
    ca = certs / 'ca.pem'
    endpoint = str(backend_socket) if mode == 'proxy-unix' else f'{address}:{backend_port}'
    args = ['--remote-human-listen', endpoint]
    if mode in ('tls', 'proxy-mtls'):
        args += ['--remote-human-cert', str(certs / 'server.pem'),
                 '--remote-human-key', str(certs / 'server.key')]
    if mode == 'proxy-mtls':
        args += ['--remote-human-proxy-ca', str(ca),
                 '--remote-human-proxy-cert', str(certs / 'proxy.pem')]

    def connect(port, tls=True, identity=None):
        if not tls:
            return http.client.HTTPConnection(address, port, timeout=5)
        context = ssl.create_default_context(cafile=str(ca))
        if identity:
            context.load_cert_chain(certs / f'{identity}.pem', certs / f'{identity}.key')
        return http.client.HTTPSConnection(address, port, context=context, timeout=5)

    def sequence(public_port):
        tls = mode != 'dev-http'
        options = ['--ca-file', str(ca)] if tls else ['--allow-remote-http']
        url = f'{"https" if tls else "http"}://{address}:{public_port}/'
        external_cli = os.environ.get('WYL_TEST_REMOTE_WYCTL', cli)
        remote = Workflow(root, external_cli, url, options)

        # Failed transport checks run before any server login session is issued.
        wrong = Workflow(root, external_cli, url, [])
        if tls:
            wrong.run('status', ok=False)
            wrong.login('admin', None, ok=False)
            try:
                plain = request(connect(public_port, tls=False), '/healthz')
            except (OSError, http.client.HTTPException):
                pass
            else:
                assert plain[0] != 200
        else:
            wrong.login('admin', None, ok=False)

        local = Workflow(root, cli, f'http://127.0.0.1:{local_port}', [])
        local_access, local_refresh = root / 'skip.access', root / 'skip.refresh'
        local.run('auth', 'login', '--subject', 'admin', '--tenant', DEFAULT_TENANT,
                  '--skip-mfa', '--token-output', str(local_access),
                  '--refresh-token-output', str(local_refresh))
        assert request(connect(public_port, tls), '/auth/login?username=admin&skip_mfa=true',
                       'POST')[0] == 403
        for path in ('/profile/events', '/auth/service-token',
                     '/service-credential-operations/recover', '/facts/restore/commit'):
            assert request(connect(public_port, tls), path, 'POST')[0] == 404, path
        edge = '/facts/alice-tenant/demo/edge'
        assert request(connect(public_port, tls), edge + ':retract', 'POST')[0] == 401
        if mode == 'tls':
            assert request(connect(public_port, tls), edge + ':forget', 'DELETE')[0] == 404
        remote.session('refresh', (local_access, local_refresh), ok=False)
        bootstrap = {'Authorization': 'Bearer ' + local_access.read_text(encoding='ascii').strip()}
        assert request(connect(public_port, tls), '/users', headers=bootstrap)[0] == 401
        for action in ('transfer-owner', 'unseal', 'delete'):
            path = f'/tenants/{action}'
            for headers in (None, bootstrap):
                status, body = request(connect(public_port, tls), path, 'POST', headers=headers)
                assert status == 401 and json.loads(body)['error'] == 'remote_human_auth_required', (
                    action, status, body)
            assert request(connect(public_port, tls), path)[0] == 404
            assert request(connect(public_port, tls), path + '/extra', 'POST')[0] == 404
        admin_totp = local.enroll('admin', local_access)
        remote.verify_lifecycle(admin_totp)

    with disposable_daemon(daemon, templates, root, mode, args, local_port):
        if mode == 'proxy-unix':
            assert backend_socket.stat().st_mode & 0o777 == 0o660
            assert request(UnixHTTP(backend_socket), '/healthz')[0] == 403
            assert request(UnixHTTP(backend_socket), '/healthz', headers={
                'X-Forwarded-Proto': 'https, https'})[0] == 403
            with frontend(address, certs, partial(UnixHTTP, backend_socket)) as public:
                sequence(public)
        elif mode == 'proxy-mtls':
            assertion = {'X-Forwarded-Proto': 'https'}
            assert request(connect(backend_port, identity='proxy'), '/healthz')[0] == 403
            for identity in (None, 'other'):
                try:
                    request(connect(backend_port, identity=identity), '/healthz',
                            headers=assertion)
                except (OSError, http.client.HTTPException):
                    pass
                else:
                    raise AssertionError('mTLS accepted an unauthorized peer')
            with frontend(address, certs,
                          partial(connect, backend_port, identity='proxy')) as public:
                sequence(public)
        else:
            sequence(backend_port)
    if mode == 'proxy-unix':
        assert not backend_socket.exists()


def main():
    daemon, cli, templates, *only_modes = sys.argv[1:]
    address = remote_address()
    if address is None or shutil.which('openssl') is None:
        print('requires a non-loopback private IPv4 address and openssl')
        return 77
    modes = only_modes or ['tls', 'proxy-unix', 'proxy-mtls', 'dev-http']
    with tempfile.TemporaryDirectory(prefix='wyrelog-human-') as directory:
        root = Path(directory)
        certificates(root, address)
        check_client_tls(root, cli, address)
        for mode in modes:
            state = root / mode
            state.mkdir(mode=0o700)
            exercise(mode, daemon, cli, templates, state, root, address)
            print(f'{mode}: remote MFA and human lifecycle passed', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
