#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""Exercise authenticated wyctl workflows on every remote human listener."""
import base64
from contextlib import contextmanager, ExitStack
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
from urllib.parse import urlencode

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
        ('unrestricted', ''),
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

    self_signed = root / 'self-signed'
    self_signed.mkdir()
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=wyrelog-data-fixture',
            '-addext', f'subjectAltName=IP:{address}', '-addext', 'extendedKeyUsage=serverAuth',
            '-keyout', 'self-signed/server.key', '-out', 'self-signed/server.pem')
    openssl('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '1',
            '-subj', '/CN=Wyrelog untrusted client', '-addext', 'extendedKeyUsage=clientAuth',
            '-keyout', 'self-signed/client.key', '-out', 'self-signed/client.pem')


def request(connection, path, method='GET', *, body=None, headers=None,
            response_headers=None):
    try:
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        if response_headers is not None:
            response_headers.update(response.getheaders())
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
    """HTTPS-only proxy fixture, with a Unix, HTTPS or HTTP upstream."""
    class Proxy(QuietHandler):
        def forward(self):
            headers = {key: value for key, value in self.headers.items()
                       if key.lower() in ('authorization', 'content-type', 'x-request-id')}
            headers['X-Forwarded-Proto'] = 'https'
            size = int(self.headers.get('Content-Length', '0'))
            body = self.rfile.read(size) if size else None
            response_headers = {}
            status, response = request(upstream(), self.path, self.command,
                                       body=body, headers=headers,
                                       response_headers=response_headers)
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(response)))
            if 'Cache-Control' in response_headers:
                self.send_header('Cache-Control', response_headers['Cache-Control'])
            self.end_headers()
            self.wfile.write(response)

        do_GET = do_POST = do_DELETE = forward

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

    def verify_lifecycle(self, admin_totp, human_connection, verify_data=None):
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
                           'wr.datalog.query'):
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
        headers = {'Authorization': 'Bearer ' + scoped[0].read_text(encoding='ascii').strip(),
                   'Content-Type': 'application/json'}
        guard = urlencode({'tenant': tenant, 'guard_timestamp': time.time_ns() // 1000,
                           'guard_loc_class': 'trusted', 'guard_risk': 0})
        path = f'/datalog/{tenant}/{graph}/query?{guard}'
        status, body = request(human_connection(), path, 'POST',
                               body=b'{"query":"edge(X,Y)","infer":false}', headers=headers)
        assert status == 200, (status, body)
        stored = json.loads(body)
        assert stored['inferred'] is False, stored
        assert {(row['X'], row['Y']) for row in stored['rows']} == {('a', 'b'), ('b', 'c')}
        status, body = request(human_connection(), path, 'POST',
                               body=b'{"query":"edge(X,Y)"}', headers=headers)
        assert status == 403 and json.loads(body)['error'] == 'datalog_inference_denied', (
            status, body)
        self.arm('wr.datalog.infer', tenant, alice[0])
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
        if verify_data is not None:
            self.arm('wr.fact.read', tenant, alice[0])
            verify_data(tenant, admin[0], alice[0], scoped[0])
        self.verify_tenant_mutations(tenant, admin[0], alice[0], scoped[0])
        self.run('tenant', 'seal', '--name', tenant, '--confirm', token=alice[0])
        self.run('user', 'delete', '--subject', 'alice', '--yes', token=admin[0])
        denied = self.run('tenant', 'list', token=alice[0], ok=False)
        assert 'remote_human_auth_required' in denied.stderr, denied.stderr
        self.login('alice', code, ok=False, suffix='-deleted')
        prior = protected_file(self.root / 'admin-logged-out', admin[0].read_text(encoding='ascii'))
        self.session('logout', admin)
        self.run('user', 'list', token=prior, ok=False)


def verify_data_query(connection, human_connection, local_connection, local, data,
                      tenant, admin, owner, scoped, service_fixture, writes, transport_check=None):
    exchange_path = '/auth/service-token'

    def post(path, body, status, bearer=None):
        headers = {'Content-Type': 'application/json'}
        if bearer is not None:
            headers['Authorization'] = f'Bearer {bearer}'
        conn = connection()
        try:
            conn.request('POST', path, body=body, headers=headers)
            response = conn.getresponse()
            assert response.status == status, (path, response.status, status)
            assert response.getheader('Cache-Control') == 'no-store', path
            return json.loads(response.read())
        finally:
            conn.close()

    def issue(ops, graph='demo'):
        path = local.root / f'{graph}-{ops}.credential'
        result = local.run('tenant', 'data-credential', 'issue', '--tenant', tenant,
                           '--graph', graph, '--ops', ops, '--expires-in', '1h',
                           '--output', str(path), token=owner)
        assert path.stat().st_mode & 0o777 == 0o600
        secret = json.loads(path.read_bytes())['credential_secret']
        assert secret not in result.stdout and secret not in result.stderr, 'credential issue leaked a secret'
        return path.read_bytes()

    def query(bearer, status, scope=tenant, graph='demo', atom='reachable(X,Y)', **options):
        guard = urlencode({'tenant': scope, 'guard_timestamp': time.time_ns() // 1000,
                           'guard_loc_class': 'trusted', 'guard_risk': 0})
        return post(f'/datalog/{scope}/{graph}/query?{guard}',
                    json.dumps({'query': atom, 'limit': 10, **options}).encode(), status, bearer)

    def schema_list_path(scope):
        params = urlencode({'tenant': scope, 'graph': 'demo', 'limit': 1,
                            'guard_timestamp': time.time_ns() // 1000,
                            'guard_loc_class': 'trusted', 'guard_risk': 0})
        return f'/facts/schema/list?{params}'

    schema_path = schema_list_path(tenant)
    scoped_bearer = {'Authorization': 'Bearer ' + scoped.read_text(encoding='ascii').strip()}
    status, body = request(human_connection(), schema_path, headers=scoped_bearer)
    assert status == 200, (status, body)
    page = json.loads(body)
    assert page['tenant_id'] == tenant and page['graph_id'] == 'demo', page
    assert len(page['relations']) == 1, page
    relation = page['relations'][0]
    assert relation['namespace_id'] == 'demo' and relation['relation_name'] == 'edge', page
    assert relation['schemas'][0]['schema_version'] == 1, page
    assert page['next'] == {'after_namespace': 'demo', 'after_relation': 'edge'}, page
    assert request(human_connection(), schema_path)[0] == 401
    status, body = request(human_connection(), schema_list_path(DEFAULT_TENANT),
                           headers=scoped_bearer)
    assert status == 403 and json.loads(body)['error'] == 'tenant_denied', (status, body)

    base_graph = ('--tenant', tenant, '--graph', 'raw')
    local.run('graph', 'create', *base_graph, token=scoped)
    edge = ('--namespace', 'demo', '--relation', 'edge', '--schema-version', '1')
    local.run('fact', 'schema', 'register', *base_graph, *edge,
              '--columns', 'src:symbol,dst:symbol', token=scoped)
    local.run('fact', 'put', *base_graph, *edge, '--batch-id', 'raw-edges',
              '--idempotency-key', 'raw-edges', '--format', 'tsv',
              '--input', str(local.root / 'edges.tsv'), token=scoped)
    issue('query', 'raw')
    reader_credential = local.root / 'raw-query.credential'
    reader_file = local.root / 'reader.access'
    result = data.run('auth', 'data-token', '--credential-file', str(reader_credential),
                      '--token-output', str(reader_file))
    assert reader_file.stat().st_mode & 0o777 == 0o600
    reader = reader_file.read_text(encoding='ascii').strip()
    assert reader not in result.stdout + result.stderr and result.stdout == ''
    assert request(connection(), schema_path, headers={'Authorization': f'Bearer {reader}'})[0] == 404
    if transport_check is not None:
        transport_check(reader_credential, tenant)
    base_rows = query(reader, 200, graph='raw', atom='edge(X,Y)')['rows']
    assert {(row['X'], row['Y']) for row in base_rows} == {('a', 'b'), ('b', 'c')}
    local.arm('wr.fact.update', tenant, owner)
    writer_credential = issue('query,insert,delete,update', 'raw')
    writer = post(exchange_path, writer_credential, 200)['access_token']
    writer_file = protected_file(local.root / 'writer.access', writer)
    append_only = post(exchange_path, issue('insert', 'raw'), 200)['access_token']
    append_file = protected_file(local.root / 'append-only.access', append_only)

    def mutate(action, batch, rows, token=writer_file, graph='raw', relation=True, error=None):
        contents = local.root / 'remote-mutation.csv'
        contents.write_text(rows, encoding='ascii')
        relation_args = ('--relation', 'edge', '--schema-version', '1') if relation else ()
        result = data.run('fact', action, '--tenant', tenant, '--graph', graph,
                          '--namespace', 'demo', *relation_args, '--batch-id', batch,
                          '--idempotency-key', batch, '--format', 'csv',
                          '--input', str(contents), token=token, ok=error is None)
        if error is not None:
            assert f'failed: {error}' in result.stderr, result.stderr
        return result.stdout

    def edge_rows(atom='edge(X,Y)'):
        return {(row['X'], row['Y'])
                for row in query(writer, 200, graph='raw', atom=atom)['rows']}

    initial = {('a', 'b'), ('b', 'c')}
    append = 'src,dst\nc,d\n'
    if writes:
        mutate('put', 'remote-put', append, token=reader_file,
               error='data_credential_operation_denied')
        mutate('put', 'remote-put', append, token=scoped, error='fact_auth_required')
        mutate('put', 'remote-put', append, graph='demo', error='data_credential_graph_denied')
        assert edge_rows() == initial
        assert 'replay=false' in mutate('put', 'remote-put', append)
        assert 'replay=true' in mutate('put', 'remote-put', append)
        mutate('put', 'remote-put', 'src,dst\nc,x\n', error='fact_batch_conflict')
        assert edge_rows() == initial | {('c', 'd')}

        update = 'op,src,dst\nretract,c,d\nassert,c,e\n'
        mutate('update', 'remote-update', update, token=append_file,
               error='data_credential_operation_denied')
        assert 'replay=false' in mutate('update', 'remote-update', update)
        assert edge_rows() == initial | {('c', 'e')}

        local.run('fact', 'schema', 'register', *base_graph, '--namespace', 'demo',
                  '--relation', 'extra', '--schema-version', '1',
                  '--columns', 'src:symbol,dst:symbol', token=scoped)
        update_graph = 'retract,edge,1,c,e\nassert,edge,1,c,f\nassert,extra,1,c,f\n'
        mutate('update', 'remote-graph-update', update_graph, token=append_file,
               relation=False, error='data_credential_operation_denied')
        assert 'replay=false' in mutate('update', 'remote-graph-update', update_graph, relation=False)
        assert 'replay=true' in mutate('update', 'remote-graph-update', update_graph, relation=False)
        mutate('update', 'remote-graph-update', update_graph.replace('extra,1,c,f', 'extra,1,c,g'),
               relation=False, error='fact_batch_conflict')
        assert edge_rows() == initial | {('c', 'f')}
        assert edge_rows('extra(X,Y)') == {('c', 'f')}

        assert 'replay=false' in mutate('retract', 'remote-retract', 'src,dst\nc,f\n')
        assert edge_rows() == initial
        guard = urlencode({'tenant': tenant, 'guard_timestamp': time.time_ns() // 1000,
                           'guard_loc_class': 'trusted', 'guard_risk': 0, 'namespace': 'demo',
                           'schema_version': '1', 'batch_id': 'bad-op',
                           'idempotency_key': 'bad-op', 'op': 'update'})
        assert post(f'/facts/{tenant}/raw/edge:append?{guard}', b'', 400,
                    writer)['error'] == 'invalid_fact_request'
        assert request(human_connection(), f'/facts/{tenant}/raw/edge:append', 'POST',
                       headers={'Authorization': f'Bearer {writer}'})[0] == 401
        local.run('tenant', 'data-credential', 'revoke', '--tenant', tenant,
                  '--id', json.loads(writer_credential)['credential_id'], token=owner)
        mutate('put', 'revoked-write', append, error='fact_auth_required')
    else:
        mutate('put', 'remote-put', append, error='not_found')
        assert edge_rows() == initial

    query_only = post(exchange_path, issue('query'), 200)['access_token']
    credential = issue('query,infer')
    result = post(exchange_path, credential, 200)
    assert set(result) == {'access_token'}, 'unexpected exchange fields'
    bearer = result['access_token']
    assert query(bearer, 200)['rows'] == [{'X': 'a', 'Y': 'b'}]
    assert query(query_only, 403)['error'] == 'data_credential_operation_denied'
    stored = query(query_only, 200, atom='edge(X,Y)', infer=False)
    assert stored['inferred'] is False and stored['rows'] == [{'X': 'a', 'Y': 'b'}], stored
    assert query(query_only, 403, scope=DEFAULT_TENANT, infer=False)['error'] == 'tenant_denied'
    assert query(bearer, 403, graph='other')['error'] == 'data_credential_graph_denied'
    assert query(bearer, 403, scope=DEFAULT_TENANT)['error'] == 'tenant_denied'
    assert query(scoped.read_text(encoding='ascii').strip(), 401)['error'] == 'datalog_auth_required'
    assert query(None, 401)['error'] == 'datalog_auth_required'
    assert request(human_connection(), f'/datalog/{tenant}/demo/query', 'POST',
                   headers={'Authorization': f'Bearer {bearer}'})[0] == 401
    for path in ('/auth/login', '/auth/refresh', '/tenants/create', '/decide',
                 f'/facts/{tenant}/demo/edge:repair', f'/facts/{tenant}/demo/edge:append/extra',
                 '/facts/restore/demo/edge:append',
                 f'/datalog/{tenant}/demo/query/extra', exchange_path + '/extra'):
        assert post(path, b'{}', 404, bearer)['error'] == 'not_found', path
    assert request(connection(), exchange_path)[0] == 404
    if service_fixture:
        assert request(connection(), f'/facts/{tenant}/raw/edge:forget', 'DELETE',
                       headers={'Authorization': f'Bearer {writer}'})[0] == 404

    local.run('tenant', 'data-credential', 'revoke', '--tenant', tenant,
              '--id', json.loads(credential)['credential_id'], token=owner)
    assert query(bearer, 401)['error'] == 'datalog_auth_required'
    assert post(exchange_path, credential, 401)['error'] == 'service_token_auth_required'

    if service_fixture:
        local.run('user', 'create', '--subject', 'service-admin', token=admin)
        local.run('policy', 'role-grant', '--subject', 'service-admin', '--role',
                  'wr.system_admin', '--scope', DEFAULT_TENANT, token=admin)
        manager = local.login('service-admin', local.enroll('service-admin', admin))[0]
        local.run('service-management', 'arm', token=manager)
        local.run('service-principal', 'create', '--subject', 'svc:fixture', '--tenant',
                  DEFAULT_TENANT, '--display-name', 'Service fixture', token=manager)
        local.run('service-credential', 'issue', '--subject', 'svc:fixture', '--tenant',
                  tenant, '--destination', 'service-escrow', '--expires-at-us',
                  str(time.time_ns() // 1000 + 3_600_000_000), token=manager)
        escrow = local.root / 'publication' / 'service-escrow'
        service_token = local.root / 'service.token'
        local.run('auth', 'service-token', '--credential-file', str(escrow),
                  '--token-output', str(service_token))
        assert query(service_token.read_text(encoding='ascii').strip(), 401)['error'] == 'datalog_auth_required'
        exported = json.loads(escrow.read_bytes())
        payload = {field: exported[field] for field in ('credential_id', 'credential_secret')}
        assert post(exchange_path, json.dumps(payload).encode(), 401)['error'] == 'service_token_auth_required'

        for _ in range(5):
            post(exchange_path, b'{}', 400)
        assert post(exchange_path, b'{}', 429)['error'] == 'service_token_rate_limited'
        assert request(local_connection(), exchange_path, 'POST', body=b'{}')[0] == 400


def verify_explicit_data_transport(root, cli, address, certs, backend_port, credential, tenant):
    def upstream():
        return http.client.HTTPConnection(address, backend_port, timeout=5)

    def exchange(workflow, name, ok=True):
        token = root / f'{name}.access'
        result = workflow.run('auth', 'data-token', '--credential-file', str(credential),
                              '--token-output', str(token), ok=ok)
        assert token.exists() == ok
        return token, result

    def verify_rows(workflow, token):
        result = workflow.run('datalog', 'query', '--tenant', tenant, '--graph', 'raw',
                              '--query', 'edge(X,Y)', token=token)
        assert {(row['X'], row['Y']) for row in json.loads(result.stdout)['rows']} == {
            ('a', 'b'), ('b', 'c')}
        return result

    plain_url = f'http://{address}:{backend_port}'
    exchange(Workflow(root, cli, plain_url, []), 'plain-refused', ok=False)
    plain = Workflow(root, cli, plain_url, ['--remote-tls=off'])
    token, result = exchange(plain, 'plaintext')
    assert f'credential or token travels unencrypted to {plain_url}' in result.stderr
    assert 'travels unencrypted' in verify_rows(plain, token).stderr

    if shutil.which('glib-compile-schemas') and shutil.which('gsettings'):
        settings_root = root / 'settings'
        schema_dir = settings_root / 'schemas'
        schema_dir.mkdir(parents=True)
        schema_source = Path(__file__).resolve().parents[1] / 'wyrelog' / 'wyctl'
        shutil.copyfile(schema_source / 'org.wyrelog.wyctl.gschema.xml',
                        schema_dir / 'org.wyrelog.wyctl.gschema.xml')
        subprocess.run(['glib-compile-schemas', '--strict', str(schema_dir)], check=True)
        env = dict(os.environ, GSETTINGS_SCHEMA_DIR=str(schema_dir),
                   GSETTINGS_BACKEND='keyfile', XDG_CONFIG_HOME=str(settings_root))
        env.pop('WYCTL_DISABLE_GSETTINGS', None)
        for key, value in (('daemon-url', plain_url), ('remote-tls', 'off')):
            subprocess.run(['gsettings', 'set', 'org.wyrelog.wyctl', key, f"'{value}'"],
                           env=env, check=True)
        args = ['auth', 'data-token', '--credential-file', str(credential),
                '--token-output', str(root / 'saved-plaintext.access')]
        result = subprocess.run([cli, *args], env=env, capture_output=True, text=True, timeout=10)
        assert result.returncode == 0 and 'travels unencrypted' in result.stderr, result.stderr
        result = subprocess.run([cli, '--daemon-url', plain_url, *args], env=env,
                                capture_output=True, text=True, timeout=10)
        assert result.returncode != 0 and 'invalid daemon URL' in result.stderr, result.stderr

    self_signed = certs / 'self-signed'
    with frontend(address, self_signed, upstream) as port:
        url = f'https://{address}:{port}'
        for options in ([], ['--remote-tls=off']):
            _, result = exchange(Workflow(root, cli, url, options),
                                 'untrusted-certificate', ok=False)
            assert '--remote-ca-file' in result.stderr
        trusted = Workflow(root, cli, url, ['--remote-ca-file', str(self_signed / 'server.pem')])
        token, result = exchange(trusted, 'private-ca')
        assert 'warning' not in result.stderr
        verify_rows(trusted, token)
        unchecked = Workflow(root, cli, url, ['--remote-tls-verify=off'])
        token, result = exchange(unchecked, 'unverified')
        assert f'server identity is not verified for {url}' in result.stderr
        assert 'identity is not verified' in verify_rows(unchecked, token).stderr
        rejected = unchecked.run('auth', 'login', '--subject', 'admin', ok=False)
        assert 'require a configured daemon URL and a data command' in rejected.stderr

    with frontend('127.0.0.1', self_signed, upstream) as port:
        wrong_name = Workflow(root, cli, f'https://127.0.0.1:{port}',
                              ['--remote-ca-file', str(self_signed / 'server.pem')])
        _, result = exchange(wrong_name, 'wrong-server-name', ok=False)
        assert '--remote-ca-file' in result.stderr

    hits = []
    class Receiver(QuietHandler):
        def do_POST(self):
            hits.append(self.path)
            self.send_error(400)

    with serve(address, Receiver) as receiver:
        receiver_url = f'http://{address}:{receiver}'
        exchange(Workflow(root, cli, receiver_url, []), 'plain-no-network', ok=False)
        class Redirect(QuietHandler):
            def do_POST(self):
                self.send_response(307)
                self.send_header('Location', f'{receiver_url}/auth/service-token')
                self.send_header('Content-Length', '0')
                self.end_headers()

        with serve(address, Redirect, self_signed) as source:
            redirect = Workflow(root, cli, f'https://{address}:{source}',
                                ['--remote-tls=off', '--remote-tls-verify=off'])
            exchange(redirect, 'downgrade', ok=False)
    assert not hits, hits


@contextmanager
def disposable_daemon(daemon, templates, root, mode, mode_args, port):
    key = root / 'policy.key'
    key.write_bytes(os.urandom(32))
    key.chmod(0o600)
    facts = root / 'facts'
    facts.mkdir(mode=0o700)
    for name in ('operations', 'publication'):
        (root / name).mkdir(mode=0o700)
    args = [daemon, '--listen-port', str(port), '--template-dir', templates,
            '--policy-db', str(root / 'policy.sqlite'),
            '--policy-keyprovider', 'file:' + str(key),
            '--audit-db', str(root / 'audit.duckdb'), '--fact-root', str(facts),
            '--operation-root', str(root / 'operations'),
            '--credential-publication-root', str(root / 'publication'),
            '--bootstrap-admin-subject', 'admin', '--bootstrap-admin-allow-skip-mfa',
            *mode_args]
    if mode is not None:
        args += ['--remote-human-mode', mode]
    log = root / 'daemon.log'
    if mode == 'dev-http':
        conf = root / 'production.conf'
        conf.write_text('[daemon]\nproduction=true\n', encoding='ascii')
        for production in (['--production'], ['--config', str(conf)]):
            failed = subprocess.run(args + production, capture_output=True, timeout=10)
            assert failed.returncode and b'incompatible with production' in failed.stderr
        data_on_http = subprocess.run(
            args + ['--remote-data-listen', '10.0.0.1:7888', '--check'],
            capture_output=True, timeout=10)
        assert data_on_http.returncode and b'remote data ingress requires tls' in data_on_http.stderr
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


def exercise(mode, daemon, cli, templates, root, certs, address, writes, plaintext_data=False):
    local_port = free_port('127.0.0.1')
    backend_port = free_port(address)
    backend_socket = root / 'upstream.sock'
    data_socket = root / 'data.sock'
    ca = certs / 'ca.pem'
    endpoint = str(backend_socket) if mode == 'proxy-unix' else f'{address}:{backend_port}'
    args = ['--remote-human-listen', endpoint]
    if mode in ('tls', 'proxy-mtls'):
        args += ['--remote-human-cert', str(certs / 'server.pem'),
                 '--remote-human-key', str(certs / 'server.key')]
    if mode == 'proxy-mtls':
        args += ['--remote-human-proxy-ca', str(ca),
                 '--remote-human-proxy-cert', str(certs / 'proxy.pem')]
    data_port = free_port(address)
    while data_port == backend_port:
        data_port = free_port(address)
    data_endpoint = str(data_socket) if mode == 'proxy-unix' else f'{address}:{data_port}'
    if mode == 'tls':
        config = root / 'data.conf'
        config.write_text(f'[daemon]\nremote_data_listen={data_endpoint}\n'
                          f'remote_data_writes={str(writes).lower()}\n'
                          + ('remote_data_tls=off\n' if plaintext_data else ''),
                          encoding='ascii')
        args += ['--config', str(config)]
        duplicate = subprocess.run([daemon, '--remote-human-mode', mode, *args,
                                    '--remote-data-listen', endpoint, '--check'],
                                   capture_output=True, timeout=10)
        assert duplicate.returncode and b'endpoints must be distinct' in duplicate.stderr
        no_endpoint = subprocess.run([daemon, '--remote-data-writes', '--check'],
                                     capture_output=True, timeout=10)
        assert no_endpoint.returncode and b'require a remote data endpoint' in no_endpoint.stderr
        invalid = root / 'invalid-writes.conf'
        invalid.write_text('[daemon]\nremote_data_writes=maybe\n', encoding='ascii')
        malformed = subprocess.run([daemon, '--config', str(invalid), '--check'],
                                   capture_output=True, timeout=10)
        assert malformed.returncode and b'remote_data_writes' in malformed.stderr
    elif mode != 'dev-http':
        args += ['--remote-data-listen', data_endpoint]
        if writes:
            args += ['--remote-data-writes']

    def connect(port, tls=True, identity=None):
        if not tls:
            return http.client.HTTPConnection(address, port, timeout=5)
        context = ssl.create_default_context(cafile=str(ca))
        if identity:
            context.load_cert_chain(certs / f'{identity}.pem', certs / f'{identity}.key')
        return http.client.HTTPSConnection(address, port, context=context, timeout=5)

    def sequence(public_port, data_public_port=None):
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
        data_check = None
        if data_public_port is not None:
            data_cli = Workflow(root, external_cli, f'https://{address}:{data_public_port}/',
                                options)
            transport_check = partial(verify_explicit_data_transport, root, external_cli,
                                      address, certs, data_port) if plaintext_data else None
            data_check = partial(verify_data_query, partial(connect, data_public_port),
                                 partial(connect, public_port),
                                 partial(http.client.HTTPConnection, '127.0.0.1', local_port, timeout=5),
                                 local, data_cli,
                                 service_fixture=mode == 'tls' and writes, writes=writes,
                                 transport_check=transport_check)
        remote.verify_lifecycle(admin_totp, partial(connect, public_port, tls), data_check)

    with disposable_daemon(daemon, templates, root, mode, args, local_port), ExitStack() as stack:
        if plaintext_data:
            raw = partial(connect, data_port, tls=False)
            assert request(raw(), '/auth/login', 'POST',
                           headers={'X-Forwarded-Proto': 'https'})[0] == 404
            assert request(raw(), '/profile/status')[0] == 404
            assert request(raw(), '/auth/service-token', 'POST', body=b'{}')[0] == 400
            assert 'uses plaintext HTTP and expects a TLS-terminating proxy' in (
                root / 'daemon.log').read_text(encoding='utf-8')
            local = Workflow(root, cli, f'http://127.0.0.1:{local_port}', [])
            assert 'remote_data_transport=plaintext' in local.run('profile', 'status').stdout
            data = stack.enter_context(frontend(address, certs, raw))
            sequence(backend_port, data)
        elif mode == 'proxy-unix':
            for path in (backend_socket, data_socket):
                assert path.stat().st_mode & 0o777 == 0o660
            assert request(UnixHTTP(backend_socket), '/healthz')[0] == 403
            assert request(UnixHTTP(backend_socket), '/healthz', headers={
                'X-Forwarded-Proto': 'https, https'})[0] == 403
            assert request(UnixHTTP(data_socket), '/auth/service-token', 'POST')[0] == 403
            human = stack.enter_context(frontend(address, certs, partial(UnixHTTP, backend_socket)))
            data = stack.enter_context(frontend(address, certs, partial(UnixHTTP, data_socket)))
            sequence(human, data)
        elif mode == 'proxy-mtls':
            assertion = {'X-Forwarded-Proto': 'https'}
            assert request(connect(backend_port, identity='proxy'), '/healthz')[0] == 403
            for port in (backend_port, data_port):
                for identity in (None, 'other'):
                    try:
                        request(connect(port, identity=identity), '/healthz',
                                headers=assertion)
                    except (OSError, http.client.HTTPException):
                        pass
                    else:
                        raise AssertionError('mTLS accepted an unauthorized peer')
            assert request(connect(data_port, identity='proxy'), '/auth/service-token', 'POST')[0] == 403
            human = stack.enter_context(frontend(address, certs,
                                                 partial(connect, backend_port, identity='proxy')))
            data = stack.enter_context(frontend(address, certs,
                                                partial(connect, data_port, identity='proxy')))
            sequence(human, data)
        else:
            sequence(backend_port, data_port if mode == 'tls' else None)
    if mode == 'proxy-unix':
        assert not backend_socket.exists() and not data_socket.exists()
    if mode == 'tls':
        data_only = root / 'data-only'
        data_only.mkdir(mode=0o700)
        data_only_args = ['--remote-data-listen', data_endpoint, '--remote-data-tls=off'] if (
            plaintext_data) else args[2:]
        with disposable_daemon(daemon, templates, data_only, None if plaintext_data else mode,
                               data_only_args, local_port):
            assert request(connect(data_port, tls=not plaintext_data), '/auth/service-token',
                           'POST', body=b'{}')[0] == 400
            assert request(connect(data_port, tls=not plaintext_data), '/auth/login', 'POST')[0] == 404
        if plaintext_data:
            for bad_args, error in (
                (['--remote-data-tls=off'], b'requires a remote data endpoint'),
                (['--remote-data-listen', data_endpoint, '--remote-data-tls=maybe'],
                 b'remote_data_tls must be on or off'),
                (['--remote-data-listen', '0.0.0.0:9999', '--remote-data-tls=off'],
                 b'specific non-loopback numeric IP and port'),
            ):
                bad = subprocess.run([daemon, *bad_args, '--check'], capture_output=True, timeout=10)
                assert bad.returncode and error in bad.stderr, bad.stderr


def exercise_data_mtls(daemon, cli, templates, root, certs, address):
    local_port = free_port('127.0.0.1')
    data_port = free_port(address)
    endpoint = f'{address}:{data_port}'
    ca = certs / 'ca.pem'
    args = ['--remote-data-listen', endpoint, '--remote-data-client-ca', str(ca),
            '--remote-data-trusted-proxies', address,
            '--remote-human-cert', str(certs / 'server.pem'),
            '--remote-human-key', str(certs / 'server.key')]
    for conflict in (['--remote-data-tls=off'], ['--remote-human-listen', endpoint]):
        failed = subprocess.run([daemon, '--remote-human-mode=tls', *args, *conflict, '--check'],
                                capture_output=True, timeout=10)
        assert failed.returncode and b'direct TLS on a data-only endpoint' in failed.stderr

    world_key = root / 'world.key'
    shutil.copyfile(certs / 'server.key', world_key)
    world_key.chmod(0o644)
    writable_cert = root / 'writable.pem'
    shutil.copyfile(certs / 'server.pem', writable_cert)
    writable_cert.chmod(0o666)
    linked_cert = root / 'linked.pem'
    linked_cert.symlink_to(certs / 'server.pem')
    for flag, path in (('--remote-human-key', world_key), ('--remote-human-cert', writable_cert),
                       ('--remote-human-cert', linked_cert)):
        bad = subprocess.run([daemon, '--remote-human-mode=tls', *args, flag, str(path),
                              '--check'], capture_output=True, timeout=10)
        assert bad.returncode and b'remote TLS file' in bad.stderr, bad.stderr

    def connect(identity=None, source=None):
        context = ssl.create_default_context(cafile=str(ca))
        if identity:
            context.load_cert_chain(certs / f'{identity}.pem', certs / f'{identity}.key')
        return http.client.HTTPSConnection(address, data_port, context=context, timeout=5,
                                           source_address=(source, 0) if source else None)

    with disposable_daemon(daemon, templates, root, 'tls', args, local_port):
        for identity in (None, 'server', 'self-signed/client'):
            try:
                request(connect(identity), '/auth/service-token', 'POST', body=b'{}')
            except (OSError, http.client.HTTPException):
                pass
            else:
                raise AssertionError(f'direct mTLS accepted client identity {identity}')
        assert request(connect('proxy'), '/auth/login', 'POST')[0] == 404
        assert request(connect('proxy'), '/auth/service-token', 'POST', body=b'{}')[0] == 400
        assert request(connect('unrestricted'), '/auth/service-token', 'POST', body=b'{}')[0] == 400

        local = Workflow(root, cli, f'http://127.0.0.1:{local_port}', [])
        assert 'remote_data_transport=mtls' in local.run('profile', 'status').stdout
        admin_bootstrap = root / 'bootstrap.access'
        local.run('auth', 'login', '--subject', 'admin', '--tenant', DEFAULT_TENANT,
                  '--skip-mfa', '--token-output', str(admin_bootstrap),
                  '--refresh-token-output', str(root / 'bootstrap.refresh'))
        admin = local.login('admin', local.enroll('admin', admin_bootstrap))[0]
        local.run('user', 'create', '--subject', 'alice', token=admin)
        alice_totp = local.enroll('alice', admin)
        local.run('policy', 'permission-grant', '--subject', 'alice', '--perm',
                  'wr.tenant.create', '--scope', DEFAULT_TENANT, token=admin)
        local.arm('wr.tenant.create', DEFAULT_TENANT, admin)
        owner = local.login('alice', alice_totp)[0]
        tenant = 'alice-mtls'
        local.run('tenant', 'create', '--name', tenant, token=owner)
        for permission in ('wr.graph.manage', 'wr.schema.manage', 'wr.fact.append',
                           'wr.datalog.query', 'wr.fact.read'):
            local.arm(permission, tenant, owner)
        scoped = local.login('alice', alice_totp, tenant)[0]
        target = ('--tenant', tenant, '--graph', 'raw')
        edge = ('--namespace', 'demo', '--relation', 'edge', '--schema-version', '1')
        local.run('graph', 'create', *target, token=scoped)
        local.run('fact', 'schema', 'register', *target, *edge,
                  '--columns', 'src:symbol,dst:symbol', token=scoped)
        rows = root / 'edges.tsv'
        rows.write_text('src\tdst\na\tb\n', encoding='ascii')
        local.run('fact', 'put', *target, *edge, '--batch-id', 'mtls-row', '--idempotency-key',
                  'mtls-row', '--format', 'tsv', '--input', str(rows), token=scoped)
        credential = root / 'data.credential'
        local.run('tenant', 'data-credential', 'issue', *target, '--ops', 'query',
                  '--expires-in', '1h', '--output', str(credential), token=owner)
        status, body = request(connect('proxy'), '/auth/service-token', 'POST',
                               body=credential.read_bytes(),
                               headers={'Content-Type': 'application/json'})
        assert status == 200
        token = json.loads(body)['access_token']
        query = urlencode({'tenant': tenant, 'guard_timestamp': time.time_ns() // 1000,
                           'guard_loc_class': 'trusted', 'guard_risk': 0})
        route = f'/datalog/{tenant}/raw/query?{query}'
        data = b'{"query":"edge(X,Y)"}'
        assert request(connect('proxy'), route, 'POST', body=data)[0] == 401
        status, body = request(connect('proxy'), route, 'POST', body=data,
                               headers={'Authorization': f'Bearer {token}',
                                        'Content-Type': 'application/json'})
        assert status == 200 and json.loads(body)['rows'] == [{'X': 'a', 'Y': 'b'}]

        def forwarded_query(source_header, token, peer=None, response_headers=None):
            headers = {'Content-Type': 'application/json', 'X-Forwarded-For': source_header}
            if token is not None:
                headers['Authorization'] = f'Bearer {token}'
            return request(connect('proxy', peer), route, 'POST', body=data,
                           headers=headers, response_headers=response_headers)

        trusted_source = '192.0.2.40'
        assert forwarded_query(trusted_source, token)[0] == 200
        assert forwarded_query('192.0.2.41, 192.0.2.42', token)[0] == 200
        assert forwarded_query('192.0.2.43', token, peer='127.0.0.1')[0] == 200
        assert request(connect('proxy'), '/auth/service-token', 'POST',
                       body=credential.read_bytes(), headers={
                           'Content-Type': 'application/json',
                           'X-Forwarded-For': trusted_source})[0] == 200

        local.run('user', 'create', '--subject', 'auditor', token=admin)
        local.run('policy', 'role-grant', '--subject', 'auditor', '--role', 'wr.auditor',
                  '--scope', DEFAULT_TENANT, token=admin)
        auditor = local.login('auditor', local.enroll('auditor', admin))[0]
        for action in ('data_token_exchange', 'data_token_use'):
            result = local.run('audit', 'query', '--filter', f'action={action}',
                               '--limit', '30', token=auditor)
            reasons = [event['deny_reason'] for event in json.loads(result.stdout)]
            assert any(f'peer={address};source={trusted_source}' in item for item in reasons), reasons
            assert any(f'peer={address};source={address}' in item for item in reasons), reasons
            if action == 'data_token_use':
                assert any('peer=127.0.0.1;source=127.0.0.1' in item for item in reasons), reasons
                assert all('source=192.0.2.41' not in item and 'source=192.0.2.43' not in item
                           for item in reasons), reasons

        retry_headers = {}
        assert forwarded_query('192.0.2.190', None)[0] == 401

        for _ in range(180):
            retry_headers.clear()
            status, _ = forwarded_query('192.0.2.191', None, response_headers=retry_headers)
            if status == 429:
                break
            assert status == 401, status
        assert status == 429 and int(retry_headers['Retry-After']) > 0
        assert forwarded_query('192.0.2.192', None)[0] == 401

        def rejected_exchange(candidate_id, source, response_headers=None):
            payload = json.loads(credential.read_bytes())
            payload['credential_id'] = 'wdc_0ujtsYcgvSTl8PAuAdqWYSMnLO' + candidate_id
            return request(connect('proxy'), '/auth/service-token', 'POST',
                           body=json.dumps(payload).encode(),
                           headers={'Content-Type': 'application/json', 'X-Forwarded-For': source},
                           response_headers=response_headers)[0]

        for suffix in '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ':
            retry_headers.clear()
            status = rejected_exchange(suffix, '192.0.2.193', retry_headers)
            if status == 429:
                break
            assert status == 401, status
        assert status == 429 and int(retry_headers['Retry-After']) > 0
        assert rejected_exchange('z', '192.0.2.194') == 401



def main():
    daemon, cli, templates, *only_modes = sys.argv[1:]
    address = remote_address()
    if address is None or shutil.which('openssl') is None:
        print('requires a non-loopback private IPv4 address and openssl')
        return 77
    modes = only_modes or ['tls', 'tls-readonly', 'data-plaintext', 'proxy-unix', 'proxy-mtls', 'data-mtls', 'dev-http']
    with tempfile.TemporaryDirectory(prefix='wyrelog-human-') as directory:
        root = Path(directory)
        certificates(root, address)
        check_client_tls(root, cli, address)
        for mode in modes:
            state = root / mode
            state.mkdir(mode=0o700)
            if mode == 'data-mtls':
                exercise_data_mtls(daemon, cli, templates, state, root, address)
                print('data-mtls: authenticated TLS and scoped credential query passed', flush=True)
                continue
            transport = 'tls' if mode in ('tls-readonly', 'data-plaintext') else mode
            exercise(transport, daemon, cli, templates, state, root, address,
                     writes=mode not in ('dev-http', 'tls-readonly'),
                     plaintext_data=mode == 'data-plaintext')
            print(f'{mode}: remote MFA and human lifecycle passed', flush=True)
    return 0


if __name__ == '__main__':
    sys.exit(main())
