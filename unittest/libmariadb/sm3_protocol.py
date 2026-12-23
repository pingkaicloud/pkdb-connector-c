#!/usr/bin/env python3
# Copyright (C) 2026 PingCAP. SPDX-License-Identifier: GPL-2.0-only
"""SM3 wire-contract tests over real, locally verified TLS; no database needed.

All passwords and expected digests are public vectors. Failure output never
includes received packets, subprocess output, or library exception messages.
"""
import argparse
import concurrent.futures
import datetime
import ipaddress
import os
from pathlib import Path
import socket
import ssl
import struct
import subprocess
import sys
import tempfile

sys.dont_write_bytecode = True

SCRAMBLE = b"12345678abcdefghijkl"
OK = b"\0\0\0\x02\0\0\0"
DENIED = b"\xff\x15\x04#28000Access denied by auth fixture"
CLIENT_SSL = 0x0800
PLUGIN = b"tidb_sm3_password"
VERIFY_OK = 0
VERIFY_TRUST = 1
VERIFY_HOST = 2
VERIFY_PERIOD = 8
VECTORS = {
    "abc": (b"abc", bytes.fromhex(
        "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0")),
    "utf8": ("平凯-test-123".encode("utf-8"), bytes.fromhex(
        "d05c09af79741b63082069bc7e7c1b7615c6236282f757c3ab0bf73ba5ee3697")),
    "empty": (b"", b"\0"),
}


def check(condition, message):
    if not condition:
        raise AssertionError(message)


def receive_exact(conn, size):
    data = bytearray()
    while len(data) < size:
        part = conn.recv(size - len(data))
        if not part:
            raise EOFError("peer closed during fixture exchange")
        data.extend(part)
    return bytes(data)


def receive_packet(conn, sequence):
    header = receive_exact(conn, 4)
    check(header[3] == sequence, "unexpected packet sequence")
    length = int.from_bytes(header[:3], "little")
    check(length <= 16384, "unexpected packet length")
    return receive_exact(conn, length)


def send_packet(conn, sequence, payload):
    conn.sendall(len(payload).to_bytes(3, "little") + bytes([sequence]) + payload)


def greeting(plugin, tls):
    # LONG_PASSWORD | LONG_FLAG | PROTOCOL_41 | TRANSACTIONS |
    # SECURE_CONNECTION | PLUGIN_AUTH. Do not advertise MariaDB extensions.
    capabilities = 0x0008A205 | (CLIENT_SSL if tls else 0)
    return (b"\x0a8.0.0-auth-fixture\0" + struct.pack("<I", 1) +
            SCRAMBLE[:8] + b"\0" + struct.pack("<H", capabilities & 0xFFFF) +
            b"\x2d\x02\0" + struct.pack("<H", capabilities >> 16) +
            b"\x15" + b"\0" * 10 + SCRAMBLE[8:] + b"\0" + plugin + b"\0")


def certificates(directory):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

    now = datetime.datetime.now(datetime.timezone.utc)
    ca_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "SM3 fixture CA")])
    ca = (x509.CertificateBuilder().subject_name(ca_name).issuer_name(ca_name)
          .public_key(ca_key.public_key()).serial_number(x509.random_serial_number())
          .not_valid_before(now - datetime.timedelta(days=1))
          .not_valid_after(now + datetime.timedelta(days=2))
          .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
          .sign(ca_key, hashes.SHA256()))
    (directory / "ca.pem").write_bytes(ca.public_bytes(serialization.Encoding.PEM))
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    key_path = directory / "key.pem"
    key_path.write_bytes(key.private_bytes(serialization.Encoding.PEM,
                         serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
    key_path.chmod(0o600)
    contexts = {}
    for name in ("valid", "wrong_host", "expired"):
        address = "127.0.0.2" if name == "wrong_host" else "127.0.0.1"
        end = now - datetime.timedelta(hours=1) if name == "expired" else now + datetime.timedelta(days=1)
        cert = (x509.CertificateBuilder()
                .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "fixture.invalid")]))
                .issuer_name(ca_name).public_key(key.public_key())
                .serial_number(x509.random_serial_number())
                .not_valid_before(now - datetime.timedelta(days=1)).not_valid_after(end)
                .add_extension(x509.SubjectAlternativeName([
                    x509.IPAddress(ipaddress.ip_address(address))]), critical=False)
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .sign(ca_key, hashes.SHA256()))
        cert_path = directory / (name + ".pem")
        cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.num_tickets = 0
        context.load_cert_chain(cert_path, key_path)
        contexts[name] = context
    return contexts


def initial_auth(response):
    check(len(response) >= 34, "short handshake response")
    position = response.index(b"\0", 32) + 1
    size = response[position]
    return response[position + 1:position + 1 + size]


def rejected(conn):
    try:
        first = conn.recv(1)
        if first:
            # mysql_close sends COM_QUIT after a failed change_user on an
            # otherwise established connection. It carries no credentials.
            check(first + receive_exact(conn, 3) == b"\x01\0\0\0" and
                  receive_exact(conn, 1) == b"\x01",
                  "SM3 credentials sent on rejected channel")
    except (ssl.SSLEOFError, ConnectionResetError):
        pass


def finish(conn, response, sequence, case):
    expected = VECTORS[case.get("password", "abc")][1]
    password = VECTORS[case.get("password", "abc")][0]
    if case.get("mismatch"):
        # Client requested MYSQL_DEFAULT_AUTH=tidb_sm3_password against a
        # native greeting, so initial handshake carries empty auth data.
        check(initial_auth(response) == b"", "expected empty initial auth on mismatch")
        check(PLUGIN + b"\0" in response, "expected tidb_sm3_password plugin name")
    if case.get("change_user"):
        check(initial_auth(response) == expected, "initial SM3 response mismatch")
        send_packet(conn, sequence, OK)
        request = receive_packet(conn, 0)
        check(request[:1] == b"\x11", "expected COM_CHANGE_USER")
        if case.get("default_auth") == "tidb_sm3_password":
            check(PLUGIN + b"\0" in request, "expected tidb_sm3_password in COM_CHANGE_USER")
        sequence = 1
    if case.get("switch") or case.get("change_user") or case.get("mismatch"):
        send_packet(conn, sequence, b"\xfe" + PLUGIN + b"\0" + SCRAMBLE[::-1] + b"\0")
        digest = receive_packet(conn, sequence + 1)
        sequence += 2
    else:
        digest = initial_auth(response)
    check(digest == expected, "SM3 response differs from public vector")
    if case.get("full"):
        send_packet(conn, sequence, b"\x01\x04")
        plain = receive_packet(conn, sequence + 1)
        check(plain == password + b"\0", "full authentication response mismatch")
        sequence += 2
    if case.get("close"):
        return
    send_packet(conn, sequence, case.get("reply", OK))
    # Consume COM_QUIT or EOF without putting packets in diagnostics.
    conn.recv(1024)


def serve(listener, case, contexts):
    native = (case.get("switch") or case.get("change_switch_reject") or
              case.get("mismatch") or case.get("native_greeting"))
    plugin = b"mysql_native_password" if native else PLUGIN
    tls = case.get("tls", True)
    # When default_auth=tidb_sm3_password, client rejects before sending
    # HandshakeResponse41 even if the server greeted mysql_native_password.
    client_starts_sm3 = (not native) or case.get("default_auth") == "tidb_sm3_password"
    with listener.accept()[0] as conn:
        conn.settimeout(8)
        send_packet(conn, 0, greeting(plugin, tls))
        if not tls:
            if not client_starts_sm3 and (case.get("switch") or case.get("change_switch_reject")):
                receive_packet(conn, 1)
                sequence = 2
                if case.get("change_switch_reject"):
                    send_packet(conn, sequence, OK)
                    check(receive_packet(conn, 0)[:1] == b"\x11", "expected change user")
                    sequence = 1
                send_packet(conn, sequence, b"\xfe" + PLUGIN + b"\0" + SCRAMBLE + b"\0")
            rejected(conn)
            return
        request = receive_packet(conn, 1)
        check(len(request) == 32, "missing SSLRequest")
        context = contexts[case.get("certificate", "valid")]
        with context.wrap_socket(conn, server_side=True) as secure:
            check(secure.version() in ("TLSv1.2", "TLSv1.3"), "unexpected TLS version")
            if case.get("reject") and client_starts_sm3:
                rejected(secure)
                return
            response = receive_packet(secure, 2)
            if case.get("reject"):
                sequence = 3
                if case.get("change_switch_reject"):
                    send_packet(secure, sequence, OK)
                    check(receive_packet(secure, 0)[:1] == b"\x11", "expected change user")
                    sequence = 1
                if case.get("unterminated_switch"):
                    send_packet(secure, sequence, b"\xfe" + PLUGIN)
                else:
                    send_packet(secure, sequence, b"\xfe" + PLUGIN + b"\0" + SCRAMBLE + b"\0")
                rejected(secure)
                return
            finish(secure, response, 3, case)


def run_case(args, name, case, directory, contexts):
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        listener.settimeout(8)
        with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
            server = pool.submit(serve, listener, case, contexts)
            operation = "change_user" if case.get("change_user") or case.get("change_switch_reject") else "connect"
            mode = case.get("mode", "strict")
            ca = "none" if case.get("untrusted") else str(directory / "ca.pem")
            plugin_dir = str(directory / "empty-plugins") if case.get("missing_plugin") else args.plugin_dir
            default_auth = case.get("default_auth", "none")
            env = dict(os.environ)
            if case.get("crypto_unavailable"):
                env["OPENSSL_CONF"] = str(directory / "null-provider.cnf")
            result = subprocess.run([args.client, str(listener.getsockname()[1]), mode,
                                     ca, plugin_dir, operation,
                                     case.get("password", "abc"), default_auth],
                                    capture_output=True, text=True, timeout=12, env=env)
            server.result(timeout=10)
    check(result.returncode == 0, "client process failed")
    fields = result.stdout.split()
    check(len(fields) == 7, "unexpected client result format")
    connected, success, errno, state, cipher, leaked, verify_status = fields
    expected_errno = case.get("errno", 0)
    check(int(errno) == expected_errno, f"expected errno {expected_errno}, got {int(errno)}")
    check(state == case.get("state", "HY000" if expected_errno else "00000"), "unexpected SQLSTATE")
    check(int(success) == (expected_errno == 0), "unexpected API result")
    check(int(connected) == case.get("connected", not expected_errno or operation == "change_user"),
          "unexpected initial result")
    check(leaked == "0", "public test credential appeared in error")
    if "verify_status" in case:
        check(int(verify_status) == case["verify_status"],
              f"expected verify_status {case['verify_status']}, got {int(verify_status)}")
    elif expected_errno == 0:
        check(int(verify_status) == VERIFY_OK, "expected VERIFY_OK on success")
    print(f"PASS {name}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--client", required=True)
    parser.add_argument("--plugin-dir", required=True)
    parser.add_argument("--dynamic", action="store_true")
    parser.add_argument("--openssl3", action="store_true")
    args = parser.parse_args()
    cases = {}
    for operation in ("connect", "switch", "change_user"):
        for password in VECTORS:
            for full in (False, True):
                cases[f"{operation}_{password}_{'full' if full else 'ok'}"] = {
                    operation: True, "password": password, "full": full}
        cases[f"{operation}_denied"] = {operation: True, "reply": DENIED,
                                          "errno": 1045, "state": "28000"}
        for response_name, reply in (("03", b"\x01\x03"), ("unknown", b"\x01\x05"),
                                     ("truncated", b"\x01"), ("extra", b"\x01\x04\0"),
                                     ("bare04", b"\x04"), ("short_ok", b"\0")):
            cases[f"{operation}_{response_name}"] = {operation: True, "reply": reply, "errno": 2027}
        cases[f"{operation}_full_denied"] = {operation: True, "full": True, "reply": DENIED,
                                               "errno": 1045, "state": "28000"}
        cases[f"{operation}_full_malformed"] = {operation: True, "full": True,
                                                  "reply": b"\x01\x04", "errno": 2027}
        cases[f"{operation}_peer_closed"] = {operation: True, "close": True, "errno": 2013}
        # An OK header and minimum length alone do not validate its counters.
        # Repeat after full-auth so both SM3 completion paths use the parser.
        for full in (False, True):
            for field, prefix in (("affected", b""), ("insert", b"\0")):
                for marker in (b"\xfb", b"\xff"):
                    reply = b"\0" + prefix + marker + b"\0" * (5 - len(prefix))
                    cases[f"{operation}_{full}_{field}_{marker.hex()}"] = {
                        operation: True, "full": full, "reply": reply, "errno": 2027}
            for name, value in (("16bit", b"\xfc\xfb\0"),
                                ("24bit", b"\xfd\xff\xff\xff"),
                                ("64bit", b"\xfe\x01\0\0\0\x01\0\0\0")):
                reply = b"\0" + value + value + b"\x02\0\0\0"
                cases[f"{operation}_{full}_ok_{name}"] = {
                    operation: True, "full": full, "reply": reply}
                # Keep the seven-byte SM3 OK-header gate satisfied, then cut
                # every counter/status/warning boundary in the real parser.
                for cut in range(7, len(reply)):
                    cases[f"{operation}_{full}_ok_{name}_cut_{cut}"] = {
                        operation: True, "full": full, "reply": reply[:cut], "errno": 2027}

    # Explicit MYSQL_DEFAULT_AUTH=tidb_sm3_password coverage (direct, mismatch, change_user).
    for password in VECTORS:
        for full in (False, True):
            suffix = "full" if full else "ok"
            cases[f"default_auth_direct_{password}_{suffix}"] = {
                "default_auth": "tidb_sm3_password", "password": password, "full": full}
            cases[f"default_auth_mismatch_{password}_{suffix}"] = {
                "default_auth": "tidb_sm3_password", "mismatch": True,
                "password": password, "full": full}
            cases[f"default_auth_change_user_{password}_{suffix}"] = {
                "default_auth": "tidb_sm3_password", "change_user": True,
                "password": password, "full": full}

    cases.update({
        "no_tls": {"tls": False, "errno": 2026},
        "no_tls_permissive": {"tls": False, "mode": "permissive", "errno": 2026},
        "switch_no_tls": {"tls": False, "switch": True, "mode": "permissive", "errno": 2026},
        "change_no_tls": {"tls": False, "change_switch_reject": True, "mode": "permissive", "errno": 2026},
        "untrusted": {"untrusted": True, "reject": True, "errno": 2026, "verify_status": VERIFY_TRUST},
        "wrong_host": {"certificate": "wrong_host", "reject": True, "errno": 2026, "verify_status": VERIFY_HOST},
        "expired": {"certificate": "expired", "reject": True, "errno": 2026, "verify_status": VERIFY_PERIOD},
        "verification_disabled": {"mode": "permissive", "reject": True, "errno": 2026},
        "switch_verification_disabled": {"switch": True, "mode": "permissive", "reject": True, "errno": 2026},
        "change_verification_disabled": {"change_switch_reject": True, "mode": "permissive", "reject": True, "errno": 2026},
        "switch_wrong_host": {"switch": True, "certificate": "wrong_host", "reject": True,
                              "errno": 2026, "verify_status": VERIFY_HOST},
        "change_wrong_host": {"change_switch_reject": True, "certificate": "wrong_host", "reject": True,
                              "errno": 2026, "verify_status": VERIFY_OK},
        "switch_untrusted": {"switch": True, "untrusted": True, "mode": "permissive", "reject": True, "errno": 2026},
        "change_untrusted": {"change_switch_reject": True, "untrusted": True, "mode": "permissive", "reject": True, "errno": 2026},
        "default_auth_no_tls": {"default_auth": "tidb_sm3_password", "native_greeting": True,
                                "tls": False, "mode": "permissive", "errno": 2026},
        "default_auth_wrong_host": {"default_auth": "tidb_sm3_password", "native_greeting": True,
                                    "certificate": "wrong_host", "reject": True,
                                    "errno": 2026, "verify_status": VERIFY_HOST},
        "default_auth_verification_disabled": {"default_auth": "tidb_sm3_password", "native_greeting": True,
                                               "mode": "permissive", "reject": True, "errno": 2026},
        "switch_unterminated_auth_switch": {"switch": True, "reject": True,
                                            "unterminated_switch": True, "errno": 2027},
        "change_unterminated_auth_switch": {"change_switch_reject": True, "reject": True,
                                            "unterminated_switch": True, "errno": 2027},
    })
    if args.dynamic:
        cases.update({
            "missing_plugin": {"tls": False, "missing_plugin": True, "errno": 2059},
            "switch_missing_plugin": {"tls": False, "switch": True, "mode": "permissive", "missing_plugin": True, "errno": 2059},
            "change_missing_plugin": {"tls": False, "change_switch_reject": True, "mode": "permissive", "missing_plugin": True, "errno": 2059},
        })
    if args.openssl3:
        cases["crypto_unavailable"] = {"tls": False, "crypto_unavailable": True, "errno": 2061}
    failures = 0
    with tempfile.TemporaryDirectory(prefix="pingkai-sm3-") as path:
        directory = Path(path)
        (directory / "empty-plugins").mkdir()
        (directory / "null-provider.cnf").write_text(
            "openssl_conf=init\n[init]\nproviders=providers\n"
            "[providers]\nnull=null_provider\n[null_provider]\nactivate=1\n")
        contexts = certificates(directory)
        for name, case in cases.items():
            try:
                run_case(args, name, case, directory, contexts)
            except Exception as error:
                reason = str(error) if type(error) is AssertionError else type(error).__name__
                print(f"FAIL {name}: {reason}", flush=True)
                failures += 1
    return bool(failures)


if __name__ == "__main__":
    sys.exit(main())
