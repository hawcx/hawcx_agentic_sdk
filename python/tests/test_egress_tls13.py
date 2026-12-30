"""TLS 1.3 only (ADR-0140 D-140-5): every client this package builds."""
from __future__ import annotations

import asyncio
import os
import queue
import socket
import ssl
import subprocess
import tempfile
import threading
import unittest
from unittest import mock

import pytest
from egress_broker import FakeBroker, relay_handler
from hawcx_haap import egress, submit


def _cert(tmp):
    cert, key = os.path.join(tmp, "c.pem"), os.path.join(tmp, "k.pem")
    subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
         "-keyout", key, "-out", cert, "-subj", "/CN=localhost",
         "-addext", "subjectAltName=DNS:localhost,IP:127.0.0.1"],
        check=True, capture_output=True,
    )
    return cert, key


class _Server:
    """A localhost TLS server pinned to one version; records each handshake."""

    def __init__(self, cert, key, version):
        self._ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self._ctx.load_cert_chain(cert, key)
        self._ctx.minimum_version = self._ctx.maximum_version = version
        self._sock = socket.create_server(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self.results = queue.Queue()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                raw, _ = self._sock.accept()
            except OSError:
                return
            raw.settimeout(5)
            try:
                with self._ctx.wrap_socket(raw, server_side=True) as tls:
                    self.results.put(tls.version())
                    tls.recv(65536)
                    tls.sendall(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}"
                    )
            except OSError as exc:
                self.results.put(f"refused: {exc}")

    def close(self):
        self._sock.close()


class _Tls(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tmp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(tmp.cleanup)
        cls.cert, cls.key = _cert(tmp.name)
        # Every default context built from here on trusts the throwaway cert.
        env = mock.patch.dict(os.environ, {"SSL_CERT_FILE": cls.cert})
        env.start()
        cls.addClassCleanup(env.stop)

    def check(self, connect):
        """`connect(url)` is refused by a TLS 1.2 peer and completes with a 1.3 one."""
        for version, ok in ((ssl.TLSVersion.TLSv1_2, False), (ssl.TLSVersion.TLSv1_3, True)):
            server = _Server(self.cert, self.key, version)
            self.addCleanup(server.close)
            url = f"https://127.0.0.1:{server.port}/"
            if ok:
                connect(url)
                self.assertEqual(server.results.get(timeout=5), "TLSv1.3")
            else:
                with self.assertRaises(Exception):  # noqa: B017 - per-library types
                    connect(url)
                self.assertIn("unsupported protocol", server.results.get(timeout=5))


class Clients(_Tls):
    def brokered(self, call):
        """Run `call(socket_path, url)` behind a relaying fake broker."""
        if not hasattr(socket, "AF_UNIX"):
            self.skipTest("the fake egress broker is UNIX-domain-socket only")

        def connect(url):
            port = int(url.rsplit(":", 1)[1].strip("/"))
            with FakeBroker(relay_handler("127.0.0.1", port)) as broker:
                call(broker.path, url)

        self.check(connect)

    def _sync(self, flavor, **kw):
        def call(path, url):
            with egress.client(socket_path=path, flavor=flavor, timeout=5.0, **kw) as c:
                assert c.get(url).status_code == 200

        self.brokered(call)

    def test_stdlib_client(self):
        self._sync("stdlib")
        self._sync("stdlib", verify=self.cert)
        self._sync("stdlib", verify=ssl.create_default_context(cafile=self.cert))

    def test_httpx_clients(self):
        for flavor in ("httpx", "httpx2"):
            pytest.importorskip(flavor)
            self._sync(flavor)
            self._sync(flavor, verify=ssl.create_default_context(cafile=self.cert))

            def call(path, url, flavor=flavor):
                async def run():
                    async with egress.async_client(
                        socket_path=path, flavor=flavor, timeout=5.0
                    ) as c:
                        assert (await c.get(url)).status_code == 200

                asyncio.run(run())

            self.brokered(call)

    def test_requests_session(self):
        def call(path, url):
            session = egress.requests_session(socket_path=path)
            session.trust_env = False
            assert session.get(url, verify=self.cert, timeout=5).status_code == 200

        self.brokered(call)

    def test_tls_context(self):
        self.assertEqual(
            egress.tls_context(cafile=self.cert).minimum_version, ssl.TLSVersion.TLSv1_3
        )

    def test_submit_opener(self):
        submit._TLS.load_verify_locations(self.cert)
        self.check(lambda url: submit._NO_REDIRECT_OPENER.open(url, timeout=5).read())


if __name__ == "__main__":
    unittest.main()
