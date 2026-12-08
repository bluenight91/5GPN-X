#!/usr/bin/env python3
"""Unit tests for /api/api-allow, /api/failover, and /api/rotate-token."""
import http.client
import importlib.util
import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
API_PATH = os.path.join(ROOT, "lib", "api-server.py")


def load_api():
    spec = importlib.util.spec_from_file_location("api_server_ops_test", API_PATH)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestApiOpsEndpoints(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.api = load_api()
        self.api.TOKEN = "test-token-1234567890"
        self.api.CONF_DIR = self.tmp.name
        self.api.PGW_DIR = self.tmp.name
        self.api.ALLOW_FILE = os.path.join(self.tmp.name, "api-allow.list")
        self.api._allow_cache["mtime"] = None
        self.api._allow_cache["nets"] = []
        with open(os.path.join(self.tmp.name, "api.env"), "w", encoding="utf-8") as fh:
            fh.write("API_BIND=127.0.0.1\nAPI_PORT=8444\nAPI_TOKEN=test-token-1234567890\n")
        self.srv = ThreadingHTTPServer(("127.0.0.1", 0), self.api.Handler)
        self.port = self.srv.server_address[1]
        self.thread = threading.Thread(target=self.srv.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.tmp.cleanup()

    def _req(self, method, path, body=None, token=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=5)
        headers = {"Authorization": f"Bearer {token or self.api.TOKEN}"}
        raw = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            raw = json.dumps(body).encode("utf-8")
        conn.request(method, path, body=raw, headers=headers)
        resp = conn.getresponse()
        data = json.loads(resp.read().decode("utf-8"))
        conn.close()
        return resp.status, data

    def test_api_allow_get_and_post_validation(self):
        with open(self.api.ALLOW_FILE, "w", encoding="utf-8") as fh:
            fh.write("# comment\n203.0.113.10/32\n")
        st, d = self._req("GET", "/api/api-allow")
        self.assertEqual(st, 200)
        self.assertEqual(d["entries"], ["203.0.113.10/32"])
        self.assertEqual(d["your_ip"], "127.0.0.1")

        st, d = self._req("POST", "/api/api-allow", {"action": "add", "cidr": "not-a-cidr"})
        self.assertEqual(st, 400)
        self.assertFalse(d["ok"])

        with mock.patch.object(self.api, "ctl", return_value=(True, "added")) as m_ctl:
            st, d = self._req("POST", "/api/api-allow", {"action": "add", "cidr": "10.0.0.0/8"})
        self.assertEqual(st, 200)
        self.assertTrue(d["ok"])
        m_ctl.assert_called_once_with("--api-allow", "add", "10.0.0.0/8", timeout=30)

    def test_failover_get_and_post(self):
        with open(os.path.join(self.tmp.name, "failover.enabled"), "w", encoding="utf-8") as fh:
            fh.write("")
        with open(os.path.join(self.tmp.name, "failover.env"), "w", encoding="utf-8") as fh:
            fh.write('FAILOVER_ORDER="JP,HK,SG"\n')
        with mock.patch.object(self.api, "run", return_value=(True, "active")), \
             mock.patch.object(self.api, "ctl", return_value=(True, "failover: enabled")):
            st, d = self._req("GET", "/api/failover")
        self.assertEqual(st, 200)
        self.assertTrue(d["enabled"])
        self.assertTrue(d["timer_active"])
        self.assertEqual(d["order"], "JP,HK,SG")

        st, d = self._req("POST", "/api/failover", {"action": "order", "order": "smart,JP"})
        self.assertEqual(st, 400)

        with mock.patch.object(self.api, "ctl", return_value=(True, "ok")) as m_ctl:
            st, d = self._req("POST", "/api/failover", {"action": "order", "order": "JP, HK"})
        self.assertEqual(st, 200)
        m_ctl.assert_called_once_with("--failover", "order", "JP,HK", timeout=60)

    def test_rotate_token_writes_mode_600_and_updates_memory(self):
        timer_mock = mock.MagicMock()
        with mock.patch.object(self.api.threading, "Timer", return_value=timer_mock) as m_timer:
            st, d = self._req("POST", "/api/rotate-token", {})
        self.assertEqual(st, 200)
        self.assertTrue(d["ok"])
        new_tok = d["token"]
        self.assertEqual(len(new_tok), 48)
        self.assertEqual(self.api.TOKEN, new_tok)
        m_timer.assert_called_once()
        timer_mock.start.assert_called_once()
        env_path = os.path.join(self.tmp.name, "api.env")
        self.assertEqual(stat.S_IMODE(os.stat(env_path).st_mode), 0o600)
        with open(env_path, encoding="utf-8") as fh:
            self.assertIn(f"API_TOKEN={new_tok}", fh.read())


if __name__ == "__main__":
    unittest.main()
