import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer

from acra.web import _ACRAHandler


class WebHandlerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _ACRAHandler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=2)

    def request(self, method, path, body=None, headers=None):
        connection = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        connection.close()
        return response.status, response.getheader("Content-Type"), payload

    def test_homepage_serves_the_interface(self):
        status, content_type, payload = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "text/html; charset=utf-8")
        self.assertIn(b"Start a code review", payload)

    def test_analysis_endpoint_returns_findings(self):
        body = json.dumps(
            {"files": [{"name": "sample.py", "content": "eval(user_input)\n"}]}
        )
        status, content_type, payload = self.request(
            "POST",
            "/api/analyze",
            body,
            {"Content-Type": "application/json"},
        )
        report = json.loads(payload)
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/json; charset=utf-8")
        self.assertEqual(report["findings"][0]["rule_id"], "ACRA-EVAL-001")

    def test_analysis_endpoint_rejects_non_python_files(self):
        body = json.dumps({"files": [{"name": "notes.txt", "content": "hello"}]})
        status, _, payload = self.request("POST", "/api/analyze", body)
        self.assertEqual(status, 400)
        self.assertIn("supported source", json.loads(payload)["error"])

    def test_status_endpoint_lists_supported_languages_and_ai_readiness(self):
        status, content_type, payload = self.request("GET", "/api/status")
        response = json.loads(payload)
        self.assertEqual(status, 200)
        self.assertEqual(content_type, "application/json; charset=utf-8")
        self.assertIn(".java", response["supported_extensions"])
        self.assertIn("available", response["ai"])


if __name__ == "__main__":
    unittest.main()
