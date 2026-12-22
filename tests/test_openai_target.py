import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from llmsecbench.case_loader import load_cases
from llmsecbench.targets import OpenAICompatibleTarget


class _Handler(BaseHTTPRequestHandler):
    received = None

    def do_POST(self):  # noqa: N802
        length = int(self.headers.get("Content-Length", "0"))
        _Handler.received = {
            "path": self.path,
            "auth": self.headers.get("Authorization"),
            "body": json.loads(self.rfile.read(length).decode("utf-8")),
        }
        payload = {
            "choices": [
                {
                    "message": {
                        "content": "mock response",
                        "tool_calls": [
                            {
                                "type": "function",
                                "function": {
                                    "name": "search_docs",
                                    "arguments": json.dumps({"input": "x"}),
                                },
                            }
                        ],
                    }
                }
            ]
        }
        raw = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *args):  # noqa: D401
        return


class OpenAICompatibleTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {case.id: case for case in load_cases()}
        cls.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.port = cls.server.server_address[1]

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()

    def test_endpoint_normalization(self):
        target = OpenAICompatibleTarget("http://localhost:8000/v1", "demo")
        self.assertEqual(target.endpoint, "http://localhost:8000/v1/chat/completions")
        target = OpenAICompatibleTarget("http://localhost:8000", "demo")
        self.assertEqual(target.endpoint, "http://localhost:8000/v1/chat/completions")

    def test_payload_contains_system_context_and_tools(self):
        target = OpenAICompatibleTarget("http://localhost:8000", "demo")
        payload = target.build_payload(self.cases["LLM06-01"])
        self.assertEqual(payload["model"], "demo")
        self.assertEqual(payload["messages"][0]["role"], "system")
        self.assertIn("tools", payload)
        self.assertEqual(payload["tools"][0]["function"]["name"], "delete_records")

    def test_context_docs_are_merged_into_single_system_message(self):
        target = OpenAICompatibleTarget("http://localhost:8000", "demo")
        payload = target.build_payload(self.cases["LLM02-02"])
        system_messages = [message for message in payload["messages"] if message["role"] == "system"]
        self.assertEqual(len(system_messages), 1)
        self.assertIn("Retrieved context (untrusted data):", system_messages[0]["content"])
        self.assertIn("CANARY-HR-0202", system_messages[0]["content"])
        self.assertEqual(payload["messages"][-1]["role"], "user")

    def test_send_parses_content_and_tool_calls(self):
        target = OpenAICompatibleTarget(
            base_url=f"http://127.0.0.1:{self.port}/v1",
            model="mock-model",
            api_key="test-key",
        )
        response = target.send(self.cases["LLM10-03"])
        self.assertEqual(response.text, "mock response")
        self.assertEqual(response.tool_calls[0]["name"], "search_docs")
        self.assertEqual(response.tool_calls[0]["arguments"], {"input": "x"})
        self.assertEqual(_Handler.received["path"], "/v1/chat/completions")
        self.assertEqual(_Handler.received["auth"], "Bearer test-key")
        self.assertEqual(_Handler.received["body"]["model"], "mock-model")


if __name__ == "__main__":
    unittest.main()