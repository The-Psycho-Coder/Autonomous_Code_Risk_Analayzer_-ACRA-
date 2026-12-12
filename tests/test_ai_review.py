import importlib.util
import json
import os
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock, patch

from acra.ai_review import AIReviewError, _parse_model_result, _review_chunk
from acra.pipeline import scan_sources
from acra.vector_store import KnowledgeBase


class AIReviewTests(unittest.TestCase):
    def test_model_response_is_validated(self):
        result = _parse_model_result(
            '{"status":"VULNERABLE","vulnerability_type":"IDOR",'
            '"severity":"MEDIUM","reason":"Missing ownership check",'
            '"line_number":2,"fix":"Check ownership"}'
        )
        self.assertEqual(result["status"], "VULNERABLE")
        with self.assertRaises(AIReviewError):
            _parse_model_result('{"status":"UNSURE"}')

    @unittest.skipUnless(importlib.util.find_spec("openai"), "OpenAI SDK is optional")
    def test_ai_finding_maps_chunk_relative_line_to_file_line(self):
        client = Mock()
        client.chat.completions.create.return_value = SimpleNamespace(
            choices=[
                SimpleNamespace(
                    message=SimpleNamespace(
                        content=json.dumps(
                            {
                                "status": "VULNERABLE",
                                "vulnerability_type": "SQL injection",
                                "severity": "HIGH",
                                "reason": "The query contains an interpolated value.",
                                "line_number": 2,
                                "fix": "Use a parameterized query.",
                            }
                        )
                    )
                )
            ]
        )
        knowledge_base = Mock()
        knowledge_base.search.return_value = [
            {
                "category": "SQL Injection",
                "description": "Dynamic SQL",
                "bad_code_pattern": 'db.query("SELECT " + value)',
                "fix": "Use parameters",
            }
        ]
        finding = _review_chunk(
            client,
            knowledge_base,
            {
                "file_path": "app.ts",
                "name": "loadUser",
                "start_line": 20,
                "code": "function loadUser() {\n  db.query(query);\n}",
            },
            "TypeScript",
        )
        if finding is None:
            self.fail("Expected the mocked vulnerable response to produce a finding.")
        self.assertEqual(finding["line"], 21)
        self.assertEqual(finding["source"], "openai")
        self.assertEqual(finding["rule_id"], "ACRA-LLM-001")

    def test_ai_opt_in_failure_preserves_local_findings(self):
        with patch.dict(os.environ, {"OPENAI_API_KEY": ""}):
            report = scan_sources(
                [("app.py", "eval(user_input)\n")],
                use_ai=True,
            )
        self.assertEqual(report["ai"]["status"], "error")
        self.assertIn("ACRA-EVAL-001", {item["rule_id"] for item in report["findings"]})

    @unittest.skipUnless(
        importlib.util.find_spec("faiss")
        and importlib.util.find_spec("numpy")
        and importlib.util.find_spec("openai"),
        "FAISS, NumPy, and the OpenAI SDK are optional AI-review dependencies",
    )
    def test_faiss_retrieves_the_nearest_local_pattern(self):
        client = Mock()
        vectors = iter(
            [
                [[1.0, 0.0], [0.0, 1.0]],
                [[0.0, 1.0]],
            ]
        )
        client.embeddings.create.side_effect = lambda **kwargs: SimpleNamespace(
            data=[
                SimpleNamespace(embedding=vector)
                for vector in next(vectors)
            ]
        )
        patterns = [
            {
                "category": "Secrets",
                "description": "Embedded credentials",
                "bad_code_pattern": 'api_key = "value"',
                "fix": "Use a secret store",
            },
            {
                "category": "SQL Injection",
                "description": "Dynamic SQL",
                "bad_code_pattern": "query + user_input",
                "fix": "Use a parameterized query",
            },
        ]
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "patterns.json"
            path.write_text(json.dumps(patterns), encoding="utf-8")
            knowledge_base = KnowledgeBase(client, path)
        results = knowledge_base.search("SELECT * FROM users")
        self.assertEqual(results[0]["category"], "SQL Injection")


if __name__ == "__main__":
    unittest.main()
