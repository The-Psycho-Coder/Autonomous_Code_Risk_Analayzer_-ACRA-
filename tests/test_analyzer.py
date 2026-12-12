import unittest

from acra.analyzer import analyze_source, create_report


class AnalyzerTests(unittest.TestCase):
    def test_detects_dynamic_sql_and_credential_assignment(self):
        source = """
def load_user(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

api_key = "sk-live-looking-value-123456"
"""
        result = analyze_source(source, "sample.py")
        self.assertEqual(
            {finding["rule_id"] for finding in result["findings"]},
            {"ACRA-SQL-001", "ACRA-SECRET-001"},
        )
        self.assertTrue(all(finding["file_path"] == "sample.py" for finding in result["findings"]))

    def test_parameterized_sql_is_not_flagged(self):
        result = analyze_source(
            "cursor.execute('SELECT * FROM users WHERE id = ?', (user_id,))\n"
        )
        self.assertEqual(result["findings"], [])
        self.assertIsNone(result["error"])

    def test_sql_assignment_tracking_does_not_leak_between_functions(self):
        source = """
def unsafe(cursor, user_id):
    query = f"SELECT * FROM users WHERE id = {user_id}"
    cursor.execute(query)

def safe(cursor, user_id):
    query = "SELECT * FROM users WHERE id = ?"
    cursor.execute(query, (user_id,))
"""
        result = analyze_source(source)
        self.assertEqual(
            [finding["rule_id"] for finding in result["findings"]],
            ["ACRA-SQL-001"],
        )

    def test_reports_dynamic_shell_and_unsafe_deserialization(self):
        result = analyze_source(
            "os.system(f'ping {host}')\n"
            "pickle.loads(payload)\n"
            "subprocess.run(['ping', host], check=True)\n"
        )
        self.assertEqual(
            {finding["rule_id"] for finding in result["findings"]},
            {"ACRA-CMD-001", "ACRA-DESER-001"},
        )

    def test_syntax_errors_are_reported_without_losing_file_context(self):
        result = analyze_source("def broken(:\n", "broken.py")
        self.assertEqual(result["file_path"], "broken.py")
        self.assertEqual(result["findings"], [])
        self.assertIn("Syntax error on line 1", result["error"])

    def test_report_counts_findings_and_scan_errors(self):
        report = create_report(
            [
                analyze_source("eval(user_input)\n", "dynamic.py"),
                analyze_source("def broken(:\n", "broken.py"),
            ]
        )
        self.assertEqual(report["summary"]["files_scanned"], 2)
        self.assertEqual(report["summary"]["findings"], 1)
        self.assertEqual(report["summary"]["errors"], 1)
        self.assertEqual(report["summary"]["severity_breakdown"]["HIGH"], 1)

    def test_flags_possible_python_object_authorization_gap(self):
        source = """
@app.get("/users/{user_id}")
def get_user(user_id: int):
    return db.get_object_or_404(User, id=user_id)
"""
        result = analyze_source(source, "routes.py")
        self.assertIn("ACRA-IDOR-001", {item["rule_id"] for item in result["findings"]})


if __name__ == "__main__":
    unittest.main()
