import unittest

from acra.analyzer import analyze_source, create_report


class MultiLanguageTests(unittest.TestCase):
    def test_javascript_and_typescript_dynamic_sql(self):
        examples = (
            (
                "users.js",
                "function read(db, id) { return db.query(`SELECT * FROM users WHERE id=${id}`); }",
            ),
            (
                "users.ts",
                "function read(db: any, id: string) { return db.query('SELECT * FROM users WHERE id=' + id); }",
            ),
            (
                "query.ts",
                "function read(db: any, id: string) { const query = `SELECT * FROM users WHERE id=${id}`; return db.query(query); }",
            ),
        )
        for path, source in examples:
            with self.subTest(path=path):
                result = analyze_source(source, path)
                self.assertIn("ACRA-SQL-001", {item["rule_id"] for item in result["findings"]})
                self.assertIsNone(result["error"])

    def test_java_spring_and_aspnet_idor_heuristics(self):
        examples = (
            (
                "UserController.java",
                '@GetMapping("/{id}")\nObject get(@PathVariable String id) { return repo.findById(id); }',
                "ACRA-IDOR-001",
            ),
            (
                "Users.cs",
                '[HttpGet("{id}")]\npublic object Get(string id) { return repo.FindAsync(id); }',
                "ACRA-IDOR-001",
            ),
            (
                "users.go",
                'func GetUser(id string) { db.Query("SELECT * FROM users WHERE id=" + id) }',
                "ACRA-SQL-001",
            ),
        )
        for path, source, expected_rule in examples:
            with self.subTest(path=path):
                result = analyze_source(source, path)
                self.assertIn(expected_rule, {item["rule_id"] for item in result["findings"]})
                self.assertIsNone(result["error"])

    def test_authorized_route_does_not_get_the_idor_heuristic(self):
        source = """
@GetMapping("/{id}")
@PreAuthorize("hasAuthority('user:read')")
Object get(@PathVariable String id) { return repo.findById(id); }
"""
        result = analyze_source(source, "UserController.java")
        self.assertNotIn("ACRA-IDOR-001", {item["rule_id"] for item in result["findings"]})

    def test_language_names_are_included_in_the_report(self):
        report = create_report(
            [
                analyze_source("const value = 1;", "app.js"),
                analyze_source("package main\nfunc main() {}", "main.go"),
            ]
        )
        self.assertEqual(report["summary"]["languages"]["JavaScript"], 1)
        self.assertEqual(report["summary"]["languages"]["Go"], 1)

    def test_credential_values_are_redacted_from_finding_code(self):
        result = analyze_source(
            'const api_key = "private-value-123456";\n',
            "config.js",
        )
        finding = next(item for item in result["findings"] if item["rule_id"] == "ACRA-SECRET-001")
        self.assertNotIn("private-value-123456", finding["code"])
        self.assertIn("[REDACTED]", finding["code"])


if __name__ == "__main__":
    unittest.main()
