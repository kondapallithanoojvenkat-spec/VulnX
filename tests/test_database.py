import unittest
from unittest.mock import patch

from backend.database import db


class FakeCursor:

    def __init__(self, connection):
        self.connection = connection
        self.rows = []
        self.description = None

    def execute(self, query, params=None):

        normalized_query = " ".join(query.split())

        if normalized_query.startswith("CREATE TABLE"):
            self.rows = []
            self.description = None
            return

        if normalized_query.startswith("INSERT INTO scan_history"):

            record = {
                "id": self.connection.next_id,
                "target": params[0],
                "scanned_at": params[1],
                "risk_score": params[2],
                "risk_level": params[3],
                "total_findings": params[4],
                "results_json": params[5]
            }

            self.connection.records.append(record)

            self.rows = [(record["id"],)]
            self.description = [("id",)]

            self.connection.next_id += 1
            return

        if normalized_query.startswith("SELECT * FROM scan_history"):

            scan_id = params[0]

            matching = [
                record
                for record in self.connection.records
                if record["id"] == scan_id
            ]

            self.description = [
                (key,) for key in (
                    matching[0].keys() if matching else []
                )
            ]

            self.rows = [
                tuple(record.values())
                for record in matching
            ]

            return

        if normalized_query.startswith("SELECT"):

            limit = params[0]

            records = sorted(
                self.connection.records,
                key=lambda record: record["id"],
                reverse=True
            )[:limit]

            columns = [
                "id",
                "target",
                "scanned_at",
                "risk_score",
                "risk_level",
                "total_findings"
            ]

            self.description = [
                (column,) for column in columns
            ]

            self.rows = [
                tuple(record[column] for column in columns)
                for record in records
            ]

            return

        raise AssertionError(
            f"Unexpected SQL query: {normalized_query}"
        )

    def fetchone(self):
        return self.rows[0] if self.rows else None

    def fetchall(self):
        return self.rows


class FakePostgresConnection:

    def __init__(self):
        self.records = []
        self.next_id = 1
        self.committed = False
        self.closed = False
        self.cursor_instance = FakeCursor(self)

    def cursor(self):
        return self.cursor_instance

    def commit(self):
        self.committed = True

    def close(self):
        self.closed = True


class DatabaseTests(unittest.TestCase):

    def setUp(self):

        self.connection = FakePostgresConnection()

        self.patcher = patch(
            "backend.database.db.get_connection",
            return_value=self.connection
        )

        self.patcher.start()

    def tearDown(self):
        self.patcher.stop()

    def test_database_initialization(self):

        db.init_db()

        self.assertTrue(self.connection.committed)
        self.assertTrue(self.connection.closed)

    def test_save_and_retrieve_scan(self):

        risk_results = {
            "risk_score": 45,
            "risk_level": "Medium",
            "total_findings": 2
        }

        scan_results = {
            "header_analysis": {
                "findings": [
                    {
                        "issue": "Missing CSP",
                        "severity": "High"
                    }
                ]
            }
        }

        scan_id = db.save_scan(
            "http://127.0.0.1:5000",
            risk_results,
            scan_results
        )

        result = db.get_scan_by_id(scan_id)

        self.assertEqual(scan_id, 1)
        self.assertEqual(result["risk_score"], 45)
        self.assertEqual(result["risk_level"], "Medium")
        self.assertEqual(result["results"], scan_results)

    def test_missing_scan(self):

        result = db.get_scan_by_id(99999)

        self.assertIsNone(result)

    def test_recent_scan_limit(self):

        for _ in range(5):
            db.save_scan(
                "http://127.0.0.1:5000",
                {
                    "risk_score": 10,
                    "risk_level": "Low",
                    "total_findings": 1
                },
                {}
            )

        results = db.get_recent_scans(limit=3)

        self.assertEqual(len(results), 3)

    def test_recent_scans_default_limit(self):

        results = db.get_recent_scans()

        self.assertEqual(results, [])

    def test_invalid_limit(self):

        results = db.get_recent_scans(limit=0)

        self.assertEqual(len(results), 0)

    def test_large_limit_is_capped(self):

        results = db.get_recent_scans(limit=1000)

        self.assertEqual(len(results), 0)

    def test_scan_order(self):

        first_id = db.save_scan(
            "http://127.0.0.1:5000",
            {
                "risk_score": 10,
                "risk_level": "Low",
                "total_findings": 1
            },
            {}
        )

        second_id = db.save_scan(
            "http://127.0.0.1:5000",
            {
                "risk_score": 20,
                "risk_level": "Medium",
                "total_findings": 2
            },
            {}
        )

        results = db.get_recent_scans()

        self.assertEqual(results[0]["id"], second_id)
        self.assertEqual(results[1]["id"], first_id)

    def test_invalid_scan_id(self):

        self.assertIsNone(db.get_scan_by_id(0))
        self.assertIsNone(db.get_scan_by_id(-1))
        self.assertIsNone(db.get_scan_by_id("1"))
        self.assertIsNone(db.get_scan_by_id(True))

    def test_invalid_risk_score(self):

        with self.assertRaises(ValueError):
            db.save_scan(
                "http://127.0.0.1:5000",
                {
                    "risk_score": 150,
                    "risk_level": "High",
                    "total_findings": 1
                },
                {}
            )

    def test_invalid_target(self):

        with self.assertRaises(ValueError):
            db.save_scan("", {}, {})

    def test_invalid_scan_results(self):

        with self.assertRaises(ValueError):
            db.save_scan(
                "http://127.0.0.1:5000",
                {
                    "risk_score": 10,
                    "risk_level": "Low",
                    "total_findings": 1
                },
                []
            )


if __name__ == "__main__":
    unittest.main()