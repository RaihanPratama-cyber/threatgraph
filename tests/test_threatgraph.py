import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from threatgraph.data_seed import ENTRIES, GOALS, build_seed
from threatgraph.graph import Graph
from threatgraph.relate_store import QUERIES, relate_available


class TestSeedGraph(unittest.TestCase):
    def setUp(self):
        self.g = build_seed()

    def test_counts(self):
        s = self.g.stats()
        self.assertEqual(s["nodes"], 17)
        self.assertEqual(s["edges"], 19)

    def test_labels(self):
        labels = self.g.stats()["labels"]
        self.assertEqual(labels["Asset"], 10)
        self.assertEqual(labels["Vulnerability"], 4)
        self.assertEqual(labels["Identity"], 3)

    def test_crown_jewel_flagged(self):
        self.assertTrue(self.g.nodes["student-db"]["props"]["crown_jewel"])

    def test_entries_exposed(self):
        for entry in ENTRIES:
            self.assertTrue(self.g.nodes[entry]["props"]["exposed"])


class TestPaths(unittest.TestCase):
    def setUp(self):
        self.g = build_seed()

    def test_shortest_internet_to_db(self):
        path = self.g.shortest_path("internet", "student-db")
        self.assertEqual(path, ["internet", "web-portal",
                                "vuln-portal-sqli", "app-server",
                                "student-db"])

    def test_shortest_phish_to_db(self):
        path = self.g.shortest_path("phish-inbox", "student-db")
        self.assertEqual(path[0], "phish-inbox")
        self.assertEqual(path[-1], "student-db")
        self.assertEqual(len(path), 5)

    def test_no_path_backwards(self):
        self.assertIsNone(self.g.shortest_path("student-db", "internet"))

    def test_unknown_node(self):
        self.assertIsNone(self.g.shortest_path("nope", "student-db"))
        self.assertEqual(self.g.all_paths("nope", "student-db"), [])

    def test_all_paths_sorted_and_simple(self):
        paths = self.g.all_paths("internet", "student-db")
        self.assertGreaterEqual(len(paths), 3)
        self.assertEqual([len(p) for p in paths],
                         sorted(len(p) for p in paths))
        for p in paths:
            self.assertEqual(len(p), len(set(p)))

    def test_all_paths_respect_depth(self):
        paths = self.g.all_paths("internet", "student-db", max_depth=4)
        self.assertTrue(all(len(p) - 1 <= 4 for p in paths))
        self.assertEqual(len(paths), 1)

    def test_path_risk_explainable(self):
        path = self.g.shortest_path("internet", "student-db")
        risk = self.g.path_risk(path)
        self.assertGreater(risk["score"], 50)
        self.assertLessEqual(risk["score"], 100)
        self.assertTrue(any("vuln-portal-sqli" in r
                            for r in risk["reasons"]))

    def test_path_risk_caps_at_100(self):
        long_path = ["internet", "vpn-gw", "vuln-vpn-rce", "workstation",
                     "id-staff", "file-server", "vuln-smb-relay",
                     "id-admin", "student-db"]
        self.assertLessEqual(self.g.path_risk(long_path)["score"], 100)


class TestAnalysis(unittest.TestCase):
    def setUp(self):
        self.g = build_seed()

    def test_blast_radius(self):
        blast = self.g.blast_radius("workstation", hops=2)
        self.assertIn("id-staff", blast[1])
        self.assertIn("print-server", blast[1])
        self.assertIn("file-server", blast[2])

    def test_blast_radius_excludes_start(self):
        blast = self.g.blast_radius("internet", hops=3)
        flat = [n for v in blast.values() for n in v]
        self.assertNotIn("internet", flat)

    def test_choke_points_ranked(self):
        result = self.g.choke_points(ENTRIES, GOALS)
        self.assertGreater(result["total_paths"], 0)
        counts = [c["paths"] for c in result["choke_points"]]
        self.assertEqual(counts, sorted(counts, reverse=True))

    def test_workstation_is_choke_point(self):
        result = self.g.choke_points(ENTRIES, GOALS)
        nodes = [c["node"] for c in result["choke_points"]]
        self.assertIn("workstation", nodes[:3])


class TestGraphBasics(unittest.TestCase):
    def test_dedup_edge(self):
        g = Graph()
        g.add_node("a", "Asset")
        g.add_node("b", "Asset")
        g.add_edge("a", "b", "REACHES", via="x")
        g.add_edge("a", "b", "REACHES", via="y")
        self.assertEqual(len(g.edges), 1)
        self.assertEqual(g.edges[0]["props"]["via"], "y")

    def test_unknown_endpoint_raises(self):
        g = Graph()
        g.add_node("a", "Asset")
        with self.assertRaises(KeyError):
            g.add_edge("a", "ghost", "REACHES")

    def test_save_load_roundtrip(self):
        g = build_seed()
        with tempfile.NamedTemporaryFile(suffix=".json",
                                         delete=False) as fh:
            path = fh.name
        try:
            g.save(path)
            loaded = Graph.load(path)
            self.assertEqual(loaded.stats(), g.stats())
            self.assertEqual(
                loaded.shortest_path("internet", "student-db"),
                g.shortest_path("internet", "student-db"))
        finally:
            os.unlink(path)


class TestRelateQueries(unittest.TestCase):
    def test_queries_defined(self):
        for name in ("shortest_path", "all_paths", "choke_points",
                     "blast_radius", "crown_jewels"):
            self.assertIn(name, QUERIES)
            self.assertIn("MATCH", QUERIES[name])

    @unittest.skipUnless(relate_available(), "relate-db not installed")
    def test_relate_store_matches_local(self):
        from threatgraph.relate_store import RelateStore
        g = build_seed()
        with tempfile.TemporaryDirectory() as tmp:
            store = RelateStore(os.path.join(tmp, "test.rl"))
            seeded = store.seed(g)
            self.assertEqual(seeded["nodes"], 17)
            self.assertEqual(
                store.shortest_path("internet", "student-db"),
                g.shortest_path("internet", "student-db"))
            rows = store.query("crown_jewels")
            self.assertEqual(rows[0]["node"], "student-db")
            store.close()


if __name__ == "__main__":
    unittest.main()
