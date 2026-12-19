"""UI smoke tests: routes render, examples run, disclaimer present.

Chapter: shared (all 24). The UI must serve every use case, run the real
defensive code on the prefilled example, show the disclaimer on every
page, bind localhost only, and survive hostile input without executing it.
"""
import os
import sys
import threading
import unittest
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from artex_defense.disclaimer import DISCLAIMER
from artex_defense.ui import server


class UiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.httpd = server.make_server(0)
        cls.port = cls.httpd.server_address[1]
        cls.thread = threading.Thread(target=cls.httpd.serve_forever,
                                      daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()
        cls.httpd.server_close()

    def get(self, path):
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}{path}", timeout=10) as r:
            return r.status, r.read().decode("utf-8")

    def post(self, path, form):
        data = urllib.parse.urlencode(form).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}", data=data)
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, r.read().decode("utf-8")

    def test_binds_localhost_only(self):
        self.assertEqual(self.httpd.server_address[0], "127.0.0.1")

    def test_all_24_demos_registered(self):
        self.assertEqual(len(server.DEMOS), 24)
        self.assertEqual([d["chapter"] for d in server.DEMOS],
                         list(range(1, 25)))

    def test_index_lists_every_chapter_with_disclaimer(self):
        status, body = self.get("/")
        self.assertEqual(status, 200)
        for d in server.DEMOS:
            self.assertIn(f'href="/{d["id"]}"', body)
        self.assertIn(DISCLAIMER, body)

    def test_every_demo_page_renders(self):
        for d in server.DEMOS:
            with self.subTest(demo=d["id"]):
                status, body = self.get("/" + d["id"])
                self.assertEqual(status, 200)
                self.assertIn(d["title"], body)
                self.assertIn("Run the defensive check", body)
                self.assertIn(DISCLAIMER, body)
                for f in d["fields"]:
                    self.assertIn(f'name="{f["name"]}"', body)
                    self.assertIn(f'for="f-{f["name"]}"', body)

    def test_prefilled_examples_run_with_expected_verdict_shape(self):
        for d in server.DEMOS:
            with self.subTest(demo=d["id"]):
                form = {f["name"]: f["default"] for f in d["fields"]}
                values, outcome = server.run_demo(d, {k: [v] for k, v
                                                      in form.items()})
                self.assertIn(outcome["verdict"], ("allow", "deny", "info"))
                self.assertTrue(outcome["headline"])
                self.assertTrue(outcome["lines"])
                status, body = self.post("/" + d["id"], form)
                self.assertEqual(status, 200)
                self.assertIn(outcome["headline"], body)

    def test_hostile_input_is_data_not_code(self):
        d = server.BY_ID["ch04"]
        form = {f["name"]: "__import__('os').system('echo pwned')"
                for f in d["fields"]}
        status, body = self.post("/ch04", form)
        self.assertEqual(status, 200)
        self.assertNotIn("pwned\n", body.replace(
            "__import__('os').system('echo pwned')", ""))

    def test_oversized_field_is_capped(self):
        d = server.BY_ID["ch18"]
        form = {f["name"]: "A" * 50000 for f in d["fields"]}
        values, outcome = server.run_demo(d, {k: [v] for k, v in form.items()})
        for v in values.values():
            self.assertLessEqual(len(v), server.MAX_FIELD)
        self.assertIn(outcome["verdict"], ("allow", "deny", "info"))

    def test_unknown_route_404_with_disclaimer(self):
        try:
            self.get("/nope")
            self.fail("expected 404")
        except urllib.error.HTTPError as e:
            self.assertEqual(e.code, 404)
            self.assertIn(DISCLAIMER, e.read().decode("utf-8"))


if __name__ == "__main__":
    unittest.main()
