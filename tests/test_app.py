"""Tests de l'application locale (service, stockage, serveur HTTP) : python -m unittest discover -s tests -v"""
import gzip
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import time
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logsplicer.parser import Cancelled                          # noqa: E402
from logsplicer.server import App, make_handler                   # noqa: E402
from logsplicer.service import run_analysis                       # noqa: E402
from logsplicer.store import Store                                # noqa: E402

TRACE = ("java.lang.RuntimeException: java.net.UnknownHostException: jira.example.org\n"
         "\tat org.squashtest.tm.Foo.bar(Foo.java:10)\n"
         "Caused by: java.net.UnknownHostException: jira.example.org\n"
         "\t... 5 more")


def line(ts, level, thread, logger, msg, mdc=""):
    return f"[26-12-02 {ts}] SquashTM - 1  {level:>5} [{thread}] [{mdc}] --- {logger}: {msg}"


def sample_log(n_noise=20):
    out = [line("10:00:00.000", "INFO", "main", "a.Boot", "Started SquashTM in 12.5 seconds")]
    for i in range(n_noise):
        out.append(line(f"10:00:{i:02d}.100", "INFO", "t1", "a.Svc", f"Doing thing {i}"))
    out += [line("10:01:00.000", "ERROR", "http-nio-8080-exec-2", "a.Sync", "Sync failed", "ServletWebRequest: uri=/sync;user=bob"), TRACE,
            line("10:01:00.004", "ERROR", "http-nio-8080-exec-2", "a.Handler", "An exception occurred"), TRACE,
            line("10:02:00.000", "WARN", "t2", "a.Other", "Something odd happened")]
    return "\n".join(out) + "\n"


class AppTestBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "data"))
        self.app = App(self.store)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.httpd.daemon_threads = True
        self.app.httpd, self.app.port = self.httpd, self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.log_path = os.path.join(self.tmp, "squash-tm.log")
        with open(self.log_path, "w", encoding="utf-8") as f:
            f.write(sample_log())

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def req(self, method, path, body=None, token=True, host=None, raw=None, headers=None):
        c = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=10)
        h = dict(headers or {})
        if token:
            h["X-LS-Token"] = self.app.token
        if host:
            h["Host"] = host
        data = raw
        if body is not None:
            data = json.dumps(body).encode()
            h["Content-Type"] = "application/json"
        try:
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            payload = r.read()
        finally:
            c.close()
        ctype = r.getheader("Content-Type") or ""
        return r.status, (json.loads(payload) if "json" in ctype else payload.decode("utf-8", "replace")), r

    def run_job(self, sources, params=None, title=None):
        st, d, _ = self.req("POST", "/api/analyze", {"sources": sources, "params": params or {}, "title": title or ""})
        self.assertEqual(st, 200, d)
        for _ in range(100):
            st, j, _ = self.req("GET", "/api/job/" + d["job"])
            if j["state"] != "running":
                return j
            time.sleep(0.1)
        self.fail("analyse trop longue")


class SecurityTests(AppTestBase):
    def test_token_and_host_are_enforced(self):
        self.assertEqual(self.req("GET", "/api/hello", token=False)[0], 200)
        self.assertEqual(self.req("GET", "/api/state", token=False)[0], 403)
        st, d, _ = self.req("GET", "/api/state", token=True)
        self.assertEqual(st, 200)
        self.assertEqual(d["analyses"], [])
        self.assertEqual(self.req("GET", "/api/state?t=" + self.app.token, token=False)[0], 200)   # jeton en paramètre (iframe, balise)
        self.assertEqual(self.req("GET", "/api/state", token=False, headers={"X-LS-Token": "x" * 24})[0], 403)
        # anti DNS-rebinding : un autre nom d'hôte est refusé même avec le bon jeton
        self.assertEqual(self.req("GET", "/api/hello", host="evil.example.com")[0], 403)
        self.assertEqual(self.req("GET", "/api/state", host="evil.example.com:%d" % self.app.port)[0], 403)

    def test_home_page_carries_token_and_is_escaped_static(self):
        st, html, _ = self.req("GET", "/", token=False)
        self.assertEqual(st, 200)
        self.assertIn('name="ls-token" content="%s"' % self.app.token, html)
        self.assertNotIn("__TOKEN__", html)
        self.assertNotIn("__VERSION__", html)

    def test_report_ids_cannot_traverse(self):
        for p in ("/report/..%2f..%2fsecret", "/report/../x", "/report/20260101-000000-zzzzzz"):
            st, _d, _ = self.req("GET", p)
            self.assertIn(st, (400, 404), p)
        self.assertFalse(self.store.delete("../../x"))
        self.assertIsNone(self.store.load("../meta"))


class FlowTests(AppTestBase):
    def test_upload_analyze_report_download_delete(self):
        with open(self.log_path, "rb") as f:
            raw = f.read()
        st, up, _ = self.req("POST", "/api/upload?name=" + "..%5C..%5Cevil%20name.log", raw=raw)
        self.assertEqual(st, 200, up)
        self.assertEqual(up["name"], "evil name.log")                       # nom assaini, pas de remontée de dossier
        self.assertEqual(up["size"], len(raw))
        j = self.run_job([{"upload": up["id"]}], {"gap": "2", "history_min": "10"}, "Mon test")
        self.assertEqual(j["state"], "done", j)
        aid = j["analysis"]

        st, d, _ = self.req("GET", "/api/analyses")
        self.assertEqual([a["id"] for a in d["analyses"]], [aid])
        a = d["analyses"][0]
        self.assertEqual((a["title"], a["errors"], a["warns"]), ("Mon test", 2, 1))
        self.assertEqual(a["groups"], 2)

        st, html, _ = self.req("GET", "/report/%s?t=%s" % (aid, self.app.token), token=False)
        self.assertEqual(st, 200)
        self.assertIn("window.LOGSPLICER_APP=", html)
        self.assertIn(self.app.token, html)
        self.assertIn("UnknownHostException", html)
        st, dl, r = self.req("GET", "/report/%s/download" % aid)
        self.assertEqual(st, 200)
        self.assertNotIn("window.LOGSPLICER_APP=", dl)                      # export autonome, sans jeton
        self.assertNotIn(self.app.token, dl)
        self.assertIn("attachment", r.getheader("Content-Disposition"))

        # l'envoi est supprimé après l'analyse
        self.assertEqual(os.listdir(self.store.uploads_dir), [])
        self.assertEqual(self.req("DELETE", "/api/analysis/" + aid)[1], {"ok": True})
        self.assertEqual(self.req("GET", "/api/analyses")[1]["analyses"], [])
        self.assertEqual(self.req("GET", "/report/" + aid)[0], 404)

    def test_local_path_source_and_validation(self):
        j = self.run_job([{"path": self.log_path}])
        self.assertEqual(j["state"], "done", j)
        self.assertTrue(os.path.exists(self.log_path))                      # le fichier local n'est jamais supprimé
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": [{"path": os.path.join(self.tmp, "nope.log")}]})[0], 400)
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": []})[0], 400)
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": [{"upload": "inconnu"}]})[0], 400)
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": [{"path": self.log_path}], "params": {"gap": "abc"}})[0], 400)

    def test_gz_upload_and_multiple_files(self):
        gz = os.path.join(self.tmp, "old.log.gz")
        with gzip.open(gz, "wt", encoding="utf-8") as f:
            f.write(sample_log(5))
        j = self.run_job([{"path": gz}, {"path": self.log_path}])
        self.assertEqual(j["state"], "done", j)
        meta = self.store.meta(j["analysis"])
        self.assertEqual(len(meta["files"]), 2)
        self.assertEqual(meta["errors"], 4)

    def test_unreadable_job_reports_error_and_cleans_uploads(self):
        st, up, _ = self.req("POST", "/api/upload?name=junk.log", raw=b"\x00\x01 pas un log\n" * 10)
        self.assertEqual(st, 200)
        j = self.run_job([{"upload": up["id"]}])
        self.assertIn(j["state"], ("done", "error"))                        # pas de crash, état final clair
        self.assertEqual(os.listdir(self.store.uploads_dir), [])

    def test_muted_and_rules(self):
        self.assertEqual(self.req("PUT", "/api/muted", {"muted": ["b", "a", "a", 3]})[1], {"ok": True})
        self.assertEqual(self.req("GET", "/api/muted")[1], {"muted": ["a", "b"]})
        self.assertEqual(self.req("PUT", "/api/muted", {"muted": "x"})[0], 400)

        st, d, _ = self.req("GET", "/api/rules")
        self.assertEqual((st, d["user"]), (200, ""))
        self.assertIn("categories", d["default"])
        json.loads(d["example"])
        self.assertEqual(self.req("PUT", "/api/rules", {"text": "{pas du json"})[0], 400)
        self.assertEqual(self.req("PUT", "/api/rules", {"text": json.dumps({"noise": [{"logger": "[unclosed"}]})})[0], 400)
        rules = {"noise": [{"reason": "test", "logger": "a\\.Other"}]}      # règle de bruit : ne concerne que WARN/ERROR
        self.assertEqual(self.req("PUT", "/api/rules", {"text": json.dumps(rules)})[1], {"ok": True})
        self.assertEqual(json.loads(self.store.user_rules_text()), rules)
        self.assertEqual(self.store.effective_rules_path(), self.store.rules_path)
        self.assertFalse(os.path.exists(os.path.join(self.store.root, "rules.check.json")))
        # règles invalides n'écrasent pas les bonnes
        self.req("PUT", "/api/rules", {"text": "{"})
        self.assertEqual(json.loads(self.store.user_rules_text()), rules)
        # et une analyse les utilise : le WARN de a.Other devient du bruit « test » au lieu d'un groupe de problèmes
        j = self.run_job([{"path": self.log_path}])
        res = self.store.load(j["analysis"])
        self.assertIn("test", [n.get("reason") for n in res["noise"]])
        self.assertEqual(len(res["groups"]), 1)
        self.req("PUT", "/api/rules", {"text": ""})
        self.assertIsNone(self.store.effective_rules_path())

    def test_preload_is_delivered_once(self):
        self.app.preload = [self.log_path]
        st, d, _ = self.req("GET", "/api/state")
        self.assertEqual([p["name"] for p in d["preload"]], ["squash-tm.log"])
        self.assertEqual(self.req("GET", "/api/state")[1]["preload"], [])

    def test_cancel_unknown_and_shutdown(self):
        self.assertEqual(self.req("GET", "/api/job/abcdef")[0], 404)
        self.assertEqual(self.req("POST", "/api/ping")[0], 200)
        self.assertEqual(self.req("POST", "/api/shutdown")[1], {"ok": True})
        time.sleep(0.3)
        with self.assertRaises(OSError):
            self.req("GET", "/api/hello", token=False)


class ServiceStoreTests(unittest.TestCase):
    def test_cancel_and_progress(self):
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, "big.log")
            with open(p, "w", encoding="utf-8") as f:
                for i in range(12000):
                    f.write(line(f"10:{(i // 60) % 60:02d}:{i % 60:02d}.000", "INFO", "t1", "a.B", f"msg {i}") + "\n")
            with self.assertRaises(Cancelled):
                run_analysis([p], cancel=lambda: True)
            seen = []
            res = run_analysis([p], progress=lambda done, total, ev: seen.append((done, total, ev)))
            self.assertEqual(res["meta"]["events"], 12000)
            self.assertEqual(seen[-1][0], seen[-1][1])                      # 100 % à la fin
            self.assertTrue(all(a[0] <= b[0] for a, b in zip(seen, seen[1:])))

    def test_store_roundtrip_and_upload_sandbox(self):
        with tempfile.TemporaryDirectory() as d:
            st = Store(os.path.join(d, "s"))
            pth = st.new_upload_path("../../x:y?.log")
            self.assertTrue(st.is_upload(pth))
            self.assertEqual(os.path.basename(pth), "x_y_.log")
            open(pth, "w").close()
            st.drop_upload(pth)
            self.assertFalse(os.path.exists(os.path.dirname(pth)))
            st.drop_upload(os.path.join(d, "ne-pas-supprimer.txt"))        # hors du dossier d'envois : ignoré
            self.assertIsNone(st.meta("pas-un-id"))
            # redémarrage : les envois orphelins sont purgés
            leftover = st.new_upload_path("a.log")
            open(leftover, "w").close()
            Store(os.path.join(d, "s"))
            self.assertFalse(os.path.exists(leftover))


if __name__ == "__main__":
    unittest.main()
