"""Délai requête → erreur (dernière salve), détail des lignes suivies, repli des piles, INDEX :
python -m unittest discover -s tests -v"""
import os
import shutil
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_anonymize as ta                                                        # noqa: E402
from logsplicer.anonymize import Anonymizer                                        # noqa: E402
from logsplicer.export_tree import build_tree, fold_stack                          # noqa: E402
from logsplicer.service import run_analysis                                        # noqa: E402

TH = "http-nio-8080-exec-2"
MDC = "ServletWebRequest: uri=/squash/backend/ai/api-request;client=203.0.113.9;session=ABC123;user=bmartin"


def write_log(tmp, lines):
    p = os.path.join(tmp, "acme-corp-prod.log")
    with open(p, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")
    return p


def incidents(res):
    return {i["id"]: (g, i) for g in res["groups"] for i in g["incidents"]}


class RequestDelayTests(unittest.TestCase):
    """Un même thread enchaîne deux appels avec le même uri/session : le délai est celui du DERNIER appel."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def analyze(self, lines):
        return run_analysis([write_log(self.tmp, lines)])

    def two_calls(self):
        return [
            ta.line("10:00:00.000", "INFO", TH, "a.Http", "HTTP request:", MDC),
            ta.line("10:01:00.000", "INFO", TH, "a.Http", "HTTP response:", MDC),                  # 1er appel réussi
            ta.line("10:06:00.000", "INFO", TH, "a.Http", "HTTP request:", MDC),                  # 2e appel, 5 min plus tard
            ta.line("10:08:00.006", "ERROR", TH, "a.Http", "request timed out", MDC),
            ta.line("10:08:05.000", "ERROR", TH, "a.Ai", "Could not execute the request", MDC)]   # cascade, 5 s plus tard

    def test_delay_is_measured_from_the_last_burst_not_the_oldest_trace(self):
        res = self.analyze(self.two_calls())
        inc = sorted(incidents(res).values(), key=lambda gi: gi[1]["t"])
        self.assertEqual(len(inc), 2)
        (_g1, first), (_g2, second) = inc
        # 1er incident : 10:06:00.000 -> 10:08:00.006 ; le premier appel (10:00:00) n'est qu'une trace plus ancienne
        self.assertEqual(first["t"] - first["req"]["t"], 120006)
        self.assertEqual(first["req"]["t0"], first["req"]["t"] - 360000)
        self.assertEqual(first["req"]["l0"], 1)
        # 2e incident : l'ERROR précédente de la même requête n'est ni un début ni une coupure
        self.assertEqual(second["t"] - second["req"]["t"], 125000)
        self.assertEqual(second["req"]["l"], first["req"]["l"])
        self.assertIn("t0", second["req"])

    def test_group_summary_carries_the_wide_value_apart(self):
        res = self.analyze(self.two_calls())
        g = next(g for g in res["groups"] if "timed out" in g["title"])
        lo, hi, n, wide = g["req"]
        self.assertEqual((lo, hi, n), (120006, 120006, 1))
        self.assertEqual(wide, 480006)                            # 10:00:00 -> 10:08:00 : l'appel précédent, signalé à part

    def test_single_call_has_no_wide_value(self):
        res = self.analyze([ta.line("10:00:00.000", "INFO", TH, "a.Http", "HTTP request:", MDC),
                            ta.line("10:02:00.000", "ERROR", TH, "a.Http", "request timed out", MDC)])
        (_g, inc), = incidents(res).values()
        self.assertEqual(inc["t"] - inc["req"]["t"], 120000)
        self.assertNotIn("t0", inc["req"])
        self.assertEqual(len(res["groups"][0]["req"]), 3)

    def test_tree_shows_the_short_delay_first_and_the_old_trace_apart(self):
        files = build_tree(self.analyze(self.two_calls()))
        inc = next(t for p, t in files.items() if "/incident-" in p and "timed out" in t.split("\n")[0])
        self.assertIn("2 min 00 s avant l'erreur", inc)
        self.assertIn("Même uri/session plus haut dans le thread", inc)
        self.assertIn("8 min 00 s avant l'erreur", inc)
        summary = next(t for p, t in files.items() if p.endswith("/summary.md") and "timed out" in t.split("\n")[0])
        self.assertIn("**Délai requête → erreur** : 2 min 00 s", summary)
        self.assertIn("jusqu'à 8 min 00 s avant l'erreur", summary)


class TrackDetailTests(unittest.TestCase):
    BODY = "Exigence confidentielle du client"

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        lines = [ta.line("10:00:00.000", "INFO", TH, "a.Http", "HTTP request:", MDC),
                 "- method: POST",
                 "- url: https://llm.acme-corp.fr/v1/chat/completions",
                 "- headers: [Content-Type: application/json, Authorization: Bearer abcDEF123456XYZ]",
                 "- body: {",
                 f'  "content": "{self.BODY}"',
                 "}",
                 "",
                 ta.line("10:02:00.000", "INFO", TH, "a.Http", "HTTP response:", MDC),
                 ta.line("10:02:01.000", "ERROR", TH, "a.Http", "boom HTTP", MDC), ta.TRACE]
        self.res = run_analysis([write_log(self.tmp, lines)], track=["HTTP"])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def tracked(self):
        return {e["l"]: e for e in self.res["notable"] if e["label"] == "Suivi : HTTP"}

    def test_method_url_and_headers_are_kept_but_not_the_body(self):
        req = self.tracked()[1]
        self.assertEqual(req["c"][:2], ["method: POST", "url: https://llm.acme-corp.fr/v1/chat/completions"])
        self.assertEqual(len(req["c"]), 3)
        self.assertNotIn(self.BODY, str(self.res["notable"]))

    def test_secret_header_values_are_masked_even_without_anonymization(self):
        req = self.tracked()[1]
        self.assertIn("Authorization: ***", req["c"][2])
        self.assertNotIn("abcDEF123456XYZ", str(self.res["notable"]))
        self.assertIn("Content-Type: application/json", req["c"][2])

    def test_stack_trace_lines_are_not_kept_as_detail(self):
        err = [e for e in self.tracked().values() if e["lv"] == "ERROR"][0]
        self.assertTrue(all("\tat " not in c and not c.startswith("at ") for c in err.get("c", [])))
        self.assertLessEqual(len(err.get("c", [])), 1)                # au plus l'en-tête de l'exception
        self.assertNotIn("c", self.tracked()[9])                      # « HTTP response: » n'a pas de ligne de détail

    def test_tracked_file_shows_the_detail_and_the_anonymizer_cleans_it(self):
        raw = build_tree(self.res)
        path = next(p for p in raw if p.startswith("tracked/"))
        self.assertIn("détail : method: POST ; url: https://llm.acme-corp.fr/v1/chat/completions", raw[path])
        self.assertNotIn(self.BODY, "\n".join(raw.values()))
        out, _rep = Anonymizer().run(self.res)
        anon = build_tree(out)
        text = anon[next(p for p in anon if p.startswith("tracked/"))]
        self.assertIn("détail : method: POST ; url: https://HOST-", text)
        self.assertNotIn("acme-corp", text)
        self.assertNotIn("bmartin", text)


class FoldStackTests(unittest.TestCase):
    SPRING = "\tat org.springframework.aop.Proxy.invoke(Proxy.java:%d)"
    APP = "\tat org.squashtest.tm.Service.run(Service.java:%d)"

    def stack(self):
        out = ["java.net.http.HttpTimeoutException: request timed out",
               "\tat java.net.http.HttpClientImpl.send(HttpClientImpl.java:1)",
               "\tat java.net.http.HttpClientImpl.send(HttpClientImpl.java:2)",
               "\tat java.net.http.HttpClientImpl.send(HttpClientImpl.java:3)",
               self.APP % 10]
        out += [self.SPRING % i for i in range(10)]                    # suite longue : repliée
        out += [self.APP % 20]
        out += [self.SPRING % i for i in range(2)]                     # suite courte : gardée telle quelle
        out += ["Caused by: java.io.IOException: boom",
                "\tat jdk.internal.net.http.Foo.bar(Foo.java:1)",
                "\t... 7 more"]
        return "\n".join(out)

    def test_long_framework_runs_are_folded_and_the_rest_is_kept(self):
        text, n = fold_stack(self.stack())
        self.assertEqual(n, 10)
        self.assertEqual(text.count("frames de framework repliées"), 1)
        self.assertIn("\t… 10 frames de framework repliées (Spring)", text)
        for keep in ("HttpTimeoutException", "HttpClientImpl.java:3", "Service.java:10", "Service.java:20",
                     "Caused by: java.io.IOException: boom", "jdk.internal.net.http.Foo.bar", "... 7 more"):
            self.assertIn(keep, text)
        self.assertEqual(text.count("org.springframework.aop.Proxy.invoke"), 2)       # la suite de 2 frames reste visible
        self.assertLess(len(text), len(self.stack()))

    def test_top_frames_of_each_exception_are_kept_even_when_framework(self):
        text = "boom\n" + "\n".join(self.SPRING % i for i in range(8))
        folded, n = fold_stack(text)
        self.assertEqual(n, 5)                                         # 3 premières gardées, 5 repliées
        self.assertIn("Proxy.java:2)", folded)
        self.assertNotIn("Proxy.java:3)", folded)

    def test_a_stack_without_long_runs_is_unchanged(self):
        text = "boom\n" + self.APP % 1 + "\n" + self.SPRING % 1
        self.assertEqual(fold_stack(text), (text, 0))

    def test_tree_has_folded_stack_and_full_copy(self):
        tmp = tempfile.mkdtemp()
        try:
            trace = "\n".join(["java.lang.IllegalStateException: boom"] + [self.APP % 1]
                              + [self.SPRING % i for i in range(30)] + [self.APP % 2])
            res = run_analysis([write_log(tmp, [
                ta.line("10:00:00.000", "ERROR", TH, "a.Svc", "Something failed", MDC), trace])])
            files = build_tree(res)
            short = [p for p in files if p.startswith("stacks/")]
            full = [p for p in files if p.startswith("stacks-full/")]
            self.assertEqual(len(short), 1)
            self.assertEqual([p.split("/", 1)[1] for p in full], [p.split("/", 1)[1] for p in short])
            self.assertIn("28 frames de framework repliées", files[short[0]])            # 3 premières gardées (1 applicative + 2), le reste replié
            self.assertIn(full[0], files[short[0]])
            self.assertEqual(files[full[0]].count("org.springframework.aop.Proxy.invoke"), 30)
            self.assertLess(len(files[short[0]]), len(files[full[0]]))
            self.assertIn("stacks-full/", files["INDEX.md"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


class IndexHintsTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = write_log(self.tmp, [
            ta.line("10:00:00.000", "INFO", TH, "a.Http", "HTTP request:", MDC),
            ta.line("10:02:00.000", "ERROR", TH, "a.Http", "request timed out", MDC)])

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_without_tracking_the_index_says_durations_are_not_measurable(self):
        idx = build_tree(run_analysis([self.path]))["INDEX.md"]
        self.assertIn("Aucun mot-clé n'a été suivi à l'analyse", idx)
        self.assertIn("la durée d'un appel réussi n'est pas mesurable", idx)
        self.assertNotIn("s'il y en a", idx)
        self.assertIn("ne les lisez pas en entier, cherchez-y un mot avec `grep`", idx)

    def test_with_tracking_the_index_points_to_tracked(self):
        idx = build_tree(run_analysis([self.path], track=["HTTP"]))["INDEX.md"]
        self.assertNotIn("Aucun mot-clé n'a été suivi", idx)
        self.assertIn("regardez les mots-clés suivis (`tracked/`)", idx)


if __name__ == "__main__":
    unittest.main()
