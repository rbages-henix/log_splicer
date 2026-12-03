"""Mots-clés à suivre, messages rares datés et « Voir aussi » : python -m unittest discover -s tests -v"""
import copy
import io
import json
import os
import shutil
import sys
import tempfile
import time
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_anonymize as ta                                                        # noqa: E402
import test_app as tapp                                                            # noqa: E402
from logsplicer.analyzer import MAX_TRACK, NOISE_OCC, TRACK_KEEP, parse_track     # noqa: E402
from logsplicer.anonymize import Anonymizer                                        # noqa: E402
from logsplicer.cli import main as cli_main                                        # noqa: E402
from logsplicer.export_tree import build_tree                                      # noqa: E402
from logsplicer.service import run_analysis                                        # noqa: E402

from test_export_tree import T0, all_text, synthetic                               # noqa: E402

KW = "ai-test-case-generation"
MDC = "ServletWebRequest: uri=/squash/backend/ai-test-case-generation/api-request;client=203.0.113.9;user=bmartin"


def ai_log():
    """Un appel IA chronométré (requête 10:00:00.000, réponse 10:02:00.004 sur le même thread), un autre qui échoue,
    un message rare et du bruit répétitif."""
    th = "https-jsse-nio-8443-exec-3"
    out = [ta.line("09:59:00.000", "INFO", "main", "a.Boot", "Started SquashTM using Java 17 in 12.5 seconds"),
           ta.line("09:59:30.000", "INFO", "t9", "a.Config", "Testing AI Server configuration"),
           ta.line("10:00:00.000", "INFO", th, "a.Ai", "AI request sent to the model", MDC),
           ta.line("10:00:01.000", "INFO", "t8", "a.Other", "Unrelated message"),
           ta.line("10:02:00.004", "INFO", th, "a.Ai", "AI response received", MDC),
           ta.line("10:03:00.000", "INFO", th, "a.Ai", "AI request sent to the model", MDC),
           ta.line("10:05:00.002", "ERROR", th, "a.Ai", "Timeout while calling the model", MDC), ta.TRACE]
    out += [ta.line(f"10:10:{i:02d}.000", "INFO", "t7", "a.Heartbeat", f"Heartbeat {i}") for i in range(25)]
    out += [ta.line(f"10:20:{i:02d}.000", "INFO", "t6", "a.Cache", f"Cache refreshed {i}") for i in range(3)]
    return "\n".join(out) + "\n"


def analyze(tmp, track=None, text=None):
    p = os.path.join(tmp, "acme-corp-prod.log")
    with open(p, "w", encoding="utf-8") as f:
        f.write(text or ai_log())
    return p, run_analysis([p], track=track)


class ParseTrackTests(unittest.TestCase):
    def test_normalisation_and_validation(self):
        self.assertEqual(parse_track([" Foo ", "foo", "", "re:a|b"]), ["Foo", "re:a|b"])         # espaces, doublons, vides
        self.assertEqual(parse_track(None), [])
        for bad in (["re:("], ["re:"], ["x" * 201], [f"mot{i}" for i in range(MAX_TRACK + 1)]):
            with self.assertRaises(ValueError):
                parse_track(bad)


class TrackAnalysisTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_tracked_events_are_dated_with_thread_and_line(self):
        _p, r = analyze(self.tmp, track=[KW.upper()])                           # sans tenir compte de la casse
        self.assertEqual(r["tracked"], [{"kw": KW.upper(), "count": 4, "omitted": 0}])
        self.assertEqual(r["meta"]["params"]["track"], [KW.upper()])
        ev = [n for n in r["notable"] if n["label"] == "Suivi : " + KW.upper()]
        self.assertEqual([e["t"] for e in ev], sorted(e["t"] for e in ev))
        self.assertEqual({e["th"] for e in ev}, {"https-jsse-nio-8443-exec-3"})
        self.assertEqual([e["lv"] for e in ev], ["INFO", "INFO", "INFO", "ERROR"])          # tous niveaux, ERROR compris
        self.assertTrue(all(e["l"] > 0 and "ai-test-case-generation" in e["x"] for e in ev))   # ligne d'origine + contexte MDC
        self.assertEqual(ev[1]["t"] - ev[0]["t"], 120004)                                  # de quoi chronométrer l'appel

    def test_regex_and_several_keywords_and_default_is_unchanged(self):
        _p, r = analyze(self.tmp, track=["re:request sent|response received", "Heartbeat"])
        self.assertEqual([(t["kw"], t["count"]) for t in r["tracked"]],
                         [("re:request sent|response received", 3), ("Heartbeat", 25)])
        self.assertEqual(len(r["notable"]), 28)
        _p, r = analyze(self.tmp)
        self.assertEqual(r["tracked"], [])
        self.assertEqual(r["notable"], [])
        self.assertNotIn("track", {k for k, v in r["meta"]["params"].items() if v})

    def test_only_first_and_last_occurrences_are_kept(self):
        n = 2 * TRACK_KEEP + 50
        text = "\n".join(ta.line(f"10:{i // 60:02d}:{i % 60:02d}.000", "INFO", "t1", "a.Loop", f"tick {i}")
                         for i in range(n)) + "\n"
        _p, r = analyze(self.tmp, track=["tick"], text=text)
        self.assertEqual(r["tracked"], [{"kw": "tick", "count": n, "omitted": 50}])
        msgs = [e["m"] for e in r["notable"]]
        self.assertEqual(len(msgs), 2 * TRACK_KEEP)
        self.assertEqual((msgs[0], msgs[TRACK_KEEP - 1], msgs[TRACK_KEEP], msgs[-1]),
                         ("tick 0", f"tick {TRACK_KEEP - 1}", f"tick {n - TRACK_KEEP}", f"tick {n - 1}"))

    def test_rare_noise_keeps_each_occurrence_date(self):
        _p, r = analyze(self.tmp)
        by_logger = {n["logger"]: n for n in r["noise"]}
        cfg = by_logger["Config"]
        self.assertEqual(cfg["count"], 1)
        self.assertEqual([(o[1], o[3]) for o in cfg["occ"]], [(2, "t9")])                  # (heure, ligne, fichier, thread)
        cache = by_logger["Cache"]
        self.assertEqual((cache["count"], len(cache["occ"])), (3, 3))
        self.assertEqual([o[0] for o in cache["occ"]], sorted(o[0] for o in cache["occ"]))
        beat = by_logger["Heartbeat"]                                                    # 25 > 20 : trop fréquent pour être daté
        self.assertGreater(beat["count"], NOISE_OCC)
        self.assertEqual(beat["occ"], [])


class TrackExportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        _p, cls.result = analyze(cls.tmp, track=[KW])
        cls.files = build_tree(cls.result)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_tracked_file_gives_the_duration_of_the_call(self):
        path = f"tracked/01-{KW}.md"
        self.assertIn(path, self.files)
        text = self.files[path]
        self.assertIn("**(Δ thread +120.004 s)**", text)                               # durée de l'appel, en gras
        self.assertIn("Plus longs écarts (1 s à 30 min) sur un même thread", text)
        self.assertIn("## Écarts identiques répétés", text)                             # 120,004 s et 120,002 s : timeout probable
        self.assertRegex(text, r"- 120\.0 s × 2 — par ex\. 2026-12-02 10:02:00 L5")
        self.assertRegex(text, r"2026-12-02 10:00:00\.000 L\d+ INFO Ai \[https-jsse-nio-8443-exec-3\] : AI request sent")
        self.assertIn("contexte `ServletWebRequest: uri=/squash/backend/ai-test-case-generation", text)
        self.assertNotIn("Unrelated message", text)

    def test_index_points_to_tracked_and_rare_files(self):
        idx = self.files["INDEX.md"]
        self.assertIn("## Mots-clés suivis", idx)
        self.assertIn(f"`tracked/01-{KW}.md`", idx)
        self.assertIn("| 4 |", idx)
        self.assertIn("`noise-rare.md`", idx)
        self.assertNotIn("Mots-clés suivis", build_tree(analyze(self.tmp)[1])["INDEX.md"].split("## Mode d'emploi")[0])
        self.assertNotIn("tracked/", "".join(p for p in build_tree(analyze(self.tmp)[1])))

    def test_rare_noise_file(self):
        text = self.files["noise-rare.md"]
        self.assertRegex(text, r"- 2026-12-02 09:59:30 L2 \[t9\] INFO Config : `Testing AI Server configuration`")
        self.assertRegex(text, r"- 3× INFO Cache : `Cache refreshed 0` — occurrences : 2026-12-02 10:20:00 L\d+ \[t6\] ;")
        self.assertNotIn("Heartbeat", text)                                            # trop fréquent : dans noise.md seulement
        self.assertIn("Heartbeat", self.files["noise.md"])
        self.assertLess(text.index("Testing AI Server"), text.index("Cache refreshed"))   # ordre chronologique

    def test_many_occurrences_of_a_rare_message_are_abridged(self):
        r = copy.deepcopy(self.result)
        cache = next(n for n in r["noise"] if n["logger"] == "Cache")
        cache["count"], cache["occ"] = 12, [[T0 + i * 1000, 100 + i, 0, "t6"] for i in range(12)]
        text = build_tree(r)["noise-rare.md"]
        line = next(l for l in text.splitlines() if "Cache refreshed" in l)
        self.assertIn("12× INFO Cache", line)
        self.assertIn("… (5 autres) …", line)                                          # 6 premières + « 5 autres » + la dernière
        self.assertEqual(line.count("[t6]"), 7)
        self.assertIn("L111", line)

    def test_references_exist(self):
        import re
        refs = set(re.findall(r"`((?:stacks|errors|tracked)/[^`\s]+)`", all_text(self.files)))
        for ref in refs:
            ref = ref.rstrip("/")
            self.assertTrue(ref in self.files or any(p.startswith(ref + "/") for p in self.files), ref)

    def test_notable_file_only_for_rule_events(self):
        self.assertNotIn("notable.md", self.files)                                     # ni règle ni évènement : pas de fichier vide
        r = copy.deepcopy(self.result)
        r["notable"].append({"t": T0, "l": 7, "f": 0, "label": "Mémoire", "lg": "x", "m": "OutOfMemoryError", "run": 0, "th": "t1"})
        f = build_tree(r)
        self.assertIn("**Mémoire**", f["notable.md"])
        self.assertNotIn("AI request", f["notable.md"])                                # le suivi reste dans tracked/
        self.assertIn("`notable.md`", f["INDEX.md"])

    def test_omitted_middle_is_flagged(self):
        r = synthetic()
        evs = [{"t": T0 + i * 1000, "l": i + 1, "f": 0, "lv": "INFO", "lg": "x", "m": f"e{i}", "x": "", "run": 0,
                "th": "t-1", "label": "Suivi : tick"} for i in range(6)]
        r["notable"], r["tracked"] = evs, [{"kw": "tick", "count": 100, "omitted": 94}]
        text = build_tree(r)["tracked/01-tick.md"]
        self.assertIn("94 du milieu omises", text)
        lines = [l for l in text.splitlines() if l.startswith("- ") and "e3" in l or "occurrence(s) omise(s)" in l]
        self.assertTrue(any("94 occurrence(s) omise(s)" in l for l in lines))
        after_marker = text.split("occurrence(s) omise(s)")[1].splitlines()[1]
        self.assertNotIn("Δ thread", after_marker)                                     # pas d'écart calculé à travers le trou


class SeeAlsoTests(unittest.TestCase):
    def build(self):
        r = synthetic()
        g0 = r["groups"][0]
        base = g0["incidents"][0]

        def inc(i, dt):
            c = copy.deepcopy(base)
            c.update(id=i, t=T0 + dt, t2=T0 + dt + 100)
            for e in c["ev"]:
                e["t"] = T0 + dt
            return c
        g1 = copy.deepcopy(g0)
        g1.update(id="g1", title="Wrapper", category="Cat / é (x)", incidents=[inc(2, 2000)], count=1)
        g0["incidents"] += [inc(3, 60000)]                                          # même thread, mais 1 minute plus tard
        g0["count"] = 2
        r["groups"].append(g1)
        r["meta"]["groups"], r["meta"]["incidents"] = 2, 3
        return build_tree(r)

    def test_incidents_of_the_same_thread_are_cross_linked(self):
        f = self.build()
        one = next(t for p, t in f.items() if p.endswith("/incident-1.md"))
        two = next(t for p, t in f.items() if p.endswith("/incident-2.md"))
        three = next(t for p, t in f.items() if p.endswith("/incident-3.md"))
        self.assertIn("## Voir aussi", one)
        self.assertRegex(one, r"- #2 · g1 · ERROR · \+2\.0 s — Wrapper \(`errors/[^`]+/incident-2\.md`\)")
        self.assertNotIn("#3 ·", one)                                               # à plus de 5 s : pas lié
        self.assertRegex(two, r"- #1 · g0 · ERROR · −2\.0 s")                       # symétrique, écart signé
        self.assertNotIn("Voir aussi", three)
        path = next(p for p in f if p.endswith("/incident-2.md"))
        self.assertIn(f"`{path}`", one)                                             # chemin exact, à partir de la racine


class TrackAnonymizationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_user_typed_keyword_is_anonymized_everywhere(self):
        _p, r = analyze(self.tmp, track=["bmartin"])                                # un mot-clé qui est un nom d'utilisateur
        self.assertEqual(r["tracked"][0]["count"], 4)
        out, rep = Anonymizer().run(r)
        user = dict(rep["mapping"]["users"])["bmartin"]
        self.assertEqual(out["tracked"][0]["kw"], user)
        self.assertEqual(out["meta"]["params"]["track"], [user])                    # y compris dans les métadonnées
        self.assertTrue(all("bmartin" not in n["label"] for n in out["notable"]))
        self.assertTrue(all(n["label"] == "Suivi : " + user for n in out["notable"]))
        files = build_tree(out)
        low = all_text(files).lower()
        self.assertEqual([s for s in ta.SECRETS if s.lower() in low], [])
        self.assertIn(f"tracked/01-{user.lower()}.md", files)
        self.assertIn("203.0.113.9", all_text(build_tree(r)))                       # (l'export brut, lui, garde l'IP d'origine)
        self.assertNotIn("203.0.113.9", low)
        # les messages rares datés sont anonymisés comme le reste
        self.assertNotIn("203.0.113", files["noise-rare.md"])

    def test_cli_track_and_tree(self):
        p = os.path.join(self.tmp, "acme-corp-prod.log")
        with open(p, "w", encoding="utf-8") as f:
            f.write(ai_log())
        z = os.path.join(self.tmp, "arbo.zip")
        rc = cli_main([p, "--no-open", "-q", "--track", KW, "--track", "re:Heartbeat \\d+", "--anonymize", "--tree", z])
        self.assertEqual(rc, 0)
        names = zipfile.ZipFile(z).namelist()
        self.assertIn(f"arbo/tracked/01-{KW}.md", names)
        self.assertIn("arbo/tracked/02-re-heartbeat-d.md", names)
        self.assertEqual(cli_main([p, "--no-open", "-q", "--track", "re:("]), 2)       # motif invalide : erreur claire


class TrackServerTests(tapp.AppTestBase):
    def test_track_param_is_validated_and_applied(self):
        src = [{"path": self.log_path}]
        st, d, _ = self.req("POST", "/api/analyze", {"sources": src, "params": {"track": ["re:("]}})
        self.assertEqual(st, 400)
        self.assertIn("Expression régulière invalide", d["error"])
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": src, "params": {"track": 12}})[0], 400)
        self.assertEqual(self.req("POST", "/api/analyze", {"sources": src, "params": {"track": [f"m{i}" for i in range(30)]}})[0], 400)
        j = self.run_job(src, {"track": ["sync failed", "Doing thing"]})              # liste ou texte multi-lignes
        self.assertEqual(j["state"], "done", j)
        res = self.store.load(j["analysis"])
        self.assertEqual([(t["kw"], t["count"]) for t in res["tracked"]], [("sync failed", 1), ("Doing thing", 20)])
        j2 = self.run_job(src, {"track": "Sync failed\n\n  Something odd  \n"})
        self.assertEqual([t["kw"] for t in self.store.load(j2["analysis"])["tracked"]], ["Sync failed", "Something odd"])
        # le rapport HTML (onglet des évènements notables) reçoit les évènements suivis
        st, html, _ = self.req("GET", f"/report/{j['analysis']}/download")
        self.assertIn("Suivi : sync failed", html)


if __name__ == "__main__":
    unittest.main()
