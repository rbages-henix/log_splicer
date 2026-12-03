"""Tests de l'export « dossier pour IA » (zip arborescent) : python -m unittest discover -s tests -v"""
import copy
import http.client
import io
import json
import os
import re
import shutil
import sys
import tempfile
import unittest
import zipfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_anonymize as ta                                                       # noqa: E402
from logsplicer.anonymize import CATEGORY_KEYS, Anonymizer                         # noqa: E402
from logsplicer.cli import main as cli_main                                        # noqa: E402
from logsplicer.export_tree import MAX_STACK_CHARS, build_tree, write_zip, zip_bytes   # noqa: E402
from logsplicer.service import run_analysis                                        # noqa: E402

T0 = 1795392226968      # une date quelconque (ms)


def synthetic():
    """Résultat minimal écrit à la main : cas limites de mise en forme (| et retours à la ligne, run 0, pile géante)."""
    inc = {"id": 1, "t": T0, "t2": T0 + 1500, "lv": "ERROR", "run": 0, "ph": "run", "th": "t-1", "uri": "/a/b", "user": None,
           "client": None, "n": 3,
           "ev": [{"l": 1, "f": 0, "t": T0, "lv": "ERROR", "lg": "x", "lf": "a.x", "m": "msg | with pipe\nsecond line", "s": "abc", "th": "t-1"}],
           "before": [{"t": T0 - 5000, "l": 0, "f": 0, "lv": "INFO", "lg": "y", "m": "avant"}], "after": [],
           "req": {"t": T0 - 4000, "l": 0, "f": 0, "older": True}}
    grp = {"id": "g0", "key": "k", "title": "Boom | pipe\nnewline", "level": "ERROR", "category": "Cat / é (x)", "tags": ["t"],
           "kind": "exc", "count": 1, "events": 3, "first": T0, "last": T0, "periodic": None, "hist": [1],
           "where": [["x — b", 1, "msg"]], "threads": [["t-N", 1]], "uris": [["/a/b", 1]], "users": [], "clients": [],
           "runs": [[0, 1]], "boot": 0, "frames": [["a.B.c(B.java:1)", 1]], "chain": ["A: b", "C: d"], "req": [1000, 1000, 1],
           "incidents": [inc], "omitted": 0}
    return {"meta": {"files": [{"name": "a.log", "format": "squash", "encoding": "utf-8", "lines": 3, "events": 3}],
                     "first": T0, "last": T0 + 1500, "levels": {"ERROR": 1}, "events": 1, "noise_events": 0,
                     "incidents": 1, "groups": 1, "generated": "2026-12-03 10:00:00"},
            "runs": [], "stacks": {"abc": "java.lang.Error: boom\n" + "\tat a.B.c(B.java:1)\n" * 20000},
            "timeline": {"t0": T0, "step": 60000, "err": [1], "warn": [0], "other": [0]},
            "groups": [grp], "noise": [], "notable": []}


def all_text(files):
    return "\n".join(files.values())


class TreeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        _p, cls.result = ta.analyzed(cls.tmp)
        cls.files = build_tree(cls.result)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_layout(self):
        f = self.files
        self.assertEqual(next(iter(f)), "INDEX.md")                              # le point d'entrée vient en premier
        for name in ("runs.md", "timeline.md", "threads.md", "entities.md", "noise.md"):
            self.assertIn(name, f)
        groups = self.result["groups"]
        self.assertGreaterEqual(len(groups), 4)
        for g in groups:
            summaries = [p for p in f if p.endswith("/summary.md") and ("/" + g["id"] + "-") in p]
            self.assertEqual(len(summaries), 1, g["id"])
            base = summaries[0][: -len("summary.md")]
            for inc in g["incidents"]:
                self.assertIn(f"{base}incident-{inc['id']}.md", f)
        for sid in self.result["stacks"]:
            self.assertIn(f"stacks/{sid}.txt", f)
        for p in f:                                                              # chemins portables (Windows : 260 caractères max)
            self.assertLess(len(p), 140, p)
            self.assertRegex(p, r"^[A-Za-z0-9_./-]+$")
        self.assertLess(max(len(t.encode()) for t in f.values()), 120_000)

    def test_every_referenced_path_exists(self):
        refs = set(re.findall(r"`((?:stacks|errors)/[^`\s]+)`", all_text(self.files)))
        self.assertGreater(len(refs), 10)
        for ref in refs:
            ref = ref.rstrip("/")
            self.assertTrue(ref in self.files or any(p.startswith(ref + "/") for p in self.files), ref)

    def test_index_is_a_usable_entry_point(self):
        idx = self.files["INDEX.md"]
        for needle in ("Mode d'emploi", "Conventions", "noise.md", "timeline.md", "Groupes d'erreurs"):
            self.assertIn(needle, idx)
        for g in self.result["groups"]:
            self.assertIn(f"| {g['id']} |", idx)                                # une ligne par groupe
        self.assertNotIn("## Ticket", idx)                                       # pas de ticket : pas de section dédiée
        self.assertIn("## Ticket", build_tree(self.result, "x")["INDEX.md"])

    def test_incident_goes_back_up_the_thread(self):
        g = next(g for g in self.result["groups"] if g["kind"] == "exc" and g["incidents"])
        inc = g["incidents"][0]
        path = next(p for p in self.files if p.endswith(f"/incident-{inc['id']}.md"))
        text = self.files[path]
        self.assertIn("Historique du thread avant l'erreur", text)
        self.assertIn(inc["th"], text)
        self.assertRegex(text, r"\d\d:\d\d:\d\d\.\d{3} L\d+ ")                   # heure + ligne d'origine
        sid = next(e["s"] for e in inc["ev"] if e["s"])
        self.assertIn(f"stacks/{sid}.txt", text)
        stack = self.files[f"stacks/{sid}.txt"]
        self.assertIn(self.result["stacks"][sid].splitlines()[0], stack)         # pile complète conservée
        self.assertIn(g["id"], stack.splitlines()[1])                            # et rattachée à son groupe

    def test_ticket(self):
        self.assertNotIn("TICKET.md", self.files)
        self.assertNotIn("TICKET.md", build_tree(self.result, "  \n "))              # ticket vide : ignoré
        f = build_tree(self.result, "Le client ne peut plus se connecter.")
        self.assertIn("Le client ne peut plus se connecter.", f["TICKET.md"])
        self.assertIn("TICKET.md", f["INDEX.md"])

    def test_zip(self):
        buf = io.BytesIO()
        n = write_zip(self.files, buf, "Mon Dossier")
        self.assertEqual(n, len(self.files))
        z = zipfile.ZipFile(buf)
        self.assertIsNone(z.testzip())
        names = z.namelist()
        self.assertTrue(all(x.startswith("mon-dossier/") for x in names))
        self.assertEqual(z.read("mon-dossier/INDEX.md").decode("utf-8"), self.files["INDEX.md"])
        self.assertEqual(len(names), len(self.files))
        self.assertEqual(zipfile.ZipFile(io.BytesIO(zip_bytes(self.result, root="x"))).namelist()[0], "x/INDEX.md")


class EdgeCaseTests(unittest.TestCase):
    def test_markdown_tables_survive_pipes_and_newlines(self):
        f = build_tree(synthetic())
        row = next(l for l in f["INDEX.md"].splitlines() if l.startswith("| g0 |"))
        self.assertEqual(len(re.split(r"(?<!\\)\|", row)), 9)                    # 7 colonnes + 2 bords : le « | » du titre est échappé
        self.assertNotIn("\n", row)
        inc = next(t for p, t in f.items() if p.endswith("incident-1.md"))
        self.assertIn("msg | with pipe ⏎ second line", inc)
        self.assertIn("peut-être plus ancienne", inc)                            # requête d'origine tronquée signalée
        self.assertIn("avant démarrage", next(t for p, t in f.items() if p.endswith("summary.md")))
        self.assertIn("avant le premier démarrage détecté", f["runs.md"])

    def test_huge_stack_is_truncated(self):
        f = build_tree(synthetic())
        s = f["stacks/abc.txt"]
        self.assertIn("pile tronquée", s)
        self.assertLess(len(s), MAX_STACK_CHARS + 500)

    def test_empty_results_do_not_crash(self):
        empty = {"meta": {}, "runs": [], "stacks": {}, "timeline": {}, "groups": [], "noise": [], "notable": []}
        f = build_tree(empty)
        self.assertIn("0 groupe", f["INDEX.md"])
        self.assertEqual(sorted(f), ["INDEX.md", "entities.md", "noise-rare.md", "noise.md", "runs.md", "threads.md",
                                     "timeline.md"])
        tmp = tempfile.mkdtemp()
        try:
            p = os.path.join(tmp, "calme.log")
            with open(p, "w", encoding="utf-8") as fh:
                fh.write(ta.line("10:00:00.000", "INFO", "main", "a.Boot", "Tout va bien") + "\n")
            self.assertIn("INDEX.md", build_tree(run_analysis([p])))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_does_not_modify_its_input(self):
        r = synthetic()
        before = copy.deepcopy(r)
        build_tree(r, "ticket")
        self.assertEqual(r, before)


class AnonymizedTreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        _p, self.result = ta.analyzed(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_no_sensitive_value_survives_in_any_file(self):
        an = Anonymizer(terms=["AcmeCorp", "Projet Phoenix"])
        res, rep = an.run(self.result)
        ticket = an.scrub_snippet("L'utilisateur bmartin (203.0.113.77) ne peut plus synchroniser Projet Phoenix.")
        files = build_tree(res, ticket)
        low = all_text(files).lower()
        self.assertEqual([s for s in ta.SECRETS if s.lower() in low], [])
        originals = {orig for rows in rep["mapping"].values() for orig, _p in rows}
        self.assertEqual([o for o in originals if len(o) > 3 and o.lower() in low], [])
        self.assertIn("anonymisé", files["INDEX.md"])
        # le pseudonyme du ticket est le même que dans les logs : on peut relier l'un à l'autre
        user = dict(rep["mapping"]["users"])["bmartin"]
        self.assertIn(user, files["TICKET.md"])
        self.assertTrue(any(user in t for p, t in files.items() if p.startswith("errors/")))
        self.assertNotIn("bmartin", files["TICKET.md"].lower())
        # la table de correspondance n'est jamais dans l'archive
        self.assertFalse([p for p in files if "mapping" in p or "correspondance" in p.lower()])

    def test_file_name_does_not_leak(self):
        res, _rep = Anonymizer().run(self.result)
        files = build_tree(res)
        self.assertNotIn("acme-corp-prod", all_text(files).lower())
        self.assertIn("log-1.log", files["INDEX.md"])


class TreeServerTests(ta.ServerBase):
    def raw(self, method, path, body=None, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=30)
        h = {"X-LS-Token": self.app.token} if token else {}
        data = json.dumps(body).encode() if body is not None else None
        if data is not None:
            h["Content-Type"] = "application/json"
        try:
            c.request(method, path, body=data, headers=h)
            r = c.getresponse()
            return r.status, r.read(), r
        finally:
            c.close()

    def zip_of(self, payload):
        z = zipfile.ZipFile(io.BytesIO(payload))
        self.assertIsNone(z.testzip())
        return {n: z.read(n).decode("utf-8") for n in z.namelist()}

    def test_anonymized_export_with_ticket(self):
        body = {"categories": CATEGORY_KEYS, "terms": ["AcmeCorp", "Projet Phoenix"], "anonymize": True,
                "ticket": "bmartin ne se connecte plus depuis 203.0.113.77 (AcmeCorp)"}
        st, payload, r = self.raw("POST", f"/report/{self.aid}/export-tree", body)
        self.assertEqual(st, 200)
        self.assertEqual(r.getheader("Content-Type"), "application/zip")
        cd = r.getheader("Content-Disposition")
        self.assertIn("log-splicer-anonymise-", cd)
        self.assertNotIn("acme", cd.lower())                                     # le titre de l'analyse ne fuit pas
        files = self.zip_of(payload)
        self.assertTrue(all(n.startswith("log-splicer-anonymise-") for n in files))
        low = "\n".join(files.values()).lower()
        self.assertEqual([s for s in ta.SECRETS if s.lower() in low], [])
        ticket = next(t for n, t in files.items() if n.endswith("/TICKET.md"))
        for leaked in ("bmartin", "203.0.113.77", "acmecorp"):
            self.assertNotIn(leaked, ticket.lower())
        self.assertIn("USER-", ticket)
        self.assertEqual(self.store.anon_settings()["anonymize"], True)           # réglages mémorisés comme pour l'export HTML
        self.assertNotIn(self.app.token, "\n".join(files.values()))

    def test_plain_export_and_validation(self):
        st, payload, r = self.raw("POST", f"/report/{self.aid}/export-tree", {"anonymize": False})
        self.assertEqual(st, 200)
        self.assertIn("Ticket_4242", r.getheader("Content-Disposition"))
        files = self.zip_of(payload)
        self.assertIn("203.0.113.77", "\n".join(files.values()))                 # non anonymisé : contenu d'origine
        self.assertFalse([n for n in files if n.endswith("/TICKET.md")])
        self.assertEqual(self.store.anon_settings()["anonymize"], False)
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export-tree", {"ticket": 12})[0], 400)
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export-tree", {"ticket": "x" * 200_001})[0], 400)
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export-tree", {"anonymize": True, "categories": "tout"})[0], 400)
        self.assertEqual(self.raw("POST", "/report/20200101-000000-abcdef/export-tree", {})[0], 404)
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export-tree", {}, token=False)[0], 403)
        self.assertEqual(self.raw("GET", f"/report/{self.aid}/export-tree")[0], 404)       # POST seulement


class CliTreeTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path = os.path.join(self.tmp, "acme-corp-prod.log")
        with open(self.path, "w", encoding="utf-8") as f:
            f.write(ta.sensitive_log())
        self.zip = os.path.join(self.tmp, "arbo.zip")
        self.ticket = os.path.join(self.tmp, "ticket.txt")
        with open(self.ticket, "w", encoding="utf-8") as f:
            f.write("bmartin n'arrive plus à synchroniser (AcmeCorp).")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def names(self):
        z = zipfile.ZipFile(self.zip)
        self.assertIsNone(z.testzip())
        return {n: z.read(n).decode("utf-8") for n in z.namelist()}

    def test_tree_anonymized_with_ticket(self):
        rc = cli_main([self.path, "--no-open", "-q", "--anon-term", "AcmeCorp", "--tree", self.zip, "--ticket", self.ticket])
        self.assertEqual(rc, 0)
        files = self.names()
        self.assertTrue(all(n.startswith("arbo/") for n in files))
        low = "\n".join(files.values()).lower()
        self.assertEqual([s for s in ta.SECRETS if s.lower() in low], [])
        self.assertIn("anonymisé", files["arbo/INDEX.md"])
        self.assertNotIn("bmartin", files["arbo/TICKET.md"].lower())

    def test_tree_plain(self):
        self.assertEqual(cli_main([self.path, "--no-open", "-q", "--tree", self.zip]), 0)
        files = self.names()
        self.assertIn("203.0.113.77", "\n".join(files.values()))
        self.assertNotIn("arbo/TICKET.md", files)

    def test_ticket_requires_tree(self):
        self.assertEqual(cli_main([self.path, "--no-open", "-q", "--ticket", self.ticket]), 2)
        self.assertEqual(cli_main([self.path, "--no-open", "-q", "--tree", self.zip, "--ticket",
                                   os.path.join(self.tmp, "absent.txt")]), 2)


if __name__ == "__main__":
    unittest.main()
