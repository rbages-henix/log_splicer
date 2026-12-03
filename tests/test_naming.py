"""Renommer une analyse, choisir le nom d'un export : python -m unittest discover -s tests -v"""
import http.client
import io
import json
import os
import re
import sys
import unittest
import zipfile
from urllib.parse import unquote

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import test_anonymize as ta                                                        # noqa: E402
import test_app as tapp                                                            # noqa: E402
from logsplicer.anonymize import CATEGORY_KEYS                                     # noqa: E402
from logsplicer.server import content_disposition, export_name                     # noqa: E402
from logsplicer.store import MAX_TITLE_CHARS, Store, clean_title                   # noqa: E402


def disposition_name(headers_value):
    """Nom de fichier décodé d'un en-tête Content-Disposition (forme `filename*` de préférence)."""
    m = re.search(r"filename\*=UTF-8''([^;]+)", headers_value)
    return unquote(m.group(1)) if m else re.search(r'filename="([^"]*)"', headers_value).group(1)


class NameHelpersTests(unittest.TestCase):
    def test_export_name_cleans_forbidden_characters_and_typed_extensions(self):
        self.assertEqual(export_name(None), "")
        self.assertEqual(export_name("   "), "")
        self.assertEqual(export_name("Client X — ticket 12345"), "Client X — ticket 12345")      # espaces, accents, tirets conservés
        self.assertEqual(export_name('a/b\\c:d*e?f"g<h>i|j'), "a_b_c_d_e_f_g_h_i_j")
        self.assertEqual(export_name("rapport.zip"), "rapport")
        self.assertEqual(export_name("Rapport.SPLICE.HTML"), "Rapport")
        self.assertEqual(export_name("x.html"), "x")
        self.assertEqual(export_name("..  nom  \t\n avec   espaces .. "), "nom avec espaces")
        self.assertEqual(export_name("..."), "")
        self.assertEqual(len(export_name("a" * 500)), 120)
        with self.assertRaises(ValueError):
            export_name(12)

    def test_content_disposition_survives_any_character(self):
        for fname in ("Задача 42 — œuvre.zip", 'a"b;c.zip', "日本語.splice.html", "été.zip"):
            cd = content_disposition(fname)
            cd.encode("latin-1")                                         # les en-têtes du serveur sont codés en latin-1
            self.assertEqual(disposition_name(cd), fname)
            self.assertEqual(cd.count('"'), 2)                           # un seul filename="…", sans guillemet parasite
        self.assertIn('filename="export.zip"', content_disposition("日本語.zip"))      # repli ASCII jamais réduit à l'extension

    def test_clean_title(self):
        self.assertEqual(clean_title(None), "")
        self.assertEqual(clean_title("  Client X\n  ticket\t12 \x00 "), "Client X ticket 12")
        self.assertEqual(len(clean_title("é" * 1000)), MAX_TITLE_CHARS)
        with self.assertRaises(ValueError):
            clean_title(["x"])


class StoreRenameTests(unittest.TestCase):
    def setUp(self):
        import shutil
        import tempfile
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.store = Store(os.path.join(self.tmp, "data"))
        _p, res = ta.analyzed(self.tmp)
        self.res = res
        self.aid = self.store.save(res, "Ancien nom")

    def test_rename_changes_only_the_title(self):
        before = self.store.meta(self.aid)
        meta = self.store.rename(self.aid, "  Client X —\nticket 12345  ")
        self.assertEqual(meta["title"], "Client X — ticket 12345")
        after = self.store.meta(self.aid)
        self.assertEqual(after, meta)
        self.assertEqual({k: v for k, v in after.items() if k != "title"}, {k: v for k, v in before.items() if k != "title"})
        self.assertEqual([a["title"] for a in self.store.list()], ["Client X — ticket 12345"])
        self.assertEqual(self.store.load(self.aid), json.loads(json.dumps(self.res)))     # le résultat de l'analyse n'est pas touché
        self.assertEqual([f for f in os.listdir(self.store.analyses_dir) if f.endswith(".tmp")], [])

    def test_rename_refuses_empty_unknown_and_invalid_ids(self):
        for bad in ("", "   \n\t "):
            with self.assertRaises(ValueError):
                self.store.rename(self.aid, bad)
        self.assertEqual(self.store.meta(self.aid)["title"], "Ancien nom")
        self.assertIsNone(self.store.rename("20200101-000000-abcdef", "x"))
        self.assertIsNone(self.store.rename("../../x", "x"))


class ServerNamingTests(ta.ServerBase):            # analyse « Ticket 4242 — client AcmeCorp »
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

    def test_rename_endpoint(self):
        url = f"/api/analysis/{self.aid}/rename"
        st, d, _ = self.req("POST", url, {"title": "  Nouveau   nom\n(ticket 7) "})
        self.assertEqual(st, 200)
        self.assertEqual((d["ok"], d["analysis"]["title"], d["analysis"]["id"]), (True, "Nouveau nom (ticket 7)", self.aid))
        self.assertEqual(self.req("GET", "/api/analyses")[1]["analyses"][0]["title"], "Nouveau nom (ticket 7)")
        self.assertEqual(self.req("GET", "/api/state")[1]["analyses"][0]["title"], "Nouveau nom (ticket 7)")
        for body in ({"title": ""}, {"title": "   "}, {"title": 12}, {}, {"title": None}):
            self.assertEqual(self.req("POST", url, body)[0], 400, body)
        self.assertEqual(self.store.meta(self.aid)["title"], "Nouveau nom (ticket 7)")
        self.assertEqual(self.req("POST", "/api/analysis/20200101-000000-abcdef/rename", {"title": "x"})[0], 404)
        self.assertEqual(self.req("POST", url, {"title": "x"}, token=False)[0], 403)
        self.assertEqual(self.req("GET", url)[0], 404)                      # POST seulement

    def test_default_export_names_follow_the_renamed_analysis(self):
        self.req("POST", f"/api/analysis/{self.aid}/rename", {"title": "Dossier Dupont"})
        body = {"categories": CATEGORY_KEYS, "terms": [], "anonymize": False}
        for path, ext in (("export", ".splice.html"), ("export-tree", ".zip")):
            st, _p, r = self.raw("POST", f"/report/{self.aid}/{path}", body)
            self.assertEqual(st, 200)
            self.assertIn("Dossier_Dupont", disposition_name(r.getheader("Content-Disposition")), path)
            self.assertTrue(disposition_name(r.getheader("Content-Disposition")).endswith(ext), path)

    def test_export_uses_the_chosen_name(self):
        body = {"categories": CATEGORY_KEYS, "terms": ["AcmeCorp"], "anonymize": True, "name": "Client Béta — ticket 7.zip"}
        st, html, r = self.raw("POST", f"/report/{self.aid}/export", body)
        self.assertEqual(st, 200)
        self.assertEqual(disposition_name(r.getheader("Content-Disposition")), "Client Béta — ticket 7.splice.html")
        st, payload, r = self.raw("POST", f"/report/{self.aid}/export-tree", body)
        self.assertEqual(st, 200)
        self.assertEqual(disposition_name(r.getheader("Content-Disposition")), "Client Béta — ticket 7.zip")
        names = zipfile.ZipFile(io.BytesIO(payload)).namelist()
        self.assertTrue(names and all(n.startswith("client-beta-ticket-7/") for n in names), names[:3])   # dossier racine = nom choisi

    def test_chosen_name_is_cleaned_and_validated(self):
        body = {"anonymize": False, "name": 'a/b:c*"d".zip'}
        st, _p, r = self.raw("POST", f"/report/{self.aid}/export-tree", body)
        self.assertEqual((st, disposition_name(r.getheader("Content-Disposition"))), (200, "a_b_c_d_.zip"))
        st, _p, r = self.raw("POST", f"/report/{self.aid}/export-tree", dict(body, name="  "))     # vide : nom par défaut
        self.assertEqual(st, 200)
        self.assertIn("Ticket_4242", disposition_name(r.getheader("Content-Disposition")))
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export-tree", dict(body, name=12))[0], 400)
        self.assertEqual(self.raw("POST", f"/report/{self.aid}/export", dict(body, name=["x"]))[0], 400)

    def test_without_a_chosen_name_an_anonymized_export_still_ignores_the_analysis_title(self):
        st, _p, r = self.raw("POST", f"/report/{self.aid}/export-tree", {"anonymize": True, "categories": CATEGORY_KEYS, "terms": []})
        cd = r.getheader("Content-Disposition")
        self.assertIn("log-splicer-anonymise-", cd)
        self.assertNotIn("acme", cd.lower())

    def test_non_latin1_titles_do_not_break_downloads(self):
        title = "Задача 42 — œuvre"
        self.assertEqual(self.req("POST", f"/api/analysis/{self.aid}/rename", {"title": title})[0], 200)
        for method, path, body in (("POST", f"/report/{self.aid}/export", {"anonymize": False}),
                                   ("POST", f"/report/{self.aid}/export-tree", {"anonymize": False}),
                                   ("GET", f"/report/{self.aid}/download", None)):
            st, _p, r = self.raw(method, path, body)
            self.assertEqual(st, 200, path)
            r.getheader("Content-Disposition").encode("latin-1")
            self.assertIn("Задача", disposition_name(r.getheader("Content-Disposition")), path)


class AnalyzeTitleTests(tapp.AppTestBase):
    def test_title_is_cleaned_and_validated_at_creation(self):
        src = [{"path": self.log_path}]
        st, d, _ = self.req("POST", "/api/analyze", {"sources": src, "title": 12})
        self.assertEqual(st, 400)
        j = self.run_job(src, title="  Client X\n  ticket   12  ")
        self.assertEqual(self.store.meta(j["analysis"])["title"], "Client X ticket 12")
        j = self.run_job(src, title="  \n ")                                  # vide : nom du fichier de logs
        self.assertEqual(self.store.meta(j["analysis"])["title"], "squash-tm.log")


if __name__ == "__main__":
    unittest.main()
