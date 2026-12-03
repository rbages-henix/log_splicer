"""Tests de l'anonymisation : python -m unittest discover -s tests -v"""
import copy
import http.client
import json
import os
import shutil
import sys
import tempfile
import threading
import unittest
from http.server import ThreadingHTTPServer

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from logsplicer.anonymize import CATEGORY_KEYS, Anonymizer, anonymize_result, parse_terms   # noqa: E402
from logsplicer.cli import main as cli_main                                                 # noqa: E402
from logsplicer.report import render_html                                                   # noqa: E402
from logsplicer.server import App, make_handler                                             # noqa: E402
from logsplicer.service import run_analysis                                                 # noqa: E402
from logsplicer.store import Store                                                          # noqa: E402


def line(ts, level, thread, logger, msg, mdc=""):
    return f"[26-12-02 {ts}] SquashTM - 1  {level:>5} [{thread}] [{mdc}] --- {logger}: {msg}"


TRACE = ("java.lang.RuntimeException: java.net.UnknownHostException: jira.acme-corp.fr\n"
         "\tat org.squashtest.tm.Foo.bar(Foo.java:10)\n"
         "Caused by: java.net.UnknownHostException: jira.acme-corp.fr\n"
         "\tat java.base/java.net.InetAddress.getAllByName(Unknown Source)\n"
         "\t... 5 more")

# valeurs sensibles injectées dans le log de test : aucune ne doit survivre à l'anonymisation
SECRETS = ["jira.acme-corp.fr", "bob.martin@acme-corp.fr", "Bob Martin", "bmartin", "203.0.113.77", "10.20.30.40",
           "S3cr3tPassw0rd", "9DCD770FEB1B6C9EE30B78EA129D9C0B", "Projet Phoenix", "jdoe", "AcmeCorp",
           "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.abcDEF123xyz", "plugin42.atlassian.net", "cmartin"]


def sensitive_log():
    mdc = "ServletWebRequest: uri=/squash/requirement-workspace?id=12&owner=bmartin;client=203.0.113.77;session=9DCD770FEB1B6C9EE30B78EA129D9C0B;user=bmartin"
    out = [line("10:00:00.000", "INFO", "main", "a.Boot", "Started SquashTM using Java 25.0.5.1 in 12.5 seconds"),
           line("10:00:01.000", "INFO", "main", "liquibase.ui", "Running Changeset: tm/tm.changelog-1.2.0.xml::tm-1.2.0.34-1::cmartin"),
           line("10:00:02.000", "INFO", "t1", "a.Svc", "Mail sent to bob.martin@acme-corp.fr by Bob Martin (AcmeCorp)"),
           line("10:01:00.000", "ERROR", "http-nio-8080-exec-2", "a.Sync", "Sync failed for server 'Projet Phoenix'", mdc), TRACE,
           line("10:01:00.004", "ERROR", "http-nio-8080-exec-2", "a.Handler", "An exception occurred for user 'bmartin'", mdc), TRACE,
           line("10:02:00.000", "WARN", "t2", "a.Other",
                "Login failed password=S3cr3tPassw0rd Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.abcDEF123xyz from 10.20.30.40"),
           line("10:03:00.000", "ERROR", "t3", "a.Cloud", "Connect to plugin42.atlassian.net:443 [plugin42.atlassian.net/10.20.30.40] failed"),
           line("10:04:00.000", "WARN", "t4", "a.Path", "Cannot write C:\\Users\\jdoe\\AppData\\x.log")]
    return "\n".join(out) + "\n"


def analyzed(tmp):
    p = os.path.join(tmp, "acme-corp-prod.log")
    with open(p, "w", encoding="utf-8") as f:
        f.write(sensitive_log())
    return p, run_analysis([p])


class UnitTests(unittest.TestCase):
    def a(self, s, **kw):
        an = Anonymizer(**kw)
        an._harvest_walk([s])
        an.rx = an._compile(known=True)
        return an.scrub(s), an

    def test_secrets(self):
        out, _ = self.a("password=hunter2&x=1 \"token\":\"abcdef123456\" 'api_key': 'XYZ' session=ABCDEF0123 JSESSIONID=ZZ99")
        for leaked in ("hunter2", "abcdef123456", "XYZ", "ABCDEF0123", "ZZ99"):
            self.assertNotIn(leaked, out)
        self.assertIn("password=***", out)
        self.assertIn('"token":"***"', out)
        out, _ = self.a("Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJib2IifQ.abc end")
        self.assertEqual(out, "Authorization: *** end")
        out, _ = self.a("clone https://user:s3cr3t@git.example.org/r.git")
        self.assertNotIn("s3cr3t", out)
        self.assertIn("@git.example.org/r.git", out)                     # l'hôte public example.org est conservé

    def test_request_path_after_cookie_is_kept_but_scrubbed(self):
        # « no session cookie : /squash/... » : le chemin de la requête est utile pour remonter l'appel d'origine
        out, _ = self.a("Received request with no session cookie : /squash/api/rest/latest/requirements?user=bob&id=3 from 10.1.2.3")
        self.assertIn("no session cookie : /squash/api/rest/latest/requirements?user=", out)
        self.assertNotIn("bob", out)
        self.assertNotIn("10.1.2.3", out)
        out, _ = self.a("Cookie: JSESSIONID=ABCDEF1234567890 Set-Cookie: sid=/ab/cdef; Path=/")      # une vraie valeur reste masquée
        self.assertNotIn("ABCDEF1234567890", out)
        self.assertNotIn("/ab/cdef", out)

    def test_ip_versions_and_loopback(self):
        out, an = self.a("peer 172.18.0.1:5432 and 127.0.0.1:8080 and 0.0.0.0 using Java 25.0.5.1 "
                         "Changeset tm-1.2.0.34-1 version 10.1.30.2 v1.2.3.4 [x/10.0.0.9]")
        self.assertEqual(out, "peer IP-1:5432 and 127.0.0.1:8080 and 0.0.0.0 using Java 25.0.5.1 "
                              "Changeset tm-1.2.0.34-1 version 10.1.30.2 v1.2.3.4 [x/IP-2]")
        out, _ = self.a("ipv6 fe80::1ff:fe23:4567:890a loopback ::1 at 10:01:00 mac 00:1a:2b:3c:4d:5e")
        self.assertEqual(out, "ipv6 IP-1 loopback ::1 at 10:01:00 mac 00:1a:2b:3c:4d:5e")

    def test_hosts_keep_java_packages_and_public_sites(self):
        s = ("at org.apache.tomcat.util.net.NioEndpoint$Poller.run(NioEndpoint.java:1) "
             "at jirasync.com.atlassian.httpclient.apache.Foo.bar(Foo.java:10) javax.net.ssl.SSLException "
             "bug tracker kind 'jira.cloud' see https://www.jooq.org/doc and https://api.atlassian.com/x")
        out, _ = self.a(s)
        self.assertEqual(out, s)
        out, _ = self.a("UnknownHostException: tenant01.atlassian.net: Try again / host db01.corp.client.com down / jira-prod.client.fr")
        self.assertEqual(out, "UnknownHostException: HOST-1: Try again / host HOST-2 down / HOST-3")
        out, _ = self.a("java.net.UnknownHostException: jira-prod")
        self.assertEqual(out, "java.net.UnknownHostException: HOST-1")

    def test_users_names_and_context(self):
        out, _ = self.a("No credentials for user 'bob' on the JIRA server 'Jira Demo DC1 (basic)'. Later: server Jira Demo DC1 (basic) down for bob")
        self.assertEqual(out, "No credentials for user 'USER-1' on the JIRA server 'NOM-1'. Later: server NOM-1 down for USER-1")
        out, _ = self.a("uri=/x;user=admin for user anonymousUser, User: alice, Token: ci-token (ok)")
        self.assertEqual(out, "uri=/x;user=admin for user anonymousUser, User: USER-1, Token: *** (ok)")
        out, _ = self.a("Running Changeset: tm/tm.changelog-1.5.0.xml::tm-1.5.0.00::jdupont ran; DBMS mismatch")
        self.assertEqual(out, "Running Changeset: tm/tm.changelog-1.5.0.xml::tm-1.5.0.00::USER-1 ran; DBMS mismatch")
        out, _ = self.a("C:\\Users\\jdoe\\AppData and /home/alice/.squash and C:\\Users\\Public\\x")
        self.assertEqual(out, "C:\\Users\\USER-1\\AppData and /home/USER-2/.squash and C:\\Users\\Public\\x")

    def test_azure_org_is_a_name_and_stays_consistent(self):
        out, _ = self.a("GET \"https://dev.azure.com/acmeorg/_apis/connectionData\" ; organization 'acmeorg' ; acmeorg")
        self.assertEqual(out, "GET \"https://dev.azure.com/NOM-1/_apis/connectionData\" ; organization 'NOM-1' ; NOM-1")

    def test_emails_urlparams_and_consistency(self):
        out, _ = self.a("a bob@client.fr and BOB@CLIENT.FR and support@squashtest.com GET /x?id=12&name=Foo;k=v")
        self.assertEqual(out, "a email-1@anonyme.invalid and email-1@anonyme.invalid and email-2@anonyme.invalid GET /x?id=…&name=…;k=v")

    def test_terms_even_inside_kept_text(self):
        out, _ = self.a("Acme Corp / acmejira at https://api.atlassian.com/acmejira ACME-42", terms=["Acme Corp", "acmejira", "ACME-"])
        self.assertNotIn("acme", out.lower())
        self.assertEqual(parse_terms("a\n  Bob \nbob\n\nxy"), ["Bob", "xy"])      # trop court / doublon ignorés

    def test_categories_are_independent(self):
        out, _ = self.a("bob@client.fr 10.0.0.5 password=x", categories=["ips"])
        self.assertEqual(out, "bob@client.fr IP-1 password=x")
        out, _ = self.a("bob@client.fr 10.0.0.5 password=x", categories=[])
        self.assertEqual(out, "bob@client.fr 10.0.0.5 password=x")


class ResultTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.path, self.result = analyzed(self.tmp)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_no_sensitive_value_survives_and_structure_is_intact(self):
        before = copy.deepcopy(self.result)
        out, rep = anonymize_result(self.result, terms=["AcmeCorp", "Projet Phoenix"])
        self.assertEqual(self.result, before)                              # le résultat d'origine n'est pas modifié
        html = render_html(out)
        low = html.lower()
        self.assertEqual([s for s in SECRETS if s.lower() in low], [])
        self.assertNotIn("acme-corp-prod", low)                            # nom de fichier
        self.assertNotIn(self.tmp.lower(), low)
        # structure conservée : mêmes groupes, mêmes décomptes, mêmes références de piles
        self.assertEqual([g["count"] for g in out["groups"]], [g["count"] for g in before["groups"]])
        self.assertEqual(len(out["groups"]), len(before["groups"]))
        self.assertEqual(set(out["stacks"]), set(before["stacks"]))
        self.assertEqual(out["timeline"], before["timeline"])
        self.assertEqual(out["meta"]["events"], before["meta"]["events"])
        self.assertEqual(out["meta"]["files"][0]["name"], "log-1.log")
        self.assertIsNone(out["meta"]["rules_extra"])
        self.assertEqual(out["meta"]["anonymized"]["categories"], CATEGORY_KEYS)
        self.assertEqual(out["meta"]["anonymized"]["terms"], 2)
        # ce qui reste utile à l'analyse est toujours là
        self.assertIn("UnknownHostException", " ".join(g["title"] for g in out["groups"]))
        self.assertIn("org.squashtest.tm.Foo.bar(Foo.java:10)", " ".join(out["stacks"].values()))
        self.assertNotIn("mapping", html)
        # bilan et table de correspondance
        self.assertGreater(rep["total"], 15)
        self.assertEqual(rep["distinct"]["ips"], 2)
        users = dict(rep["mapping"]["users"])
        self.assertIn("bmartin", users)
        self.assertEqual(dict(rep["mapping"]["files"]), {"acme-corp-prod.log": "log-1.log"})
        # le même original a le même pseudonyme dans tout le rapport
        self.assertEqual(html.count(users["bmartin"]) >= 2, True)

    def test_deterministic_and_idempotent_mapping(self):
        a, ra = anonymize_result(self.result, terms=["AcmeCorp"])
        b, rb = anonymize_result(self.result, terms=["AcmeCorp"])
        self.assertEqual(a, b)
        self.assertEqual(ra["mapping"], rb["mapping"])
        c, _ = anonymize_result(a, terms=["AcmeCorp"])                     # ré-anonymiser un rapport déjà anonymisé ne change rien
        self.assertEqual(c["groups"], a["groups"])

    def test_disabled_categories_keep_values(self):
        out, rep = anonymize_result(self.result, categories=["secrets"])
        html = render_html(out)
        self.assertNotIn("S3cr3tPassw0rd", html)
        self.assertIn("203.0.113.77", html)
        self.assertEqual(out["meta"]["files"][0]["name"], "acme-corp-prod.log")
        self.assertNotIn("ips", rep["counts"])                              # catégorie désactivée : absente du bilan
        self.assertEqual(rep["categories"], ["secrets"])

    def test_cli_writes_anonymous_report_and_mapping(self):
        out = os.path.join(self.tmp, "r.html")
        mp = os.path.join(self.tmp, "map.json")
        js = os.path.join(self.tmp, "raw.json")
        tf = os.path.join(self.tmp, "terms.txt")
        with open(tf, "w", encoding="utf-8") as f:
            f.write("AcmeCorp\nProjet Phoenix\n")
        rc = cli_main([self.path, "--no-open", "-q", "-o", out, "--anon-terms-file", tf, "--anon-map", mp, "--json", js])
        self.assertEqual(rc, 0)
        for p in (out, js):
            with open(p, encoding="utf-8") as f:
                low = f.read().lower()
            self.assertEqual([s for s in SECRETS if s.lower() in low], [], p)
        with open(mp, encoding="utf-8") as f:
            self.assertIn("bmartin", json.dumps(json.load(f)))
        self.assertEqual(cli_main([self.path, "--no-open", "-q", "--anon-categories", "nimporte"]), 2)
        # sans option d'anonymisation : comportement inchangé, nom de fichier par défaut
        self.assertEqual(cli_main([self.path, "--no-open", "-q"]), 0)
        self.assertTrue(os.path.exists(os.path.splitext(self.path)[0] + ".splice.html"))


class ServerBase(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.store = Store(os.path.join(self.tmp, "data"))
        self.app = App(self.store)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.app))
        self.httpd.daemon_threads = True
        self.app.httpd, self.app.port = self.httpd, self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        _p, res = analyzed(self.tmp)
        self.aid = self.store.save(res, "Ticket 4242 — client AcmeCorp")

    def tearDown(self):
        self.httpd.shutdown()
        self.httpd.server_close()
        shutil.rmtree(self.tmp, ignore_errors=True)

    def req(self, method, path, body=None, token=True):
        c = http.client.HTTPConnection("127.0.0.1", self.app.port, timeout=15)
        h = {"X-LS-Token": self.app.token} if token else {}
        data = None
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
        return r.status, (json.loads(payload) if "json" in ctype else payload.decode("utf-8")), r

class ServerTests(ServerBase):
    def test_settings_preview_and_export(self):
        st, d, _ = self.req("GET", "/api/anon")
        self.assertEqual(st, 200)
        self.assertEqual([c["key"] for c in d["categories"]], CATEGORY_KEYS)
        self.assertEqual((d["settings"]["anonymize"], d["settings"]["categories"], d["settings"]["terms"]), (True, None, []))
        self.assertEqual(self.req("GET", "/api/anon", token=False)[0], 403)

        body = {"categories": CATEGORY_KEYS, "terms": ["AcmeCorp", "Projet Phoenix"]}
        st, rep, _ = self.req("POST", f"/api/analysis/{self.aid}/anonymize", body)
        self.assertEqual(st, 200)
        self.assertNotIn("mapping", rep)                                   # la table n'est renvoyée que sur demande
        self.assertGreater(rep["total"], 15)
        st, rep, _ = self.req("POST", f"/api/analysis/{self.aid}/anonymize", dict(body, mapping=True))
        self.assertIn("bmartin", json.dumps(rep["mapping"]))
        self.assertEqual(self.store.anon_settings()["terms"], ["AcmeCorp", "Projet Phoenix"])      # mémorisés
        self.assertEqual(self.req("POST", f"/api/analysis/{self.aid}/anonymize", {"terms": []})[0], 400)
        self.assertEqual(self.req("POST", "/api/analysis/20200101-000000-abcdef/anonymize", body)[0], 404)

        st, html, r = self.req("POST", f"/report/{self.aid}/export", dict(body, anonymize=True))
        self.assertEqual(st, 200)
        low = html.lower()
        self.assertEqual([s for s in SECRETS if s.lower() in low], [])
        self.assertNotIn(self.app.token, html)
        self.assertNotIn("LOGSPLICER_APP=", html)
        cd = r.getheader("Content-Disposition")
        self.assertIn("rapport-anonymise-", cd)
        self.assertNotIn("acme", cd.lower())                               # le titre de l'analyse ne fuit pas dans le nom du fichier
        self.assertIn("Rapport anonymisé", html)

        st, html2, r2 = self.req("POST", f"/report/{self.aid}/export", dict(body, anonymize=False))
        self.assertEqual(st, 200)
        self.assertIn("203.0.113.77", html2)                               # export non anonymisé : contenu d'origine
        self.assertIn("Ticket_4242", r2.getheader("Content-Disposition"))
        self.assertEqual(self.store.anon_settings()["anonymize"], False)
        self.assertEqual(self.store.anon_settings()["terms"], ["AcmeCorp", "Projet Phoenix"])      # termes conservés
        self.assertEqual(self.req("POST", f"/report/{self.aid}/export", dict(body, anonymize=True), token=False)[0], 403)


class CopyTests(ServerBase):
    """Boutons « Copier » : extraits anonymisés avec les mêmes pseudonymes que l'export."""

    def test_copy_text_is_consistent_with_export(self):
        body = {"categories": CATEGORY_KEYS, "terms": ["AcmeCorp"]}
        st, rep, _ = self.req("POST", f"/api/analysis/{self.aid}/anonymize", dict(body, mapping=True))   # mémorise les réglages
        users, ips = dict(rep["mapping"]["users"]), dict(rep["mapping"]["ips"])
        text = "L5 de acme-corp-prod.log : Sync failed for user 'bmartin' from 203.0.113.77 (AcmeCorp) session=ABCDEF0123456789"
        st, d, _ = self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": text})
        self.assertEqual(st, 200)
        out = d["text"]
        for leaked in ("acme-corp-prod", "bmartin", "203.0.113.77", "AcmeCorp", "ABCDEF0123456789"):
            self.assertNotIn(leaked.lower(), out.lower())
        for kept in (users["bmartin"], ips["203.0.113.77"], "log-1.log", "session=***"):
            self.assertIn(kept, out)
        # le même pseudonyme se retrouve dans le rapport exporté (et inversement : second appel identique)
        st, html, _ = self.req("POST", f"/report/{self.aid}/export", dict(body, anonymize=True))
        self.assertIn(users["bmartin"], html)
        self.assertEqual(self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": text})[1]["text"], out)
        # le rapport affiché dans l'app connaît son analyse (nécessaire aux boutons Copier)
        st, page, _ = self.req("GET", f"/report/{self.aid}?t={self.app.token}", token=False)
        self.assertIn(f'"analysis":"{self.aid}"', page)

    def test_copy_follows_saved_settings_and_validates(self):
        text = "user 'bmartin' from 203.0.113.77 password=abc"
        self.assertEqual(self.req("PUT", "/api/anon", {"anonymize": True, "categories": ["secrets"], "terms": []})[1], {"ok": True})
        out = self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": text})[1]["text"]
        self.assertEqual(out, "user 'bmartin' from 203.0.113.77 password=***")           # seule la catégorie cochée s'applique
        self.req("PUT", "/api/anon", {"anonymize": True, "categories": ["secrets", "ips"], "terms": ["bmartin"]})
        out = self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": text})[1]["text"]
        self.assertEqual(out, "user 'TERME-1' from IP-1 password=***")
        self.assertEqual(self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": 12})[0], 400)
        self.assertEqual(self.req("POST", "/api/analysis/20200101-000000-abcdef/anon-text", {"text": "x"})[0], 404)
        self.assertEqual(self.req("POST", f"/api/analysis/{self.aid}/anon-text", {"text": "x"}, token=False)[0], 403)
        self.assertEqual(self.req("PUT", "/api/anon", {"terms": []})[0], 400)


if __name__ == "__main__":
    unittest.main()
