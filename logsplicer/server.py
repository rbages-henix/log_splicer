"""Application locale : petit serveur HTTP sur 127.0.0.1 + interface (app.html).

Sécurité : le serveur n'écoute que sur la boucle locale, vérifie l'en-tête Host (anti DNS-rebinding) et exige un
jeton aléatoire (généré à chaque lancement, intégré à la page d'accueil) sur toutes les routes d'API.
"""
from __future__ import annotations

import collections
import json
import os
import re
import secrets
import subprocess
import sys
import threading
import time
import traceback
import unicodedata
import urllib.request
import uuid
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional
from urllib.parse import parse_qs, quote, unquote, urlsplit

from . import __version__
from .analyzer import load_rules, parse_track
from .anonymize import CATEGORIES, CATEGORY_KEYS, Anonymizer, anonymize_result, parse_terms
from .export_tree import zip_bytes
from .parser import Cancelled
from .report import render_html
from .service import run_analysis
from .store import EXAMPLE_RULES, Store, clean_title

HERE = os.path.dirname(os.path.abspath(__file__))
PREFERRED_PORT = 47821                 # port stable => le navigateur retrouve ses préférences (thème...)
MAX_TICKET_CHARS = 200_000             # texte de ticket joint à l'export « dossier pour IA »
MAX_NAME_CHARS = 120                   # nom de fichier d'export (sans extension)
EXPORT_EXTS = (".splice.html", ".html", ".zip")
PARAM_LIMITS = {                       # nom -> (type, min, max)
    "gap": (float, 0.0, 600.0), "context": (float, 0.0, 600.0), "history_min": (float, 0.0, 1440.0),
    "history_events": (int, 1, 500), "max_incidents": (int, 1, 500),
}


def export_name(value) -> str:
    """Nom d'export choisi par l'utilisateur, sans extension et sans caractère interdit dans un nom de fichier Windows.
    Chaîne vide si rien d'exploitable (l'appelant retombe alors sur le nom par défaut)."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("Nom de fichier invalide.")
    t = re.sub(r'[\\/:*?"<>|\x00-\x1f\x7f]+', "_", re.sub(r"\s+", " ", value)).strip()
    for ext in EXPORT_EXTS:                                    # « rapport.zip » saisi à la main => « rapport »
        if t.lower().endswith(ext):
            t = t[: -len(ext)]
            break
    return t.strip(". ")[:MAX_NAME_CHARS].strip(". ")


def content_disposition(fname: str) -> str:
    """En-tête de téléchargement valable quels que soient les caractères du nom : les en-têtes HTTP du serveur sont codés
    en latin-1 (un titre en cyrillique ou avec un « œ » ferait échouer l'envoi), d'où le repli ASCII + `filename*` (RFC 5987)."""
    ascii_name = unicodedata.normalize("NFKD", fname).encode("ascii", "ignore").decode()
    ascii_name = re.sub(r"[^A-Za-z0-9._ -]+", "_", ascii_name).strip()
    if not ascii_name or ascii_name.startswith("."):           # nom entièrement non ASCII : il ne reste que l'extension
        ascii_name = "export" + ascii_name
    return f"attachment; filename=\"{ascii_name}\"; filename*=UTF-8''{quote(fname, safe='')}"


class Job:
    def __init__(self, jid: str, title: str):
        self.id, self.title = jid, title
        self.state = "running"          # running | done | error | cancelled
        self.done = 0
        self.total: Optional[int] = None
        self.events = 0
        self.error: Optional[str] = None
        self.analysis: Optional[str] = None
        self.cancel = False
        self.started = time.time()

    def public(self) -> dict:
        return {"id": self.id, "state": self.state, "done": self.done, "total": self.total, "events": self.events,
                "error": self.error, "analysis": self.analysis, "elapsed": round(time.time() - self.started, 1)}


class App:
    def __init__(self, store: Store, preload: Optional[List[str]] = None):
        self.store = store
        self.token = secrets.token_urlsafe(18)
        self.jobs: Dict[str, Job] = {}
        self.uploads: Dict[str, str] = {}
        self.preload = list(preload or [])
        self.port = 0
        self.last_ping: Optional[float] = None
        self.bye_at: Optional[float] = None
        self.started = time.time()
        self.httpd: Optional[ThreadingHTTPServer] = None
        self.dialog_lock = threading.Lock()
        self.anon_lock = threading.Lock()
        self.anon_cache: "collections.OrderedDict[tuple, Anonymizer]" = collections.OrderedDict()

    # ----------------------------------------------------------------- anonymisation d'extraits (boutons « Copier »)
    def anon_text(self, aid: str, text: str) -> Optional[str]:
        """Anonymise `text` avec les réglages enregistrés et les mêmes pseudonymes que l'export de l'analyse `aid`.
        Renvoie None si l'analyse n'existe pas. L'anonymiseur de l'analyse est gardé en mémoire (quelques secondes
        de calcul pour un gros rapport, une fois seulement)."""
        s = self.store.anon_settings()
        cats = [c for c in CATEGORY_KEYS if c in (s["categories"] if s["categories"] is not None else CATEGORY_KEYS)]
        terms = parse_terms(s["terms"])
        key = (aid, tuple(cats), tuple(terms))
        with self.anon_lock:
            an = self.anon_cache.get(key)
            if an is None:
                result = self.store.load(aid)
                if result is None:
                    return None
                an = Anonymizer(cats, terms)
                an.run(result)
                self.anon_cache[key] = an
                while len(self.anon_cache) > 4:
                    self.anon_cache.popitem(last=False)
            else:
                self.anon_cache.move_to_end(key)
            return an.scrub_snippet(text)

    # ----------------------------------------------------------------- analyses
    def start_job(self, sources: List[dict], params: dict, title: Optional[str]) -> Job:
        cleanup: List[str] = []
        try:
            return self._start_job(sources, params, title, cleanup)
        except Exception:                           # requête refusée : on ne garde pas les envois
            for p in cleanup:
                self.store.drop_upload(p)
            raise

    def _start_job(self, sources: List[dict], params: dict, title: Optional[str], cleanup: List[str]) -> Job:
        paths = []
        for s in sources:
            if "upload" in s:
                p = self.uploads.get(str(s["upload"]))
                if not p or not os.path.exists(p):
                    raise ValueError("Fichier envoyé introuvable (renvoyez-le).")
                cleanup.append(p)
            elif "path" in s:
                p = str(s["path"])
                if not os.path.exists(p):
                    raise ValueError(f"Fichier introuvable : {p}")
            else:
                raise ValueError("Source invalide.")
            paths.append(p)
        if not paths:
            raise ValueError("Aucun fichier à analyser.")
        clean = {}
        for k, (typ, lo, hi) in PARAM_LIMITS.items():
            if params.get(k) not in (None, ""):
                try:
                    clean[k] = min(hi, max(lo, typ(params[k])))
                except (TypeError, ValueError):
                    raise ValueError(f"Paramètre invalide : {k}")
        for k in ("since", "until"):
            if params.get(k):
                clean[k] = str(params[k]).replace("T", " ")
        tr = params.get("track")
        if tr:
            if isinstance(tr, str):
                tr = tr.splitlines()
            if not isinstance(tr, list):
                raise ValueError("Liste de mots-clés attendue.")
            clean["track"] = parse_track(tr)            # ValueError (motif invalide, trop de mots-clés) => requête refusée
        if "auto_track" in params:
            if not isinstance(params["auto_track"], bool):
                raise ValueError("Paramètre invalide : auto_track")
            clean["auto_track"] = params["auto_track"]
        names = [os.path.basename(p) for p in paths]
        name = clean_title(title) or clean_title(names[0] + (f" (+{len(names) - 1})" if len(names) > 1 else "")) or "Analyse"
        job = Job(uuid.uuid4().hex[:10], name)
        self.jobs[job.id] = job
        threading.Thread(target=self._run, args=(job, paths, clean, cleanup), daemon=True).start()
        return job

    def _run(self, job: Job, paths: List[str], params: dict, cleanup: List[str]) -> None:
        def progress(done, total, events):
            job.done, job.total, job.events = done, total, events

        try:
            result = run_analysis(paths, progress=progress, cancel=lambda: job.cancel,
                                  rules_path=self.store.effective_rules_path(), **params)
            job.analysis = self.store.save(result, job.title)
            job.state = "done"
        except Cancelled:
            job.state = "cancelled"
        except (ValueError, FileNotFoundError, OSError) as e:
            job.state, job.error = "error", str(e) or type(e).__name__
        except Exception as e:                      # bug inattendu : on garde la trace pour le diagnostic
            job.state, job.error = "error", f"Erreur interne : {type(e).__name__}: {e}"
            self.log(traceback.format_exc())
        finally:
            for p in cleanup:
                self.store.drop_upload(p)
            for uid in [u for u, p in self.uploads.items() if p in cleanup]:
                self.uploads.pop(uid, None)

    def log(self, text: str) -> None:
        try:
            with open(os.path.join(self.store.root, "app.log"), "a", encoding="utf-8") as f:
                f.write(time.strftime("%Y-%m-%d %H:%M:%S ") + text.rstrip() + "\n")
        except OSError:
            pass

    # ----------------------------------------------------------------- fenêtre de sélection native (gros fichiers sans copie)
    def pick_files(self) -> Optional[List[dict]]:
        with self.dialog_lock:
            try:
                import tkinter
                from tkinter import filedialog
                root = tkinter.Tk()
            except Exception:
                return None
            try:
                root.withdraw()
                root.attributes("-topmost", True)
                paths = filedialog.askopenfilenames(
                    parent=root, title="Choisir le(s) fichier(s) de logs",
                    filetypes=[("Logs", "*.log *.txt *.out *.gz *.zip"), ("Tous les fichiers", "*.*")])
            finally:
                root.destroy()
        return [{"path": p, "name": os.path.basename(p), "size": os.path.getsize(p),
                 "lm": int(os.path.getmtime(p) * 1000)} for p in paths]


def make_handler(app: App):
    store = app.store

    class Handler(BaseHTTPRequestHandler):
        server_version = "LogSplicer/" + __version__
        protocol_version = "HTTP/1.0"

        def log_message(self, fmt, *args):      # silencieux (pythonw n'a pas de console)
            pass

        # ------------------------------------------------------------- helpers
        def _send(self, code: int, body: bytes, ctype: str, extra: Optional[dict] = None) -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            for k, v in (extra or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def _json(self, obj, code: int = 200) -> None:
            self._send(code, json.dumps(obj, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8")

        def _err(self, code: int, msg: str) -> None:
            self._json({"error": msg}, code)

        def _body_json(self) -> dict:
            n = int(self.headers.get("Content-Length") or 0)
            if n > 8 << 20:
                raise ValueError("Requête trop volumineuse.")
            raw = self.rfile.read(n) if n else b"{}"
            v = json.loads(raw.decode("utf-8") or "{}")
            if not isinstance(v, dict):
                raise ValueError("JSON objet attendu.")
            return v

        @staticmethod
        def _anon_opts(b: dict):
            cats = b.get("categories")
            if not isinstance(cats, list):
                raise ValueError("Liste de catégories attendue.")
            terms = b.get("terms") or []
            if isinstance(terms, str):
                terms = terms.splitlines()
            if not isinstance(terms, list):
                raise ValueError("Liste de termes attendue.")
            return [c for c in CATEGORY_KEYS if c in cats], parse_terms(terms)

        def _drain(self) -> None:
            """Lit (et jette) un petit corps de requête avant de la refuser : sinon, sous Windows, le client peut voir la
            connexion coupée (WinError 10053) au lieu de la réponse 403."""
            try:
                n = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                return
            while 0 < n <= (1 << 20):
                chunk = self.rfile.read(min(65536, n))
                if not chunk:
                    break
                n -= len(chunk)

        def _export_data(self, aid: str, b: dict):
            """Prépare un export : (résultat éventuellement anonymisé, anonymisé ?, texte du ticket ou None).
            Le texte du ticket (facultatif) est anonymisé avec les mêmes pseudonymes que le résultat.
            Renvoie None si l'analyse n'existe pas. Mémorise les réglages d'anonymisation."""
            result = store.load(aid)
            if result is None:
                return None
            ticket = b.get("ticket")
            if ticket is not None and not isinstance(ticket, str):
                raise ValueError("Texte du ticket invalide.")
            if ticket and len(ticket) > MAX_TICKET_CHARS:
                raise ValueError(f"Texte du ticket trop long ({MAX_TICKET_CHARS} caractères au maximum).")
            if b.get("anonymize"):
                cats, terms = self._anon_opts(b)
                an = Anonymizer(cats, terms)
                result, _rep = an.run(result)
                if ticket:
                    ticket = an.scrub_snippet(ticket)
                store.set_anon_settings(True, cats, terms)
                return result, True, ticket
            prev = store.anon_settings()
            cats, terms = (self._anon_opts(b) if isinstance(b.get("categories"), list)
                           else (prev["categories"], prev["terms"]))
            store.set_anon_settings(False, cats, terms)
            return result, False, ticket

        def _host_ok(self) -> bool:
            host = (self.headers.get("Host") or "").lower()
            return host in (f"127.0.0.1:{app.port}", f"localhost:{app.port}")

        def _token_ok(self, qs: dict) -> bool:
            t = self.headers.get("X-LS-Token") or (qs.get("t") or [""])[0]
            return secrets.compare_digest(t.encode(), app.token.encode())

        # ------------------------------------------------------------- routage
        def do_GET(self): self._route("GET")
        def do_POST(self): self._route("POST")
        def do_PUT(self): self._route("PUT")
        def do_DELETE(self): self._route("DELETE")

        def _route(self, method: str) -> None:
            try:
                u = urlsplit(self.path)
                path, qs = u.path, parse_qs(u.query)
                if not self._host_ok():
                    self._drain()
                    return self._err(403, "Hôte refusé.")
                if method == "GET" and path == "/":
                    with open(os.path.join(HERE, "app.html"), encoding="utf-8") as f:
                        html = f.read().replace("__TOKEN__", app.token).replace("__VERSION__", __version__)
                    return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8")
                if method == "GET" and path == "/api/hello":
                    return self._json({"app": "logsplicer", "version": __version__})
                if path == "/favicon.ico":
                    return self._send(204, b"", "image/x-icon")
                if not self._token_ok(qs):
                    self._drain()
                    return self._err(403, "Jeton invalide (rechargez la page).")
                return self._api(method, path, qs)
            except (BrokenPipeError, ConnectionResetError):
                pass
            except ValueError as e:
                self._err(400, str(e))
            except Exception as e:
                app.log(traceback.format_exc())
                try:
                    self._err(500, f"{type(e).__name__}: {e}")
                except OSError:
                    pass

        def _api(self, method: str, path: str, qs: dict) -> None:
            if method == "GET" and path == "/api/state":
                pre, app.preload = app.preload, []
                files = [{"path": p, "name": os.path.basename(p), "size": os.path.getsize(p)}
                         for p in pre if os.path.exists(p)]
                return self._json({"version": __version__, "data_dir": store.root, "analyses": store.list(),
                                   "preload": files, "has_rules": bool(store.user_rules_text().strip())})
            if method == "POST" and path == "/api/ping":
                app.last_ping, app.bye_at = time.time(), None
                return self._json({"ok": True})
            if method == "POST" and path == "/api/bye":
                app.bye_at = time.time()
                return self._json({"ok": True})
            if method == "POST" and path == "/api/shutdown":
                self._json({"ok": True})
                threading.Thread(target=app.httpd.shutdown, daemon=True).start()
                return
            if method == "POST" and path == "/api/preload":
                app.preload.extend(p for p in (self._body_json().get("paths") or []) if isinstance(p, str))
                return self._json({"ok": True})

            if method == "POST" and path == "/api/upload":
                name = unquote((qs.get("name") or ["log.txt"])[0])
                length = self.headers.get("Content-Length")
                if length is None:
                    return self._err(411, "Content-Length manquant.")
                remaining, dest = int(length), store.new_upload_path(name)
                with open(dest, "wb") as f:
                    while remaining > 0:
                        chunk = self.rfile.read(min(1 << 20, remaining))
                        if not chunk:
                            break
                        f.write(chunk)
                        remaining -= len(chunk)
                if remaining > 0:
                    store.drop_upload(dest)
                    return self._err(400, "Envoi interrompu.")
                uid = uuid.uuid4().hex[:12]
                app.uploads[uid] = dest
                return self._json({"id": uid, "name": os.path.basename(dest), "size": int(length)})
            if method == "POST" and path == "/api/pick":
                files = app.pick_files()
                if files is None:
                    return self._err(501, "Fenêtre de sélection indisponible (tkinter absent) : utilisez le glisser-déposer.")
                return self._json({"files": files})
            if method == "POST" and path == "/api/analyze":
                b = self._body_json()
                job = app.start_job(b.get("sources") or [], b.get("params") or {}, clean_title(b.get("title")) or None)
                return self._json({"job": job.id})

            m = re.fullmatch(r"/api/job/([0-9a-f]+)(/cancel)?", path)
            if m:
                job = app.jobs.get(m.group(1))
                if not job:
                    return self._err(404, "Analyse inconnue.")
                if method == "POST" and m.group(2):
                    job.cancel = True
                    return self._json({"ok": True})
                return self._json(job.public())

            if method == "GET" and path == "/api/analyses":
                return self._json({"analyses": store.list()})
            m = re.fullmatch(r"/api/analysis/([0-9a-z-]+)", path)
            if m and method == "DELETE":
                return self._json({"ok": store.delete(m.group(1))})
            m = re.fullmatch(r"/api/analysis/([0-9a-z-]+)/rename", path)
            if m and method == "POST":                                  # renommer une analyse (le log d'origine n'est pas touché)
                title = self._body_json().get("title")
                if not isinstance(title, str):
                    raise ValueError("Nom attendu.")
                meta = store.rename(m.group(1), title)                  # ValueError si vide
                if meta is None:
                    return self._err(404, "Analyse introuvable.")
                return self._json({"ok": True, "analysis": meta})
            if method == "GET" and path == "/api/anon":
                return self._json({"settings": store.anon_settings(), "categories": CATEGORIES})
            if method == "PUT" and path == "/api/anon":                 # enregistre les réglages sans exporter
                b = self._body_json()
                cats, terms = self._anon_opts(b)
                store.set_anon_settings(bool(b.get("anonymize", True)), cats, terms)
                app.anon_cache.clear()
                return self._json({"ok": True})
            m = re.fullmatch(r"/api/analysis/([0-9a-z-]+)/anon-text", path)
            if m and method == "POST":                                  # boutons « Copier » : extrait anonymisé
                text = self._body_json().get("text")
                if not isinstance(text, str):
                    raise ValueError("Texte attendu.")
                out = app.anon_text(m.group(1), text)
                if out is None:
                    return self._err(404, "Analyse introuvable.")
                return self._json({"text": out})
            m = re.fullmatch(r"/api/analysis/([0-9a-z-]+)/anonymize", path)
            if m and method == "POST":                                  # aperçu : bilan des remplacements, rien n'est exporté
                b = self._body_json()
                cats, terms = self._anon_opts(b)
                result = store.load(m.group(1))
                if result is None:
                    return self._err(404, "Analyse introuvable.")
                _out, rep = anonymize_result(result, cats, terms)
                store.set_anon_settings(True, cats, terms)
                if not b.get("mapping"):
                    rep.pop("mapping", None)
                return self._json(rep)
            m = re.fullmatch(r"/report/([0-9a-z-]+)/export", path)
            if m and method == "POST":                                  # export HTML, éventuellement anonymisé
                b = self._body_json()
                chosen = export_name(b.get("name"))                     # nom choisi dans l'interface (facultatif)
                got = self._export_data(m.group(1), b)
                if got is None:
                    return self._err(404, "Analyse introuvable.")
                result, anon, _ticket = got
                if chosen:
                    fname = chosen + ".splice.html"
                elif anon:      # sans nom explicite, un export anonymisé n'emprunte rien au titre de l'analyse (client, ticket…)
                    fname = "rapport-anonymise-" + time.strftime("%Y%m%d") + ".splice.html"
                else:
                    meta = store.meta(m.group(1)) or {}
                    fname = re.sub(r"[^\w.-]+", "_", meta.get("title", "rapport")) + ".splice.html"
                return self._send(200, render_html(result, app=None).encode("utf-8"), "text/html; charset=utf-8",
                                  {"Content-Disposition": content_disposition(fname)})
            m = re.fullmatch(r"/report/([0-9a-z-]+)/export-tree", path)
            if m and method == "POST":                                  # export « dossier pour IA » (zip), éventuellement anonymisé
                b = self._body_json()
                chosen = export_name(b.get("name"))
                got = self._export_data(m.group(1), b)
                if got is None:
                    return self._err(404, "Analyse introuvable.")
                result, anon, ticket = got
                if chosen:                                              # le dossier racine du zip suit le nom du fichier
                    base = chosen
                elif anon:
                    base = "log-splicer-anonymise-" + time.strftime("%Y%m%d")
                else:
                    meta = store.meta(m.group(1)) or {}
                    base = re.sub(r"[^\w.-]+", "_", meta.get("title", "analyse")) + "-arbo"
                return self._send(200, zip_bytes(result, ticket, base), "application/zip",
                                  {"Content-Disposition": content_disposition(base + ".zip")})
            m = re.fullmatch(r"/report/([0-9a-z-]+)(/download)?", path)
            if m and method == "GET":
                result = store.load(m.group(1))
                if result is None:
                    return self._err(404, "Analyse introuvable.")
                embedded = {"token": app.token, "muted": store.muted(), "analysis": m.group(1)}
                html = render_html(result, app=embedded if not m.group(2) else None)
                extra = None
                if m.group(2):
                    meta = store.meta(m.group(1)) or {}
                    fname = re.sub(r"[^\w.-]+", "_", meta.get("title", "rapport")) + ".splice.html"
                    extra = {"Content-Disposition": content_disposition(fname)}
                return self._send(200, html.encode("utf-8"), "text/html; charset=utf-8", extra)

            if path == "/api/muted":
                if method == "GET":
                    return self._json({"muted": store.muted()})
                if method == "PUT":
                    keys = self._body_json().get("muted")
                    if not isinstance(keys, list):
                        raise ValueError("Liste attendue.")
                    store.set_muted(keys)
                    return self._json({"ok": True})
            if path == "/api/rules":
                if method == "GET":
                    with open(os.path.join(HERE, "rules.default.json"), encoding="utf-8") as f:
                        default = f.read()
                    return self._json({"user": store.user_rules_text(), "default": default, "example": EXAMPLE_RULES,
                                       "path": store.rules_path})
                if method == "PUT":
                    text = self._body_json().get("text") or ""
                    if text.strip():
                        try:
                            json.loads(text)
                            tmp = os.path.join(store.root, "rules.check.json")
                            with open(tmp, "w", encoding="utf-8") as f:
                                f.write(text)
                            load_rules(tmp)
                        except json.JSONDecodeError as e:
                            raise ValueError(f"JSON invalide (ligne {e.lineno}, colonne {e.colno}) : {e.msg}")
                        except Exception as e:
                            raise ValueError(f"Règles invalides : {e}")
                        finally:
                            try:
                                os.remove(os.path.join(store.root, "rules.check.json"))
                            except OSError:
                                pass
                    store.set_user_rules(text)
                    return self._json({"ok": True})
            self._err(404, "Route inconnue.")

    return Handler


# --------------------------------------------------------------------------- #
# Lancement
# --------------------------------------------------------------------------- #
def _browser_exe() -> Optional[str]:
    cands = []
    for env in ("PROGRAMFILES(X86)", "PROGRAMFILES", "LOCALAPPDATA"):
        base = os.environ.get(env)
        if base:
            cands += [os.path.join(base, "Microsoft", "Edge", "Application", "msedge.exe"),
                      os.path.join(base, "Google", "Chrome", "Application", "chrome.exe")]
    return next((c for c in cands if os.path.exists(c)), None)


def open_window(url: str) -> None:
    """Fenêtre d'application dédiée (Edge/Chrome en mode --app : sans barre d'onglets), sinon navigateur par défaut."""
    exe = _browser_exe()
    if exe:
        try:
            subprocess.Popen([exe, f"--app={url}", "--window-size=1500,950"])
            return
        except OSError:
            pass
    webbrowser.open(url)


def _existing_instance(port: int) -> Optional[str]:
    """Si une instance tourne déjà sur ce port, renvoie son jeton (lu dans la page d'accueil), sinon None."""
    try:
        base = f"http://127.0.0.1:{port}"
        with urllib.request.urlopen(base + "/api/hello", timeout=1.5) as r:
            if json.load(r).get("app") != "logsplicer":
                return None
        with urllib.request.urlopen(base + "/", timeout=1.5) as r:
            m = re.search(r'name="ls-token" content="([^"]+)"', r.read().decode("utf-8", "replace"))
        return m.group(1) if m else None
    except Exception:
        return None


def serve(data_dir: Optional[str] = None, preload: Optional[List[str]] = None, open_browser: bool = True,
          port: Optional[int] = None, idle_timeout: float = 300.0, bye_grace: float = 8.0) -> int:
    store = Store(data_dir)
    want = PREFERRED_PORT if port is None else port
    if want:
        tok = _existing_instance(want)
        if tok:                                     # déjà lancé : on ouvre simplement une fenêtre dessus
            if preload:
                try:
                    req = urllib.request.Request(
                        f"http://127.0.0.1:{want}/api/preload?t={tok}", method="POST",
                        data=json.dumps({"paths": [os.path.abspath(p) for p in preload]}).encode(),
                        headers={"Content-Type": "application/json"})
                    urllib.request.urlopen(req, timeout=3).read()
                except Exception:
                    pass
            if open_browser:
                open_window(f"http://127.0.0.1:{want}/")
            return 0
    app = App(store, [os.path.abspath(p) for p in (preload or [])])
    ThreadingHTTPServer.daemon_threads = True
    try:
        httpd = ThreadingHTTPServer(("127.0.0.1", want), make_handler(app))
    except OSError:
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(app))
    app.httpd, app.port = httpd, httpd.server_address[1]
    url = f"http://127.0.0.1:{app.port}/"

    def watchdog():
        while True:
            time.sleep(1.0)
            now = time.time()
            if app.bye_at and now - app.bye_at > bye_grace:
                break                                # fenêtre fermée (et pas de rechargement dans le délai)
            if app.last_ping and now - app.last_ping > idle_timeout:
                break                                # navigateur disparu
            if not app.last_ping and now - app.started > 900:
                break                                # jamais ouvert
        httpd.shutdown()

    threading.Thread(target=watchdog, daemon=True).start()
    if sys.stdout is not None:
        print(f"Log Splicer : {url}   (Ctrl+C pour quitter ; données : {store.root})")
    if open_browser:
        open_window(url)
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        httpd.server_close()
    return 0
