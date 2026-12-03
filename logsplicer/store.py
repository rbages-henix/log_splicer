"""Stockage local de l'application : analyses sauvegardées, groupes masqués, règles personnalisées."""
from __future__ import annotations

import gzip
import json
import os
import re
import shutil
import threading
import time
import uuid
from typing import List, Optional

EXAMPLE_RULES = """{
  "noise": [
    {"reason": "Exemple : healthcheck du load balancer", "logger": "RequestLoggingFilter", "message": "/squash/ping", "levels": ["WARN"]}
  ],
  "categories": [
    {"name": "Exemple : Plugin Xray", "logger": "plugin\\\\.xray"}
  ],
  "notable": [
    {"label": "Exemple : installation de plugin", "message": "Installing plugin"}
  ]
}
"""


MAX_TITLE_CHARS = 200


def clean_title(value) -> str:
    """Nom d'analyse nettoyé : une seule ligne, espaces normalisés, 200 caractères au plus. Chaîne vide si rien d'exploitable."""
    if value is None:
        return ""
    if not isinstance(value, str):
        raise ValueError("Nom invalide.")
    return re.sub(r"\s+", " ", re.sub(r"[\x00-\x1f\x7f]", " ", value)).strip()[:MAX_TITLE_CHARS].strip()


def default_data_dir() -> str:
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    return os.path.join(base, "LogSplicer")


class Store:
    def __init__(self, root: Optional[str] = None):
        self.root = os.path.abspath(root or default_data_dir())
        self.analyses_dir = os.path.join(self.root, "analyses")
        self.uploads_dir = os.path.join(self.root, "uploads")
        os.makedirs(self.analyses_dir, exist_ok=True)
        shutil.rmtree(self.uploads_dir, ignore_errors=True)        # restes d'une session interrompue
        os.makedirs(self.uploads_dir, exist_ok=True)
        self.rules_path = os.path.join(self.root, "rules.json")
        self.muted_path = os.path.join(self.root, "muted.json")
        self.anon_path = os.path.join(self.root, "anon.json")
        self.lock = threading.Lock()

    # ----------------------------------------------------------------- analyses
    @staticmethod
    def _valid_id(aid: str) -> bool:
        return bool(re.fullmatch(r"[0-9]{8}-[0-9]{6}-[0-9a-f]{6}", aid or ""))

    def save(self, result: dict, title: str) -> str:
        aid = time.strftime("%Y%m%d-%H%M%S") + "-" + uuid.uuid4().hex[:6]
        m = result["meta"]
        lv = m.get("levels", {})
        meta = {"id": aid, "title": title, "created": time.strftime("%Y-%m-%d %H:%M:%S"),
                "files": [{"name": f["name"], "lines": f["lines"]} for f in m["files"]],
                "first": m["first"], "last": m["last"], "lines": m["lines"], "events": m["events"],
                "errors": lv.get("ERROR", 0), "warns": lv.get("WARN", 0), "groups": m["groups"],
                "incidents": m["incidents"], "noise": m["noise_events"], "runs": len(result.get("runs", []))}
        with gzip.open(os.path.join(self.analyses_dir, aid + ".json.gz"), "wt", encoding="utf-8", compresslevel=4) as f:
            json.dump(result, f, ensure_ascii=False, separators=(",", ":"))
        with open(os.path.join(self.analyses_dir, aid + ".meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False)
        return aid

    def list(self) -> List[dict]:
        out = []
        for fn in os.listdir(self.analyses_dir):
            if fn.endswith(".meta.json"):
                try:
                    with open(os.path.join(self.analyses_dir, fn), encoding="utf-8") as f:
                        out.append(json.load(f))
                except (OSError, ValueError):
                    pass
        out.sort(key=lambda m: m["id"], reverse=True)
        return out

    def meta(self, aid: str) -> Optional[dict]:
        if not self._valid_id(aid):
            return None
        try:
            with open(os.path.join(self.analyses_dir, aid + ".meta.json"), encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def load(self, aid: str) -> Optional[dict]:
        if not self._valid_id(aid):
            return None
        try:
            with gzip.open(os.path.join(self.analyses_dir, aid + ".json.gz"), "rt", encoding="utf-8") as f:
                return json.load(f)
        except (OSError, ValueError):
            return None

    def rename(self, aid: str, title: str) -> Optional[dict]:
        """Change le nom d'une analyse (seul le fichier de métadonnées est réécrit). Renvoie les métadonnées à jour,
        None si l'analyse n'existe pas. Lève ValueError si le nom est vide."""
        title = clean_title(title)
        if not title:
            raise ValueError("Le nom de l'analyse ne peut pas être vide.")
        with self.lock:
            meta = self.meta(aid)
            if meta is None:
                return None
            meta["title"] = title
            path = os.path.join(self.analyses_dir, aid + ".meta.json")
            tmp = path + ".tmp"
            with open(tmp, "w", encoding="utf-8") as f:           # écriture complète puis remplacement : jamais de méta tronquée
                json.dump(meta, f, ensure_ascii=False)
            os.replace(tmp, path)
            return meta

    def delete(self, aid: str) -> bool:
        if not self._valid_id(aid):
            return False
        ok = False
        for ext in (".json.gz", ".meta.json"):
            try:
                os.remove(os.path.join(self.analyses_dir, aid + ext))
                ok = True
            except OSError:
                pass
        return ok

    # ----------------------------------------------------------------- fichiers envoyés
    def new_upload_path(self, name: str) -> str:
        safe = re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", os.path.basename(name or "")).strip(". ") or "log.txt"
        d = os.path.join(self.uploads_dir, uuid.uuid4().hex[:12])
        os.makedirs(d, exist_ok=True)
        return os.path.join(d, safe)

    def drop_upload(self, path: str) -> None:
        d = os.path.dirname(os.path.abspath(path))
        if os.path.dirname(d) == os.path.abspath(self.uploads_dir):
            shutil.rmtree(d, ignore_errors=True)

    def is_upload(self, path: str) -> bool:
        return os.path.dirname(os.path.dirname(os.path.abspath(path))) == os.path.abspath(self.uploads_dir)

    # ----------------------------------------------------------------- groupes masqués / règles
    def muted(self) -> List[str]:
        try:
            with open(self.muted_path, encoding="utf-8") as f:
                v = json.load(f)
            return [x for x in v if isinstance(x, str)]
        except (OSError, ValueError):
            return []

    def set_muted(self, keys: List[str]) -> None:
        with self.lock, open(self.muted_path, "w", encoding="utf-8") as f:
            json.dump(sorted(set(k for k in keys if isinstance(k, str))), f, ensure_ascii=False)

    # ----------------------------------------------------------------- réglages d'anonymisation
    def anon_settings(self) -> dict:
        """Dernières options d'export anonymisé (catégories cochées, termes à masquer)."""
        try:
            with open(self.anon_path, encoding="utf-8") as f:
                v = json.load(f)
            cats, terms = v.get("categories"), v.get("terms")
            return {"anonymize": bool(v.get("anonymize", True)),
                    "categories": [c for c in cats if isinstance(c, str)] if isinstance(cats, list) else None,
                    "terms": [t for t in terms if isinstance(t, str)] if isinstance(terms, list) else []}
        except (OSError, ValueError, AttributeError):
            return {"anonymize": True, "categories": None, "terms": []}

    def set_anon_settings(self, anonymize: bool, categories: List[str], terms: List[str]) -> None:
        with self.lock, open(self.anon_path, "w", encoding="utf-8") as f:
            json.dump({"anonymize": bool(anonymize), "categories": categories, "terms": terms}, f, ensure_ascii=False)

    def user_rules_text(self) -> str:
        try:
            with open(self.rules_path, encoding="utf-8") as f:
                return f.read()
        except OSError:
            return ""

    def effective_rules_path(self) -> Optional[str]:
        return self.rules_path if self.user_rules_text().strip() else None

    def set_user_rules(self, text: str) -> None:
        with open(self.rules_path, "w", encoding="utf-8") as f:
            f.write(text)
