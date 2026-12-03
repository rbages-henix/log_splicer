"""Anonymisation du résultat d'analyse avant export (rapport à partager hors de l'équipe de support).

Principe : le résultat (JSON) est parcouru deux fois. 1) « moisson » : on repère les entités sensibles à partir du
contexte (utilisateur, nom de serveur entre quotes, hôte d'une UnknownHostException, organisation Azure DevOps…).
2) « remplacement » : une seule expression régulière composite remplace chaque occurrence, en une passe (un pseudonyme
n'est donc jamais ré-analysé). Un même original donne toujours le même pseudonyme (USER-1, IP-2…) : les regroupements
et les chaînes d'erreurs restent lisibles. Les secrets sont simplement remplacés par ***.

L'anonymisation est automatique : elle ne peut pas deviner un nom propre au milieu d'une phrase. Les « termes
supplémentaires » (nom du client, de l'instance, des projets…) servent à combler ce manque.
"""
from __future__ import annotations

import ipaddress
import re
import time
from collections import Counter
from typing import Dict, Iterable, List, Optional, Tuple

CATEGORIES = [
    {"key": "secrets", "label": "Secrets",
     "desc": "mots de passe, jetons, clés d'API, JWT, en-têtes Authorization, identifiants de session, user:mdp@ dans les URL",
     "example": "password=***"},
    {"key": "emails", "label": "Adresses e-mail", "desc": "toutes les adresses e-mail", "example": "email-1@anonyme.invalid"},
    {"key": "ips", "label": "Adresses IP",
     "desc": "IPv4 et IPv6 (127.0.0.1 et 0.0.0.0 sont conservées ; les numéros de version ne sont pas touchés)", "example": "IP-1"},
    {"key": "hosts", "label": "Noms d'hôtes et domaines",
     "desc": "serveurs, URL, UnknownHostException… (les sites publics connus — atlassian.com, github.com, jooq.org… — sont conservés)",
     "example": "HOST-1"},
    {"key": "users", "label": "Utilisateurs et chemins personnels",
     "desc": "user=, « for user 'x' », dossiers C:\\Users\\x ou /home/x, auteurs Liquibase (admin, anonymous… sont conservés)",
     "example": "USER-1"},
    {"key": "names", "label": "Noms d'instances, serveurs et projets",
     "desc": "valeurs entre quotes après server / instance / project / organization…, organisations Azure DevOps",
     "example": "NOM-1"},
    {"key": "urlparams", "label": "Paramètres d'URL", "desc": "la valeur de chaque ?clé=valeur (les clés sont conservées)",
     "example": "?id=…"},
    {"key": "files", "label": "Noms des fichiers de logs", "desc": "ils contiennent souvent le nom du client ou de l'environnement",
     "example": "log-1.log"},
]
CATEGORY_KEYS = [c["key"] for c in CATEGORIES]

_TLDS = "com|org|net|edu|gov|fr|de|uk|be|ch|es|nl|lu|eu|io|local|lan|intra|intranet|corp|localdomain"
# « Java 25.0.5.1 », « version 1.2.3.4 »… : un numéro de version n'est pas une adresse IP
_VERSION_CTX = re.compile(r"(?i)\b(?:java|jdk|jre|jvm|version|ver\.?|release|build|v)\s*[:=/ -]?\s*$")
# racines de packages Java : jamais traitées comme un nom d'hôte
_PKG_ROOTS = "java|javax|jakarta|sun|jdk|org|com|net|io|fr|de|eu|uk"
# sites publics dont le nom n'identifie pas le client (suffixe de domaine). Les « locataires » atlassian.net,
# visualstudio.com… ne figurent volontairement PAS ici.
_KEEP_DOMAINS = (
    "atlassian.com", "jooq.org", "azure.com", "microsoft.com", "microsoftonline.com", "github.com",
    "githubusercontent.com", "gitlab.com", "apache.org", "springframework.org", "spring.io", "hibernate.org",
    "oracle.com", "java.com", "w3.org", "xml.org", "eclipse.org", "jboss.org", "sun.com", "slf4j.org", "qos.ch",
    "mozilla.org", "google.com", "googleapis.com", "squashtest.com", "squashtest.org", "openid.net",
    "jetbrains.com", "maven.org", "example.com", "example.org", "example.net", "anonyme.invalid",
)
_GENERIC_USERS = {
    "admin", "administrator", "root", "system", "anonymous", "anonymoususer", "guest", "user", "users", "test", "null",
    "none", "unknown", "default", "squash", "squashtm", "tm", "public", "all", "nobody", "true", "false", "undefined",
    "shared", "service", "serviceaccount", "jira", "batch", "scheduler", "ldap", "sa",
}
_STOP_NAMES = {"true", "false", "null", "none", "default", "unknown", "undefined", "localhost", "basic", "oauth", "oauth2"}

_OCT = r"(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)"
_IPV4 = rf"{_OCT}(?:\.{_OCT}){{3}}"
_IPV4_RE = re.compile(_IPV4 + "$")
_H = r"[0-9A-Fa-f]{1,4}"
_SECRET_KEYS = (r"(?:jsessionid|session(?:id)?)\s*=|"
                r"(?:password|passwd|pwd|passphrase|secret|client[_-]?secret|api[_-]?key|apikey|access[_-]?token|"
                r"refresh[_-]?token|id[_-]?token|token|authorization|set-cookie|cookie)[\"']?\s*[=:]")
_VAL = r"[^\s,;&\"')\]}]+"


def _build_patterns(cats: set, has_terms: bool, known: bool) -> List[Tuple[str, str]]:
    """Alternatives (nom, motif) par ordre de priorité à position égale."""
    p: List[Tuple[str, str]] = []
    if has_terms:
        p.append(("term", r"(?P<term>(?i:__TERMS__))"))
    if "secrets" in cats:
        p += [
            ("secret", rf"(?P<secret>(?P<sk>(?i:\b(?:{_SECRET_KEYS}))\s*)"
                       rf"(?P<sv>\"[^\"\n]*\"|'[^'\n]*'|(?i:Bearer|Basic|Digest|Negotiate)\s+{_VAL}|{_VAL}))"),
            ("bearer", r"(?P<bearer>(?P<bk>(?i:\b(?:Bearer|Basic)\s+))[A-Za-z0-9._~+/=-]{12,})"),
            ("jwt", r"(?P<jwt>\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*)"),
            ("ucred", r"(?P<ucred>(?<=://)[^/\s:@?#]+:[^/\s@?#]*@)"),
        ]
    if "emails" in cats:
        p.append(("email", r"(?P<email>(?<![A-Za-z0-9._%+-])[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,})"))
    if "names" in cats:
        p.append(("azure", r"(?P<azure>(?P<azk>(?i:dev\.azure\.com|vssps\.dev\.azure\.com)/)(?P<az>[A-Za-z0-9][A-Za-z0-9._-]*))"))
    if "ips" in cats:
        p += [
            ("ipv4", rf"(?P<ipv4>(?<![\w.-]){_IPV4}(?![\w-]|\.\d))"),
            ("ipv6", rf"(?P<ipv6>(?<![\w:.-])(?:(?:{_H}:){{7}}{_H}|(?:{_H}:){{1,7}}:(?:{_H}(?::{_H}){{0,6}})?|::{_H}(?::{_H}){{0,6}})(?![\w:]))"),
        ]
    if "hosts" in cats:
        p += [
            ("uhost", r"(?P<uhost>(?<=://)[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*)"),
            ("chost", r"(?P<chost>(?P<chk>(?i:UnknownHostException|NoRouteToHostException)[^\n:]{0,40}:\s+|"
                      r"(?i:connect to |connection to )|(?i:\bhost(?:name)?\s*[=:]\s*))"
                      r"(?P<chv>[A-Za-z0-9][A-Za-z0-9._-]*))"),
        ]
    if "users" in cats:
        p += [
            ("ctxuser", r"(?P<ctxuser>(?P<cuk>(?i:\b(?:user(?:name)?|login|utilisateur|principal|owner|createdBy|modifiedBy|"
                        r"lastModifiedBy)\b[\"']?\s*[=:]\s*['\"]?|\b(?:for|of|by|as)\s+user(?:name)?\s+['\"]?))"
                        r"(?P<cuv>[^\s,;:'\"\])}]+))"),
            ("lbauthor", r"(?P<lbauthor>(?P<lbk>::[^:\s]+::)(?P<lba>[A-Za-z0-9_.@-]+))"),
            ("upath", r"(?P<upath>(?P<upk>(?i:[A-Za-z]:[\\/]Users[\\/]|/home/|/Users/))(?P<upv>[^\\/\s'\":;,)]+))"),
        ]
    if "names" in cats:
        p.append(("name", r"(?P<name>(?P<nk>(?i:\b(?:server|serveur|instance|project|projet|organi[sz]ation|organisation|"
                          r"bugtracker|tenant|workspace|repository|repo|namespace|synchroni[sz]ation)\s+))"
                          r"(?P<nq>['\"])(?P<nv>[^'\"\n]{2,100})(?P=nq))"))
    if "urlparams" in cats:
        p.append(("qparam", r"(?P<qparam>(?P<qk>[?&][A-Za-z0-9_.%\[\]-]+=)(?P<qv>[^&;\s\"'<>#]+))"))
    if "hosts" in cats:
        p.append(("fqdn", rf"(?P<fqdn>(?<![\w.@/-])(?!(?:{_PKG_ROOTS})\.)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{{0,61}}[A-Za-z0-9])?\.)+"
                          rf"(?i:{_TLDS})(?![\w-])(?!\.\w))"))
    if known:
        p.append(("known", r"(?P<known>(?<![A-Za-z0-9_])(?i:__KNOWN__)(?![A-Za-z0-9_]))"))
    return p


def _kept_host(h: str) -> bool:
    h = h.lower().rstrip(".")
    if h == "localhost" or h.endswith(".localhost"):
        return True
    return any(h == d or h.endswith("." + d) for d in _KEEP_DOMAINS)


def _generic_user(v: str) -> bool:
    return v.lower() in _GENERIC_USERS


def _host_like(v: str) -> bool:
    """Un nom d'hôte assez distinctif pour être remplacé partout dans le texte (pas un simple mot courant)."""
    return len(v) >= 6 and ("." in v or "-" in v or any(c.isdigit() for c in v))


def parse_terms(src) -> List[str]:
    """Texte (une valeur par ligne) ou liste -> termes nettoyés, sans doublon, du plus long au plus court."""
    items = src.splitlines() if isinstance(src, str) else list(src or [])
    seen, out = set(), []
    for t in items:
        t = str(t).strip()
        if len(t) >= 2 and t.lower() not in seen:
            seen.add(t.lower())
            out.append(t[:100])
    return out[:200]


class Anonymizer:
    PREFIX = {"users": "USER-{}", "ips": "IP-{}", "hosts": "HOST-{}", "emails": "email-{}@anonyme.invalid",
              "names": "NOM-{}", "terms": "TERME-{}"}
    KIND_CAT = {"users": "users", "ips": "ips", "hosts": "hosts", "emails": "emails", "names": "names",
                "terms": "terms", "files": "files"}
    # « label » n'en fait plus partie : les évènements suivis s'appellent « Suivi : <mot-clé saisi par l'utilisateur> »
    SKIP_KEYS = {"s", "id", "lv", "level", "ph", "kind", "format", "encoding", "category", "tags", "java"}

    def __init__(self, categories: Optional[Iterable[str]] = None, terms=None):
        self.cats = set(CATEGORY_KEYS if categories is None else categories) & set(CATEGORY_KEYS)
        self.terms = parse_terms(terms)
        self.maps: Dict[str, Dict[str, str]] = {k: {} for k in self.PREFIX}
        self.first: Dict[str, Dict[str, str]] = {k: {} for k in self.PREFIX}
        self.counts: Counter = Counter()
        self.known: Dict[str, str] = {}                  # valeur (minuscule) -> genre de pseudonyme
        self.terms_re = (re.compile("(?i:" + "|".join(re.escape(t) for t in sorted(self.terms, key=len, reverse=True)) + ")")
                         if self.terms else None)
        self.rx = self._compile(known=False)
        self.harvesting = True
        self.file_names: Dict[str, str] = {}

    # ----------------------------------------------------------------- compilation
    def _compile(self, known: bool):
        pats = _build_patterns(self.cats, bool(self.terms), known and bool(self.known))
        if not pats:
            return None
        src = "|".join(p for _n, p in pats)
        if self.terms:
            src = src.replace("__TERMS__", "|".join(re.escape(t) for t in sorted(self.terms, key=len, reverse=True)))
        if known and self.known:
            src = src.replace("__KNOWN__", "|".join(re.escape(v) for v in sorted(self.known, key=len, reverse=True)))
        return re.compile(src)

    # ----------------------------------------------------------------- pseudonymes
    def _pseudo(self, kind: str, original: str) -> str:
        key = original.lower()
        m = self.maps[kind]
        p = m.get(key)
        if p is None:
            p = m[key] = self.PREFIX[kind].format(len(m) + 1)
            self.first[kind][key] = original
        self.counts[self.KIND_CAT[kind]] += 1
        return p

    def _terms(self, text: str) -> str:
        if not self.terms_re:
            return text
        return self.terms_re.sub(lambda m: self._pseudo("terms", m.group(0)), text)

    def _note_known(self, value: str, kind: str) -> None:
        v = value.strip()
        if len(v) >= 3 and v.lower() not in self.known:
            self.known[v.lower()] = kind

    # ----------------------------------------------------------------- moisson (passe 1)
    def _harvest(self, m) -> None:
        g = m.lastgroup
        if g in ("ctxuser", "lbauthor", "upath"):
            v = m.group({"ctxuser": "cuv", "lbauthor": "lba", "upath": "upv"}[g])
            if not _generic_user(v) and not v.isdigit():
                self._note_known(v, "users")
        elif g == "name":
            v = m.group("nv").strip()
            if v.lower() not in _STOP_NAMES and not v.isdigit():
                self._note_known(v, "names")
        elif g == "azure":
            self._note_known(m.group("az"), "names")
        elif g == "email":
            # prenom.nom@domaine : le nom de la personne apparaît aussi en toutes lettres dans les messages
            toks = [t for t in re.split(r"[._-]+", m.group(0).split("@")[0]) if t]
            if len(toks) >= 2 and all(t.isalpha() and len(t) >= 2 for t in toks):
                self._note_known(" ".join(toks), "users")
                self._note_known(" ".join(reversed(toks)), "users")
        elif g in ("chost", "uhost", "fqdn"):
            v = (m.group("chv") if g == "chost" else m.group(0)).rstrip("._-")
            if v and not _IPV4_RE.match(v) and not _kept_host(v) and _host_like(v):
                self._note_known(v, "hosts")
                first = v.split(".")[0]
                if _host_like(first):
                    self._note_known(first, "hosts")

    # ----------------------------------------------------------------- remplacement (passe 2)
    @staticmethod
    def _mask(v: str) -> str:
        if len(v) >= 2 and v[0] == v[-1] and v[0] in "\"'":
            return v[0] + "***" + v[0]
        return "***"

    def _ip(self, ip: str) -> str:
        if "ips" not in self.cats or ip.startswith("127.") or ip == "0.0.0.0":
            return ip
        return self._pseudo("ips", ip)

    def _replace(self, m) -> str:
        out = self._replace_one(m)
        if out == m.group(0) and self.terms_re:          # texte conservé (hôte public, utilisateur générique…) : termes tout de même
            return self._terms(out)
        return out

    def _replace_one(self, m) -> str:
        g = m.lastgroup
        if g == "term":
            return self._pseudo("terms", m.group(0))
        if g == "secret":
            sv = m.group("sv")
            if sv.strip("\"'") in ("", "***"):
                return m.group(0)
            if re.match(r"/[\w.-]+/", sv) and re.search(r"(?i)cookie[\"']?\s*[=:]\s*$", m.group("sk")):
                # « no session cookie : /squash/api/... » : c'est le chemin de la requête, pas une valeur de cookie ;
                # on le garde (utile pour remonter l'appel d'origine) en l'anonymisant avec les autres règles
                return m.group("sk") + self.scrub(sv)
            self.counts["secrets"] += 1
            return m.group("sk") + self._mask(sv)
        if g == "bearer":
            self.counts["secrets"] += 1
            return m.group("bk") + "***"
        if g == "jwt":
            self.counts["secrets"] += 1
            return "***"
        if g == "ucred":
            self.counts["secrets"] += 1
            return "***@"
        if g == "email":
            return self._pseudo("emails", m.group(0))
        if g == "azure":
            return m.group("azk") + self._pseudo("names", m.group("az"))
        if g == "ipv4":
            if _VERSION_CTX.search(m.string[max(0, m.start() - 14):m.start()]):
                return m.group(0)
            return self._ip(m.group(0))
        if g == "ipv6":
            s = m.group(0)
            try:
                a = ipaddress.ip_address(s)
            except ValueError:
                return s
            if a.is_loopback or a.is_unspecified:
                return s
            return self._pseudo("ips", s)
        if g in ("uhost", "fqdn"):
            h = m.group(0)
            if _IPV4_RE.match(h) or h.isdigit() or _kept_host(h):
                return self._terms(h)
            return self._pseudo("hosts", h)
        if g == "chost":
            v = m.group("chv")
            core = v.rstrip("._-")
            tail = v[len(core):]
            if _IPV4_RE.match(core):
                return m.group("chk") + self._ip(core) + tail
            if not core or core.isdigit() or core.lower() in _STOP_NAMES or _kept_host(core):
                return m.group(0)
            return m.group("chk") + self._pseudo("hosts", core) + tail
        if g == "ctxuser":
            v = m.group("cuv")
            if _generic_user(v) or v.isdigit() or v.startswith("$"):
                return m.group(0)
            return m.group("cuk") + self._pseudo("users", v)
        if g == "lbauthor":
            return m.group("lbk") + self._pseudo("users", m.group("lba"))
        if g == "upath":
            v = m.group("upv")
            if v.lower() in ("public", "default", "all users", "shared", "defaultuser0"):
                return m.group(0)
            return m.group("upk") + self._pseudo("users", v)
        if g == "name":
            v = m.group("nv").strip()
            if v.lower() in _STOP_NAMES or v.isdigit():
                return m.group(0)
            return m.group("nk") + m.group("nq") + self._pseudo("names", v) + m.group("nq")
        if g == "qparam":
            if m.group("qv") == "…":
                return m.group(0)
            self.counts["urlparams"] += 1
            return m.group("qk") + "…"
        if g == "known":
            val = m.group(0)
            kind = self.known.get(val.lower(), "users")
            if kind == "hosts" and _kept_host(val):
                return val
            return self._pseudo(kind, val)
        return m.group(0)

    # ----------------------------------------------------------------- parcours
    def scrub(self, s: str) -> str:
        if self.rx is None or len(s) < 3:
            return s
        return self.rx.sub(self._replace, s)

    def scrub_snippet(self, text: str) -> str:
        """Anonymise un extrait de texte (copier/coller depuis le rapport) avec les mêmes pseudonymes que l'export :
        à appeler sur une instance qui a déjà traité le résultat complet (run)."""
        if "files" in self.cats:
            for orig, new in self.file_names.items():
                text = text.replace(orig, new)
        return self.scrub(text)

    def _walk(self, obj, fn, key=None):
        if isinstance(obj, str):
            return fn(obj)
        if isinstance(obj, dict):
            return {k: (v if k in self.SKIP_KEYS else self._walk(v, fn, k)) for k, v in obj.items()}
        if isinstance(obj, (list, tuple)):
            return [self._walk(v, fn, key) for v in obj]
        return obj

    def _harvest_walk(self, obj, key=None) -> None:
        if self.rx is None:
            return
        if isinstance(obj, str):
            if len(obj) >= 3:
                for m in self.rx.finditer(obj):
                    self._harvest(m)
        elif isinstance(obj, dict):
            for k, v in obj.items():
                if k not in self.SKIP_KEYS:
                    self._harvest_walk(v, k)
        elif isinstance(obj, (list, tuple)):
            for v in obj:
                self._harvest_walk(v, key)

    def run(self, result: dict) -> Tuple[dict, dict]:
        body = {k: v for k, v in result.items() if k != "meta"}
        if self.rx is not None:
            self._harvest_walk(body)
            if "users" in self.cats:
                for g in body.get("groups", []):
                    for u in g.get("users", []):
                        if u and isinstance(u[0], str) and not _generic_user(u[0]) and not u[0].isdigit():
                            self._note_known(u[0], "users")
                    for i in g.get("incidents", []):
                        v = i.get("user")
                        if isinstance(v, str) and not _generic_user(v) and not v.isdigit():
                            self._note_known(v, "users")
            if "hosts" in self.cats:
                for g in body.get("groups", []):
                    for c in g.get("clients", []):
                        v = c[0] if c else None
                        if isinstance(v, str) and not _IPV4_RE.match(v) and _host_like(v) and not _kept_host(v):
                            self._note_known(v, "hosts")
            self.rx = self._compile(known=True)
        out = self._walk(body, self.scrub)
        out["meta"] = self._meta(result.get("meta", {}))
        return out, self.report()

    def _meta(self, meta: dict) -> dict:
        m = dict(meta)
        files = []
        for i, f in enumerate(meta.get("files", [])):
            f = dict(f)
            name = str(f.get("name", ""))
            if "files" in self.cats:
                ext = re.search(r"(\.(?:log|txt|out|gz|zip|\d+))+$", name, re.I)
                new = f"log-{i + 1}{ext.group(0) if ext else ''}"
                self.file_names[name] = new
                self.counts["files"] += 1
                f["name"] = new
            else:
                f["name"] = self.scrub(name)
            files.append(f)
        m["files"] = files
        params = m.get("params")
        if isinstance(params, dict) and (params.get("track") or params.get("auto_track")):
            # mots-clés saisis par l'utilisateur (peuvent citer le client) et loggers suivis automatiquement
            m["params"] = dict(params, **{k: [self.scrub(str(x)) for x in params[k]]
                                          for k in ("track", "auto_track") if params.get(k)})
        m["rules_extra"] = None                        # chemin local : jamais exporté
        m["anonymized"] = {"categories": sorted(self.cats, key=CATEGORY_KEYS.index), "terms": len(self.terms),
                           "at": time.strftime("%Y-%m-%d %H:%M:%S")}
        return m

    # ----------------------------------------------------------------- bilan
    def report(self) -> dict:
        mapping = {k: [[self.first[k][key], p] for key, p in v.items()] for k, v in self.maps.items() if v}
        if self.file_names:
            mapping["files"] = [[a, b] for a, b in self.file_names.items()]
        counts = {c: int(self.counts.get(c, 0)) for c in CATEGORY_KEYS + ["terms"] if c in self.cats or c == "terms"}
        distinct: Dict[str, int] = {}
        for kind, cat in self.KIND_CAT.items():
            n = len(self.maps.get(kind, {})) if kind != "files" else len(self.file_names)
            if n:
                distinct[cat] = distinct.get(cat, 0) + n
        examples: Dict[str, list] = {}
        for kind, rows in mapping.items():
            examples.setdefault(self.KIND_CAT.get(kind, kind), []).extend(rows[:3])
        return {"categories": sorted(self.cats, key=CATEGORY_KEYS.index), "terms": len(self.terms), "counts": counts,
                "distinct": distinct, "examples": {k: v[:4] for k, v in examples.items()},
                "total": int(sum(counts.values())), "mapping": mapping}


def anonymize_result(result: dict, categories: Optional[Iterable[str]] = None, terms=None) -> Tuple[dict, dict]:
    """Renvoie (résultat anonymisé, bilan). Le résultat d'origine n'est pas modifié."""
    return Anonymizer(categories, terms).run(result)
