"""Analyse des évènements : incidents (chaînes d'erreurs par thread), groupes par cause, bruit.

Principe
--------
* Un évènement ERROR (ou WARN non reconnu comme bruit) est un *évènement-problème*.
* Les évènements-problèmes successifs d'un même thread, espacés de moins de `gap_ms`,
  forment un *incident* (ex. : 3 ERROR logués pour une même exception par 3 couches différentes).
* Chaque incident reçoit une *clé de cause* : exception racine (+ message normalisé) si on la connaît,
  sinon logger + message normalisé. Les incidents de même clé sont regroupés dans un *groupe*.
* Tout le reste (INFO/DEBUG, WARN connus) est du *bruit*, agrégé par modèle de message.
* Le contexte (évènements du même thread juste avant/après) est conservé pour les incidents affichés.
"""
from __future__ import annotations

import collections
import hashlib
import json
import math
import os
import re
import statistics
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .parser import Event

HERE = os.path.dirname(os.path.abspath(__file__))
LEVEL_RANK = {"ERROR": 3, "WARN": 2, "INFO": 1, "DEBUG": 0}


@dataclass
class Params:
    gap_ms: int = 2000          # écart max entre deux évènements-problèmes d'un même thread pour former un incident
    history_ms: int = 900000    # on remonte l'historique du thread jusqu'à 15 min avant l'incident...
    history_n: int = 30         # ... dans la limite de 30 évènements (tous niveaux)
    after_ms: int = 3000        # fenêtre de contexte après l'incident
    ctx_after: int = 4
    max_incidents: int = 20     # incidents détaillés conservés par groupe (les premiers)...
    tail_incidents: int = 5     # ... plus les derniers
    max_msg: int = 2000
    max_cluster_events: int = 30
    noise_collapse: int = 25    # au-delà de N modèles distincts pour un même logger, on les fusionne
    track: List[str] = field(default_factory=list)   # mots-clés à suivre (voir parse_track)


MAX_TRACK = 20                  # mots-clés à suivre
TRACK_KEEP = 200                # occurrences conservées par mot-clé : les 200 premières et les 200 dernières
NOISE_OCC = 20                  # un message de bruit d'au plus 20 occurrences garde la date de chacune
BURST_GAP_MS = 30000            # silence au-delà duquel deux traces d'un thread ne sont plus la même salve d'activité
AUTO_TRACK_MAX = 8              # loggers suivis automatiquement
AUTO_MIN_HISTORIES = 2          # ... vus dans l'historique d'au moins 2 incidents
AUTO_NOISE_MIN, AUTO_NOISE_MAX = 2, 500   # ... avec 2 à 500 occurrences en bruit (au-delà : tâche bavarde, sans intérêt)


def parse_track(items) -> List[str]:
    """Normalise les « mots-clés à suivre » : une chaîne par mot-clé (texte recherché sans tenir compte de la casse ;
    préfixe « re: » pour une expression régulière). Lève ValueError si un motif est invalide ou s'il y en a trop."""
    out: List[str] = []
    seen = set()
    for raw in items or []:
        s = str(raw).strip()
        if not s or s.lower() in seen:
            continue
        if len(s) > 200:
            raise ValueError("Mot-clé trop long (200 caractères au maximum).")
        if s.lower().startswith("re:"):
            if not s[3:].strip():
                raise ValueError("Expression régulière vide après « re: ».")
            try:
                re.compile(s[3:].strip(), re.I)
            except re.error as e:
                raise ValueError(f"Expression régulière invalide « {s} » : {e}")
        seen.add(s.lower())
        out.append(s)
    if len(out) > MAX_TRACK:
        raise ValueError(f"Trop de mots-clés à suivre ({MAX_TRACK} au maximum).")
    return out


TRACK_DETAIL_LINES = 6          # lignes de continuation gardées par évènement suivi
_DETAIL_STOP = re.compile(r"^[\W_]*(body|payload|content|data|request[ _-]?body|response[ _-]?body)\b\s*[:=]", re.I)
_DETAIL_STACK = re.compile(r"^(at |caused by\b|suppressed\b|\.\.\. ?\d+|\.\.\.\s*\[)", re.I)
_DETAIL_SECRET = re.compile(
    r"(?i)\b(authorization|x-api-key|api[-_ ]?key|set-cookie|cookie|[\w-]*token|[\w-]*secret|password)\b"
    r"(\s*[:=]\s*)(?:(?:bearer|basic)\s+)?[^,;\]\s\"']+")


def _track_detail(ev) -> List[str]:
    """Lignes qui suivent un évènement suivi et décrivent l'appel (méthode, URL, en-têtes d'une requête HTTP…).
    On s'arrête avant un corps de requête ou de réponse (données métier du client, que l'anonymiseur ne peut pas
    nettoyer), une ligne vide ou une pile d'appels. Les valeurs d'en-têtes secrets sont masquées dans tous les cas."""
    out: List[str] = []
    for ln in ev.cont or ():
        s = ln.strip()
        if not s or _DETAIL_STOP.match(s) or _DETAIL_STACK.match(s):
            break
        out.append(_DETAIL_SECRET.sub(r"\1\2***", s.lstrip("-* \t"))[:200])
        if len(out) >= TRACK_DETAIL_LINES:
            break
    return out


def _track_item(kw: str, rx=None, auto: bool = False) -> dict:
    return {"kw": kw, "rx": rx, "count": 0, "head": [], "tail": collections.deque(maxlen=TRACK_KEEP), "auto": auto}


def _compile_track(items) -> List[dict]:
    out = []
    for s in parse_track(items):
        rx = re.compile(s[3:].strip() if s.lower().startswith("re:") else re.escape(s), re.I)
        out.append(_track_item(s, rx))
    return out


class TrackSet:
    """Évènements à suivre : des mots-clés (texte ou « re:motif », cherchés dans le logger, le message et le MDC) et/ou
    des loggers entiers (suivi automatique, voir suggest_loggers). Chaque entrée garde ses TRACK_KEEP premières et
    dernières occurrences, tous niveaux confondus, avec le thread pour dater et chronométrer."""

    def __init__(self, keywords=(), loggers=()):
        self.items = _compile_track(keywords)
        self.textual = list(self.items)
        self.by_logger: Dict[str, dict] = {}
        for name in loggers:
            it = _track_item("logger:" + name, None, True)
            self.items.append(it)
            self.by_logger[name] = it

    def __bool__(self) -> bool:
        return bool(self.items)

    def check(self, ev: Event, run_id: int = 0) -> None:
        hits = []
        if self.textual:
            text = f"{ev.logger} {ev.msg} {ev.mdc}"
            hits = [t for t in self.textual if t["rx"].search(text)]
        if self.by_logger and ev.level != "ERROR" and ev.level != "WARN":
            # loggers suivis automatiquement : on ne garde que ce qui n'est pas un incident (INFO et en dessous)
            it = self.by_logger.get(_short(ev.logger))
            if it is not None:
                hits.append(it)
        if not hits:
            return
        detail = _track_detail(ev)
        for t in hits:
            t["count"] += 1
            d = {"t": ev.ts, "l": ev.line, "f": ev.file, "lv": ev.level, "lg": _short(ev.logger),
                 "m": ev.msg[:600], "x": ev.mdc[:160], "run": run_id, "th": ev.thread}
            if detail:
                d["c"] = detail
            if len(t["head"]) < TRACK_KEEP:
                t["head"].append(d)
            else:
                t["tail"].append(d)

    def result(self):
        """(résumé par entrée, évènements datés étiquetés « Suivi : … »)."""
        tracked, events = [], []
        for t in self.items:
            evs = t["head"] + list(t["tail"])
            row = {"kw": t["kw"], "count": t["count"], "omitted": t["count"] - len(evs)}
            if t["auto"]:
                row["auto"] = True
            tracked.append(row)
            events += [dict(e, label="Suivi : " + t["kw"]) for e in evs]
        return tracked, events


def suggest_loggers(res: dict, user_track=()) -> List[str]:
    """Loggers à suivre automatiquement : ceux qui apparaissent (hors ERROR) dans l'historique du thread d'au moins
    AUTO_MIN_HISTORIES incidents, et dont les messages sont classés en bruit sans être trop bavards (AUTO_NOISE_MIN à
    AUTO_NOISE_MAX occurrences). Ce sont typiquement l'appel qui a précédé l'erreur (requête HTTP…) : leurs occurrences
    réussies, sans incident, ne figurent nulle part ailleurs. Les loggers déjà couverts par un mot-clé saisi sont écartés."""
    hist: collections.Counter = collections.Counter()
    for g in res.get("groups", []):
        for inc in g.get("incidents", []):
            hist.update({c["lg"] for c in inc.get("before") or [] if c.get("lv") != "ERROR" and c.get("lg")})
    noise: collections.Counter = collections.Counter()
    for n in res.get("noise", []):
        noise[n.get("logger")] += n.get("count", 0)
    mine = _compile_track(user_track)
    out: List[str] = []
    for lg, h in sorted(hist.items(), key=lambda x: (-x[1], x[0])):
        if h < AUTO_MIN_HISTORIES:
            break
        if not AUTO_NOISE_MIN <= noise.get(lg, 0) <= AUTO_NOISE_MAX:
            continue
        if any(t["rx"].search(lg) for t in mine):
            continue
        out.append(lg)
        if len(out) >= AUTO_TRACK_MAX:
            break
    return out


# --------------------------------------------------------------------------- #
# Règles
# --------------------------------------------------------------------------- #
def _rx(p):
    return re.compile(p) if p else None


class Rules:
    def __init__(self, data: dict):
        self.data = data
        self.categories = [dict(name=r["name"], logger=_rx(r.get("logger")), message=_rx(r.get("message")),
                                exception=_rx(r.get("exception")), stack=_rx(r.get("stack")),
                                generic=bool(r.get("generic"))) for r in data.get("categories", [])]
        self.tags = [dict(name=r["name"], any=_rx(r.get("any")), logger=_rx(r.get("logger")),
                          message=_rx(r.get("message"))) for r in data.get("tags", [])]
        self.noise: Dict[str, list] = collections.defaultdict(list)
        for r in data.get("noise", []):
            item = dict(reason=r.get("reason", "règle de bruit"), logger=_rx(r.get("logger")), message=_rx(r.get("message")))
            for lv in r.get("levels", ["WARN"]):
                self.noise[lv].append(item)
        self.notable = [dict(label=r.get("label", "notable"), message=_rx(r["message"]), logger=_rx(r.get("logger")))
                        for r in data.get("notable", [])]
        self.notable_pre = (re.compile("|".join(f"(?:{r['message']})" for r in data.get("notable", [])))
                            if self.notable else None)
        mk = data.get("markers", {})
        parts = [f"(?P<_{k}>{mk[k]})" for k in ("start", "ready", "profiles", "stop") if mk.get(k)]
        self.markers = re.compile("|".join(parts)) if parts else None


def load_rules(extra_path: Optional[str] = None) -> Rules:
    with open(os.path.join(HERE, "rules.default.json"), encoding="utf-8") as f:
        data = json.load(f)
    if extra_path:
        with open(extra_path, encoding="utf-8") as f:
            extra = json.load(f)
        for k in ("categories", "tags", "noise", "notable"):
            data[k] = list(extra.get(k, [])) + list(data.get(k, []))
        data["markers"] = {**data.get("markers", {}), **extra.get("markers", {})}
    return Rules(data)


# --------------------------------------------------------------------------- #
# Normalisation des messages (pour reconnaître "le même message" malgré les identifiants)
# --------------------------------------------------------------------------- #
_NORM = re.compile(
    r"(?P<uuid>\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b)"
    r"|(?P<hex>\b[0-9a-fA-F]{32}\b)"
    r"|(?P<ip>\b\d{1,3}(?:\.\d{1,3}){3}\b)"
    r"|(?P<nums>(?<![\w.])\d+(?:\s*,\s*\d+)+(?!\w))"
    r"|(?P<num>(?<![A-Za-z0-9_])\d+(?![A-Za-z0-9_]))")
_NORM_REPL = {"uuid": "<uuid>", "hex": "<id>", "ip": "<ip>", "nums": "<nums>", "num": "N"}
_norm_cache: Dict[str, str] = {}


def norm(msg: str) -> str:
    r = _norm_cache.get(msg)
    if r is None:
        r = _NORM.sub(lambda m: _NORM_REPL[m.lastgroup], msg[:400])
        if len(_norm_cache) < 300000:
            _norm_cache[msg] = r
    return r


_THREAD_NUM = re.compile(r"\d+")


def norm_thread(t: str) -> str:
    return _THREAD_NUM.sub("N", t)


# --------------------------------------------------------------------------- #
# Extraction d'exception
# --------------------------------------------------------------------------- #
_EXC_HDR = re.compile(r"^(?P<caused>Caused by: )?(?P<cls>(?:[A-Za-z_$][\w$]*\.)+[A-Za-z_$][\w$]*)(?::\s?(?P<rest>.*))?$")
_EXC_SUFFIX = re.compile(r"(Exception|Error|Throwable|Failure|Fault)$")
_MSG_EXC = re.compile(r"(?P<cls>(?:[a-z_][\w$]*\.)+[A-Z][\w$]*(?:Exception|Error|Throwable))(?::\s?(?P<rest>[^\n]*))?")
_FRAME = re.compile(r"^\s+at (?P<f>\S+\([^)]*\))")
_MDC = re.compile(r"\b(uri|client|session|user)=([^;\s]*)")


def short_class(cls: str) -> str:
    return cls.rsplit(".", 1)[-1]


class StackInfo:
    __slots__ = ("root_cls", "root_msg", "top_frame", "chain", "text", "id")

    def __init__(self):
        self.root_cls = None
        self.root_msg = ""
        self.top_frame = None
        self.chain: List[str] = []
        self.text = ""
        self.id = None


def stack_info(cont: Optional[List[str]]) -> Optional[StackInfo]:
    if not cont:
        return None
    si = StackInfo()
    excs: List[Tuple[int, str, str]] = []
    for i, line in enumerate(cont):
        if not line or line[0] in " \t":
            continue
        m = _EXC_HDR.match(line)
        if m and (m.group("caused") or _EXC_SUFFIX.search(m.group("cls"))):
            excs.append((i, m.group("cls"), (m.group("rest") or "").strip()))
    if excs:
        ridx, si.root_cls, si.root_msg = excs[-1]
        si.chain = [f"{short_class(c)}: {r}"[:200] if r else short_class(c) for _, c, r in excs]
        first = None
        for line in cont[ridx + 1:]:
            m = _FRAME.match(line)
            if m:
                if first is None:
                    first = m.group("f")
                if m.group("f").startswith("org.squashtest"):
                    si.top_frame = m.group("f")
                    break
        if si.top_frame is None:
            si.top_frame = first
    si.text = "\n".join(cont)
    si.id = hashlib.blake2b(si.text.encode("utf-8", "replace"), digest_size=6).hexdigest()
    return si


def auto_category(logger: str) -> str:
    m = re.match(r"org\.squashtest\.tm\.plugin\.bugtracker\.(\w+)", logger)
    if m:
        return f"Bugtracker : {m.group(1)}"
    m = re.match(r"org\.squashtest\.tm\.plugin\.(\w+)", logger)
    if m:
        return f"Plugin {m.group(1)}"
    if logger.startswith("org.squashtest.tm.web"):
        return "Web Squash TM"
    if logger.startswith("org.squashtest"):
        return "Services Squash TM"
    parts = logger.split(".")
    return ".".join(parts[:3]) if len(parts) >= 3 else (logger or "Autre")


# --------------------------------------------------------------------------- #
# Détection de périodicité
# --------------------------------------------------------------------------- #
def detect_periodic(ts_ms: List[int]) -> Optional[dict]:
    if len(ts_ms) < 6:
        return None
    ts = sorted(ts_ms)
    kept = [ts[0]]
    for t in ts[1:]:
        if t - kept[-1] > 1500:        # les rafales (plusieurs lignes d'un même cycle) comptent pour un seul passage
            kept.append(t)
    if len(kept) < 6:
        return None
    d = [b - a for a, b in zip(kept, kept[1:])]
    med = statistics.median(d)
    if med < 2000:
        return None
    tol = max(0.1 * med, 1500)
    share = sum(1 for x in d if abs(x - med) <= tol) / len(d)
    if share >= 0.6:
        return {"every_s": round(med / 1000, 1), "share": round(share, 2)}
    return None


MIXED_MIN = 2           # une seconde famille de thread doit compter au moins 2 incidents pour parler d'origines mélangées


def _mixed_origins(g):
    """Sous une même exception racine, un groupe peut réunir des incidents d'origines différentes : une tâche planifiée
    et la requête d'un utilisateur, par exemple (familles de threads distinctes). La périodicité d'un tel mélange n'a pas
    de sens : on la calcule sur la famille dominante seulement et on signale le mélange.
    Renvoie (mixed ou None, periodic ou None)."""
    fams = g.threads.most_common()
    if len(fams) >= 2 and fams[1][1] >= MIXED_MIN:
        dom = fams[0][0]
        per = detect_periodic(g.ts_fam.get(dom, []))
        if per:
            per = dict(per, family=dom, n=fams[0][1])
        return {"dominant": dom, "families": [[n, c] for n, c in fams[:5]]}, per
    return None, detect_periodic(g.ts)


# --------------------------------------------------------------------------- #
# Structures
# --------------------------------------------------------------------------- #
def cause_of(ev: Event, si: Optional[StackInfo]) -> Optional[Tuple[str, str]]:
    """(classe, message) de la cause connue d'un évènement : racine de la pile, sinon exception citée dans le message."""
    if si is not None and si.root_cls:
        return si.root_cls, si.root_msg
    last = None
    for last in _MSG_EXC.finditer(ev.msg):
        pass
    if last is not None:
        return last.group("cls"), (last.group("rest") or "").strip()
    return None


def cause_key(cause: Tuple[str, str]) -> Tuple[str, str]:
    cls, rest = cause
    if cls.endswith("UnknownHostException"):
        rest = rest.split(":")[0].strip()      # "hote: Try again" et "hote" sont la même panne
    return cls, norm(rest)[:160]


class Incident:
    """Chaîne d'évènements-problèmes d'un même thread (même cause, rapprochés dans le temps)."""
    __slots__ = ("thread", "events", "infos", "first_ts", "last_ts", "before", "after", "dropped", "run", "phase",
                 "strong", "cause", "ckey")

    def __init__(self, ev: Event, si, cause, strong: bool, before, run, phase):
        self.thread = ev.thread
        self.events = [ev]
        self.infos = [si]
        self.first_ts = self.last_ts = ev.ts
        self.before = before
        self.after: list = []
        self.dropped = 0
        self.run = run
        self.phase = phase
        self.strong = strong        # contient une ERROR ou une stack trace
        self.cause = cause
        self.ckey = cause_key(cause) if cause else None

    def add(self, ev: Event, si, cause, strong: bool, limit: int) -> None:
        if len(self.events) < limit:
            self.events.append(ev)
            self.infos.append(si)
        else:
            self.dropped += 1
        self.last_ts = max(self.last_ts, ev.ts)
        self.strong = self.strong or strong
        if self.cause is None and cause is not None:
            self.cause, self.ckey = cause, cause_key(cause)


class Group:
    __slots__ = ("key", "title", "level", "category", "tags", "count", "events", "first", "last", "where",
                 "where_sample", "threads", "uris", "users", "clients", "runs", "boot", "minutes", "ts",
                 "head", "tail", "frames", "chain", "kind", "req_n", "req_min", "req_max", "req_wide", "ts_fam")

    def __init__(self, key, title, kind):
        self.key, self.title, self.kind = key, title, kind
        self.level = "WARN"
        self.category = ""
        self.tags: List[str] = []
        self.count = 0
        self.events = 0
        self.first = None
        self.last = None
        self.where = collections.Counter()
        self.where_sample: Dict[str, str] = {}
        self.threads = collections.Counter()
        self.uris = collections.Counter()
        self.users = collections.Counter()
        self.clients = collections.Counter()
        self.runs = collections.Counter()
        self.boot = 0
        self.minutes = collections.Counter()
        self.ts: List[int] = []
        self.ts_fam: Dict[str, List[int]] = {}   # idem par famille de thread (pour la périodicité d'un groupe mélangé)
        self.head: List[dict] = []
        self.tail = collections.deque()
        self.frames = collections.Counter()
        self.chain: List[str] = []
        self.req_n = 0                     # incidents dont la requête d'origine est identifiée
        self.req_min = self.req_max = None  # délai (ms) entre le début de la dernière salve de la requête et l'erreur
        self.req_wide = None                # délai (ms) le plus long jusqu'à une trace plus ancienne du même uri/session


class NoiseGroup:
    __slots__ = ("logger", "template", "level", "count", "first", "last", "sample", "line", "reason", "boot",
                 "threads", "ts", "variants", "occ")

    def __init__(self, ev: Event, template: str, reason):
        self.logger = ev.logger
        self.template = template
        self.level = ev.level
        self.count = 0
        self.first = ev.ts
        self.last = ev.ts
        self.sample = ev.msg[:400]
        self.line = ev.line
        self.reason = reason
        self.boot = 0
        self.threads = collections.Counter()
        self.ts: List[int] = []
        self.variants = 1
        self.occ: List[tuple] = []          # (heure, ligne, fichier, thread) des premières occurrences


def _short(logger: str, _cache={}) -> str:
    s = _cache.get(logger)
    if s is None:
        s = logger.rsplit(".", 1)[-1] if not logger.endswith("]") else logger.rsplit(".[", 1)[-1].rstrip("]")
        _cache[logger] = s
    return s


# --------------------------------------------------------------------------- #
# Analyseur
# --------------------------------------------------------------------------- #
class Analyzer:
    def __init__(self, rules: Rules, params: Optional[Params] = None):
        self.rules = rules
        self.p = params or Params()
        self.total_events = 0
        self.levels = collections.Counter()
        self.first_ts: Optional[int] = None
        self.last_ts: Optional[int] = None
        self.minutes: Dict[int, List[int]] = {}          # minute -> [erreurs, warnings, autres]
        self.runs: List[dict] = []
        self.run_id = 0
        self.phase = "run"
        self.groups: Dict[str, Group] = {}
        self.noise: Dict[tuple, NoiseGroup] = {}
        self.notable: List[dict] = []
        self.stacks: Dict[str, str] = {}
        self.open: Dict[str, Incident] = {}
        self.recent: Dict[str, collections.deque] = {}
        self._last_flush = 0
        self._since_prune = 0
        self.incident_seq = 0
        self.problem_events = 0
        self.noise_events = 0
        self.track = TrackSet(self.p.track)

    # ----------------------------------------------------------------- entrée
    def feed(self, ev: Event) -> None:
        self.total_events += 1
        lv = ev.level
        self.levels[lv] += 1
        if self.first_ts is None or ev.ts < self.first_ts:
            self.first_ts = ev.ts
        if self.last_ts is None or ev.ts > self.last_ts:
            self.last_ts = ev.ts
        mi = ev.ts // 60000
        slot = self.minutes.get(mi)
        if slot is None:
            slot = self.minutes[mi] = [0, 0, 0]
        slot[0 if lv == "ERROR" else 1 if lv == "WARN" else 2] += 1

        if self.rules.markers is not None:
            self._markers(ev)
        if self.track:
            self.track.check(ev, self.run_id)
        if ev.ts - self._last_flush > 500:
            self._flush_due(ev.ts)

        problem = False
        if lv == "ERROR" or lv == "WARN":
            reason = self._noise_reason(ev)
            if reason is None:
                problem = True
            else:
                self._add_noise(ev, reason)
        else:
            self._add_noise(ev, None)
            if self.rules.notable_pre is not None:
                self._check_notable(ev)

        inc = self.open.get(ev.thread)
        if problem:
            self.problem_events += 1
            si = stack_info(ev.cont)
            cause = cause_of(ev, si)
            ck = cause_key(cause) if cause else None
            strong = ev.level == "ERROR" or si is not None
            near = inc is not None and ev.ts - inc.last_ts <= self.p.gap_ms
            if strong:
                # chaîne d'erreurs : proche dans le temps (même thread) et causes connues non contradictoires
                if near and (ck is None or inc.ckey is None or ck == inc.ckey):
                    inc.add(ev, si, cause, True, self.p.max_cluster_events)
                else:
                    if inc is not None:
                        self._finalize(inc)
                    self.open[ev.thread] = Incident(ev, si, cause, True, self._before_ctx(ev), self.run_id, self.phase)
            elif near and inc.strong:
                # simple WARN juste après une erreur : incident autonome (on n'avale pas les rafales de WARN dans la
                # chaîne d'erreurs), mais il apparaît dans le contexte "après" de l'erreur
                if len(inc.after) < self.p.ctx_after:
                    inc.after.append(self._ctx(ev))
                self._finalize(Incident(ev, si, cause, False, [], self.run_id, self.phase))
            else:
                # un simple WARN reste ouvert : une ERROR qui le suit immédiatement (même cause) le rejoindra
                if inc is not None:
                    self._finalize(inc)
                self.open[ev.thread] = Incident(ev, si, cause, False, [], self.run_id, self.phase)
        elif inc is not None and ev.ts - inc.last_ts <= self.p.after_ms and len(inc.after) < self.p.ctx_after:
            inc.after.append(self._ctx(ev))
        self._remember(ev)

    # ----------------------------------------------------------------- marqueurs / runs
    def _markers(self, ev: Event) -> None:
        m = self.rules.markers.search(ev.msg)
        if not m:
            return
        gd = {k: v for k, v in m.groupdict().items() if v is not None}
        if "_start" in gd:
            self.run_id += 1
            self.phase = "boot"
            self.runs.append({"id": self.run_id, "start": ev.ts, "ready": None, "secs": None, "java": gd.get("java"),
                              "profiles": None, "line": ev.line, "file": ev.file, "stop": None})
        elif "_ready" in gd and self.runs:
            r = self.runs[-1]
            r["ready"] = ev.ts
            try:
                r["secs"] = float(gd.get("sec"))
            except (TypeError, ValueError):
                r["secs"] = None
            self.phase = "run"
        elif "_profiles" in gd and self.runs:
            self.runs[-1]["profiles"] = gd.get("profiles")
        elif "_stop" in gd and self.runs and self.runs[-1]["stop"] is None:
            self.runs[-1]["stop"] = ev.ts

    # ----------------------------------------------------------------- bruit
    def _noise_reason(self, ev: Event) -> Optional[str]:
        for r in self.rules.noise.get(ev.level, ()):
            if r["logger"] is not None and not r["logger"].search(ev.logger):
                continue
            if r["message"] is not None and not r["message"].search(ev.msg):
                continue
            return r["reason"]
        return None

    def _add_noise(self, ev: Event, reason: Optional[str]) -> None:
        self.noise_events += 1
        tpl = norm(ev.msg)
        key = (ev.logger, tpl, ev.level)
        g = self.noise.get(key)
        if g is None:
            g = self.noise[key] = NoiseGroup(ev, tpl, reason)
        g.count += 1
        if ev.ts < g.first:
            g.first = ev.ts
        if ev.ts > g.last:
            g.last = ev.ts
        if len(g.ts) < 3000:
            g.ts.append(ev.ts)
        if len(g.occ) < NOISE_OCC:
            g.occ.append((ev.ts, ev.line, ev.file, ev.thread))
        if self.phase == "boot":
            g.boot += 1
        if len(g.threads) < 12 or ev.thread in g.threads:
            g.threads[norm_thread(ev.thread)] += 1

    def _check_notable(self, ev: Event) -> None:
        if not self.rules.notable_pre.search(ev.msg):
            return
        for r in self.rules.notable:
            if r["message"].search(ev.msg) and (r["logger"] is None or r["logger"].search(ev.logger)):
                if len(self.notable) < 2000:
                    self.notable.append({"t": ev.ts, "l": ev.line, "f": ev.file, "label": r["label"],
                                         "lg": _short(ev.logger), "m": ev.msg[:400], "run": self.run_id,
                                         "th": ev.thread})
                return

    # ----------------------------------------------------------------- contexte
    @staticmethod
    def _ctx(ev: Event) -> tuple:
        # dernier élément : lignes de détail (méthode, URL, en-têtes d'un appel HTTP…) quand le message en a, sinon None
        return (ev.ts, ev.line, ev.file, ev.level, _short(ev.logger), ev.msg[:300], ev.mdc[:160],
                _track_detail(ev) if ev.cont else None)

    def _remember(self, ev: Event) -> None:
        dq = self.recent.get(ev.thread)
        if dq is None:
            dq = self.recent[ev.thread] = collections.deque(maxlen=self.p.history_n)
        dq.append(self._ctx(ev))
        self._since_prune += 1
        if self._since_prune >= 50000:
            self._since_prune = 0
            limit = ev.ts - self.p.history_ms
            for th in [t for t, d in self.recent.items() if d and d[-1][0] < limit and t not in self.open]:
                del self.recent[th]

    def _before_ctx(self, ev: Event) -> list:
        """Historique du thread (évènements précédents, tous niveaux) pour remonter jusqu'à l'appel déclencheur."""
        if ev.level != "ERROR" and not ev.cont:
            return []
        dq = self.recent.get(ev.thread)
        if not dq:
            return []
        lim = ev.ts - self.p.history_ms
        return [c for c in dq if c[0] >= lim]

    def _request_start(self, inc: Incident, mdc: dict):
        """Début de la requête HTTP qui a déclenché l'incident, d'après l'historique du thread.

        Un même thread enchaîne souvent plusieurs requêtes avec le même MDC (même uri, même session : l'utilisateur
        relance la même action). On prend donc le début de la DERNIÈRE salve d'activité (pas de silence de plus de
        BURST_GAP_MS entre deux traces consécutives) : le silence entre l'émission d'un appel et son erreur n'est pas
        compté, c'est justement ce qu'on mesure. Si le même uri/session se retrouve plus haut dans l'historique, on
        le renvoie en plus (wide), pour que le lecteur voie l'écart.
        Renvoie (entrée de contexte, 'peut-être plus ancien', entrée plus ancienne ou None)."""
        uri = mdc.get("uri")
        if not uri or not inc.before:
            return None
        sess = mdc.get("session")
        best = wide = None
        burst = True
        later_ts = None
        for c in reversed(inc.before):
            if later_ts is not None and later_ts - c[0] > 600000:      # trou de plus de 10 min : autre requête
                break
            if c[6]:
                m = dict(_MDC.findall(c[6]))
                if m.get("uri") == uri and (not sess or not m.get("session") or m["session"] == sess):
                    if c[3] == "ERROR":
                        # erreur précédente de la même requête (cascade : exception, puis celle qui l'enrobe) : ce
                        # n'est ni un début d'activité, ni une coupure
                        continue
                    wide = c
                    if burst and (later_ts is None or later_ts - c[0] <= BURST_GAP_MS):
                        best = c
                    else:
                        burst = False
                else:
                    break
            later_ts = c[0]
        if best is None:
            return None
        return (best, (best is inc.before[0] and len(inc.before) >= self.p.history_n),
                wide if wide is not best else None)

    # ----------------------------------------------------------------- incidents
    def _flush_due(self, ts: int) -> None:
        self._last_flush = ts
        horizon = max(self.p.gap_ms, self.p.after_ms)
        for th in [t for t, i in self.open.items() if ts - i.last_ts > horizon]:
            self._finalize(self.open.pop(th))

    def _flush_all(self) -> None:
        for th in list(self.open):
            self._finalize(self.open.pop(th))

    def _finalize(self, inc: Incident) -> None:
        # le thread peut être encore dans self.open (appel depuis feed) : on le retire s'il s'agit de cet incident
        if self.open.get(inc.thread) is inc:
            del self.open[inc.thread]
        evs = inc.events
        infos = inc.infos
        cause = inc.cause
        head = evs[0]
        if cause:
            key = "exc|%s|%s" % inc.ckey
            title = f"{short_class(cause[0])}: {cause[1][:200]}" if cause[1] else short_class(cause[0])
            cause_str = f"{cause[0]}: {cause[1]}"
        else:
            key = f"msg|{head.logger}|{norm(head.msg)[:200]}"
            title = head.msg[:240] or "(message vide)"
            cause_str = ""
        level = "ERROR" if any(e.level == "ERROR" for e in evs) else "WARN"
        g = self.groups.get(key)
        if g is None:
            g = self.groups[key] = Group(key, title, "exc" if cause else "msg")
            stack_text = next((si.text[:6000] for si in infos if si is not None), "")
            g.category = self._category(evs, cause_str, stack_text)
            g.tags = self._tags(head, cause_str, stack_text)
        if LEVEL_RANK[level] > LEVEL_RANK[g.level]:
            g.level = level
        g.count += 1
        g.events += len(evs) + inc.dropped
        g.first = inc.first_ts if g.first is None else min(g.first, inc.first_ts)
        g.last = inc.last_ts if g.last is None else max(g.last, inc.last_ts)
        g.minutes[inc.first_ts // 60000] += 1
        if len(g.ts) < 3000:
            g.ts.append(inc.first_ts)
        g.runs[inc.run] += 1
        if inc.phase == "boot":
            g.boot += 1
        fam = norm_thread(inc.thread)
        g.threads[fam] += 1
        fts = g.ts_fam.get(fam)
        if fts is None and len(g.ts_fam) < 12:
            fts = g.ts_fam[fam] = []
        if fts is not None and len(fts) < 3000:
            fts.append(inc.first_ts)

        wk =f"{_short(head.logger)} — {norm(head.msg)[:160]}"
        g.where[wk] += 1
        g.where_sample.setdefault(wk, head.msg[:300])
        mdc = {}
        for e in evs:
            for m in _MDC.finditer(e.mdc):
                mdc.setdefault(m.group(1), m.group(2))
        if mdc.get("uri"):
            g.uris[mdc["uri"].split("?")[0]] += 1
        if mdc.get("user"):
            g.users[mdc["user"]] += 1
        if mdc.get("client"):
            g.clients[mdc["client"]] += 1
        req = self._request_start(inc, mdc)
        if req is not None:
            el = max(0, inc.first_ts - req[0][0])
            g.req_n += 1
            g.req_min = el if g.req_min is None else min(g.req_min, el)
            g.req_max = el if g.req_max is None else max(g.req_max, el)
            if req[2] is not None:
                wd = max(0, inc.first_ts - req[2][0])
                g.req_wide = wd if g.req_wide is None else max(g.req_wide, wd)
        for si in infos:
            if si is not None and si.top_frame:
                g.frames[si.top_frame] += 1
                break
        if not g.chain:
            for si in infos:
                if si is not None and si.chain:
                    g.chain = si.chain[:6]
                    break

        # détail conservé seulement pour les premiers et derniers incidents du groupe
        keep = len(g.head) < self.p.max_incidents
        if keep or self.p.tail_incidents:
            self.incident_seq += 1
            d = self._incident_dict(inc, infos, level, mdc, req)
            if keep:
                g.head.append(d)
            else:
                g.tail.append(d)
                while len(g.tail) > self.p.tail_incidents:
                    g.tail.popleft()

    def _incident_dict(self, inc: Incident, infos, level: str, mdc: dict, req=None) -> dict:
        events = []
        for e, si in zip(inc.events, infos):
            sid = None
            if si is not None:
                sid = si.id
                self.stacks.setdefault(sid, si.text)
            events.append({"l": e.line, "f": e.file, "t": e.ts, "lv": e.level, "lg": _short(e.logger), "lf": e.logger,
                           "m": e.msg[:self.p.max_msg], "s": sid, "th": e.thread})
        def cx(c):
            d = {"t": c[0], "l": c[1], "f": c[2], "lv": c[3], "lg": c[4], "m": c[5]}
            if len(c) > 7 and c[7]:
                d["c"] = c[7]
            return d
        return {"id": self.incident_seq, "t": inc.first_ts, "t2": inc.last_ts, "lv": level, "run": inc.run,
                "ph": inc.phase, "th": inc.thread, "uri": mdc.get("uri"), "user": mdc.get("user"),
                "client": mdc.get("client"), "n": len(inc.events) + inc.dropped, "ev": events,
                "before": [cx(c) for c in inc.before], "after": [cx(c) for c in inc.after],
                "req": (dict({"t": req[0][0], "l": req[0][1], "f": req[0][2], "older": req[1]},
                             **({"t0": req[2][0], "l0": req[2][1], "f0": req[2][2]} if req[2] is not None else {}))
                        if req else None)}

    def _category(self, evs, cause_str: str, stack_text: str) -> str:
        generic = None
        for r in self.rules.categories:
            ok = False
            for e in evs:
                if r["logger"] is not None and not r["logger"].search(e.logger):
                    continue
                if r["message"] is not None and not r["message"].search(e.msg):
                    continue
                if r["exception"] is not None and not (cause_str and r["exception"].search(cause_str)):
                    continue
                if r["stack"] is not None and not (stack_text and r["stack"].search(stack_text)):
                    continue
                if r["logger"] is None and r["message"] is None and r["exception"] is None and r["stack"] is None:
                    continue
                ok = True
                break
            if ok:
                if r["generic"]:
                    generic = generic or r["name"]
                else:
                    return r["name"]
        return generic or auto_category(evs[0].logger)

    def _tags(self, head: Event, cause_str: str, stack_text: str) -> List[str]:
        text = f"{head.msg}\n{cause_str}\n{stack_text[:1500]}"
        out = []
        for r in self.rules.tags:
            if r["any"] is not None and not r["any"].search(text):
                continue
            if r["logger"] is not None and not r["logger"].search(head.logger):
                continue
            if r["message"] is not None and not r["message"].search(head.msg):
                continue
            if r["any"] is None and r["logger"] is None and r["message"] is None:
                continue
            out.append(r["name"])
        return out

    # ----------------------------------------------------------------- résultat
    def result(self, meta: dict) -> dict:
        self._flush_all()
        t0 = self.first_ts if self.first_ts is not None else 0
        t1 = self.last_ts if self.last_ts is not None else 0
        # pas de l'histogramme : multiple de la minute, ~120 barres maximum
        span_min = max(1, (t1 // 60000) - (t0 // 60000) + 1)
        step_min = max(1, math.ceil(span_min / 120))
        step = step_min * 60000
        base = t0 // step
        nb = (t1 // step) - base + 1

        def hist_from_minutes(minutes: Dict[int, int]) -> List[int]:
            h = [0] * nb
            for mi, c in minutes.items():
                idx = (mi * 60000) // step - base
                if 0 <= idx < nb:
                    h[idx] += c
            return h

        timeline = {"t0": base * step, "step": step, "err": [0] * nb, "warn": [0] * nb, "other": [0] * nb}
        for mi, (e, w, o) in self.minutes.items():
            idx = (mi * 60000) // step - base
            if 0 <= idx < nb:
                timeline["err"][idx] += e
                timeline["warn"][idx] += w
                timeline["other"][idx] += o

        groups_out = []
        for i, g in enumerate(sorted(self.groups.values(), key=lambda g: (-LEVEL_RANK[g.level], -g.count))):
            inc = list(g.head)
            seen = {x["id"] for x in inc}
            inc += [x for x in g.tail if x["id"] not in seen]
            inc.sort(key=lambda x: x["t"])
            mixed, periodic = _mixed_origins(g)
            groups_out.append({
                "id": f"g{i}", "key": g.key, "title": g.title, "level": g.level, "category": g.category,
                "tags": g.tags, "kind": g.kind, "count": g.count, "events": g.events, "first": g.first, "last": g.last,
                "periodic": periodic, "mixed": mixed, "hist": hist_from_minutes(g.minutes),
                "where": [[k, c, g.where_sample.get(k, k)] for k, c in g.where.most_common(8)],
                "threads": g.threads.most_common(5), "uris": g.uris.most_common(5), "users": g.users.most_common(5),
                "clients": g.clients.most_common(5), "runs": sorted(g.runs.items()), "boot": g.boot,
                "frames": g.frames.most_common(3), "chain": g.chain,
                "req": ([g.req_min, g.req_max, g.req_n] + ([g.req_wide] if g.req_wide is not None else []))
                       if g.req_n else None,
                "incidents": inc, "omitted": g.count - len(inc),
            })

        noise_out = self._noise_out()
        used = {e["s"] for g in groups_out for i in g["incidents"] for e in i["ev"] if e["s"]}
        stacks = {k: v for k, v in self.stacks.items() if k in used}
        tracked, track_events = self.track.result()
        # les évènements suivis rejoignent la liste des notables (onglet « Démarrages & évènements notables »)
        notable = sorted(self.notable + track_events, key=lambda x: (x["t"], x["l"])) if track_events else self.notable
        return {
            "meta": {**meta, "first": t0, "last": t1, "events": self.total_events, "levels": dict(self.levels),
                     "problem_events": self.problem_events, "noise_events": self.noise_events,
                     "groups": len(groups_out), "incidents": sum(g["count"] for g in groups_out)},
            "runs": self.runs, "stacks": stacks, "timeline": timeline, "groups": groups_out,
            "noise": noise_out, "notable": notable, "tracked": tracked,
        }

    def _noise_out(self) -> List[dict]:
        by_logger: Dict[str, List[NoiseGroup]] = collections.defaultdict(list)
        for g in self.noise.values():
            by_logger[g.logger].append(g)
        out: List[dict] = []

        def one(g: NoiseGroup, samples=None, variants=1, template=None):
            n = g.count
            return {"logger": _short(g.logger), "lf": g.logger, "level": g.level,
                    "tpl": template if template is not None else g.template[:200], "count": n,
                    "first": g.first, "last": g.last, "sample": g.sample, "line": g.line, "reason": g.reason,
                    "boot": g.boot / n if n else 0, "threads": g.threads.most_common(3),
                    "periodic": detect_periodic(g.ts), "variants": variants, "samples": samples or [],
                    "occ": [list(o) for o in g.occ] if variants == 1 and n <= NOISE_OCC else []}

        for logger, gs in by_logger.items():
            levels = {g.level for g in gs}
            if len(gs) > self.p.noise_collapse and len(levels) == 1:
                gs.sort(key=lambda g: -g.count)
                tot = sum(g.count for g in gs)
                merged = NoiseGroup(Event(0, gs[0].line, gs[0].first, gs[0].level, gs[0].level, "", logger, gs[0].sample, ""),
                                    "", gs[0].reason)
                merged.count = tot
                merged.first = min(g.first for g in gs)
                merged.last = max(g.last for g in gs)
                merged.boot = sum(g.boot for g in gs)
                merged.ts = [t for g in gs for t in g.ts[:50]][:3000]
                for g in gs:
                    for k, c in g.threads.items():
                        merged.threads[k] += c
                samples = [[g.sample, g.count] for g in gs[:8]]
                out.append(one(merged, samples, variants=len(gs), template=f"({len(gs)} messages différents)"))
            else:
                out.extend(one(g) for g in gs)
        out.sort(key=lambda x: -x["count"])
        return out
