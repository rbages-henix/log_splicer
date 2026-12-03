"""Lecture en flux (streaming) d'un fichier de logs Java/Spring/Log4j.

Un *évènement* = une ligne d'en-tête (horodatage, niveau, thread, logger, message)
suivie de ses lignes de continuation (stack trace, message multi-lignes...).
Le fichier n'est jamais chargé entièrement en mémoire.
"""
from __future__ import annotations

import datetime as _dt
import glob
import gzip
import io
import os
import re
import zipfile
from typing import Iterator, List, Optional, Tuple

# --------------------------------------------------------------------------- #
# Formats d'en-tête connus. Groupes nommés :
#   horodatage : Y|yy, mo, d, H, M, S, f      ; champs : level, thread, logger, msg
#   optionnels : mdc, pid, app
# --------------------------------------------------------------------------- #
_TS_LONG = (r"(?P<Y>\d{4})-(?P<mo>\d\d)-(?P<d>\d\d)[T ](?P<H>\d\d):(?P<M>\d\d):(?P<S>\d\d)"
            r"(?:[.,](?P<f>\d{1,9}))?(?:Z|[+-]\d\d:?\d\d)?")

PATTERNS = {
    # SquashTM (Spring Boot 3, pattern maison) :
    # [26-12-02 09:06:51.353] SquashTM - 132  INFO [thread] [mdc] --- logger: message
    "squash": re.compile(
        r"^\[(?P<yy>\d\d)-(?P<mo>\d\d)-(?P<d>\d\d) (?P<H>\d\d):(?P<M>\d\d):(?P<S>\d\d)[.,](?P<f>\d{1,3})\] "
        r"(?P<app>\S+) - (?P<pid>\d+) +(?P<level>[A-Z]+) \[(?P<thread>[^\]]*)\] \[(?P<mdc>[^\]]*)\] --- "
        r"(?P<logger>[^\s:]+) ?:(?: (?P<msg>.*))?$"),
    # Spring Boot par défaut : 2024-01-01T12:00:00.123+01:00  INFO 1234 --- [app] [main] c.e.Foo : msg
    "spring": re.compile(
        r"^" + _TS_LONG + r" +(?P<level>[A-Z]+) (?P<pid>\d+) --- (?:\[(?P<app>[^\]]*)\] )?"
        r"\[(?P<thread>[^\]]*)\] +(?P<logger>[^\s:]+) *:(?: (?P<msg>.*))?$"),
    # Logback/Log4j classique : 2024-01-01 12:00:00,123 INFO [thread] logger - msg
    "log4j-level-first": re.compile(
        r"^" + _TS_LONG + r" +(?P<level>[A-Z]+) +\[(?P<thread>[^\]]*)\] +(?P<logger>[^\s:]+) +- (?P<msg>.*)$"),
    # Log4j : 2024-01-01 12:00:00,123 [thread] INFO  logger - msg
    "log4j-thread-first": re.compile(
        r"^" + _TS_LONG + r" +\[(?P<thread>[^\]]*)\] +(?P<level>[A-Z]+) +(?P<logger>[^\s:]+) +- (?P<msg>.*)$"),
    # Dernier recours : horodatage + niveau, le reste est le message
    "generic": re.compile(
        r"^" + _TS_LONG + r"[ \t]+(?:\[[^\]]*\][ \t]+)?(?P<level>TRACE|DEBUG|INFO|WARN(?:ING)?|ERROR|FATAL|SEVERE)\b[ \t:-]*(?P<msg>.*)$"),
}

LEVEL_ALIASES = {"WARNING": "WARN", "SEVERE": "ERROR", "FATAL": "ERROR", "CRITICAL": "ERROR", "TRACE": "DEBUG"}
KNOWN_LEVELS = {"DEBUG", "INFO", "WARN", "ERROR"}


class Event:
    """Un évènement de log (en-tête + continuation)."""
    __slots__ = ("file", "line", "ts", "level", "raw_level", "thread", "logger", "msg", "mdc", "cont")

    def __init__(self, file, line, ts, level, raw_level, thread, logger, msg, mdc):
        self.file = file
        self.line = line
        self.ts = ts              # millisecondes depuis epoch (horodatage "naïf", sans fuseau)
        self.level = level        # DEBUG | INFO | WARN | ERROR
        self.raw_level = raw_level
        self.thread = thread
        self.logger = logger
        self.msg = msg
        self.mdc = mdc
        self.cont: Optional[List[str]] = None


_day_cache: dict = {}


def _day_ms(y: int, mo: int, d: int) -> int:
    k = (y, mo, d)
    v = _day_cache.get(k)
    if v is None:
        v = (_dt.date(y, mo, d) - _dt.date(1970, 1, 1)).days * 86400000
        _day_cache[k] = v
    return v


def _ts_ms(g: dict) -> int:
    y = int(g["Y"]) if g.get("Y") else 2000 + int(g["yy"])
    f = g.get("f")
    ms = int((f + "000")[:3]) if f else 0
    return (_day_ms(y, int(g["mo"]), int(g["d"]))
            + int(g["H"]) * 3600000 + int(g["M"]) * 60000 + int(g["S"]) * 1000 + ms)


def parse_time_arg(s: str) -> int:
    """'2026-12-02 10:15' / '2026-12-02T10:15:30' / '10:15' (jour du fichier, voir cli) -> ms."""
    s = s.strip().replace("T", " ")
    for fmt in ("%Y-%m-%d %H:%M:%S.%f", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            d = _dt.datetime.strptime(s, fmt)
            return _day_ms(d.year, d.month, d.day) + (d.hour * 3600 + d.minute * 60 + d.second) * 1000 + d.microsecond // 1000
        except ValueError:
            pass
    raise ValueError(f"Date/heure illisible : {s!r} (attendu : AAAA-MM-JJ [HH:MM[:SS]])")


# --------------------------------------------------------------------------- #
# Sources : fichiers texte, .gz, .zip
# --------------------------------------------------------------------------- #
def expand_paths(paths: List[str]) -> List[str]:
    out: List[str] = []
    for p in paths:
        hits = glob.glob(p)
        if hits:
            hits.sort(key=lambda h: (os.path.getmtime(h), h))
            out.extend(hits)
        else:
            out.append(p)
    return out


def _gz_size(path: str) -> Optional[int]:
    """Taille décompressée d'un .gz (4 derniers octets, valable sous 4 Go) ; None si illisible."""
    try:
        with open(path, "rb") as f:
            f.seek(-4, os.SEEK_END)
            return int.from_bytes(f.read(4), "little")
    except OSError:
        return None


def _open_binary_sources(path: str) -> Iterator[Tuple[str, "callable", Optional[int]]]:
    """Génère (nom, ouvreur, taille décompressée) ; l'ouvreur renvoie un flux binaire neuf à chaque appel."""
    low = path.lower()
    if low.endswith(".zip"):
        with zipfile.ZipFile(path) as zf:
            for info in sorted(zf.infolist(), key=lambda i: i.filename):
                if info.is_dir():
                    continue
                n = info.filename
                yield f"{os.path.basename(path)}:{n}", (lambda zf=zf, n=n: zf.open(n)), info.file_size
    elif low.endswith(".gz"):
        yield os.path.basename(path), (lambda p=path: gzip.open(p, "rb")), _gz_size(path)
    else:
        yield os.path.basename(path), (lambda p=path: open(p, "rb")), os.path.getsize(path)


def list_sources(paths: List[str]) -> List[Tuple[str, Optional[int]]]:
    """[(nom, taille décompressée)] des sources que iter_events va lire, dans l'ordre."""
    out = []
    for path in expand_paths(paths):
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        out.extend((name, size) for name, _op, size in _open_binary_sources(path))
    return out


def detect_encoding(opener) -> str:
    """UTF-8 si l'échantillon se décode proprement, sinon cp1252 (logs Windows)."""
    size = 1 << 18
    with opener() as f:
        sample = f.read(size)
    if sample.startswith(b"\xef\xbb\xbf"):
        return "utf-8-sig"
    if sample.startswith((b"\xff\xfe", b"\xfe\xff")):
        return "utf-16"
    try:
        # si l'échantillon est tronqué, il peut finir au milieu d'un caractère multi-octets : on rogne la fin
        (sample[:-4] if len(sample) == size else sample).decode("utf-8")
        return "utf-8"
    except UnicodeDecodeError:
        return "cp1252"


def detect_pattern(opener, encoding: str, forced: Optional[str] = None) -> Tuple[str, "re.Pattern"]:
    if forced:
        if forced not in PATTERNS:
            raise ValueError(f"Format inconnu {forced!r}. Formats : {', '.join(PATTERNS)}")
        return forced, PATTERNS[forced]
    scores = {k: 0 for k in PATTERNS}
    with opener() as raw:
        txt = io.TextIOWrapper(raw, encoding=encoding, errors="replace", newline="")
        for i, line in enumerate(txt):
            if i >= 3000:
                break
            line = line.rstrip("\r\n")
            for k, rx in PATTERNS.items():
                if rx.match(line):
                    scores[k] += 1
    # on préfère le format le plus spécifique en cas d'égalité (ordre du dict) ; "generic" seulement si rien d'autre
    best = max(PATTERNS, key=lambda k: (scores[k], -list(PATTERNS).index(k)))
    if scores[best] == 0:
        raise ValueError("Aucune ligne reconnue : format de log inconnu (voir logsplicer/parser.py, PATTERNS).")
    return best, PATTERNS[best]


class Cancelled(Exception):
    """Analyse interrompue à la demande de l'utilisateur."""


class ParseStats:
    def __init__(self, progress=None, cancel=None):
        self.files: List[dict] = []
        self.orphan_lines = 0
        self.progress = progress      # progress(index_source, position_en_octets) appelé régulièrement
        self.cancel = cancel          # cancel() -> True pour interrompre


def iter_events(paths: List[str], forced_format: Optional[str] = None, forced_encoding: Optional[str] = None,
                since: Optional[int] = None, until: Optional[int] = None,
                max_cont_lines: int = 800, stats: Optional[ParseStats] = None) -> Iterator[Event]:
    """Génère les évènements de tous les fichiers, dans l'ordre fourni."""
    stats = stats if stats is not None else ParseStats()
    file_idx = -1
    for path in expand_paths(paths):
        if not os.path.exists(path):
            raise FileNotFoundError(path)
        for name, opener, _size in _open_binary_sources(path):
            file_idx += 1
            enc = forced_encoding or detect_encoding(opener)
            fmt, rx = detect_pattern(opener, enc, forced_format)
            info = {"name": name, "format": fmt, "encoding": enc, "lines": 0, "events": 0, "skipped": 0}
            stats.files.append(info)
            cur: Optional[Event] = None
            skipping = False
            truncated = 0
            with opener() as raw:
                txt = io.TextIOWrapper(raw, encoding=enc, errors="replace", newline="")
                for n, line in enumerate(txt, 1):
                    info["lines"] = n
                    if n % 5000 == 0:
                        if stats.cancel is not None and stats.cancel():
                            raise Cancelled()
                        if stats.progress is not None:
                            try:
                                stats.progress(file_idx, raw.tell())
                            except (OSError, ValueError):
                                pass
                    line = line.rstrip("\r\n")
                    m = rx.match(line)
                    if m:
                        if cur is not None and not skipping:
                            if truncated:
                                cur.cont.append(f"\t... [{truncated} lignes supplémentaires tronquées]")
                            info["events"] += 1
                            yield cur
                        g = m.groupdict()
                        ts = _ts_ms(g)
                        if (since is not None and ts < since) or (until is not None and ts > until):
                            cur, skipping, truncated = None, True, 0
                            info["skipped"] += 1
                            continue
                        raw_level = g["level"]
                        level = LEVEL_ALIASES.get(raw_level, raw_level)
                        if level not in KNOWN_LEVELS:
                            level = "INFO"
                        cur = Event(file_idx, n, ts, level, raw_level, g.get("thread") or "", g.get("logger") or "",
                                    g.get("msg") or "", g.get("mdc") or "")
                        skipping, truncated = False, 0
                    elif cur is not None and not skipping:
                        if cur.cont is None:
                            cur.cont = []
                        if len(cur.cont) < max_cont_lines:
                            cur.cont.append(line)
                        else:
                            truncated += 1
                    elif cur is None and not skipping:
                        stats.orphan_lines += 1
                if cur is not None and not skipping:
                    if truncated:
                        cur.cont.append(f"\t... [{truncated} lignes supplémentaires tronquées]")
                    info["events"] += 1
                    yield cur
