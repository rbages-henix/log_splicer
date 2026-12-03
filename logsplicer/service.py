"""Cœur partagé par la ligne de commande et l'application : fichiers -> résultat d'analyse."""
from __future__ import annotations

import bisect
import time
from typing import Callable, List, Optional

from .analyzer import Analyzer, Params, TrackSet, load_rules, parse_track, suggest_loggers
from .parser import ParseStats, iter_events, list_sources, parse_time_arg

FIRST_PASS_SHARE = 0.6        # part de la barre de progression pour la 1re lecture quand une 2e est prévue


def run_analysis(paths: List[str], *, gap: float = 2.0, context: float = 3.0, history_min: float = 15.0,
                 history_events: int = 30, max_incidents: int = 20, since: Optional[str] = None,
                 until: Optional[str] = None, rules_path: Optional[str] = None, fmt: Optional[str] = None,
                 encoding: Optional[str] = None, track: Optional[List[str]] = None, auto_track: bool = True,
                 progress: Optional[Callable[[int, Optional[int], int], None]] = None,
                 cancel: Optional[Callable[[], bool]] = None) -> dict:
    """Analyse les fichiers et renvoie le résultat (dict JSON-sérialisable).

    progress(octets_lus, octets_total_ou_None, nb_évènements) ; cancel() -> True interrompt (lève Cancelled).
    since/until : chaînes 'AAAA-MM-JJ [HH:MM[:SS]]'.
    track : mots-clés à suivre (texte sans casse, ou « re:motif ») : leurs occurrences sont datées dans `notable`/`tracked`.
    auto_track : après l'analyse, relit les fichiers pour suivre aussi les loggers qui précèdent les erreurs (appel HTTP,
    etc. : voir analyzer.suggest_loggers). Cela double le temps de lecture, seulement s'il y a de tels loggers.
    """
    since_ms = parse_time_arg(since) if since else None
    until_ms = parse_time_arg(until) if until else None
    rules = load_rules(rules_path)
    track = parse_track(track)
    params = Params(gap_ms=int(gap * 1000), after_ms=int(context * 1000), history_ms=int(history_min * 60000),
                    history_n=max(1, int(history_events)), max_incidents=max(1, int(max_incidents)), track=track)
    an = Analyzer(rules, params)

    sizes = [s for _n, s in list_sources(paths)]
    known = all(s is not None for s in sizes)
    total = sum(sizes) if known and sizes else None
    offsets = [0]
    for s in sizes:
        offsets.append(offsets[-1] + (s or 0))

    share = FIRST_PASS_SHARE if auto_track and total else 1.0

    def on_progress(idx: int, pos: int) -> None:
        if progress is not None:
            progress(int((offsets[min(idx, len(offsets) - 1)] + pos) * share), total, an.total_events)

    stats = ParseStats(progress=on_progress, cancel=cancel)
    t0 = time.time()
    for ev in iter_events(paths, forced_format=fmt, forced_encoding=encoding, since=since_ms, until=until_ms,
                          stats=stats):
        an.feed(ev)
    meta = {"files": stats.files, "orphan_lines": stats.orphan_lines,
            "lines": sum(f["lines"] for f in stats.files),
            "params": {"gap_s": gap, "context_s": context, "history_min": history_min,
                       "history_events": history_events, "since": since, "until": until, "track": track,
                       "auto_track": []},
            "rules_extra": rules_path, "generated": time.strftime("%Y-%m-%d %H:%M:%S")}
    result = an.result(meta)

    loggers = suggest_loggers(result, track) if auto_track else []
    if loggers:
        _track_pass(result, loggers, paths, fmt, encoding, since_ms, until_ms, progress, cancel, total, offsets, share)
        result["meta"]["params"]["auto_track"] = loggers
    result["meta"]["elapsed_s"] = round(time.time() - t0, 2)
    if progress is not None:
        progress(total or 0, total, an.total_events)
    return result


def _track_pass(result: dict, loggers: List[str], paths, fmt, encoding, since_ms, until_ms, progress, cancel, total,
                offsets, share: float) -> None:
    """2e lecture, réduite au suivi des loggers choisis : leurs évènements (tous niveaux) rejoignent `notable` et
    `tracked` du résultat (étiquette « Suivi : logger:Nom », `auto` = vrai)."""
    ts_ = TrackSet(loggers=loggers)
    starts = [r["start"] for r in result.get("runs") or [] if r.get("start") is not None]
    ids = [r["id"] for r in result.get("runs") or [] if r.get("start") is not None]
    seen = [0]

    def on_progress(idx: int, pos: int) -> None:
        if progress is not None and total:
            done = offsets[min(idx, len(offsets) - 1)] + pos
            progress(int(total * (share + (1 - share) * done / total)), total, seen[0])

    stats = ParseStats(progress=on_progress, cancel=cancel)
    for ev in iter_events(paths, forced_format=fmt, forced_encoding=encoding, since=since_ms, until=until_ms,
                          stats=stats):
        seen[0] += 1
        i = bisect.bisect_right(starts, ev.ts)
        ts_.check(ev, ids[i - 1] if i else 0)
    tracked, events = ts_.result()
    result["tracked"] = result["tracked"] + tracked
    result["notable"] = sorted(result["notable"] + events, key=lambda x: (x["t"], x["l"]))
