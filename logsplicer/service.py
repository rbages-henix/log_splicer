"""Cœur partagé par la ligne de commande et l'application : fichiers -> résultat d'analyse."""
from __future__ import annotations

import time
from typing import Callable, List, Optional

from .analyzer import Analyzer, Params, load_rules, parse_track
from .parser import ParseStats, iter_events, list_sources, parse_time_arg


def run_analysis(paths: List[str], *, gap: float = 2.0, context: float = 3.0, history_min: float = 15.0,
                 history_events: int = 30, max_incidents: int = 20, since: Optional[str] = None,
                 until: Optional[str] = None, rules_path: Optional[str] = None, fmt: Optional[str] = None,
                 encoding: Optional[str] = None, track: Optional[List[str]] = None,
                 progress: Optional[Callable[[int, Optional[int], int], None]] = None,
                 cancel: Optional[Callable[[], bool]] = None) -> dict:
    """Analyse les fichiers et renvoie le résultat (dict JSON-sérialisable).

    progress(octets_lus, octets_total_ou_None, nb_évènements) ; cancel() -> True interrompt (lève Cancelled).
    since/until : chaînes 'AAAA-MM-JJ [HH:MM[:SS]]'.
    track : mots-clés à suivre (texte sans casse, ou « re:motif ») : leurs occurrences sont datées dans `notable`/`tracked`.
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

    def on_progress(idx: int, pos: int) -> None:
        if progress is not None:
            progress(offsets[min(idx, len(offsets) - 1)] + pos, total, an.total_events)

    stats = ParseStats(progress=on_progress, cancel=cancel)
    t0 = time.time()
    for ev in iter_events(paths, forced_format=fmt, forced_encoding=encoding, since=since_ms, until=until_ms,
                          stats=stats):
        an.feed(ev)
    meta = {"files": stats.files, "orphan_lines": stats.orphan_lines,
            "lines": sum(f["lines"] for f in stats.files),
            "params": {"gap_s": gap, "context_s": context, "history_min": history_min,
                       "history_events": history_events, "since": since, "until": until, "track": track},
            "rules_extra": rules_path, "generated": time.strftime("%Y-%m-%d %H:%M:%S"),
            "elapsed_s": round(time.time() - t0, 2)}
    if progress is not None:
        progress(total or 0, total, an.total_events)
    return an.result(meta)
