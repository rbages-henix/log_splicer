"""Export « arborescence » : un zip de petits fichiers texte (Markdown) qu'une IA — ou une personne — parcourt pour
retrouver elle-même les éléments utiles à un ticket sans tout lire.

Principe (divulgation progressive) : on lit d'abord ``INDEX.md`` (mode d'emploi + une ligne par groupe d'erreurs), puis
on n'ouvre que le dossier du groupe retenu (``summary.md``), un ou deux incidents (``incident-<n>.md``) et, au besoin,
la pile complète (``stacks/<id>.txt``). Chaque fichier est court et autonome, donc facile à trouver avec ``grep``.

Ce module ne fait que mettre en forme un *résultat d'analyse* : pour un export anonymisé, on lui passe le résultat déjà
anonymisé (``anonymize_result``) ; il ne contient donc jamais de données que le résultat ne contenait pas.
"""
from __future__ import annotations

import collections
import datetime as _dt
import re
import time
import unicodedata
import zipfile
from typing import Dict, List, Optional

from . import __version__

LEVEL_RANK = {"ERROR": 2, "WARN": 1}
MAX_INDEX_ROWS = 400          # lignes du tableau de l'index (au-delà : renvoi vers errors/)
MAX_STACK_CHARS = 100_000     # une pile plus longue est tronquée (la fin est rarement utile)
MAX_THREADS_LISTED = 200
MAX_THREAD_ENTRIES = 40
MAX_NOISE_DETAILED = 30
MAX_NOISE_LINES = 400
MAX_ENTITY_ROWS = 200


# --------------------------------------------------------------------------- #
# Mise en forme
# --------------------------------------------------------------------------- #
def _dt_of(ms) -> _dt.datetime:
    return _dt.datetime(1970, 1, 1) + _dt.timedelta(milliseconds=int(ms))


def ts(ms, frac: bool = False) -> str:
    """Date/heure telle qu'écrite dans les logs (heure du serveur, sans fuseau)."""
    if ms is None:
        return "?"
    s = _dt_of(ms).strftime("%Y-%m-%d %H:%M:%S")
    return f"{s}.{int(ms) % 1000:03d}" if frac else s


def hms(ms) -> str:
    return _dt_of(ms).strftime("%H:%M:%S") + f".{int(ms) % 1000:03d}"


def dur(ms) -> str:
    ms = int(ms)
    if ms < 1000:
        return f"{ms} ms"
    s = ms / 1000.0
    if s < 60:
        return f"{s:.1f} s"
    m, sec = divmod(int(s), 60)
    if m < 60:
        return f"{m} min {sec:02d} s"
    h, m = divmod(m, 60)
    if h < 48:
        return f"{h} h {m:02d} min"
    d, h = divmod(h, 24)
    return f"{d} j {h} h"


def num(n) -> str:
    return f"{int(n):,}".replace(",", " ")


def slug(text: str, n: int = 40) -> str:
    t = unicodedata.normalize("NFKD", text or "").encode("ascii", "ignore").decode()
    t = re.sub(r"[^a-z0-9]+", "-", t.lower()).strip("-")
    return t[:n].strip("-") or "x"


def one_line(s, n: Optional[int] = None) -> str:
    s = re.sub(r"\s*[\r\n]+\s*", " ⏎ ", str("" if s is None else s)).replace("\t", " ").strip()
    if n and len(s) > n:
        s = s[: n - 1] + "…"
    return s


def cell(s, n: Optional[int] = None) -> str:
    return one_line(s, n).replace("|", "\\|")


def code(s, n: Optional[int] = None) -> str:
    """Valeur en code Markdown (sans backtick à l'intérieur)."""
    return "`" + one_line(s, n).replace("`", "'") + "`"


def table(headers: List[str], rows: List[List[str]]) -> List[str]:
    out = ["| " + " | ".join(headers) + " |", "|" + "|".join("---" for _ in headers) + "|"]
    out += ["| " + " | ".join(r) + " |" for r in rows]
    return out


def pairs(items, n: int = 5) -> str:
    """[[valeur, nombre], ...] -> « `valeur` (nombre) ; ... »"""
    return " ; ".join(f"{code(v, 120)} ({c})" for v, c in (items or [])[:n])


def _peaks(hist, tl, k: int = 3):
    if not hist or not tl:
        return []
    t0, step = tl.get("t0", 0), tl.get("step", 60000)
    idx = sorted(range(len(hist)), key=lambda i: -hist[i])[:k]
    return [(t0 + i * step, hist[i]) for i in sorted(idx) if hist[i] > 0]


# --------------------------------------------------------------------------- #
# Construction
# --------------------------------------------------------------------------- #
class _Tree:
    def __init__(self, result: dict, ticket: Optional[str]):
        self.r = result
        self.meta = result.get("meta") or {}
        self.groups: List[dict] = result.get("groups") or []
        self.tl = result.get("timeline") or {}
        self.stacks: Dict[str, str] = result.get("stacks") or {}
        self.ticket = ticket
        self.files: Dict[str, str] = {}
        self.gpath: Dict[str, str] = {}
        self.cat_order: List[tuple] = []
        self.stack_use: Dict[str, List[tuple]] = collections.defaultdict(list)
        self._layout()

    # ------------------------------------------------------------- mise en page des dossiers
    def _layout(self) -> None:
        cats: "collections.OrderedDict[str, List[dict]]" = collections.OrderedDict()
        for g in self.groups:
            cats.setdefault(g.get("category") or "Autre", []).append(g)

        def key(item):
            name, gs = item
            return (-max(LEVEL_RANK.get(g.get("level"), 0) for g in gs), -sum(g.get("count", 0) for g in gs), name)

        self.cat_order = sorted(cats.items(), key=key)
        for ci, (name, gs) in enumerate(self.cat_order, 1):
            cdir = f"errors/{ci:02d}-{slug(name, 28)}"
            for g in gs:
                self.gpath[g["id"]] = f"{cdir}/{g['id']}-{slug(g.get('title', ''), 28)}"
        for g in self.groups:
            for inc in g.get("incidents", []):
                for e in inc.get("ev", []):
                    if e.get("s"):
                        self.stack_use[e["s"]].append((g["id"], inc["id"], e.get("l"), e.get("f")))

    def loc(self, f, line) -> str:
        files = self.meta.get("files") or []
        pre = ""
        if len(files) > 1 and isinstance(f, int) and 0 <= f < len(files):
            pre = f"{files[f].get('name', '')}:"
        return f"{pre}L{line}"

    def add(self, path: str, lines) -> None:
        self.files[path] = (lines if isinstance(lines, str) else "\n".join(lines)).rstrip("\n") + "\n"

    # ------------------------------------------------------------- INDEX.md
    def index(self) -> None:
        m, an = self.meta, self.meta.get("anonymized")
        files = m.get("files") or []
        lv = m.get("levels") or {}
        lvl = ", ".join(f"{k} {num(lv[k])}" for k in ("ERROR", "WARN", "INFO", "DEBUG", "TRACE") if lv.get(k))
        L = ["# Log Splicer — index de l'analyse", "",
             "> **Point d'entrée.** Lisez ce fichier en premier, puis n'ouvrez que les fichiers utiles : tout le reste "
             "de l'archive est découpé pour éviter d'avoir à lire les logs en entier. "
             "Tous les chemins sont relatifs à la racine de cette archive.", ""]
        if self.ticket is not None:
            L += ["## Ticket", "", "Le texte du ticket de support est dans `TICKET.md` : **lisez-le d'abord**, "
                  "il dit ce qu'on cherche.", ""]
        L += ["## Vue d'ensemble", ""]
        for f in files:
            L.append(f"- Fichier analysé : {code(f.get('name', '?'))} — {num(f.get('lines', 0))} lignes, "
                     f"format {f.get('format', '?')}, encodage {f.get('encoding', '?')}")
        if m.get("first") is not None:
            L.append(f"- Période couverte : {ts(m['first'])} → {ts(m.get('last'))} ({dur(m.get('last', 0) - m['first'])})")
        L.append(f"- Évènements : {num(m.get('events', 0))} ({lvl or 'n/d'})")
        L.append(f"- Problèmes (WARN/ERROR) regroupés : {num(m.get('incidents', 0))} incident(s) en "
                 f"{num(len(self.groups))} groupe(s) ; bruit écarté : {num(m.get('noise_events', 0))} évènement(s) en "
                 f"{num(len(self.r.get('noise') or []))} message(s) distinct(s)")
        runs = self.r.get("runs") or []
        L.append(f"- Démarrages de l'application détectés : {len(runs)} (voir `runs.md`)")
        if an:
            cats = ", ".join(an.get("categories") or []) or "aucune"
            L.append(f"- **Contenu anonymisé** (catégories : {cats}" +
                     (f" ; {an['terms']} terme(s) personnalisé(s)" if an.get("terms") else "") +
                     "). Les valeurs masquées deviennent des pseudonymes stables (`USER-1`, `IP-2`, `HOST-3`, "
                     "`email-4@anonyme.invalid`, `NOM-5`…) : un même pseudonyme désigne toujours la même valeur dans "
                     "tous les fichiers. La table de correspondance n'est pas fournie : ne cherchez pas à retrouver "
                     "les vraies valeurs.")
        L += ["", "## Mode d'emploi", "",
              "1. Si `TICKET.md` existe, lisez-le : repérez les symptômes (message d'erreur, exception, URL, utilisateur, "
              "thread, date et heure).",
              "2. Cherchez ces éléments : dans le tableau des groupes ci-dessous (titre, catégorie), dans `entities.md` "
              "(URL, utilisateurs, clients), dans `timeline.md` (que se passait-il à telle heure ?) et dans `threads.md` "
              "(suite des erreurs d'un même thread). Un `grep` dans `errors/` marche aussi : chaque fichier est autonome.",
              "3. Ouvrez le `summary.md` du groupe retenu, puis un ou deux `incident-<n>.md` représentatifs (le premier, "
              "le dernier, ou celui dont l'heure correspond au ticket). Les piles complètes sont dans `stacks/`.",
              "4. Remontez la chaîne : la section « Historique du thread » d'un incident montre ce que le thread faisait "
              "avant l'erreur (appel d'origine, délai). `runs.md` dit si l'erreur suit un redémarrage.",
              "5. Avant de conclure qu'une trace n'existe pas, consultez `noise.md` : c'est ce qui a été écarté comme "
              "bruit (niveau, fréquence, raison). Un groupe ou un message absent des tableaux peut s'y trouver.",
              "6. Dans vos conclusions, citez le groupe (`g3`), l'incident (`#3713`) et la ligne du log d'origine (`L13172`) "
              "pour que l'on puisse vérifier dans le fichier de logs.", "",
              "## Conventions", "",
              "- Les heures sont celles écrites dans les logs (heure du serveur, sans fuseau).",
              "- `L1234` = numéro de ligne dans le fichier de logs d'origine" +
              (" (préfixé du nom du fichier quand il y en a plusieurs)." if len(files) > 1 else "."),
              "- Un **incident** = suite d'évènements WARN/ERROR d'un même thread, de même cause et rapprochés dans le "
              "temps. Un **groupe** = tous les incidents de même cause (même exception racine, ou même message).",
              "- Pour chaque groupe, seuls les premiers et les derniers incidents ont leur propre fichier ; les autres "
              "sont comptés (voir « Incidents détaillés » dans `summary.md`, et les pics horaires).",
              "- Niveaux : ERROR = erreur journalisée ; WARN = avertissement (souvent un symptôme, parfois la cause).",
              ""]
        L += ["## Groupes d'erreurs", "",
              "Triés par gravité (ERROR avant WARN) puis par fréquence. `n` = nombre d'incidents.", ""]
        rows = []
        for g in self.groups[:MAX_INDEX_ROWS]:
            per = g.get("periodic")
            first, last = ts(g.get("first"))[:16], ts(g.get("last"))[:16]
            rows.append([g["id"], g.get("level", ""), str(g.get("count", 0)),
                         first if first == last else f"{first} → {last}",
                         cell(g.get("category"), 40),
                         cell(g.get("title"), 120) + (f" *(toutes les {per['every_s']} s)*" if per else ""),
                         "`" + self.gpath[g["id"]] + "`"])
        L += table(["groupe", "niveau", "n", "période", "catégorie", "cause / message", "dossier"], rows)
        if len(self.groups) > MAX_INDEX_ROWS:
            L.append("")
            L.append(f"*{len(self.groups) - MAX_INDEX_ROWS} groupe(s) de moindre importance ne sont pas listés ici : "
                     "parcourez `errors/`.*")
        L += ["", "## Autres vues", "",
              "- `runs.md` : démarrages et arrêts de l'application, versions, et groupes par démarrage.",
              "- `timeline.md` : répartition des erreurs dans le temps, pics, groupes actifs à chaque créneau.",
              "- `threads.md` : familles de threads et chronologie des incidents thread par thread.",
              "- `entities.md` : URL, utilisateurs et clients rencontrés, avec les groupes où ils apparaissent.",
              "- `noise.md` : ce qui a été écarté comme bruit.",
              "- `stacks/` : piles d'appels complètes (une fois chacune, référencées par leur identifiant).", "",
              f"*Généré par Log Splicer {__version__} le {m.get('generated') or time.strftime('%Y-%m-%d %H:%M:%S')}.*"]
        self.add("INDEX.md", L)

    # ------------------------------------------------------------- TICKET.md
    def ticket_file(self) -> None:
        if self.ticket is None:
            return
        an = self.meta.get("anonymized")
        L = ["# Ticket de support", "",
             "> Texte fourni avec l'export" + (" (anonymisé avec les mêmes pseudonymes que les logs)." if an else "."), "",
             self.ticket.strip(), ""]
        self.add("TICKET.md", L)

    # ------------------------------------------------------------- runs.md
    def runs(self) -> None:
        runs = self.r.get("runs") or []
        L = ["# Démarrages de l'application", ""]
        if not runs:
            L.append("Aucun démarrage détecté dans la période couverte (le journal commence après le démarrage, "
                     "ou son format de marqueurs est inconnu).")
        else:
            rows = []
            for r in runs:
                rows.append([f"#{r['id']}", ts(r.get("start")),
                             ts(r["ready"]) if r.get("ready") else "—",
                             f"{r['secs']:.0f} s" if r.get("secs") is not None else "—",
                             ts(r["stop"]) if r.get("stop") else "—",
                             cell(r.get("java") or "—"), cell(r.get("profiles") or "—", 80),
                             self.loc(r.get("file"), r.get("line"))])
            L += table(["démarrage", "début", "prêt", "durée", "arrêt", "Java", "profils", "ligne"], rows)
        per_run: Dict[int, List[tuple]] = collections.defaultdict(list)
        for g in self.groups:
            for rid, c in g.get("runs") or []:
                per_run[rid].append((c, g))
        for rid in sorted(per_run):
            label = "avant le premier démarrage détecté" if rid == 0 else f"démarrage #{rid}"
            L += ["", f"## Groupes observés — {label}", ""]
            top = sorted(per_run[rid], key=lambda x: (-LEVEL_RANK.get(x[1].get("level"), 0), -x[0]))[:12]
            for c, g in top:
                L.append(f"- {g['id']} · {g.get('level')} · {c}× — {cell(g.get('title'), 110)} "
                         f"(`{self.gpath[g['id']]}/`)")
            if len(per_run[rid]) > 12:
                L.append(f"- … et {len(per_run[rid]) - 12} autre(s) groupe(s) (voir `INDEX.md`).")
        self.add("runs.md", L)

    # ------------------------------------------------------------- timeline.md
    def timeline(self) -> None:
        tl = self.tl
        L = ["# Chronologie", ""]
        err, warn, other = tl.get("err") or [], tl.get("warn") or [], tl.get("other") or []
        if not err:
            L.append("Aucune donnée de chronologie.")
            return self.add("timeline.md", L)
        t0, step = tl.get("t0", 0), tl.get("step", 60000)
        L += [f"Créneaux de {dur(step)}. Les nombres sont des évènements de log par niveau (ERROR, WARN, autres).", ""]

        def top_groups(i: int, k: int = 3) -> str:
            hit = [(g["hist"][i], g) for g in self.groups if i < len(g.get("hist") or []) and g["hist"][i] > 0]
            hit.sort(key=lambda x: -x[0])
            return ", ".join(f"{g['id']} ({c})" for c, g in hit[:k])

        for label, series in (("ERROR", err), ("WARN", warn)):      # deux palmarès : une rafale de WARN ne masque pas un pic d'ERROR
            top = [i for i in sorted(range(len(series)), key=lambda i: -series[i])[:5] if series[i] > 0]
            if top:
                L += [f"## Pics de {label} (créneaux les plus chargés)", ""]
                for i in sorted(top):
                    L.append(f"- {ts(t0 + i * step)[:16]} : ERROR {err[i]}, WARN {warn[i]} — groupes : {top_groups(i) or '—'}")
                L.append("")
        L += ["## Tous les créneaux contenant des erreurs ou avertissements", ""]
        rows = []
        for i in range(len(err)):
            if err[i] or warn[i]:
                rows.append([ts(t0 + i * step)[:16], str(err[i]), str(warn[i]), str(other[i] if i < len(other) else 0),
                             top_groups(i) or "—"])
        L += table(["début du créneau", "ERROR", "WARN", "autres", "groupes principaux"], rows)
        self.add("timeline.md", L)

    # ------------------------------------------------------------- threads.md
    def threads(self) -> None:
        fam: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
        for g in self.groups:
            for name, c in g.get("threads") or []:
                fam[name][g["id"]] += c
        L = ["# Threads", "", "## Familles de threads", "",
             "Les numéros sont remplacés par `N`. Les groupes indiqués sont ceux dont les incidents s'y produisent "
             "(5 familles principales par groupe).", ""]
        rows = []
        for name, cnt in sorted(fam.items(), key=lambda kv: -sum(kv[1].values())):
            rows.append([code(name, 80), str(sum(cnt.values())),
                         ", ".join(f"{gid} ({n})" for gid, n in cnt.most_common(6))])
        L += table(["famille", "incidents", "groupes"], rows[:MAX_ENTITY_ROWS]) if rows else ["Aucun thread."]

        by_thread: Dict[str, List[tuple]] = collections.defaultdict(list)
        for g in self.groups:
            for inc in g.get("incidents", []):
                by_thread[inc.get("th") or "?"].append((inc["t"], inc, g))
        L += ["", "## Chronologie par thread", "",
              "Pour chaque thread, les incidents détaillés (premiers et derniers de chaque groupe) dans l'ordre du temps : "
              "utile pour voir une suite d'erreurs de causes différentes sur un même thread. Les threads qui ont le plus "
              "d'incidents sont en premier.", ""]
        order = sorted(by_thread.items(), key=lambda kv: (-len(kv[1]), kv[0]))
        for name, items in order[:MAX_THREADS_LISTED]:
            items.sort(key=lambda x: x[0])
            L += [f"### {code(name, 80)} — {len(items)} incident(s)", ""]
            for t, inc, g in items[:MAX_THREAD_ENTRIES]:
                L.append(f"- {ts(t)} · incident #{inc['id']} · {g['id']} · {inc.get('lv')} — {cell(g.get('title'), 100)}")
            if len(items) > MAX_THREAD_ENTRIES:
                L.append(f"- … {len(items) - MAX_THREAD_ENTRIES} autre(s)")
            L.append("")
        if len(order) > MAX_THREADS_LISTED:
            L.append(f"*{len(order) - MAX_THREADS_LISTED} thread(s) de moindre importance non listés.*")
        self.add("threads.md", L)

    # ------------------------------------------------------------- entities.md
    def entities(self) -> None:
        L = ["# URL, utilisateurs et clients", "",
             "Valeurs relevées dans le contexte des incidents (MDC `uri`, `user`, `client`) ; pour chaque groupe, les "
             "5 plus fréquentes. Utile pour partir d'un utilisateur ou d'une URL citée dans le ticket.", ""]
        for key, label in (("uris", "URL (sans paramètres)"), ("users", "Utilisateurs"), ("clients", "Clients (adresse ou hôte)")):
            agg: Dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
            for g in self.groups:
                for v, c in g.get(key) or []:
                    agg[v][g["id"]] += c
            L += [f"## {label}", ""]
            if not agg:
                L += ["Aucune valeur relevée.", ""]
                continue
            rows = [[code(v, 120), str(sum(cnt.values())), ", ".join(f"{gid} ({n})" for gid, n in cnt.most_common(6))]
                    for v, cnt in sorted(agg.items(), key=lambda kv: -sum(kv[1].values()))[:MAX_ENTITY_ROWS]]
            L += table(["valeur", "incidents", "groupes"], rows)
            if len(agg) > MAX_ENTITY_ROWS:
                L += ["", f"*{len(agg) - MAX_ENTITY_ROWS} valeur(s) moins fréquentes non listées.*"]
            L.append("")
        self.add("entities.md", L)

    # ------------------------------------------------------------- noise.md
    def noise(self) -> None:
        noise = self.r.get("noise") or []
        total = sum(n.get("count", 0) for n in noise)
        L = ["# Bruit écarté", "",
             f"{num(total)} évènement(s) en {len(noise)} message(s) distinct(s) ont été écartés des groupes d'erreurs "
             "(messages répétitifs ou sans rapport avec un problème). **Consultez ce fichier avant de conclure qu'une "
             "trace n'existe pas.** Les gabarits remplacent les valeurs variables : `<id>` identifiant, `N` nombre.", ""]
        for i, n in enumerate(noise[:MAX_NOISE_DETAILED], 1):
            per = n.get("periodic")
            L += [f"### {i}. {n.get('logger')} — {n.get('level')} — {num(n.get('count', 0))}×", "",
                  f"- Logger complet : {code(n.get('lf'))}",
                  f"- Période : {ts(n.get('first'))} → {ts(n.get('last'))}"
                  + (f" ; toutes les {per['every_s']} s environ" if per else "")
                  + (f" ; {n['boot'] * 100:.0f} % pendant un démarrage" if n.get("boot") else ""),
                  f"- Gabarit : {code(n.get('tpl'), 220)}",
                  f"- Exemple (ligne {n.get('line')}) : {code(n.get('sample'), 300)}"]
            if n.get("reason"):
                L.append(f"- Raison de l'écart : {n['reason']}")
            for sample, c in (n.get("samples") or [])[:3]:
                L.append(f"- Variante ({c}×) : {code(sample, 200)}")
            L.append("")
        rest = noise[MAX_NOISE_DETAILED:]
        if rest:
            L += ["## Autres messages (une ligne chacun)", ""]
            for n in rest[:MAX_NOISE_LINES]:
                L.append(f"- {num(n.get('count', 0))}× {n.get('level')} {n.get('logger')} — {code(n.get('tpl'), 140)}")
            if len(rest) > MAX_NOISE_LINES:
                L.append(f"- … {len(rest) - MAX_NOISE_LINES} message(s) de plus (moins fréquents).")
        self.add("noise.md", L)

    # ------------------------------------------------------------- groupes
    def group(self, g: dict) -> None:
        base = self.gpath[g["id"]]
        incs = g.get("incidents") or []
        per, req = g.get("periodic"), g.get("req")
        L = [f"# {g['id']} — {one_line(g.get('title'), 200)}", "",
             f"- **Niveau** : {g.get('level')}",
             f"- **Catégorie** : {g.get('category') or 'Autre'}"]
        if g.get("tags"):
            L.append(f"- **Étiquettes** : {', '.join(g['tags'])}")
        L.append("- **Nature** : " + ("exception avec pile d'appels" if g.get("kind") == "exc" else "message journalisé"))
        L.append(f"- **Occurrences** : {num(g.get('count', 0))} incident(s), {num(g.get('events', 0))} évènement(s) de log")
        L.append(f"- **Première / dernière** : {ts(g.get('first'), True)} / {ts(g.get('last'), True)}")
        L.append("- **Périodicité** : " + (
            f"toutes les {per['every_s']} s environ ({per['share'] * 100:.0f} % des intervalles) — signe d'une tâche "
            "planifiée ou d'une nouvelle tentative automatique" if per else "aucune régularité détectée"))
        if g.get("runs"):
            L.append("- **Démarrages** : " + ", ".join(f"#{r} ({c})" if r else f"avant démarrage ({c})" for r, c in g["runs"])
                     + (f" ; {g['boot']} incident(s) pendant la phase de démarrage" if g.get("boot") else ""))
        if g.get("threads"):
            L.append(f"- **Threads** (numéros remplacés par N) : {pairs(g['threads'])}")
        if g.get("uris"):
            L.append(f"- **URL** : {pairs(g['uris'])}")
        if g.get("users"):
            L.append(f"- **Utilisateurs** : {pairs(g['users'])}")
        if g.get("clients"):
            L.append(f"- **Clients** : {pairs(g['clients'])}")
        if req:
            L.append(f"- **Délai requête → erreur** : de {dur(req[0])} à {dur(req[1])} "
                     f"(requête d'origine retrouvée pour {req[2]} incident(s))")
        if g.get("frames"):
            L.append(f"- **Premier appel applicatif** : {pairs(g['frames'], 3)}")
        if g.get("count", 0) > 3:
            pk = _peaks(g.get("hist"), self.tl)
            if pk:
                step = self.tl.get("step", 60000)
                L.append("- **Pics** (créneaux de " + dur(step) + ") : "
                         + " ; ".join(f"{ts(t)[:16]} ({c})" for t, c in pk))
        if g.get("chain"):
            L += ["", "## Chaîne d'exceptions", "", "De l'exception visible à la cause racine (dernière) :", ""]
            for i, c in enumerate(g["chain"], 1):
                L.append(f"{i}. {one_line(c, 300)}")
        if g.get("where"):
            L += ["", "## Messages observés", ""]
            for key, c, sample in g["where"][:8]:
                logger = str(key).split(" — ")[0]
                L.append(f"- {c}× {code(sample, 300)} (logger {logger})")
        L += ["", f"## Incidents détaillés ({len(incs)} sur {num(g.get('count', 0))})", ""]
        if g.get("omitted", 0) > 0:
            L += [f"{num(g['omitted'])} incident(s) intermédiaire(s) ne sont pas détaillés (seuls les premiers et les "
                  "derniers le sont) ; les pics ci-dessus et `timeline.md` situent les autres.", ""]
        rows = []
        for inc in incs:
            rows.append([f"#{inc['id']}", ts(inc['t']), dur(inc.get("t2", inc["t"]) - inc["t"]), cell(inc.get("th"), 40),
                         cell(inc.get("uri") or "—", 50), cell(inc.get("user") or "—", 30), str(inc.get("n", 1)),
                         f"`incident-{inc['id']}.md`"])
        L += table(["incident", "début", "durée", "thread", "URL", "utilisateur", "évènements", "fichier"], rows)
        sids: "collections.OrderedDict[str, int]" = collections.OrderedDict()
        for inc in incs:
            for e in inc.get("ev", []):
                if e.get("s"):
                    sids[e["s"]] = sids.get(e["s"], 0) + 1
        if sids:
            L += ["", "## Piles d'appels", ""]
            for sid, n in list(sids.items())[:10]:
                L.append(f"- `stacks/{sid}.txt` — {self._stack_head(sid)} ({n} évènement(s))")
            if len(sids) > 10:
                L.append(f"- … {len(sids) - 10} autre(s) pile(s) (voir les incidents).")
        self.add(f"{base}/summary.md", L)
        for inc in incs:
            self.incident(g, inc, base)

    def _stack_head(self, sid: str) -> str:
        for line in (self.stacks.get(sid) or "").splitlines():
            if line.strip():
                return code(line.strip(), 160)
        return "(pile vide)"

    # ------------------------------------------------------------- incidents
    def incident(self, g: dict, inc: dict, base: str) -> None:
        t, t2 = inc["t"], inc.get("t2", inc["t"])
        L = [f"# Incident #{inc['id']} — {one_line(g.get('title'), 200)}", "",
             f"- **Groupe** : {g['id']} (`{base}/summary.md`) — {g.get('category') or 'Autre'}",
             f"- **Début** : {ts(t, True)}" + (f" ; fin {ts(t2, True)} (durée {dur(t2 - t)})" if t2 != t else ""),
             f"- **Thread** : {code(inc.get('th'))}",
             f"- **Niveau** : {inc.get('lv')} ; démarrage #{inc.get('run')} (phase « {inc.get('ph')} »)"]
        for key, label in (("uri", "URL"), ("user", "Utilisateur"), ("client", "Client")):
            if inc.get(key):
                L.append(f"- **{label}** : {code(inc[key], 200)}")
        req = inc.get("req")
        if req:
            L.append(f"- **Requête d'origine** : première trace connue {self.loc(req.get('f'), req.get('l'))} à "
                     f"{hms(req['t'])}, soit {dur(max(0, t - req['t']))} avant l'erreur"
                     + (" (peut-être plus ancienne : l'historique conservé est tronqué)" if req.get("older") else ""))
        before = inc.get("before") or []
        if before:
            L += ["", f"## Historique du thread avant l'erreur ({len(before)} évènement(s), du plus ancien au plus récent)", ""]
            for c in before:
                L.append(f"- {hms(c['t'])} {self.loc(c.get('f'), c.get('l'))} {c.get('lv')} {c.get('lg')} : "
                         f"{one_line(c.get('m'), 300)}")
        else:
            L += ["", "## Historique du thread avant l'erreur", "", "Aucun évènement antérieur conservé pour ce thread."]
        L += ["", f"## Évènements du problème ({inc.get('n', len(inc.get('ev', [])))})", ""]
        for e in inc.get("ev", []):
            line = (f"- {hms(e['t'])} {self.loc(e.get('f'), e.get('l'))} {e.get('lv')} {e.get('lf') or e.get('lg')} : "
                    f"{one_line(e.get('m'), 600)}")
            if e.get("s"):
                line += f" → pile `stacks/{e['s']}.txt` : {self._stack_head(e['s'])}"
            L.append(line)
        extra = inc.get("n", 0) - len(inc.get("ev", []))
        if extra > 0:
            L.append(f"- … {extra} évènement(s) supplémentaire(s) de la même série non détaillés.")
        after = inc.get("after") or []
        if after:
            L += ["", f"## Évènements qui suivent sur le même thread ({len(after)})", ""]
            for c in after:
                L.append(f"- {hms(c['t'])} {self.loc(c.get('f'), c.get('l'))} {c.get('lv')} {c.get('lg')} : "
                         f"{one_line(c.get('m'), 300)}")
        self.add(f"{base}/incident-{inc['id']}.md", L)

    # ------------------------------------------------------------- piles
    def stack_files(self) -> None:
        for sid in sorted(self.stack_use):
            text = self.stacks.get(sid)
            if text is None:
                continue
            use = self.stack_use[sid]
            where = ", ".join(f"{gid} incident #{iid} {self.loc(f, l)}" for gid, iid, l, f in use[:5])
            if len(use) > 5:
                where += f" (+{len(use) - 5})"
            cut = len(text) > MAX_STACK_CHARS
            body = text[:MAX_STACK_CHARS] + ("\n[… pile tronquée par Log Splicer]" if cut else "")
            self.add(f"stacks/{sid}.txt", [f"# Pile d'appels {sid}", f"# Utilisée par : {where}", "#", body])

    def build(self) -> Dict[str, str]:
        self.index()
        self.ticket_file()
        self.runs()
        self.timeline()
        self.threads()
        self.entities()
        self.noise()
        for g in self.groups:
            self.group(g)
        self.stack_files()
        return self.files


# --------------------------------------------------------------------------- #
# API publique
# --------------------------------------------------------------------------- #
def build_tree(result: dict, ticket: Optional[str] = None) -> Dict[str, str]:
    """Résultat d'analyse -> {chemin relatif: contenu texte}. INDEX.md est toujours le premier fichier.

    ticket : texte du ticket de support (déjà anonymisé si le résultat l'est) ; écrit dans TICKET.md si fourni."""
    if ticket is not None and not ticket.strip():
        ticket = None
    return _Tree(result, ticket).build()


def write_zip(files: Dict[str, str], dest, root: str = "log-splicer") -> int:
    """Écrit les fichiers dans un zip (chemin ou objet fichier) sous un dossier racine ; renvoie le nombre de fichiers."""
    root = slug(root, 60) if root else ""
    now = time.localtime()[:6]
    with zipfile.ZipFile(dest, "w", zipfile.ZIP_DEFLATED) as z:
        for path, text in files.items():
            zi = zipfile.ZipInfo((root + "/" if root else "") + path, date_time=now)
            zi.compress_type = zipfile.ZIP_DEFLATED
            zi.external_attr = 0o644 << 16
            z.writestr(zi, text.encode("utf-8"))
    return len(files)


def zip_bytes(result: dict, ticket: Optional[str] = None, root: str = "log-splicer") -> bytes:
    import io
    buf = io.BytesIO()
    write_zip(build_tree(result, ticket), buf, root)
    return buf.getvalue()
