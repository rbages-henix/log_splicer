"""Point d'entrée : application (sans argument ou --gui) ou ligne de commande (avec fichiers)."""
from __future__ import annotations

import argparse
import json
import os
import sys
import traceback
import webbrowser

from .anonymize import CATEGORY_KEYS, Anonymizer
from .export_tree import build_tree, write_zip
from .parser import PATTERNS, Cancelled
from .report import fmt_ts, write_report
from .service import run_analysis


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="splice",
        description="Log Splicer : découpe les logs SquashTM (erreurs regroupées par cause/catégorie, bruit isolé). "
                    "Sans argument : ouvre l'application.")
    ap.add_argument("files", nargs="*", help="fichier(s) de logs (.log, .gz, .zip ; jokers acceptés). "
                    "Sans option --gui : analyse en ligne de commande et produit un rapport HTML.")
    ap.add_argument("--gui", action="store_true",
                    help="ouvre l'application ; les fichiers éventuels sont analysés dès l'ouverture")
    ap.add_argument("--data-dir", metavar="DOSSIER",
                    help="dossier de données de l'application (défaut : %%LOCALAPPDATA%%\\LogSplicer)")
    ap.add_argument("--port", type=int, metavar="N", help="port local de l'application (défaut : 47821, sinon libre)")
    ap.add_argument("-o", "--output", help="rapport HTML à produire (défaut : <premier fichier>.splice.html)")
    ap.add_argument("--rules", help="fichier JSON de règles supplémentaires (catégories, bruit, tags...)")
    ap.add_argument("--no-open", action="store_true", help="ne pas ouvrir le rapport / la fenêtre automatiquement")
    ap.add_argument("--since", help="ignorer ce qui précède cette date (AAAA-MM-JJ [HH:MM[:SS]])")
    ap.add_argument("--until", help="ignorer ce qui suit cette date")
    ap.add_argument("--track", action="append", default=[], metavar="MOT",
                    help="mot-clé à suivre (répétable, 20 max) : toutes ses occurrences, quel que soit le niveau, sont "
                         "datées (heure, ligne, thread) dans les évènements notables ; texte sans casse, ou « re:MOTIF » "
                         "pour une expression régulière. Ex. : --track ai-test-case-generation")
    ap.add_argument("--no-auto-track", action="store_true",
                    help="ne pas suivre automatiquement les loggers vus avant les erreurs (appel HTTP, etc.) : ce suivi "
                         "relit le fichier une seconde fois (un peu plus long) pour dater aussi les appels réussis")
    ap.add_argument("--gap", type=float, default=2.0, metavar="SEC",
                    help="écart max (s) entre deux erreurs d'un même thread pour former un incident (défaut 2)")
    ap.add_argument("--context", type=float, default=3.0, metavar="SEC",
                    help="fenêtre de contexte (s) après un incident, même thread (défaut 3)")
    ap.add_argument("--history", type=float, default=15.0, metavar="MIN",
                    help="jusqu'où remonter dans l'historique du thread avant une erreur, en minutes (défaut 15)")
    ap.add_argument("--history-events", type=int, default=30, metavar="N",
                    help="nombre max d'évènements d'historique conservés par thread (défaut 30)")
    ap.add_argument("--max-incidents", type=int, default=20, metavar="N",
                    help="incidents détaillés conservés par groupe, en plus des 5 derniers (défaut 20)")
    ap.add_argument("--format", choices=list(PATTERNS), help="forcer le format des lignes (défaut : détection auto)")
    ap.add_argument("--encoding", help="forcer l'encodage (défaut : détection auto utf-8 / cp1252)")
    ap.add_argument("--json", metavar="FICHIER", help="écrire aussi les données d'analyse brutes en JSON")
    ap.add_argument("--anonymize", action="store_true",
                    help="anonymiser le rapport (et le --json) avant écriture : secrets, e-mails, IP, hôtes, utilisateurs…")
    ap.add_argument("--anon-categories", metavar="LISTE",
                    help="limiter l'anonymisation à ces catégories, séparées par des virgules, parmi : "
                         + ",".join(CATEGORY_KEYS) + " (défaut : toutes) ; implique --anonymize")
    ap.add_argument("--anon-term", action="append", default=[], metavar="TERME",
                    help="terme supplémentaire à masquer (nom du client, de l'instance…) ; répétable ; implique --anonymize")
    ap.add_argument("--anon-terms-file", metavar="FICHIER",
                    help="fichier texte : un terme à masquer par ligne ; implique --anonymize")
    ap.add_argument("--anon-map", metavar="FICHIER",
                    help="écrire la table de correspondance original -> pseudonyme (JSON, à garder en interne) ; implique --anonymize")
    ap.add_argument("--tree", metavar="ZIP",
                    help="produire aussi un « dossier pour IA » : zip d'une arborescence de petits fichiers Markdown "
                         "(INDEX.md, un dossier par catégorie et par groupe d'erreurs, incidents, piles…) qu'une IA "
                         "parcourt sans tout lire ; anonymisé si les options d'anonymisation sont données")
    ap.add_argument("--ticket", metavar="FICHIER",
                    help="texte du ticket de support, joint au zip sous le nom TICKET.md (anonymisé avec les mêmes "
                         "pseudonymes que les logs si l'anonymisation est active) ; nécessite --tree")
    ap.add_argument("-q", "--quiet", action="store_true", help="n'afficher que le chemin du rapport")
    return ap


def _fatal_gui(msg: str, data_dir=None) -> None:
    """Sous pythonw il n'y a pas de console : on journalise et on affiche une boîte de message."""
    try:
        from .store import default_data_dir
        d = data_dir or default_data_dir()
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "app.log"), "a", encoding="utf-8") as f:
            f.write(msg + "\n")
    except Exception:
        pass
    if sys.stderr is not None:
        print(msg, file=sys.stderr)
    elif os.name == "nt":
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, msg[-900:], "Log Splicer", 0x10)
        except Exception:
            pass


def run_gui(args) -> int:
    from .server import serve
    try:
        return serve(data_dir=args.data_dir, preload=args.files, open_browser=not args.no_open, port=args.port)
    except Exception:
        _fatal_gui("Log Splicer n'a pas pu démarrer :\n" + traceback.format_exc(), args.data_dir)
        return 1


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    if args.gui or not args.files:
        return run_gui(args)
    files = args.files
    if args.ticket and not args.tree:
        print("Erreur : --ticket nécessite --tree.", file=sys.stderr)
        return 2
    ticket = None
    if args.ticket:
        try:
            with open(args.ticket, encoding="utf-8-sig", errors="replace") as f:
                ticket = f.read()
        except OSError as e:
            print(f"Erreur : {e}", file=sys.stderr)
            return 2
    try:
        result = run_analysis(files, gap=args.gap, context=args.context, history_min=args.history,
                              history_events=args.history_events, max_incidents=args.max_incidents,
                              since=args.since, until=args.until, rules_path=args.rules, fmt=args.format,
                              encoding=args.encoding, track=args.track, auto_track=not args.no_auto_track)
    except (FileNotFoundError, ValueError, OSError, Cancelled) as e:      # json.JSONDecodeError est un ValueError
        print(f"Erreur : {e}", file=sys.stderr)
        return 2

    anon_rep = None
    if args.anonymize or args.anon_categories or args.anon_term or args.anon_terms_file or args.anon_map:
        try:
            cats = _anon_categories(args.anon_categories)
            terms = list(args.anon_term)
            if args.anon_terms_file:
                with open(args.anon_terms_file, encoding="utf-8-sig") as f:
                    terms += f.read().splitlines()
        except (ValueError, OSError) as e:
            print(f"Erreur : {e}", file=sys.stderr)
            return 2
        an = Anonymizer(cats, terms)
        result, anon_rep = an.run(result)
        if ticket:
            ticket = an.scrub_snippet(ticket)
        if args.anon_map:
            with open(args.anon_map, "w", encoding="utf-8") as f:
                json.dump(anon_rep["mapping"], f, ensure_ascii=False, indent=1)

    suffix = ".anonymise.splice.html" if anon_rep else ".splice.html"
    out = args.output or os.path.splitext(os.path.abspath(files[0]))[0] + suffix
    write_report(result, out)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as f:
            json.dump(result, f, ensure_ascii=False, indent=1)
    tree_out, tree_n = None, 0
    if args.tree:
        tree_out = os.path.abspath(args.tree)
        try:
            tree_n = write_zip(build_tree(result, ticket), tree_out, root=os.path.splitext(os.path.basename(tree_out))[0])
        except OSError as e:
            print(f"Erreur : {e}", file=sys.stderr)
            return 2

    if args.quiet:
        print(out)
        if tree_out:
            print(tree_out)
    else:
        _summary(result, out)
        if tree_out:
            print(f"  Dossier pour IA : {tree_out} ({tree_n} fichiers ; point d'entrée : INDEX.md)\n")
        if anon_rep:
            detail = ", ".join(f"{k} {v}" for k, v in anon_rep["counts"].items() if v)
            print(f"  Anonymisation : {anon_rep['total']} remplacement(s) ({detail or 'rien à masquer'}). "
                  "Relisez le rapport avant de l'envoyer.\n")
    if not args.no_open:
        webbrowser.open("file:///" + out.replace("\\", "/"))
    return 0


def _anon_categories(value):
    if value in (None, "", "all"):
        return list(CATEGORY_KEYS)
    cats = [c.strip() for c in value.split(",") if c.strip()]
    bad = [c for c in cats if c not in CATEGORY_KEYS]
    if bad:
        raise ValueError(f"catégorie(s) d'anonymisation inconnue(s) : {', '.join(bad)} (valides : {', '.join(CATEGORY_KEYS)})")
    return cats


def _summary(r: dict, out: str) -> None:
    m = r["meta"]
    lv = m["levels"]
    print(f"\n  {m['lines']:,} lignes -> {m['events']:,} évènements "
          f"({lv.get('ERROR', 0):,} ERROR, {lv.get('WARN', 0):,} WARN, {lv.get('INFO', 0) + lv.get('DEBUG', 0):,} INFO/DEBUG)"
          .replace(",", " "))
    for f in m["files"]:
        print(f"  - {f['name']} [{f['format']}, {f['encoding']}]")
    print(f"  Période : {fmt_ts(m['first'])}  ->  {fmt_ts(m['last'])}   ({len(r['runs'])} démarrage(s) détecté(s))")
    print(f"  {m['incidents']} incident(s) regroupés en {m['groups']} groupe(s) ; "
          f"{m['noise_events']:,} évènements de bruit en {len(r['noise'])} ligne(s)".replace(",", " "))
    print("\n  Principaux groupes :")
    for g in r["groups"][:12]:
        tag = "ERR " if g["level"] == "ERROR" else "WARN"
        per = f"  ~toutes les {g['periodic']['every_s']} s" if g["periodic"] else ""
        print(f"   {tag} {g['count']:5d}x  [{g['category']}] {g['title'][:90]}{per}")
    print(f"\n  Rapport : {out}\n")
