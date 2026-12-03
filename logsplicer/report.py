"""Génère le rapport HTML autonome (données JSON embarquées, aucune dépendance réseau)."""
from __future__ import annotations

import datetime as _dt
import json
import os

HERE = os.path.dirname(os.path.abspath(__file__))
PLACEHOLDER = "/*__LOGSPLICER_DATA__*/null"


def _js_safe(obj) -> str:
    s = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    # empêche la fermeture prématurée de la balise <script> et les séparateurs de ligne JS
    return (s.replace("</", "<\\/").replace("<!--", "\\u003c!--")
            .replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))


def render_html(result: dict, app: dict | None = None) -> str:
    """app : contexte injecté en mode application ({token, muted}) ; None pour un rapport autonome."""
    with open(os.path.join(HERE, "template.html"), encoding="utf-8") as f:
        tpl = f.read()
    if PLACEHOLDER not in tpl:
        raise RuntimeError("template.html : marqueur de données introuvable")
    html = tpl.replace(PLACEHOLDER, _js_safe(result), 1)
    if app is not None:
        marker = '<script id="data"'
        html = html.replace(marker, "<script>window.LOGSPLICER_APP=" + _js_safe(app) + ";</script>\n" + marker, 1)
    return html


def write_report(result: dict, out_path: str) -> str:
    html = render_html(result)
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(html)
    return out_path


def fmt_ts(ms: int) -> str:
    return (_dt.datetime(1970, 1, 1) + _dt.timedelta(milliseconds=ms)).strftime("%Y-%m-%d %H:%M:%S")
