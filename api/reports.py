"""
CamerPhish - Signalement de liens frauduleux (rapport pour l'ANTIC)
====================================================================
Permet à un utilisateur de signaler un lien : CamerPhish ré-analyse l'URL
côté serveur, enregistre le signalement et génère un rapport structuré,
prêt à être transmis aux autorités par les canaux officiels.

Choix de conception :
  - SQLite (bibliothèque standard) : aucune dépendance nouvelle
  - Aucune route ne relit les signalements : pas de fuite de données
    (contacts, descriptions). L'administrateur les consulte via la base.
  - L'analyse est refaite côté serveur : on ne fait pas confiance au
    score envoyé par le navigateur
  - Limite de débit par IP (5 signalements / heure) contre le spam
  - Si la base est inaccessible, le rapport est quand même généré
    (saved=false) : l'utilisateur n'est jamais bloqué
  - CamerPhish NE transmet RIEN automatiquement : l'adresse de l'ANTIC
    est configurable (CAMERPHISH_ANTIC_CONTACT) et jamais inventée
"""

import os
import re
import json
import time
import sqlite3
import secrets
from urllib.parse import urlparse
from datetime import datetime, timezone

from flask import Blueprint, request, jsonify

CATEGORIES = {
    "mobile_money": "Fraude Mobile Money (MTN MoMo, Orange Money...)",
    "banque": "Faux site bancaire",
    "bourse_recrutement": "Fausse bourse, faux recrutement ou faux concours",
    "administration": "Usurpation d'un site administratif",
    "commerce": "Fausse boutique ou arnaque e-commerce",
    "reseaux_sociaux": "Arnaque via les réseaux sociaux",
    "autre": "Autre",
}

URL_RE = re.compile(r"^https?://[^\s<>\"']{3,2000}$")
CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
MAX_DESC = 1000
MAX_CONTACT = 120
RATE_LIMIT = int(os.environ.get("CAMERPHISH_REPORT_LIMIT", "5"))
RATE_WINDOW = 3600  # secondes
ANTIC_CONTACT = os.environ.get("CAMERPHISH_ANTIC_CONTACT", "").strip()

DEFAULT_DB = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                          "..", "data", "reports.db")

bp = Blueprint("reports", __name__)
_state = {"analyze": None, "db": None, "ready": False}
_hits = {}


# ──────────────────────────────────────────────
# Base de données
# ──────────────────────────────────────────────
def _init_db(path):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with sqlite3.connect(path, timeout=5) as con:
        con.execute("""
            CREATE TABLE IF NOT EXISTS reports (
                id          INTEGER PRIMARY KEY AUTOINCREMENT,
                reference   TEXT UNIQUE NOT NULL,
                created_at  TEXT NOT NULL,
                url         TEXT NOT NULL,
                category    TEXT NOT NULL,
                score       INTEGER,
                label       TEXT,
                indicators  TEXT,
                description TEXT,
                contact     TEXT
            )""")
        con.execute("CREATE INDEX IF NOT EXISTS idx_reports_url ON reports(url)")


def _save(row):
    """Insère le signalement. Retourne True si enregistré."""
    if not _state["ready"]:
        return False
    try:
        with sqlite3.connect(_state["db"], timeout=5) as con:
            con.execute(
                "INSERT INTO reports (reference, created_at, url, category, score,"
                " label, indicators, description, contact)"
                " VALUES (?,?,?,?,?,?,?,?,?)", row)
        return True
    except Exception:
        return False


# ──────────────────────────────────────────────
# Utilitaires
# ──────────────────────────────────────────────
def _client_ip():
    fwd = request.headers.get("X-Forwarded-For", "")
    return (fwd.split(",")[0].strip() if fwd else request.remote_addr) or "?"


def _rate_ok(ip):
    now = time.time()
    if len(_hits) > 10000:
        _hits.clear()
    recent = [t for t in _hits.get(ip, []) if now - t < RATE_WINDOW]
    if len(recent) >= RATE_LIMIT:
        _hits[ip] = recent
        return False
    recent.append(now)
    _hits[ip] = recent
    return True


def _valid_url(url):
    """URL http(s) plausible : bon format, nom d'hôte crédible, port numérique."""
    if not URL_RE.match(url):
        return False
    try:
        p = urlparse(url)
        p.port  # lève ValueError si le port n'est pas numérique
    except ValueError:
        return False
    host = (p.hostname or "").lower()
    return bool(host) and "." in host and re.fullmatch(r"[\w.-]+", host) is not None


def _clean(text, limit):
    text = CTRL_RE.sub("", str(text or "")).strip()
    return text, len(text) <= limit


def build_report_text(ref, created, url, category, analysis, description, contact):
    lines = [
        "SIGNALEMENT DE SITE FRAUDULEUX (PHISHING)",
        "=" * 44,
        f"Référence       : {ref}",
        f"Date (UTC)      : {created}",
        "Généré par      : CamerPhish Detector",
        "",
        f"URL signalée    : {url}",
        f"Type d'arnaque  : {CATEGORIES[category]}",
        "",
    ]
    if analysis:
        lines.append(f"Score de risque : {analysis.get('score')}/100 "
                     f"({analysis.get('label')}, niveau {analysis.get('risk_level')})")
        age = analysis.get("domain_age")
        if age:
            lines.append(f"Domaine         : créé le {age['created']} "
                         f"(il y a {age['age_days']} jours)")
        lines.append("")
        lines.append("Indicateurs détectés :")
        for r in analysis.get("reasons", []):
            lines.append(f"  - {r.get('text')}")
    else:
        lines.append("Analyse automatique : indisponible au moment du signalement.")
    lines.append("")
    lines.append("Description du signalant :")
    lines.append(f"  {description}" if description else "  (non renseignée)")
    lines.append("")
    lines.append(f"Contact du signalant : {contact or '(non renseigné)'}")
    lines.append("")
    lines.append("-" * 44)
    lines.append("Rapport généré automatiquement. L'analyse est indicative et ne")
    lines.append("remplace pas une vérification par les autorités compétentes.")
    return "\n".join(lines)


# ──────────────────────────────────────────────
# Route
# ──────────────────────────────────────────────
@bp.route("/api/report", methods=["POST"])
def create_report():
    data = request.get_json(silent=True) or {}

    url = str(data.get("url", "")).strip()
    if url and not url.lower().startswith(("http://", "https://")):
        url = "http://" + url
    if not _valid_url(url):
        return jsonify({"error": "URL invalide."}), 400

    category = data.get("category", "autre")
    if category not in CATEGORIES:
        return jsonify({"error": "Type d'arnaque inconnu."}), 400

    description, ok_d = _clean(data.get("description"), MAX_DESC)
    contact, ok_c = _clean(data.get("contact"), MAX_CONTACT)
    if not ok_d:
        return jsonify({"error": f"Description trop longue (max {MAX_DESC} caractères)."}), 400
    if not ok_c:
        return jsonify({"error": f"Contact trop long (max {MAX_CONTACT} caractères)."}), 400

    if not _rate_ok(_client_ip()):
        return jsonify({"error": "Trop de signalements. Réessaie dans une heure."}), 429

    # Ré-analyse côté serveur (on ne croit pas le score envoyé par le navigateur)
    analysis = None
    try:
        if _state["analyze"]:
            analysis = _state["analyze"](url)
    except Exception:
        analysis = None

    created = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M")
    saved = False
    ref = ""
    for _ in range(3):  # collision de référence : quasi impossible, mais on gère
        ref = f"CP-{datetime.now(timezone.utc).strftime('%Y%m%d')}-{secrets.token_hex(3).upper()}"
        row = (ref, created, url, category,
               analysis.get("score") if analysis else None,
               analysis.get("label") if analysis else None,
               json.dumps([r.get("text") for r in analysis.get("reasons", [])],
                          ensure_ascii=False) if analysis else None,
               description, contact)
        saved = _save(row)
        if saved or not _state["ready"]:
            break

    text = build_report_text(ref, created, url, category, analysis, description, contact)
    return jsonify({
        "reference": ref,
        "saved": saved,
        "report_text": text,
        "antic_contact": ANTIC_CONTACT or None,
    }), 201


def init_app(app, analyze_fn, db_path=None):
    """Branche le module sur l'application Flask."""
    path = db_path or os.environ.get("CAMERPHISH_DB") or DEFAULT_DB
    _state["analyze"] = analyze_fn
    _state["db"] = path
    try:
        _init_db(path)
        _state["ready"] = True
    except Exception as e:
        _state["ready"] = False
        print(f"⚠️  Base des signalements indisponible ({e}). "
              "Les rapports seront générés mais non enregistrés.")
    app.register_blueprint(bp)
