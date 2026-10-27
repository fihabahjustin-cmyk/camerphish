"""
CamerPhish - Renseignement sur le domaine (âge via RDAP)
=========================================================
Un domaine enregistré depuis quelques jours est un signal fort de phishing :
les arnaques utilisent des domaines jetables, créés juste avant la campagne.

Principes de conception (pensés pour la production) :
  - Aucune dépendance nouvelle (utilise `requests`, déjà installé)
  - Timeout court : si le service RDAP ne répond pas, on continue sans lui
  - Dégradation silencieuse : jamais d'erreur côté utilisateur
  - Cache mémoire : un même domaine n'est interrogé qu'une fois par 24h
  - Interrupteur : CAMERPHISH_WHOIS=0 désactive complètement la fonction
  - Asymétrique : un domaine récent AUGMENTE le risque, un domaine ancien
    ne le diminue jamais (un vieux domaine n'est pas forcément sûr)
"""

import os
import time
import ipaddress
from datetime import datetime, timezone

import requests

RDAP_URL = "https://rdap.org/domain/{domain}"
TIMEOUT = float(os.environ.get("CAMERPHISH_RDAP_TIMEOUT", "4"))
ENABLED = os.environ.get("CAMERPHISH_WHOIS", "1") != "0"

CACHE_TTL_OK = 24 * 3600     # résultat trouvé : 24h
CACHE_TTL_MISS = 3600        # échec / inconnu : 1h
_cache = {}


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _parse_registration_date(data: dict):
    """Extrait la date d'enregistrement depuis une réponse RDAP."""
    for event in data.get("events", []):
        if event.get("eventAction") == "registration":
            raw = event.get("eventDate", "")
            try:
                dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
                if dt.tzinfo is None:
                    dt = dt.replace(tzinfo=timezone.utc)
                return dt
            except ValueError:
                return None
    return None


def lookup(domain: str, suffix: str, skip: bool = False):
    """
    Retourne {"domain", "created", "age_days"} ou None si inconnu.
    skip=True : ne pas interroger (ex. hébergeur gratuit, dont l'âge est sans intérêt).
    """
    if not ENABLED or skip or not domain or not suffix:
        return None

    registered = f"{domain}.{suffix}".lower()
    if _is_ip(registered):
        return None

    now = time.time()
    cached = _cache.get(registered)
    if cached and now < cached[0]:
        return cached[1]

    result = None
    try:
        r = requests.get(
            RDAP_URL.format(domain=registered),
            timeout=TIMEOUT,
            headers={"User-Agent": "CamerPhish/1.0 (security research)",
                     "Accept": "application/rdap+json"},
        )
        if r.status_code == 200:
            created = _parse_registration_date(r.json())
            if created:
                age = (datetime.now(timezone.utc) - created).days
                result = {
                    "domain": registered,
                    "created": created.date().isoformat(),
                    "age_days": max(age, 0),
                }
    except Exception:
        result = None  # réseau coupé, timeout, JSON invalide... on ignore

    ttl = CACHE_TTL_OK if result else CACHE_TTL_MISS
    _cache[registered] = (now + ttl, result)
    return result


def score_penalty(info) -> int:
    """Points ajoutés au score de risque selon l'âge du domaine."""
    if not info:
        return 0
    age = info["age_days"]
    if age < 7:
        return 35
    if age < 30:
        return 25
    if age < 90:
        return 12
    return 0


def adjust_score(score: int, info) -> int:
    return min(100, score + score_penalty(info))


def add_reason(reasons: list, info) -> list:
    """Ajoute une explication lisible, au même format que les autres raisons."""
    if not info:
        return reasons
    age = info["age_days"]
    created = info["created"]
    if age < 30:
        reasons.insert(0, {
            "icon": "🕐",
            "severity": "danger",
            "text": f"Domaine très récent : créé il y a {age} jour(s)",
            "detail": f"Le domaine {info['domain']} a été enregistré le {created}. "
                      "Les sites d'arnaque utilisent des domaines créés quelques jours "
                      "avant leur campagne."
        })
    elif age < 90:
        reasons.insert(0, {
            "icon": "🕐",
            "severity": "warning",
            "text": f"Domaine récent : créé il y a {age} jours",
            "detail": f"Enregistré le {created}. Un domaine de moins de 3 mois "
                      "mérite de la prudence."
        })
    else:
        years = age // 365
        label = f"{years} an(s)" if years >= 1 else f"{age} jours"
        reasons.append({
            "icon": "🕐",
            "severity": "info",
            "text": f"Domaine établi : créé il y a {label}",
            "detail": f"Enregistré le {created}. L'ancienneté du domaine n'est pas "
                      "une garantie de sécurité, mais elle n'aggrave pas le risque."
        })
    return reasons
