"""
Intègre le module domain_intel dans api/app.py.
- Sauvegarde api/app.py.bak avant toute modification
- Vérifie chaque point d'ancrage ; si un seul manque, RIEN n'est modifié
- Idempotent : relancer le script ne casse rien
"""
import shutil
import sys

PATH = "api/app.py"

with open(PATH, encoding="utf-8") as f:
    src = f.read()

if "domain_intel" in src:
    print("ℹ️  Patch déjà appliqué — rien à faire.")
    sys.exit(0)

REPLACEMENTS = [
    # 1. import
    (
        "import joblib\n",
        "import joblib\n"
        "try:\n"
        "    from api import domain_intel\n"
        "except ImportError:\n"
        "    import domain_intel\n",
    ),
    # 2. signature : paramètre with_whois
    (
        "def analyze_url(url: str) -> dict:",
        "def analyze_url(url: str, with_whois: bool = True) -> dict:",
    ),
    # 3. enrichissement AVANT le calcul du niveau de risque
    (
        "    # Niveau de risque\n",
        "    # Renseignement domaine (âge via RDAP) — dégradation silencieuse\n"
        "    model_score = score\n"
        "    domain_age = None\n"
        "    if with_whois:\n"
        "        _e = _tld_extractor(url)\n"
        "        domain_age = domain_intel.lookup(\n"
        "            _e.domain, _e.suffix,\n"
        "            skip=bool(features_dict.get(\"free_hosting\")))\n"
        "        score = domain_intel.adjust_score(score, domain_age)\n"
        "\n"
        "    # Niveau de risque\n",
    ),
    # 4. explication lisible
    (
        "    reasons = _generate_reasons(url, features_dict)\n",
        "    reasons = _generate_reasons(url, features_dict)\n"
        "    reasons = domain_intel.add_reason(reasons, domain_age)\n",
    ),
    # 5. champs supplémentaires dans la réponse JSON
    (
        '        "is_safe": score < 40,\n',
        '        "is_safe": score < 40,\n'
        '        "model_score": model_score,\n'
        '        "domain_age": domain_age,\n',
    ),
    # 6. le batch (jusqu'à 20 URLs) ne fait pas d'appels réseau
    (
        "results.append(analyze_url(url))",
        "results.append(analyze_url(url, with_whois=False))",
    ),
]

for old, _ in REPLACEMENTS:
    if src.count(old) != 1:
        print(f"❌ Point d'ancrage introuvable ou ambigu ({src.count(old)} fois) :")
        print(f"   {old.strip()[:70]}")
        print("   Aucune modification effectuée. Envoie-moi ce message.")
        sys.exit(1)

shutil.copy(PATH, PATH + ".bak")
for old, new in REPLACEMENTS:
    src = src.replace(old, new)

with open(PATH, "w", encoding="utf-8") as f:
    f.write(src)

print("✅ Patch appliqué (sauvegarde : api/app.py.bak)")
