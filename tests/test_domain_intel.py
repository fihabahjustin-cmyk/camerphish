"""
Tests du module domain_intel (sans réseau : l'appel RDAP est simulé).
Lancer : python3 tests/test_domain_intel.py
"""
import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch, MagicMock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
import domain_intel as di


def fake_response(days_old=None, status=200):
    resp = MagicMock()
    resp.status_code = status
    if days_old is not None:
        created = datetime.now(timezone.utc) - timedelta(days=days_old)
        resp.json.return_value = {"events": [
            {"eventAction": "registration",
             "eventDate": created.strftime("%Y-%m-%dT%H:%M:%SZ")},
            {"eventAction": "last changed", "eventDate": "2026-01-01T00:00:00Z"},
        ]}
    else:
        resp.json.return_value = {"events": []}
    return resp


class TestDomainIntel(unittest.TestCase):
    def setUp(self):
        di._cache.clear()

    def test_domaine_recent_detecte(self):
        with patch("domain_intel.requests.get", return_value=fake_response(3)):
            info = di.lookup("mtn-promo", "xyz")
        self.assertEqual(info["age_days"], 3)
        self.assertEqual(di.score_penalty(info), 35)

    def test_paliers_de_penalite(self):
        for days, expected in [(3, 35), (15, 25), (60, 12), (400, 0), (4000, 0)]:
            self.assertEqual(di.score_penalty({"age_days": days}), expected)

    def test_domaine_ancien_ne_diminue_pas_le_score(self):
        self.assertEqual(di.adjust_score(80, {"age_days": 5000}), 80)

    def test_score_plafonne_a_100(self):
        self.assertEqual(di.adjust_score(90, {"age_days": 2}), 100)

    def test_reseau_coupe_ne_plante_pas(self):
        with patch("domain_intel.requests.get", side_effect=Exception("timeout")):
            self.assertIsNone(di.lookup("exemple", "com"))

    def test_reponse_404_donne_inconnu(self):
        with patch("domain_intel.requests.get", return_value=fake_response(status=404)):
            self.assertIsNone(di.lookup("exemple", "cm"))

    def test_ip_ignoree(self):
        with patch("domain_intel.requests.get") as g:
            self.assertIsNone(di.lookup("41.204.63", "12"))
            g.assert_not_called()

    def test_hebergeur_gratuit_ignore(self):
        with patch("domain_intel.requests.get") as g:
            self.assertIsNone(di.lookup("weebly", "com", skip=True))
            g.assert_not_called()

    def test_cache_une_seule_requete(self):
        with patch("domain_intel.requests.get", return_value=fake_response(100)) as g:
            di.lookup("exemple", "com")
            di.lookup("exemple", "com")
            self.assertEqual(g.call_count, 1)

    def test_interrupteur(self):
        with patch.object(di, "ENABLED", False), \
             patch("domain_intel.requests.get") as g:
            self.assertIsNone(di.lookup("exemple", "com"))
            g.assert_not_called()

    def test_raison_domaine_recent_en_tete(self):
        info = {"domain": "fake.xyz", "created": "2026-10-20", "age_days": 6}
        reasons = di.add_reason([{"text": "autre"}], info)
        self.assertEqual(reasons[0]["severity"], "danger")

    def test_sans_info_aucune_raison_ajoutee(self):
        self.assertEqual(di.add_reason([{"text": "x"}], None), [{"text": "x"}])


if __name__ == "__main__":
    unittest.main(verbosity=2)
