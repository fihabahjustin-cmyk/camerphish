"""
Tests du module de signalement (sans réseau, base temporaire).
Lancer : python3 tests/test_reports.py
"""
import os
import sys
import sqlite3
import tempfile
import unittest

from flask import Flask

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "api"))
import reports


def fake_analyze(url):
    return {
        "score": 86, "label": "phishing", "risk_level": "critical",
        "reasons": [{"text": "Connexion non sécurisée (HTTP)"},
                    {"text": "Domaine très récent : créé il y a 3 jour(s)"}],
        "domain_age": {"domain": "x.xyz", "created": "2026-12-12", "age_days": 3},
    }


class TestReports(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.db = os.path.join(self.tmp.name, "reports.db")
        reports._hits.clear()
        self.app = Flask(__name__)
        reports.init_app(self.app, fake_analyze, db_path=self.db)
        self.client = self.app.test_client()

    def tearDown(self):
        self.tmp.cleanup()

    def post(self, **kw):
        payload = {"url": "http://mtn-secure.xyz/login", "category": "mobile_money"}
        payload.update(kw)
        return self.client.post("/api/report", json=payload)

    def rows(self):
        with sqlite3.connect(self.db) as con:
            return con.execute("SELECT reference, url, category, score, "
                               "description, contact FROM reports").fetchall()

    def test_signalement_valide_enregistre_et_rapport_genere(self):
        r = self.post(description="Reçu par SMS", contact="237600000000")
        self.assertEqual(r.status_code, 201)
        d = r.get_json()
        self.assertTrue(d["saved"])
        self.assertTrue(d["reference"].startswith("CP-"))
        self.assertIn("http://mtn-secure.xyz/login", d["report_text"])
        self.assertIn("86/100", d["report_text"])
        self.assertIn("Reçu par SMS", d["report_text"])
        self.assertEqual(len(self.rows()), 1)

    def test_url_sans_schema_est_completee(self):
        r = self.post(url="mtn-secure.xyz/login")
        self.assertEqual(r.status_code, 201)
        self.assertEqual(self.rows()[0][1], "http://mtn-secure.xyz/login")

    def test_url_invalide_refusee(self):
        for bad in ["", "http://", "javascript:alert(1)", "http://a b.com", "http://x.com/<script>"]:
            self.assertEqual(self.post(url=bad).status_code, 400, bad)
        self.assertEqual(len(self.rows()), 0)

    def test_categorie_inconnue_refusee(self):
        self.assertEqual(self.post(category="piratage").status_code, 400)

    def test_description_trop_longue_refusee(self):
        self.assertEqual(self.post(description="x" * 1001).status_code, 400)

    def test_caracteres_de_controle_supprimes(self):
        self.post(description="bon\x00jour\x07")
        self.assertEqual(self.rows()[0][4], "bonjour")

    def test_limite_de_debit(self):
        for _ in range(reports.RATE_LIMIT):
            self.assertEqual(self.post().status_code, 201)
        self.assertEqual(self.post().status_code, 429)

    def test_limite_par_ip_distincte(self):
        for _ in range(reports.RATE_LIMIT):
            self.post()
        r = self.client.post("/api/report", json={"url": "http://a.xyz/", "category": "autre"},
                             headers={"X-Forwarded-For": "41.202.1.1"})
        self.assertEqual(r.status_code, 201)

    def test_base_inaccessible_le_rapport_est_quand_meme_genere(self):
        app2 = Flask(__name__)
        reports.init_app(app2, fake_analyze, db_path="/proc/inexistant/reports.db")
        r = app2.test_client().post("/api/report",
                                    json={"url": "http://a.xyz/", "category": "autre"})
        self.assertEqual(r.status_code, 201)
        self.assertFalse(r.get_json()["saved"])
        self.assertIn("SIGNALEMENT", r.get_json()["report_text"])

    def test_analyse_en_panne_ne_bloque_pas(self):
        def boom(url):
            raise RuntimeError("panne")
        app3 = Flask(__name__)
        reports.init_app(app3, boom, db_path=self.db)
        r = app3.test_client().post("/api/report",
                                    json={"url": "http://a.xyz/", "category": "autre"})
        self.assertEqual(r.status_code, 201)
        self.assertIn("indisponible", r.get_json()["report_text"])

    def test_aucune_route_ne_relit_les_signalements(self):
        self.post(contact="secret@exemple.cm")
        for path in ["/api/report", "/api/reports", "/api/report/1"]:
            self.assertIn(self.client.get(path).status_code, (404, 405))


if __name__ == "__main__":
    unittest.main(verbosity=2)
