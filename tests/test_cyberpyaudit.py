"""
Tests CyberPyAudit — aucun accès réel à MySQL ni à Nmap.
Lancement, depuis la racine du projet : python -m unittest discover tests
"""
import hashlib
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import auth
import db
import nmap
import scanner
from pdf_export import export_pdf

AUDIT = "Audit Services & Vulnérabilités"


class TestSaisie(unittest.TestCase):
    def test_cibles(self):
        for cible in ("192.168.1.1", "10.0.0.0/8", "192.168.1.1-50", "srv.local", " a.fr  b.fr "):
            scanner.valider_cible(cible)
        for cible in ("", "--script=x", "10.0.0.1 -iL f.txt", "a;b", "'-oN' x", "a" * 200):
            with self.assertRaises(ValueError, msg=cible):
                scanner.valider_cible(cible)

    def test_vulnerabilites(self):
        self.assertTrue(scanner.signale_vulnerabilite("State: VULNERABLE"))
        self.assertTrue(scanner.signale_vulnerabilite("State: LIKELY VULNERABLE"))
        self.assertTrue(scanner.signale_vulnerabilite("CVE-2021-41773  7.5"))
        self.assertFalse(scanner.signale_vulnerabilite("NOT VULNERABLE:\n IDs: CVE-2017-0143"))
        self.assertFalse(scanner.signale_vulnerabilite("Couldn't find any XSS."))


class TestScan(unittest.TestCase):
    def test_audit_lit_les_scripts_de_port_et_d_hote(self):
        hote = nmap.PortScannerHostDict({
            "hostnames": [{"name": "srv", "type": "PTR"}],
            "addresses": {"ipv4": "10.0.0.5"}, "vendor": {}, "status": {"state": "up"},
            "tcp": {80: {"state": "open", "name": "http", "product": "Apache",
                         "version": "2.4", "script": {"a": "VULNERABLE", "b": "NOT VULNERABLE"}}},
            "hostscript": [{"id": "smb-vuln-ms17-010", "output": "State: VULNERABLE"}],
        })
        faux = mock.MagicMock()
        faux.all_hosts.return_value = ["10.0.0.5"]
        faux.__getitem__.return_value = hote
        with mock.patch.object(scanner.nmap, "PortScanner", return_value=faux):
            resultat = scanner.NetworkScanner().run(AUDIT, "10.0.0.5")
        self.assertEqual(len(resultat["hosts"]), 1)
        self.assertEqual(sorted(v["cve"] for v in resultat["vulns"]), ["a", "smb-vuln-ms17-010"])

        resultat["date"] = "2026-01-02 03:04:05"
        with tempfile.TemporaryDirectory() as d:
            pdf = Path(export_pdf(resultat, str(Path(d) / "r.pdf"), "moi"))
            self.assertGreater(pdf.stat().st_size, 1000)


class TestAuth(unittest.TestCase):
    def connecter(self, mot_de_passe, hash_stocke):
        user = {"id": 1, "username": "u", "email": "u@x.fr", "password_hash": hash_stocke}
        with mock.patch.object(auth, "get_user_by_email", return_value=user), \
                mock.patch.object(auth, "update_user") as maj:
            return auth.login("u@x.fr", mot_de_passe)["success"], maj

    def test_ancien_compte_accepte_puis_renforce(self):
        sel = bytes(32)
        ancien = sel.hex() + ":" + hashlib.pbkdf2_hmac("sha256", b"secret1", sel, 100_000).hex()
        for saisie in ("secret1", " secret1 "):
            ok, maj = self.connecter(saisie, ancien)
            self.assertTrue(ok)
            nouveau = maj.call_args.kwargs["new_password_hash"]
            self.assertTrue(auth.verify_password(nouveau, saisie))
        self.assertFalse(self.connecter("mauvais", ancien)[0])

    def test_mot_de_passe_avec_espaces(self):
        ok, maj = self.connecter("abc def ", auth.hash_password("abc def "))
        self.assertTrue(ok)
        maj.assert_not_called()

    def test_mysql_eteint_donne_un_message(self):
        with mock.patch.object(auth, "get_user_by_email", side_effect=ConnectionError("éteint")), \
                mock.patch.object(auth, "get_user_by_username", side_effect=ConnectionError("éteint")):
            self.assertIn("éteint", auth.login("u@x.fr", "secret1")["error"])
            self.assertIn("éteint", auth.register("user", "u@x.fr", "secret1")["error"])


class TestProprietaire(unittest.TestCase):
    def test_un_scan_n_est_accessible_qu_a_son_auteur(self):
        connexion = mock.MagicMock()
        curseur = connexion.cursor.return_value
        curseur.fetchone.return_value = None
        with mock.patch.object(db, "get_connection", return_value=connexion):
            self.assertIsNone(db.get_scan_detail(5, 7))
            db.delete_scan(5, 7)
        for appel in curseur.execute.call_args_list:
            self.assertIn("user_id = %s", appel.args[0])
            self.assertEqual(appel.args[1], (5, 7))


if __name__ == "__main__":
    unittest.main()
