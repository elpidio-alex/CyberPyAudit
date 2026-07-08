"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# main.py — Point d'entrée de l'application CyberPyAudit
# =============================================================
# Ce fichier est le seul à exécuter pour lancer l'application.
#
# Commande de lancement :
#   python main.py
#
# Prérequis avant lancement :
#   1. MySQL en cours d'exécution (MySQL Workbench / service)
#   2. Base de données cyberpy_audit_db créée (cyberpy_audit.sql)
#   3. Dépendances installées :
#      pip install mysql-connector-python python-nmap fpdf2
#   4. Nmap installé sur le système (https://nmap.org)
#
# Architecture de l'application :
#   main.py          → point d'entrée
#   ├── gui/app.py   → fenêtre principale (tk.Tk)
#   │   ├── gui/login_view.py   → page connexion/inscription
#   │   └── gui/main_view.py    → vue principale post-connexion
#   │       ├── gui/sidebar.py      → menu latéral rétractable
#   │       ├── gui/scan_view.py    → onglet Scan
#   │       ├── gui/results_view.py → onglet Résultats
#   │       └── gui/history_view.py → onglet Historique
#   ├── auth.py      → inscription / connexion (PBKDF2-SHA256)
#   ├── db.py        → accès base de données MySQL
#   ├── scanner.py   → scans réseau via Nmap (python-nmap)
#   └── pdf_export.py → génération de rapports PDF (fpdf2)
# =============================================================

from gui.app import App

if __name__ == "__main__":
    # Instanciation et démarrage de la boucle principale Tkinter
    # mainloop() bloque jusqu'à la fermeture de la fenêtre
    app = App()
    app.mainloop()