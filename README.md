"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# CyberPyAudit 🛡️

Outil d'audit et de test d'intrusion réseau développé en Python,
avec interface graphique Tkinter et base de données MySQL.

Projet réalisé dans le cadre du cours **CSC 242 — Algorithmes &
Programmation Structurée avec Python II** (L2 Cybersécurité,
iPNet Institute of Technology, Lomé — Togo).

---

## Fonctionnalités

| Scan | Description | Outil Nmap |
|------|-------------|------------|
| 🔍 Host Discovery | Détecte les hôtes actifs sur un réseau | `-sn` |
| 💻 OS Fingerprinting | Identifie les systèmes d'exploitation | `-O` |
| 🔎 Audit Services & Vulnérabilités | Ports ouverts, versions, CVE | `-sV --script vuln` |

- **Authentification sécurisée** — PBKDF2-HMAC-SHA256, sel aléatoire, 600 000 itérations
- **Base de données MySQL** — historique complet des scans par utilisateur
- **Export PDF** — rapport d'audit généré automatiquement avec fpdf2
- **Interface graphique** — Tkinter avec sidebar rétractable

---

## Architecture

```
CyberPyAudit/
├── main.py              # Point d'entrée
├── scanner.py           # Scans réseau via python-nmap
├── auth.py              # Authentification PBKDF2
├── db.py                # Accès base de données MySQL
├── pdf_export.py        # Génération de rapports PDF
├── cyberpy_audit.sql    # Schéma de la base de données
├── requirements.txt     # Dépendances Python
├── .env.example         # Modèle de configuration (sans secrets)
└── gui/
    ├── app.py           # Fenêtre principale Tkinter
    ├── login_view.py    # Page connexion / inscription
    ├── main_view.py     # Vue principale post-connexion
    ├── sidebar.py       # Menu latéral rétractable
    ├── scan_view.py     # Onglet Scan
    ├── results_view.py  # Onglet Résultats
    ├── history_view.py  # Onglet Historique
    └── profile_view.py  # Onglet Profil
```

---

## Prérequis

- Python 3.x
- [Nmap](https://nmap.org/download.html) installé sur le système
- MySQL en cours d'exécution
- Droits administrateur (pour OS Fingerprinting et Audit Vulnérabilités)

---

## Installation

**1. Cloner le repo**
```bash
git clone https://github.com/elpidio-alex/CyberPyAudit.git
cd CyberPyAudit
```

**2. Installer les dépendances**
```bash
pip install -r requirements.txt
```

**3. Configurer la base de données**
```bash
mysql -u root -p < cyberpy_audit.sql
```

**4. Configurer les variables d'environnement**
```bash
cp .env.example .env
# Éditer .env avec vos identifiants MySQL
```

**5. Lancer l'application**
```bash
python main.py
```

---

## Stack technique

![Python](https://img.shields.io/badge/Python-3.x-blue?logo=python)
![MySQL](https://img.shields.io/badge/MySQL-8.0-orange?logo=mysql)
![Nmap](https://img.shields.io/badge/Nmap-7.x-green)
![Tkinter](https://img.shields.io/badge/GUI-Tkinter-lightblue)

- **python-nmap** — wrapper Python pour Nmap
- **mysql-connector-python** — connexion MySQL
- **fpdf2** — génération de PDF
- **tkinter** — interface graphique (stdlib Python)

---

## Tests

```bash
python -m unittest discover tests
```

Les tests n'utilisent ni MySQL ni Nmap.

---

## Avertissement légal

Cet outil est destiné à un usage éducatif et à l'audit de réseaux
dont vous êtes propriétaire ou pour lesquels vous disposez d'une
autorisation explicite. Toute utilisation non autorisée est illégale.

---

## Auteur

**Elpidio Alexis AMOUSSOU**  
**amoussouelpidioalexis@gmail.com**
L1 Cybersécurité — iPNet Institute of Technology, Lomé, Togo  
[github.com/elpidio-alex](https://github.com/elpidio-alex)