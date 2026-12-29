"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# db.py — Couche d'accès à la base de données MySQL
# CyberPyAudit — Outil d'audit réseau
# =============================================================
# Ce module centralise toutes les interactions avec la base de
# données MySQL (cyberpy_audit_db). Il expose des fonctions
# simples pour la gestion des utilisateurs et des scans.
#
# Tables utilisées :
#   - users       : comptes utilisateurs
#   - scans       : métadonnées de chaque scan
#   - scan_hosts  : hôtes détectés par scan
#   - scan_ports  : ports/services détectés par scan
#   - scan_vulns  : vulnérabilités détectées par scan
# =============================================================

import mysql.connector
from mysql.connector import Error
import os
from pathlib import Path
from dotenv import load_dotenv

# ── Configuration de connexion ─────────────────────────────
# Lue dans le fichier .env (voir .env.example) : aucun identifiant
# ne doit être écrit dans le code.
load_dotenv(Path(__file__).resolve().parent / ".env")

DB_CONFIG = {
    "host":     os.getenv("DB_HOST",     "localhost"),
    "user":     os.getenv("DB_USER",     "root"),
    "password": os.getenv("DB_PASSWORD", ""),
    "database": os.getenv("DB_NAME",     "cyberpy_audit_db"),
    "charset":  "utf8mb4",
}

# =============================================================
# CONNEXION
# =============================================================

def get_connection():
    """
    Établit et retourne une connexion active à la base MySQL.

    Retourne :
        mysql.connector.connection : objet de connexion actif

    Lève :
        ConnectionError : si la connexion échoue (mauvais
        identifiants, serveur éteint, base inexistante...)
    """
    try:
        conn = mysql.connector.connect(**DB_CONFIG)
        return conn
    except Error as e:
        raise ConnectionError(f"Erreur de connexion MySQL : {e}")


# =============================================================
# GESTION DES UTILISATEURS
# =============================================================

def create_user(username, email, password_hash):
    """
    Insère un nouvel utilisateur dans la table 'users'.

    Le mot de passe est stocké sous forme de hash PBKDF2-SHA256
    (jamais en clair). L'unicité du username et de l'email
    est garantie par des contraintes UNIQUE en base.

    Paramètres :
        username      (str) : nom d'utilisateur unique
        email         (str) : adresse email unique
        password_hash (str) : hash du mot de passe (sel:hash)

    Retourne :
        int : identifiant (id) du nouvel utilisateur créé

    Lève :
        Exception : si username ou email déjà utilisé
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "INSERT INTO users (username, email, password_hash) "
            "VALUES (%s, %s, %s)",
            (username, email, password_hash)
        )
        conn.commit()
        # Retourne l'id auto-incrémenté du nouvel enregistrement
        return cursor.lastrowid
    finally:
        # Fermeture systématique même en cas d'erreur
        cursor.close()
        conn.close()


def get_user_by_email(email):
    """
    Recherche un utilisateur par son adresse email.

    Paramètres :
        email (str) : adresse email à rechercher

    Retourne :
        dict : données de l'utilisateur (id, username, email,
               password_hash, created_at), ou None si introuvable
    """
    conn = get_connection()
    # dictionary=True → les résultats sont retournés en dict
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT * FROM users WHERE email = %s", (email,))
        return cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


def get_user_by_username(username):
    """
    Recherche un utilisateur par son nom d'utilisateur.

    Paramètres :
        username (str) : nom d'utilisateur à rechercher

    Retourne :
        dict : données de l'utilisateur, ou None si introuvable
    """
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            "SELECT * FROM users WHERE username = %s", (username,))
        return cursor.fetchone()
    finally:
        cursor.close()
        conn.close()


# =============================================================
# GESTION DES SCANS
# =============================================================

def _couper(valeur, longueur):
    """
    Ramène un texte à la taille de sa colonne. MySQL refuserait sinon la
    ligne, et tout un scan serait perdu pour un nom d'OS trop long.
    """
    return valeur[:longueur] if isinstance(valeur, str) else valeur


def save_scan(user_id, result):
    """
    Sauvegarde un résultat de scan complet en base de données.

    Insère les données dans 4 tables en une seule transaction :
        1. scans      → métadonnées (type, cible, date)
        2. scan_hosts → liste des hôtes détectés
        3. scan_ports → liste des ports/services détectés
        4. scan_vulns → liste des vulnérabilités détectées

    L'utilisation d'une transaction garantit que toutes les
    données sont insérées ou aucune (cohérence des données).

    Paramètres :
        user_id (int)  : identifiant de l'utilisateur connecté
        result  (dict) : résultat retourné par NetworkScanner
                         Clés attendues : type, target, hosts,
                         ports, vulns

    Retourne :
        int : identifiant du scan créé dans la table 'scans'
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        # ── 1. Enregistrement principal du scan ──────────────
        cursor.execute(
            "INSERT INTO scans (user_id, type, target) "
            "VALUES (%s, %s, %s)",
            (user_id,
             _couper(result.get("type",   "?"), 63),
             _couper(result.get("target", "?"), 127))
        )
        # Récupération de l'id du scan pour les tables liées
        scan_id = cursor.lastrowid

        # ── 2. Insertion des hôtes détectés ──────────────────
        # Chaque hôte actif trouvé pendant le scan est enregistré
        for h in result.get("hosts", []):
            cursor.execute(
                "INSERT INTO scan_hosts "
                "(scan_id, ip, hostname, status, mac, vendor) "
                "VALUES (%s, %s, %s, %s, %s, %s)",
                (scan_id,
                 _couper(h.get("ip"), 63),
                 _couper(h.get("hostname"), 255),
                 _couper(h.get("status"), 31),
                 _couper(h.get("mac"), 63),
                 _couper(h.get("vendor"), 127))
            )

        # ── 3. Insertion des ports et services ───────────────
        # Disponible uniquement pour le scan "Audit Services"
        for p in result.get("ports", []):
            cursor.execute(
                "INSERT INTO scan_ports "
                "(scan_id, host, port, proto, state, "
                "service, version) "
                "VALUES (%s, %s, %s, %s, %s, %s, %s)",
                (scan_id,
                 _couper(p.get("host"), 63),
                 p.get("port"),
                 _couper(p.get("proto"), 15),
                 _couper(p.get("state"), 31),
                 _couper(p.get("service"), 63),
                 _couper(p.get("version"), 127))
            )

        # ── 4. Insertion des vulnérabilités ──────────────────
        # Détectées via les scripts NSE de Nmap (--script vuln)
        # Critère : présence de "VULNERABLE" ou "CVE" dans
        # la sortie du script NSE
        for v in result.get("vulns", []):
            cursor.execute(
                "INSERT INTO scan_vulns "
                "(scan_id, cve, host, details) "
                "VALUES (%s, %s, %s, %s)",
                (scan_id,
                 _couper(v.get("cve"), 127),
                 _couper(v.get("host"), 127),
                 v.get("details"))
            )

        # Validation de la transaction
        conn.commit()
        return scan_id

    finally:
        cursor.close()
        conn.close()


def get_user_scans(user_id):
    """
    Retourne la liste des scans d'un utilisateur.

    Utilise un LEFT JOIN avec scan_hosts pour calculer le
    nombre d'hôtes trouvés (nb_hosts) sans charger les détails
    complets — optimisation pour l'affichage de l'historique.

    Paramètres :
        user_id (int) : identifiant de l'utilisateur

    Retourne :
        list[dict] : liste de scans triée du plus récent
                     au plus ancien. Chaque dict contient :
                     id, type, target, created_at, nb_hosts
    """
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        cursor.execute(
            """
            SELECT s.id,
                   s.type,
                   s.target,
                   s.created_at,
                   COUNT(h.id) AS nb_hosts
            FROM scans s
            -- LEFT JOIN pour inclure les scans sans hôtes
            LEFT JOIN scan_hosts h ON h.scan_id = s.id
            WHERE s.user_id = %s
            GROUP BY s.id, s.type, s.target, s.created_at
            ORDER BY s.created_at DESC
            """,
            (user_id,)
        )
        return cursor.fetchall()
    finally:
        cursor.close()
        conn.close()


def get_scan_detail(scan_id, user_id):
    """
    Retourne le résultat complet d'un scan depuis la base.

    Reconstruit la même structure dict que NetworkScanner.run()
    pour permettre l'affichage dans ResultsView et l'export PDF
    sans modifier le code de ces modules.

    Paramètres :
        scan_id (int) : identifiant du scan à charger
        user_id (int) : propriétaire du scan (aucun autre n'y accède)

    Retourne :
        dict : résultat complet avec clés :
               type, target, date, hosts, ports, vulns
        None : si le scan n'existe pas ou appartient à un autre
    """
    conn = get_connection()
    cursor = conn.cursor(dictionary=True)
    try:
        # Métadonnées principales du scan
        cursor.execute(
            "SELECT * FROM scans WHERE id = %s AND user_id = %s",
            (scan_id, user_id))
        scan = cursor.fetchone()
        if not scan:
            return None  # Scan introuvable

        # Hôtes associés à ce scan
        cursor.execute(
            "SELECT * FROM scan_hosts WHERE scan_id = %s",
            (scan_id,))
        hosts = cursor.fetchall()

        # Ports/services associés à ce scan
        cursor.execute(
            "SELECT * FROM scan_ports WHERE scan_id = %s",
            (scan_id,))
        ports = cursor.fetchall()

        # Vulnérabilités associées à ce scan
        cursor.execute(
            "SELECT * FROM scan_vulns WHERE scan_id = %s",
            (scan_id,))
        vulns = cursor.fetchall()

        # Reconstruction de la structure standard
        return {
            "type":   scan["type"],
            "target": scan["target"],
            "date":   str(scan["created_at"]),
            "hosts":  hosts,
            "ports":  ports,
            "vulns":  vulns,
        }
    finally:
        cursor.close()
        conn.close()


def delete_scan(scan_id, user_id):
    """
    Supprime définitivement un scan et toutes ses données liées.

    La suppression en cascade (ON DELETE CASCADE définie en SQL)
    supprime automatiquement les enregistrements dans
    scan_hosts, scan_ports et scan_vulns.

    Paramètres :
        scan_id (int) : identifiant du scan à supprimer
        user_id (int) : propriétaire du scan (aucun autre ne le supprime)
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "DELETE FROM scans WHERE id = %s AND user_id = %s",
            (scan_id, user_id))
        conn.commit()
    finally:
        cursor.close()
        conn.close()


def update_user(user_id, new_username=None, new_password_hash=None):
    """
    Met à jour le profil d'un utilisateur (username et/ou mot de passe).

    Seuls les champs fournis (non None) sont modifiés.
    L'unicité du nouveau username est garantie par la contrainte
    UNIQUE en base — une exception est levée si déjà pris.

    Paramètres :
        user_id           (int) : identifiant de l'utilisateur à modifier
        new_username      (str) : nouveau nom d'utilisateur (optionnel)
        new_password_hash (str) : nouveau hash PBKDF2-SHA256 (optionnel)

    Retourne :
        bool : True si au moins une ligne a été modifiée, False sinon

    Lève :
        Exception : si le nouveau username est déjà utilisé
    """
    fields = []
    values = []

    if new_username is not None:
        fields.append("username = %s")
        values.append(new_username)

    if new_password_hash is not None:
        fields.append("password_hash = %s")
        values.append(new_password_hash)

    if not fields:
        return False  # Rien à mettre à jour

    values.append(user_id)

    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            f"UPDATE users SET {', '.join(fields)} WHERE id = %s",
            tuple(values)
        )
        conn.commit()
        return cursor.rowcount > 0
    finally:
        cursor.close()
        conn.close()

def get_password_hash(user_id):
    """
    Récupère le hash du mot de passe actuel d'un utilisateur.

    Paramètres :
        user_id (int) : identifiant de l'utilisateur

    Retourne :
        str ou None : le password_hash, ou None si l'utilisateur n'existe pas
    """
    conn = get_connection()
    cursor = conn.cursor()
    try:
        cursor.execute(
            "SELECT password_hash FROM users WHERE id = %s",
            (user_id,)
        )
        row = cursor.fetchone()
        return row[0] if row else None
    finally:
        cursor.close()
        conn.close()