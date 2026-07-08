"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# auth.py — Authentification des utilisateurs
# CyberPyAudit — Outil d'audit réseau
# =============================================================
# Ce module gère l'inscription et la connexion des utilisateurs.
#
# Sécurité du mot de passe :
#   - Algorithme : PBKDF2-HMAC-SHA256 (standard NIST)
#   - Sel aléatoire : 32 octets (os.urandom) par mot de passe
#   - Itérations   : 100 000 (recommandation OWASP 2023)
#   - Stockage     : "sel_hex:hash_hex" dans la colonne
#                    password_hash de la table users
#
# Aucun mot de passe n'est jamais stocké en clair.
# =============================================================

import hashlib
import os
from db import create_user, get_user_by_email, get_user_by_username


# =============================================================
# FONCTIONS INTERNES (privées — non exportées)
# =============================================================

def _hash_password(password: str) -> str:
    """
    Hash un mot de passe en clair avec PBKDF2-HMAC-SHA256.

    Processus :
        1. Génération d'un sel aléatoire de 32 octets
        2. Dérivation de clé avec 100 000 itérations SHA-256
        3. Encodage en hexadécimal
        4. Concaténation : "sel_hex:hash_hex"

    Le sel unique par mot de passe protège contre les attaques
    par tables arc-en-ciel (rainbow tables).

    Paramètres :
        password (str) : mot de passe en clair saisi par l'user

    Retourne :
        str : chaîne "sel_hex:hash_hex" à stocker en base
    """
    # Génération d'un sel cryptographiquement aléatoire
    salt = os.urandom(32)

    # Dérivation de clé PBKDF2 avec SHA-256
    # 100 000 itérations → rend les attaques par force brute
    # extrêmement coûteuses en temps de calcul
    key = hashlib.pbkdf2_hmac(
        "sha256",                   # Algorithme de hachage
        password.encode("utf-8"),   # Mot de passe encodé en bytes
        salt,                       # Sel aléatoire unique
        100_000                     # Nombre d'itérations
    )

    # Format de stockage : "sel_hex:hash_hex"
    return salt.hex() + ":" + key.hex()


def _verify_password(password: str, stored_hash: str) -> bool:
    """
    Vérifie qu'un mot de passe en clair correspond au hash stocké.

    Processus :
        1. Extraction du sel depuis stored_hash
        2. Recalcul du hash avec le même sel et les mêmes params
        3. Comparaison du hash recalculé avec le hash stocké

    Paramètres :
        password    (str) : mot de passe saisi par l'utilisateur
        stored_hash (str) : hash stocké en base "sel_hex:hash_hex"

    Retourne :
        bool : True si le mot de passe est correct, False sinon
    """
    try:
        # Séparation du sel et du hash
        salt_hex, key_hex = stored_hash.split(":")

        # Reconversion du sel de hex vers bytes
        salt = bytes.fromhex(salt_hex)

        # Recalcul du hash avec les mêmes paramètres
        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            100_000  # Doit être identique à _hash_password
        )

        # Comparaison sécurisée des deux hash
        return key.hex() == key_hex

    except Exception:
        # En cas de format invalide → mot de passe incorrect
        return False


# =============================================================
# FONCTIONS PUBLIQUES
# =============================================================

def register(username: str, email: str, password: str) -> dict:
    """
    Crée un nouveau compte utilisateur après validation.

    Validations effectuées (dans l'ordre) :
        1. Champs non vides
        2. Username ≥ 3 caractères
        3. Format email valide (présence de @ et .)
        4. Mot de passe ≥ 6 caractères
        5. Username non déjà utilisé (requête DB)
        6. Email non déjà utilisé (requête DB)

    Si toutes les validations passent :
        - Hash du mot de passe
        - Insertion en base via create_user()

    Paramètres :
        username (str) : nom d'utilisateur choisi
        email    (str) : adresse email
        password (str) : mot de passe en clair

    Retourne :
        dict : {"success": True,  "user_id": int}
            ou {"success": False, "error": str}
    """
    # ── Nettoyage des entrées ────────────────────────────────
    # strip() supprime les espaces en début/fin de chaîne
    username = username.strip()
    email    = email.strip().lower()  # email toujours en minuscules
    password = password.strip()

    # ── Validation 1 : champs obligatoires ──────────────────
    if not username or not email or not password:
        return {
            "success": False,
            "error": "Tous les champs sont obligatoires."
        }

    # ── Validation 2 : longueur du username ─────────────────
    if len(username) < 3:
        return {
            "success": False,
            "error": "Le nom d'utilisateur doit faire "
                     "au moins 3 caractères."
        }

    # ── Validation 3 : format email basique ─────────────────
    # Vérification minimale : présence de @ et d'un point
    if "@" not in email or "." not in email:
        return {
            "success": False,
            "error": "Adresse email invalide."
        }

    # ── Validation 4 : longueur du mot de passe ─────────────
    if len(password) < 6:
        return {
            "success": False,
            "error": "Le mot de passe doit faire "
                     "au moins 6 caractères."
        }

    # ── Validation 5 : unicité du username ──────────────────
    # Requête en base pour vérifier la disponibilité
    if get_user_by_username(username):
        return {
            "success": False,
            "error": "Ce nom d'utilisateur est déjà pris."
        }

    # ── Validation 6 : unicité de l'email ───────────────────
    if get_user_by_email(email):
        return {
            "success": False,
            "error": "Cette adresse email est déjà utilisée."
        }

    # ── Création du compte ───────────────────────────────────
    try:
        # Hash sécurisé du mot de passe avant stockage
        password_hash = _hash_password(password)

        # Insertion en base de données
        user_id = create_user(username, email, password_hash)

        return {"success": True, "user_id": user_id}

    except Exception as e:
        return {
            "success": False,
            "error": f"Erreur lors de la création du compte : {e}"
        }


def login(email: str, password: str) -> dict:
    """
    Vérifie les identifiants et authentifie l'utilisateur.

    Processus :
        1. Nettoyage et validation des champs
        2. Recherche de l'utilisateur par email en base
        3. Vérification du mot de passe par comparaison de hash
        4. Retour des informations publiques de l'utilisateur

    Note sécurité : en cas d'email introuvable ou de mauvais
    mot de passe, les messages d'erreur sont intentionnellement
    distincts pour aider l'utilisateur (contexte application
    interne — à unifier pour une app publique).

    Paramètres :
        email    (str) : adresse email saisie
        password (str) : mot de passe en clair saisi

    Retourne :
        dict : {"success": True,  "user": {id, username, email}}
            ou {"success": False, "error": str}
    """
    # ── Nettoyage des entrées ────────────────────────────────
    email    = email.strip().lower()
    password = password.strip()

    # ── Validation : champs non vides ───────────────────────
    if not email or not password:
        return {
            "success": False,
            "error": "Tous les champs sont obligatoires."
        }

    # ── Recherche de l'utilisateur en base ──────────────────
    user = get_user_by_email(email)
    if not user:
        return {
            "success": False,
            "error": "Aucun compte trouvé avec cet email."
        }

    # ── Vérification du mot de passe ────────────────────────
    # Comparaison du hash du mot de passe saisi avec le hash
    # stocké en base — le mot de passe en clair n'est jamais
    # comparé directement
    if not _verify_password(password, user["password_hash"]):
        return {
            "success": False,
            "error": "Mot de passe incorrect."
        }

    # ── Connexion réussie ────────────────────────────────────
    # Seules les données publiques sont retournées
    # (pas le password_hash ni created_at)

    return {
        "success": True,
        "user": {
            "id":       user["id"],
            "username": user["username"],
            "email":    user["email"],
        }
    }


# =============================================================
# WRAPPERS PUBLICS — utilisés par ProfileView
# =============================================================

def hash_password(password: str) -> str:
    """Wrapper public de _hash_password — utilisé par ProfileView."""
    return _hash_password(password)


def verify_password(stored_hash: str, password: str) -> bool:
    """Wrapper public de _verify_password — utilisé par ProfileView."""
    return _verify_password(password, stored_hash)