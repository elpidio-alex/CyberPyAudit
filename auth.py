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
#   - Stockage     : "iterations:sel_hex:hash_hex" dans la colonne
#                    password_hash de la table users
#
# Aucun mot de passe n'est jamais stocké en clair.
# =============================================================

import hashlib
import hmac
import os
import re
from db import create_user, get_user_by_email, get_user_by_username, update_user

# Recommandation OWASP pour PBKDF2-HMAC-SHA256
ITERATIONS = 600_000
# Comptes créés avant ce réglage (hash au format "sel:hash")
ITERATIONS_ANCIENNES = 100_000

FORMAT_EMAIL = re.compile(r"[^@\s]+@[^@\s]+\.[^@\s]+")


# =============================================================
# FONCTIONS INTERNES (privées — non exportées)
# =============================================================

def _hash_password(password: str) -> str:
    """
    Hash un mot de passe en clair avec PBKDF2-HMAC-SHA256.

    Processus :
        1. Génération d'un sel aléatoire de 32 octets
        2. Dérivation de clé avec ITERATIONS itérations SHA-256
        3. Encodage en hexadécimal
        4. Concaténation : "iterations:sel_hex:hash_hex"

    Le sel unique par mot de passe protège contre les attaques
    par tables arc-en-ciel (rainbow tables).

    Paramètres :
        password (str) : mot de passe en clair saisi par l'user

    Retourne :
        str : chaîne "iterations:sel_hex:hash_hex" à stocker en base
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
        ITERATIONS                  # Nombre d'itérations
    )

    # Format de stockage : "iterations:sel_hex:hash_hex"
    return f"{ITERATIONS}:{salt.hex()}:{key.hex()}"


def _verify_password(password: str, stored_hash: str) -> bool:
    """
    Vérifie qu'un mot de passe en clair correspond au hash stocké.

    Processus :
        1. Extraction du sel depuis stored_hash
        2. Recalcul du hash avec le même sel et les mêmes params
        3. Comparaison du hash recalculé avec le hash stocké

    Paramètres :
        password    (str) : mot de passe saisi par l'utilisateur
        stored_hash (str) : hash stocké en base "iterations:sel_hex:hash_hex"

    Retourne :
        bool : True si le mot de passe est correct, False sinon
    """
    try:
        # Séparation du sel et du hash
        *prefixe, salt_hex, key_hex = stored_hash.split(":")
        iterations = int(prefixe[0]) if prefixe else ITERATIONS_ANCIENNES

        # Reconversion du sel de hex vers bytes
        salt = bytes.fromhex(salt_hex)

        # Recalcul du hash avec les mêmes paramètres
        key = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt,
            iterations
        )

        # Comparaison sécurisée des deux hash
        return hmac.compare_digest(key.hex(), key_hex)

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
    if not FORMAT_EMAIL.fullmatch(email):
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
    try:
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

    Note sécurité : email inconnu et mauvais mot de passe donnent le
    même message, pour ne pas révéler quels emails ont un compte.

    Paramètres :
        email    (str) : adresse email saisie
        password (str) : mot de passe en clair saisi

    Retourne :
        dict : {"success": True,  "user": {id, username, email}}
            ou {"success": False, "error": str}
    """
    # ── Nettoyage des entrées ────────────────────────────────
    email    = email.strip().lower()

    # ── Validation : champs non vides ───────────────────────
    if not email or not password:
        return {
            "success": False,
            "error": "Tous les champs sont obligatoires."
        }

    # ── Recherche de l'utilisateur en base ──────────────────
    try:
        user = get_user_by_email(email)
    except ConnectionError as e:
        # Sans ce retour, un MySQL éteint laisserait l'écran muet
        return {"success": False, "error": str(e)}

    # Avant, les espaces autour du mot de passe étaient supprimés à
    # l'inscription : on accepte encore ces comptes.
    stored_hash = user["password_hash"] if user else ""
    if not user or not (
        _verify_password(password, stored_hash)
        or (password != password.strip()
            and _verify_password(password.strip(), stored_hash))
    ):
        return {
            "success": False,
            "error": "Email ou mot de passe incorrect."
        }

    # Ancien hash : on le renforce, le mot de passe étant connu ici
    if not stored_hash.startswith(f"{ITERATIONS}:"):
        try:
            update_user(user["id"], new_password_hash=_hash_password(password))
        except Exception:
            pass  # la connexion reste valable, on réessaiera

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