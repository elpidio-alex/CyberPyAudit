"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from tkinter import ttk
from pathlib import Path
from gui.login_view import LoginView
from gui.main_view import MainView

# ── Palette globale ─────────────────────────────────────────
# Dictionnaire centralisé des couleurs utilisées dans toute l'interface.
# Chaque module gui importe COLORS depuis app.py pour rester cohérent.
COLORS = {
    "bg":           "#F0F4F8",   # fond principal blanc bleuté
    "sidebar_bg":   "#1A2C4E",   # bleu marine foncé
    "accent":       "#2563EB",   # bleu vif
    "accent_dark":  "#1D4ED8",   # bleu hover
    "accent_light": "#DBEAFE",   # bleu très clair
    "white":        "#FFFFFF",
    "text":         "#1E293B",   # texte principal
    "text_muted":   "#64748B",   # texte atténué
    "text_sidebar": "#FFFFFF",   # texte sidebar
    "border":       "#CBD5E1",   # bordures
    "danger":       "#DC2626",   # rouge suppression
    "danger_light": "#FEE2E2",   # rouge clair
    "success":      "#16A34A",   # vert succès
    "row_a":        "#F0F4F8",   # ligne paire tableau
    "row_b":        "#DBEAFE",   # ligne impaire tableau
}

BASE_DIR = Path(__file__).resolve().parent.parent


class App(tk.Tk):
    """
    Fenêtre racine de l'application CyberPyAudit.

    Hérite de tk.Tk — il ne doit exister qu'une seule instance.
    Rôle : initialiser la fenêtre, charger les ressources graphiques
    (icône, logo), et orchestrer la navigation entre les deux vues
    principales : LoginView (authentification) et MainView (application).
    """

    def __init__(self):
        super().__init__()
        self.title("CyberPyAudit")
        self.geometry("1280x800")       # taille initiale au lancement
        self.minsize(1050, 680)         # taille minimale redimensionnable
        self.configure(bg=COLORS["bg"])

        # Le thème natif de Windows ignore la couleur de fond des en-têtes de
        # tableaux : leur texte blanc y devenait illisible
        ttk.Style(self).theme_use("clam")

        # ── Icône Windows ────────────────────────────────────
        # Affichée dans la barre des tâches et la barre de titre.
        # Silencieux si le fichier est absent (environnement sans icône).
        try:
            self.iconbitmap(str(BASE_DIR / "logo.ico"))
        except Exception:
            pass

        # ── Logo PNG (barre de titre) ────────────────────────
        # Chargé et réduit via subsample pour l'affichage optionnel.
        # Stocké dans self._logo_img pour éviter le garbage collection Tkinter.
        try:
            from tkinter import PhotoImage
            self._logo_img = PhotoImage(file=str(BASE_DIR / "logo.png"))
            self._logo_img = self._logo_img.subsample(8, 8)
        except Exception:
            pass

        # ── État utilisateur ─────────────────────────────────
        # Stocke le dict renvoyé par la DB après connexion réussie.
        # Vaut None tant que personne n'est connecté.
        self.current_user = None

        # ── Conteneur principal ──────────────────────────────
        # Frame neutre qui occupe toute la fenêtre.
        # _clear() détruit ses enfants à chaque changement de vue.
        self.container = tk.Frame(self, bg=COLORS["bg"])
        self.container.pack(fill="both", expand=True)

        # Démarrage sur la page de connexion
        self._show_login()

    # ── Navigation ───────────────────────────────────────────

    def _clear(self):
        """Détruit tous les widgets enfants du conteneur principal.
        
        Appelé avant chaque changement de vue pour libérer la mémoire
        et éviter l'accumulation de widgets invisibles.
        """
        for widget in self.container.winfo_children():
            widget.destroy()

    def _show_login(self):
        """Instancie et affiche la LoginView dans le conteneur.
        
        Passe le callback on_success pour être notifié quand
        l'utilisateur se connecte ou s'inscrit avec succès.
        """
        self._clear()
        LoginView(self.container, COLORS, on_success=self._on_login_success)

    def _on_login_success(self, user: dict):
        """Callback déclenché par LoginView après authentification réussie.
        
        Args:
            user (dict): données de l'utilisateur connecté
                         (id, username, email, …) issues de la DB.
        
        Mémorise l'utilisateur et bascule vers MainView.
        """
        self.current_user = user
        self._clear()
        MainView(self.container, COLORS, user=user, on_logout=self._on_logout)

    def _on_logout(self):
        """Callback déclenché par MainView quand l'utilisateur se déconnecte.
        
        Réinitialise l'état et retourne à la page de connexion.
        """
        self.current_user = None
        self._show_login()