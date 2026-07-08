"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk


# Entrées du menu latéral : (clé de navigation, icône, libellé affiché)
# La clé est utilisée par on_navigate() pour identifier la section demandée.
NAV_ITEMS = [
    ("scan",      "🔍", "Scan"),
    ("results",   "📊", "Résultats"),
    ("history",   "🕓", "Historique"),
    ("profile",   "👤", "Mon Profil"),
]


class Sidebar(tk.Frame):
    """
    Menu latéral gauche rétractable de CyberPyAudit.

    Deux états visuels :
      - Ouvert  (OPEN_W  = 200px) : icône + libellé texte
      - Fermé   (CLOSED_W = 54px) : icône seule, centré

    Le bouton hamburger (☰) bascule entre les deux états.
    Le bouton actif est mis en surbrillance (couleur accent).

    Args:
        parent      : widget parent (MainView).
        colors      : dictionnaire COLORS de app.py.
        on_navigate : callback(key: str) appelé à chaque clic de navigation.
                      Clé spéciale "__logout__" déclenchée par le bouton déconnexion.
        user        : dict utilisateur connecté (doit contenir 'username').
    """

    OPEN_W   = 200   # largeur en pixels quand la sidebar est ouverte
    CLOSED_W = 54    # largeur en pixels quand la sidebar est fermée (icônes seules)

    def __init__(self, parent, colors: dict, on_navigate, user: dict):
        super().__init__(parent, bg=colors["sidebar_bg"],
                         width=self.OPEN_W)
        self.pack_propagate(False)  # empêche le Frame de se redimensionner selon ses enfants

        self.C           = colors
        self.on_navigate = on_navigate
        self.user        = user
        self._open       = True      # état courant : True = ouvert
        self._active     = "scan"    # clé de la section active par défaut
        self._btns       = {}        # dict {key: tk.Button} pour accès rapide

        self._build()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Construit tous les widgets de la sidebar (appelé une seule fois)."""
        C = self.C

        # ── Bouton hamburger (toggle ouvert/fermé) ───────────
        # Positionné en haut, occupe toute la largeur du frame.
        self._toggle_btn = tk.Button(
            self,
            text="☰",
            font=("Georgia", 14),
            bg=C["sidebar_bg"], fg=C["white"],
            activebackground=C["accent"],
            activeforeground=C["white"],
            relief="flat", bd=0,
            cursor="hand2",
            anchor="w", padx=12,
            command=self._toggle
        )
        self._toggle_btn.pack(fill="x", pady=(12, 4))

        # ── Séparateur horizontal sous le bouton hamburger ───
        tk.Frame(self, bg=C["accent"], height=1).pack(
            fill="x", padx=10, pady=(0, 10))

        # ── Boutons de navigation ────────────────────────────
        # Créés dynamiquement depuis NAV_ITEMS et stockés dans self._btns.
        # lambda k=key capture la valeur courante de key à chaque itération.
        for key, icon, label in NAV_ITEMS:
            btn = tk.Button(
                self,
                text=f"  {icon}  {label}",
                font=("Georgia", 11),
                bg=C["sidebar_bg"], fg=C["white"],
                activebackground=C["accent"],
                activeforeground=C["white"],
                relief="flat", bd=0,
                cursor="hand2",
                anchor="w", padx=8,
                pady=10,
                command=lambda k=key: self._navigate(k)
            )
            btn.pack(fill="x", pady=1)
            self._btns[key] = btn

        # ── Bas de sidebar : infos utilisateur + déconnexion ─
        # Ancré en bas avec side="bottom" pour rester visible peu importe
        # la hauteur de la fenêtre.
        bottom = tk.Frame(self, bg=C["sidebar_bg"])
        bottom.pack(side="bottom", fill="x", pady=12)

        # Séparateur au-dessus de la zone utilisateur
        tk.Frame(bottom, bg=C["accent"], height=1).pack(
            fill="x", padx=10, pady=(0, 10))

        # Label nom d'utilisateur connecté (avec avatar emoji)
        self._user_lbl = tk.Label(
            bottom,
            text=f"  👤  {self.user['username']}",
            font=("Georgia", 10),
            bg=C["sidebar_bg"], fg=C["white"],
            anchor="w"
        )
        self._user_lbl.pack(fill="x", padx=8, pady=(0, 6))

        # Bouton déconnexion — texte rouge pour signaler une action destructive
        self._logout_btn = tk.Button(
            bottom,
            text="  🚪  Déconnexion",
            font=("Georgia", 10),
            bg=C["sidebar_bg"], fg=C["danger"],
            activebackground=C["danger"],
            activeforeground=C["white"],
            relief="flat", bd=0,
            cursor="hand2",
            anchor="w", padx=8, pady=8,
            command=self._logout
        )
        self._logout_btn.pack(fill="x")

        # Appliquer la surbrillance initiale sur le bouton "scan"
        self._refresh_btns()

    # ── Toggle ouvert / fermé ─────────────────────────────────

    def _toggle(self):
        """Bascule la sidebar entre l'état ouvert et fermé.
        
        Modifie la largeur du Frame et met à jour tous les libellés.
        """
        self._open = not self._open
        w = self.OPEN_W if self._open else self.CLOSED_W
        self.configure(width=w)
        self._refresh_labels()

    def _refresh_labels(self):
        """Adapte le texte de tous les boutons à l'état ouvert/fermé.
        
        - Ouvert  : icône + libellé, aligné à gauche.
        - Fermé   : icône seule, centré (pas de texte pour gagner de la place).
        """
        for key, icon, label in NAV_ITEMS:
            btn = self._btns[key]
            if self._open:
                btn.configure(text=f"  {icon}  {label}", anchor="w", padx=8)
            else:
                btn.configure(text=f"{icon}", anchor="center", padx=0)

        if self._open:
            self._toggle_btn.configure(anchor="w", padx=12)
            self._user_lbl.configure(text=f"  👤  {self.user['username']}")
            self._logout_btn.configure(text="  🚪  Déconnexion", anchor="w", padx=8)
        else:
            # Mode fermé : icônes seules pour le toggle, user et logout
            self._toggle_btn.configure(anchor="center", padx=0)
            self._user_lbl.configure(text="👤")
            self._logout_btn.configure(text="🚪", anchor="center", padx=0)

    # ── Navigation ───────────────────────────────────────────

    def _navigate(self, key: str):
        """Enregistre la section active, rafraîchit les couleurs et notifie MainView.
        
        Args:
            key : clé de la section cliquée (ex. "scan", "results", "history").
        """
        self._active = key
        self._refresh_btns()
        self.on_navigate(key)

    def _refresh_btns(self):
        """Met à jour la couleur de fond des boutons selon la section active.
        
        Le bouton actif passe en accent (bleu vif).
        Les autres restent sur la couleur de fond de la sidebar.
        """
        for key, btn in self._btns.items():
            if key == self._active:
                btn.configure(bg=self.C["accent"],    fg=self.C["white"])
            else:
                btn.configure(bg=self.C["sidebar_bg"], fg=self.C["white"])

    def set_active(self, key: str):
        """Change la section active depuis l'extérieur (ex. MainView).
        
        Permet à MainView de synchroniser visuellement la sidebar
        sans déclencher de navigation (pas d'appel à on_navigate).

        Args:
            key : clé de la section à mettre en surbrillance.
        """
        self._active = key
        self._refresh_btns()

    # ── Déconnexion ──────────────────────────────────────────

    def _logout(self):
        """Affiche une boîte de confirmation avant de déclencher la déconnexion.
        
        Importation locale de messagebox pour éviter un import circulaire
        au niveau du module. Si confirmé, passe la clé "__logout__"
        à on_navigate() — MainView redirige alors vers App._on_logout().
        """
        from tkinter import messagebox
        if messagebox.askyesno(
            "Déconnexion",
            "Voulez-vous vraiment vous déconnecter ?"
        ):
            self.on_navigate("__logout__")