"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from gui.sidebar import Sidebar
from gui.scan_view import ScanView
from gui.results_view import ResultsView
from gui.history_view import HistoryView
from gui.profile_view import ProfileView


class MainView(tk.Frame):
    """
    Vue principale de CyberPyAudit, affichée après connexion réussie.

    Organise l'interface en deux zones côte à côte :
      - Gauche : Sidebar rétractable (navigation + déconnexion)
      - Droite : Zone de contenu (ScanView, ResultsView, HistoryView)

    Une seule vue est visible à la fois dans la zone de contenu.
    MainView joue le rôle de contrôleur : il reçoit les événements
    des vues enfants et orchestre les transitions entre elles.

    Args:
        parent    : widget parent (le conteneur de App).
        colors    : dictionnaire COLORS de app.py.
        user      : dict utilisateur connecté (id, username, email, …).
        on_logout : callback appelé pour retourner à LoginView.
    """

    def __init__(self, parent, colors: dict, user: dict, on_logout):
        super().__init__(parent, bg=colors["bg"])
        self.pack(fill="both", expand=True)

        self.C         = colors
        self.user      = user
        self.on_logout = on_logout

        # Dernier résultat de scan reçu depuis ScanView ou HistoryView.
        # Partagé en mémoire pour l'afficher dans ResultsView sans re-requête DB.
        self._current_result = None

        self._build()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Instancie la sidebar et les trois vues de contenu."""

        # ── Sidebar ──────────────────────────────────────────
        # on_navigate reçoit la clé de section ou "__logout__"
        self.sidebar = Sidebar(
            self,
            colors=self.C,
            on_navigate=self._navigate,
            user=self.user
        )
        self.sidebar.pack(side="left", fill="y")

        # ── Zone de contenu ──────────────────────────────────
        # Frame neutre qui accueille les vues ; une seule est visible à la fois.
        self.content = tk.Frame(self, bg=self.C["bg"])
        self.content.pack(side="left", fill="both", expand=True)

        # ── Instanciation des vues ───────────────────────────
        # Toutes les vues sont créées une seule fois et masquées/affichées
        # via pack_forget / pack — évite de recréer les widgets à chaque navigation.
        self.views = {}

        # ScanView : formulaire de scan + lancement asynchrone
        self.views["scan"] = ScanView(
            self.content, self.C,
            user=self.user,
            on_scan_done=self._on_scan_done      # callback fin de scan
        )

        # ResultsView : affichage tabulaire des résultats (hôtes, ports, vulns)
        self.views["results"] = ResultsView(
            self.content, self.C,
            user=self.user
        )

        # HistoryView : liste des scans passés de l'utilisateur
        self.views["history"] = HistoryView(
            self.content, self.C,
            user=self.user,
            on_load_result=self._on_load_from_history  # callback chargement
        )

        # ProfileView : modification du nom d'utilisateur et mot de passe
        self.views["profile"] = ProfileView(
            self.content, self.C,
            user=self.user,
            on_profile_updated=self._on_profile_updated
        )

        # Afficher l'onglet Scan par défaut au démarrage
        self._show("scan")

    # ── Navigation ───────────────────────────────────────────

    def _navigate(self, key: str):
        """Reçoit la clé de navigation depuis la Sidebar et agit en conséquence.
        
        Clé spéciale "__logout__" : déclenche la déconnexion via App.
        Toute autre clé : bascule vers la vue correspondante.

        Args:
            key : identifiant de la section ("scan", "results",
                  "history", ou "__logout__").
        """
        if key == "__logout__":
            self.on_logout()
            return
        self._show(key)

    def _show(self, key: str):
        """Masque toutes les vues et affiche uniquement celle demandée.
        
        Utilise pack_forget() pour masquer sans détruire les widgets,
        puis pack() pour rendre la vue cible visible.
        Synchronise aussi le bouton actif de la sidebar.

        Args:
            key : clé de la vue à afficher.
        """
        for k, view in self.views.items():
            view.pack_forget()
        self.views[key].pack(fill="both", expand=True)
        self.sidebar.set_active(key)

    # ── Callbacks inter-vues ─────────────────────────────────

    def _on_scan_done(self, result: dict):
        """Callback déclenché par ScanView à la fin d'un scan.
        
        Enchaîne trois actions :
          1. Mémorise le résultat dans _current_result.
          2. Envoie le résultat à ResultsView pour affichage immédiat.
          3. Rafraîchit HistoryView (le nouveau scan y apparaît).
          4. Bascule automatiquement vers ResultsView.

        Args:
            result : dict structuré renvoyé par scanner.py
                     (contient hosts, ports, vulns, scan_id, …).
        """
        self._current_result = result
        self.views["results"].display(result)
        self.views["history"].refresh()       # mise à jour liste historique
        self._show("results")
        self.sidebar.set_active("results")

    def _on_load_from_history(self, result: dict):
        """Callback déclenché par HistoryView quand l'utilisateur recharge un scan.
        
        Charge le résultat sélectionné dans ResultsView et y bascule,
        sans relancer de scan réseau.

        Args:
            result : dict du scan chargé depuis la base de données.
        """
        self._current_result = result
        self.views["results"].display(result)
        self._show("results")
        self.sidebar.set_active("results")


    def _on_profile_updated(self, updated_user: dict):
        """Callback déclenché par ProfileView après modification du profil.
        
        Met à jour self.user et rafraîchit le label username dans la sidebar.

        Args:
            updated_user : dict utilisateur avec les nouvelles valeurs.
        """
        self.user = updated_user
        # Rafraîchit le label "👤 username" en bas de la sidebar
        # (en respectant l'état ouvert ou replié)
        self.sidebar.user = updated_user
        self.sidebar._refresh_labels()
