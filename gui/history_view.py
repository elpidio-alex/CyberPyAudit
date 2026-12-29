"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from tkinter import ttk, messagebox
from db import get_user_scans, get_scan_detail, delete_scan


class HistoryView(tk.Frame):
    """
    Vue Historique de CyberPyAudit.

    Affiche la liste paginée des scans effectués par l'utilisateur connecté,
    chargée depuis la base de données via get_user_scans().

    Fonctionnalités :
      - Tableau ttk.Treeview avec zébrage et scrollbar verticale.
      - Double-clic sur une ligne : recharge le scan dans ResultsView
        via le callback on_load_result.
      - Bouton "Supprimer ce scan" : supprime la ligne sélectionnée.
      - Bouton "Tout effacer" : supprime tout l'historique après confirmation.

    Args:
        parent         : widget parent (zone de contenu de MainView).
        colors         : dictionnaire COLORS de app.py.
        user           : dict utilisateur connecté (doit contenir 'id').
        on_load_result : callback(result: dict) appelé quand l'utilisateur
                         double-clique sur un scan pour le recharger.
    """

    def __init__(self, parent, colors: dict, user: dict, on_load_result):
        super().__init__(parent, bg=colors["bg"])

        self.C              = colors
        self.user           = user
        self.on_load_result = on_load_result

        self._build()
        self.refresh()   # chargement initial de l'historique

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Construit l'ensemble de la vue : header, tableau, boutons."""
        C = self.C

        # ── En-tête bleu marine ──────────────────────────────
        header = tk.Frame(self, bg=C["sidebar_bg"], height=56)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header, text="🕓  Historique des scans",
            font=("Georgia", 15, "bold"),
            bg=C["sidebar_bg"], fg=C["white"]
        ).pack(side="left", padx=24, pady=14)

        # Bouton "Tout effacer" — rouge pour signaler une action destructive
        tk.Button(
            header, text="🗑  Tout effacer",
            font=("Georgia", 10, "bold"),
            bg=C["danger"], fg=C["white"],
            activebackground="#B91C1C",
            activeforeground=C["white"],
            relief="flat", cursor="hand2",
            padx=16, pady=6,
            command=self._clear_all
        ).pack(side="right", padx=24, pady=10)

        # ── Instruction utilisateur ──────────────────────────
        tk.Label(
            self,
            text="Double-cliquez sur un scan pour recharger ses résultats.",
            font=("Georgia", 9, "italic"),
            bg=C["bg"], fg=C["text_muted"]
        ).pack(anchor="w", padx=24, pady=(10, 4))

        # ── Tableau historique ───────────────────────────────
        frame = tk.Frame(self, bg=C["white"])
        frame.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        # Style ttk spécifique à l'historique
        style = ttk.Style()
        style.configure("Hist.Treeview",
                        font=("Georgia", 10),
                        rowheight=28,
                        background=C["white"],
                        foreground=C["text"],
                        fieldbackground=C["white"],
                        borderwidth=0)
        style.configure("Hist.Treeview.Heading",
                        font=("Georgia", 10, "bold"),
                        background=C["sidebar_bg"],
                        foreground=C["white"],
                        relief="flat")
        # Ligne sélectionnée en bleu accent
        style.map("Hist.Treeview",
                  background=[("selected", C["accent"])],
                  foreground=[("selected", C["white"])])

        self._tree = ttk.Treeview(
            frame,
            columns=("date", "type", "target", "nb_hosts"),
            show="headings",    # masque la colonne fantôme "#0"
            style="Hist.Treeview"
        )

        # Définition des colonnes : id interne, libellé, largeur px
        headers = [
            ("date",     "Date",          160),
            ("type",     "Type de scan",  200),
            ("target",   "Cible",         160),
            ("nb_hosts", "Hôtes trouvés", 110),
        ]
        for col, label, width in headers:
            self._tree.heading(col, text=label, anchor="w")
            self._tree.column(col, width=width, minwidth=60, anchor="w")

        # Tags de zébrage pair/impair
        self._tree.tag_configure("odd",  background=C["row_a"])
        self._tree.tag_configure("even", background=C["row_b"])

        # Scrollbar verticale
        sb = ttk.Scrollbar(frame, orient="vertical", command=self._tree.yview)
        self._tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        self._tree.pack(fill="both", expand=True)

        # Double-clic sur une ligne → chargement du scan dans ResultsView
        self._tree.bind("<Double-1>", self._on_double_click)

        # ── Bouton suppression individuelle ──────────────────
        # Ancré à droite en bas du tableau
        tk.Button(
            self, text="🗑  Supprimer ce scan",
            font=("Georgia", 10),
            bg=C["bg"], fg=C["danger"],
            activebackground=C["danger_light"],
            activeforeground=C["danger"],
            relief="flat", cursor="hand2",
            padx=12, pady=6,
            command=self._delete_selected
        ).pack(anchor="e", padx=20, pady=(0, 12))

    # ── Données ──────────────────────────────────────────────

    def refresh(self):
        """Recharge l'historique depuis la base de données et repeuple le tableau.
        
        Appelé à l'instanciation et par MainView._on_scan_done()
        après chaque nouveau scan pour que la liste reste à jour.

        Reconstruit aussi self._scan_ids — liste parallèle au tableau
        qui associe chaque ligne à son scan_id MySQL, utilisée par
        _on_double_click() et _delete_selected().
        """
        self._tree.delete(*self._tree.get_children())
        self._scan_ids = []   # liste ordonnée des IDs correspondant aux lignes
        try:
            scans = get_user_scans(self.user["id"])
        except Exception as e:
            messagebox.showerror("Historique indisponible", str(e))
            return

        for i, s in enumerate(scans):
            tag = "odd" if i % 2 == 0 else "even"
            self._tree.insert(
                "", "end", tags=(tag,),
                values=(
                    str(s["created_at"]),
                    s["type"],
                    s["target"],
                    s["nb_hosts"]
                )
            )
            self._scan_ids.append(s["id"])

    # ── Interactions ─────────────────────────────────────────

    def _on_double_click(self, event):
        """Récupère le scan_id de la ligne double-cliquée et charge ses détails.
        
        Utilise self._tree.index(sel[0]) pour obtenir la position ordinale
        de la ligne et accéder à l'ID correspondant dans self._scan_ids.
        Délègue l'affichage à MainView via le callback on_load_result.
        """
        sel = self._tree.selection()
        if not sel:
            return

        idx     = self._tree.index(sel[0])    # position 0-based dans le tableau
        scan_id = self._scan_ids[idx]
        result  = get_scan_detail(scan_id, self.user["id"])    # requête DB : hôtes, ports, vulns

        if result:
            self.on_load_result(result)

    def _delete_selected(self):
        """Supprime le scan sélectionné après confirmation de l'utilisateur.
        
        Affiche un avertissement si aucune ligne n'est sélectionnée.
        Demande confirmation avant suppression définitive en DB.
        Rafraîchit le tableau après suppression.
        """
        sel = self._tree.selection()
        if not sel:
            messagebox.showwarning(
                "Aucune sélection",
                "Sélectionnez d'abord un scan à supprimer."
            )
            return

        if not messagebox.askyesno(
            "Confirmer",
            "Supprimer ce scan et toutes ses données ?"
        ):
            return   # annulation par l'utilisateur

        idx     = self._tree.index(sel[0])
        scan_id = self._scan_ids[idx]
        delete_scan(scan_id, self.user["id"])    # suppression en cascade dans scan_hosts, scan_ports, scan_vulns
        self.refresh()

    def _clear_all(self):
        """Supprime tout l'historique de l'utilisateur après double confirmation.
        
        Itère sur self._scan_ids pour supprimer chaque scan individuellement.
        Le message d'avertissement rappelle l'irréversibilité de l'action.
        Rafraîchit le tableau après suppression totale.
        """
        if not messagebox.askyesno(
            "Tout effacer",
            "Supprimer tout votre historique de scans ?\n"
            "Cette action est irréversible."
        ):
            return   # annulation par l'utilisateur

        for scan_id in self._scan_ids:
            delete_scan(scan_id, self.user["id"])

        self.refresh()