"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from tkinter import ttk, filedialog, messagebox
from pdf_export import export_pdf


class ResultsView(tk.Frame):
    """
    Vue Résultats de CyberPyAudit.

    Affiche le dernier scan effectué ou rechargé depuis l'historique,
    réparti en trois tableaux ttk.Treeview :
      - Hôtes détectés  (IP, hostname, statut, MAC, fabricant/OS)
      - Ports / Services (hôte, port, protocole, état, service, version)
      - Vulnérabilités   (CVE/script, hôte, détails)

    Les tableaux Hôtes et Ports sont disposés côte à côte via PanedWindow.
    Les Vulnérabilités occupent toute la largeur en dessous.

    Fournit aussi un bouton d'export PDF via fpdf2 (pdf_export.py).

    Args:
        parent : widget parent (zone de contenu de MainView).
        colors : dictionnaire COLORS de app.py.
        user   : dict utilisateur connecté (id, username, email, …).
                 Optionnel — si absent, le PDF affichera "-" comme utilisateur.
    """

    def __init__(self, parent, colors: dict, user: dict = None):
        super().__init__(parent, bg=colors["bg"])

        self.C               = colors
        self.user            = user or {}     # dict utilisateur (ou vide)
        self._current_result = None   # dernier résultat affiché (dict ou None)

        self._build()
        self._setup_styles()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Construit l'ensemble de la vue : header, résumé, tableaux."""
        C = self.C

        # ── En-tête bleu marine ──────────────────────────────
        header = tk.Frame(self, bg=C["sidebar_bg"], height=56)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header, text="📊  Résultats",
            font=("Georgia", 15, "bold"),
            bg=C["sidebar_bg"], fg=C["white"]
        ).pack(side="left", padx=24, pady=14)

        # Bouton export PDF, ancré à droite dans l'en-tête
        self._export_btn = tk.Button(
            header, text="⬇  Exporter PDF",
            font=("Georgia", 10, "bold"),
            bg=C["accent"], fg=C["white"],
            activebackground=C["accent_dark"],
            activeforeground=C["white"],
            relief="flat", cursor="hand2",
            padx=16, pady=6,
            command=self._export_pdf
        )
        self._export_btn.pack(side="right", padx=24, pady=10)

        # ── Barre de résumé ──────────────────────────────────
        # StringVar mise à jour par display() avec les métriques du scan.
        self._summary_var = tk.StringVar(value="Aucun résultat — lancez un scan.")
        summary_bar = tk.Frame(self, bg=C["accent_light"], pady=8)
        summary_bar.pack(fill="x")

        tk.Label(
            summary_bar, textvariable=self._summary_var,
            font=("Georgia", 10),
            bg=C["accent_light"], fg=C["text"]
        ).pack(side="left", padx=20)

        # ── Corps principal ──────────────────────────────────
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill="both", expand=True, padx=20, pady=16)

        # ── Ligne 1 : Hôtes + Ports côte à côte ─────────────
        # PanedWindow horizontal permet à l'utilisateur d'ajuster
        # la largeur relative des deux tableaux par glisser-déposer.
        top_pane = tk.PanedWindow(
            body, orient="horizontal",
            bg=C["bg"], sashwidth=6,
            sashrelief="flat"
        )
        top_pane.pack(fill="both", expand=True, pady=(0, 12))

        # Tableau Hôtes détectés
        hosts_frame = self._make_card(top_pane, "Hôtes détectés")
        self._tree_hosts = self._make_tree(
            hosts_frame,
            cols=("ip", "hostname", "status", "mac", "vendor"),
            headers=("IP", "Hostname", "Statut", "MAC", "Fabricant / OS"),
            widths=(120, 140, 70, 130, 140),
        )
        top_pane.add(hosts_frame, minsize=200)

        # Tableau Ports / Services
        ports_frame = self._make_card(top_pane, "Ports / Services")
        self._tree_ports = self._make_tree(
            ports_frame,
            cols=("host", "port", "proto", "state", "service", "version"),
            headers=("Hôte", "Port", "Proto", "État", "Service", "Version"),
            widths=(110, 60, 55, 70, 90, 130),
        )
        top_pane.add(ports_frame, minsize=200)

        # ── Ligne 2 : Vulnérabilités (pleine largeur) ────────
        vuln_frame = self._make_card(body, "Vulnérabilités détectées")
        vuln_frame.pack(fill="both", expand=True)

        self._tree_vulns = self._make_tree(
            vuln_frame,
            cols=("cve", "host", "details"),
            headers=("CVE / Script", "Hôte concerné", "Détails"),
            widths=(160, 130, 400),
            vuln=True    # active le style rouge "Vuln.Treeview"
        )

    # ── Styles ttk ───────────────────────────────────────────

    def _setup_styles(self):
        """Définit les deux styles ttk.Treeview utilisés dans la vue.
        
        - "Cyber.Treeview"  : style standard bleu/blanc pour Hôtes et Ports.
        - "Vuln.Treeview"   : style rouge pour la table Vulnérabilités,
                              attirant visuellement l'attention sur les risques.
        """
        C  = self.C
        st = ttk.Style()

        # Style standard — en-tête bleu marine, texte sombre
        st.configure("Cyber.Treeview",
                     font=("Georgia", 10),
                     rowheight=26,
                     background=C["white"],
                     foreground=C["text"],
                     fieldbackground=C["white"],
                     borderwidth=0)

        st.configure("Cyber.Treeview.Heading",
                     font=("Georgia", 10, "bold"),
                     background=C["sidebar_bg"],
                     foreground=C["white"],
                     relief="flat")

        # Ligne sélectionnée en bleu accent
        st.map("Cyber.Treeview",
               background=[("selected", C["accent"])],
               foreground=[("selected", C["white"])])

        # Style vulnérabilités — texte rouge, en-tête rouge
        st.configure("Vuln.Treeview",
                     font=("Georgia", 10),
                     rowheight=26,
                     background=C["white"],
                     foreground=C["danger"],
                     fieldbackground=C["white"],
                     borderwidth=0)

        st.configure("Vuln.Treeview.Heading",
                     font=("Georgia", 10, "bold"),
                     background=C["danger"],
                     foreground=C["white"],
                     relief="flat")

        # Ligne sélectionnée en rouge danger
        st.map("Vuln.Treeview",
               background=[("selected", C["danger"])],
               foreground=[("selected", C["white"])])

    # ── Helpers ──────────────────────────────────────────────

    def _make_card(self, parent, title: str) -> tk.Frame:
        """Crée une carte blanche avec un bandeau titre en bleu clair.
        
        Args:
            parent : widget parent (body ou top_pane).
            title  : texte affiché dans le bandeau titre de la carte.

        Returns:
            tk.Frame : la carte (sans tableau — le tableau est ajouté par _make_tree).
        """
        card = tk.Frame(parent, bg=self.C["white"])

        tk.Label(
            card, text=title,
            font=("Georgia", 11, "bold"),
            bg=self.C["accent_light"],
            fg=self.C["text"],
            anchor="w", padx=12, pady=6
        ).pack(fill="x")

        return card

    def _make_tree(self, parent, cols, headers,
                   widths, vuln=False, height=10) -> ttk.Treeview:
        """Crée un ttk.Treeview stylisé avec scrollbar verticale et alternance de couleurs.
        
        Args:
            parent  : widget parent (une carte créée par _make_card).
            cols    : tuple d'identifiants de colonnes internes.
            headers : tuple de libellés affichés en en-tête.
            widths  : tuple de largeurs initiales en pixels par colonne.
            vuln    : si True, applique le style rouge "Vuln.Treeview".
            height  : nombre de lignes visibles avant défilement.

        Returns:
            ttk.Treeview : le tableau prêt à recevoir des données via insert().
        """
        style = "Vuln.Treeview" if vuln else "Cyber.Treeview"

        frame = tk.Frame(parent, bg=self.C["white"])
        frame.pack(fill="both", expand=True)

        tree = ttk.Treeview(
            frame, columns=cols,
            show="headings",    # masque la colonne fantôme "#0" de Treeview
            style=style,
            height=height
        )

        # Configuration des colonnes : libellé et largeur
        for col, header, width in zip(cols, headers, widths):
            tree.heading(col, text=header, anchor="w")
            tree.column(col, width=width, minwidth=40, anchor="w")

        # Tags pour l'alternance de couleur de fond des lignes (zébrage)
        tree.tag_configure("odd",  background=self.C["row_a"])
        tree.tag_configure("even", background=self.C["row_b"])

        # Scrollbar verticale liée au Treeview
        sb = ttk.Scrollbar(frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y")
        tree.pack(fill="both", expand=True)

        return tree

    # ── Affichage ────────────────────────────────────────────

    def display(self, result: dict):
        """Remplit les trois tableaux avec les données d'un scan.
        
        Vide d'abord le contenu existant, met à jour la barre de résumé,
        puis insère ligne par ligne les hôtes, ports et vulnérabilités.
        Utilise get() avec valeur par défaut "-" pour les champs manquants.

        Args:
            result : dict structuré contenant les clés :
                     'type', 'target', 'hosts', 'ports', 'vulns'.
        """
        self._current_result = result

        nb_h = len(result.get("hosts", []))
        nb_p = len(result.get("ports", []))
        nb_v = len(result.get("vulns", []))

        # Mise à jour de la barre de résumé avec les métriques du scan
        self._summary_var.set(
            f"  ▸  {result['type']}   |   "
            f"Cible : {result['target']}   |   "
            f"Hôtes : {nb_h}   |   "
            f"Ports : {nb_p}   |   "
            f"Vulnérabilités : {nb_v}"
        )

        # Vidage des trois tableaux avant rechargement
        for tree in (self._tree_hosts, self._tree_ports, self._tree_vulns):
            tree.delete(*tree.get_children())

        # Insertion des hôtes avec alternance de couleur pair/impair
        for i, h in enumerate(result.get("hosts", [])):
            tag = "odd" if i % 2 == 0 else "even"
            self._tree_hosts.insert(
                "", "end", tags=(tag,),
                values=(h.get("ip", "-"), h.get("hostname", "-"),
                        h.get("status", "-"), h.get("mac", "-"),
                        h.get("vendor", "-"))
            )

        # Insertion des ports
        for i, p in enumerate(result.get("ports", [])):
            tag = "odd" if i % 2 == 0 else "even"
            self._tree_ports.insert(
                "", "end", tags=(tag,),
                values=(p.get("host", "-"), p.get("port", "-"),
                        p.get("proto", "-"), p.get("state", "-"),
                        p.get("service", "-"), p.get("version", "-"))
            )

        # Insertion des vulnérabilités
        for i, v in enumerate(result.get("vulns", [])):
            tag = "odd" if i % 2 == 0 else "even"
            self._tree_vulns.insert(
                "", "end", tags=(tag,),
                values=(v.get("cve", "-"), v.get("host", "-"),
                        v.get("details", "-"))
            )

    # ── Export PDF ───────────────────────────────────────────

    def _export_pdf(self):
        """Ouvre une boîte de dialogue de sauvegarde et génère le rapport PDF.
        
        La génération est exécutée dans un thread séparé pour ne pas
        bloquer l'interface Tkinter. Un label "En cours…" est affiché
        pendant la génération, puis retiré à la fin.
        """
        if not self._current_result:
            messagebox.showwarning(
                "Aucun résultat",
                "Lancez d'abord un scan avant d'exporter."
            )
            return

        # Dialogue de sauvegarde — filtre sur les fichiers .pdf
        path = filedialog.asksaveasfilename(
            defaultextension=".pdf",
            filetypes=[("Fichier PDF", "*.pdf")],
            title="Enregistrer le rapport PDF"
        )
        if not path:
            return   # annulation par l'utilisateur

        import os, threading

        logo_path = os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "logo.png"
        )

        # ── Indicateur visuel "En cours…" ───────────────────
        self._export_btn.configure(state="disabled", text="⏳  Export en cours…")

        def _run():
            """Génération PDF dans un thread secondaire."""
            try:
                export_pdf(
                    self._current_result,
                    path,
                    username=self.user.get("username", "-"),
                    logo_path=logo_path
                )
                # Retour dans le thread principal via after()
                self.after(0, lambda: self._on_export_done(path, None))
            except Exception as e:
                # « e » disparaît à la fin du except, avant l'appel différé
                erreur = e
                self.after(0, lambda: self._on_export_done(path, erreur))

        threading.Thread(target=_run, daemon=True).start()

    def _on_export_done(self, path: str, error):
        """Appelé dans le thread principal à la fin de l'export."""
        # Restaure le bouton dans tous les cas
        self._export_btn.configure(state="normal", text="⬇  Exporter PDF")

        if error:
            messagebox.showerror("Erreur export", str(error))
        else:
            messagebox.showinfo(
                "Export réussi",
                f"Rapport enregistré :\n{path}"
            )