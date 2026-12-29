"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from tkinter import ttk
import threading
from datetime import datetime
from scanner import NetworkScanner
from db import save_scan


class ScanView(tk.Frame):
    """
    Vue Scan de CyberPyAudit — configuration et lancement des scans réseau.

    Propose trois types de scans via un menu déroulant, un champ cible
    (IP simple ou plage CIDR), une barre de progression indéterminée
    pendant l'exécution, et une console de logs en temps réel.

    Le scan est exécuté dans un thread daemon pour ne pas bloquer
    l'interface Tkinter (mainloop). Les mises à jour UI depuis le thread
    passent toutes par self.after(0, …) pour rester thread-safe.

    Args:
        parent       : widget parent (zone de contenu de MainView).
        colors       : dictionnaire COLORS de app.py.
        user         : dict utilisateur connecté (doit contenir 'id').
        on_scan_done : callback(result: dict) appelé dans le thread
                       principal une fois le scan terminé et sauvegardé.
    """

    # Types de scans disponibles, dans l'ordre d'affichage du menu
    SCAN_TYPES = [
        "Host Discovery",
        "OS Fingerprinting",
        "Audit Services & Vulnérabilités",
    ]

    def __init__(self, parent, colors: dict, user: dict, on_scan_done):
        super().__init__(parent, bg=colors["bg"])

        self.C            = colors
        self.user         = user
        self.on_scan_done = on_scan_done

        self._build()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Construit l'ensemble de la vue : header, carte config, progressbar, console."""
        C = self.C

        # ── En-tête bleu marine ──────────────────────────────
        # Hauteur fixe via pack_propagate(False) pour un bandeau constant.
        header = tk.Frame(self, bg=C["sidebar_bg"], height=56)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header, text="🔍  Nouveau scan",
            font=("Georgia", 15, "bold"),
            bg=C["sidebar_bg"], fg=C["white"]
        ).pack(side="left", padx=24, pady=14)

        # ── Corps principal ──────────────────────────────────
        body = tk.Frame(self, bg=C["bg"])
        body.pack(fill="both", expand=True, padx=32, pady=24)

        # ── Carte de configuration ───────────────────────────
        # Fond blanc, padding interne via padx/pady du Frame.
        card = tk.Frame(body, bg=C["white"], padx=28, pady=24)
        card.pack(fill="x")

        tk.Label(
            card, text="Configuration du scan",
            font=("Georgia", 13, "bold"),
            bg=C["white"], fg=C["text"]
        ).grid(row=0, column=0, columnspan=2, sticky="w", pady=(0, 20))

        # ── Sélecteur de type de scan ────────────────────────
        tk.Label(
            card, text="Type de scan",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).grid(row=1, column=0, sticky="w", pady=(0, 4))

        self._scan_type_var = tk.StringVar(value=self.SCAN_TYPES[0])

        # OptionMenu Tkinter pur (pas ttk.Combobox) pour respecter la contrainte du projet.
        opt = tk.OptionMenu(card, self._scan_type_var, *self.SCAN_TYPES)
        opt.configure(
            font=("Georgia", 11),
            bg=C["white"], fg=C["text"],
            activebackground=C["accent_light"],
            activeforeground=C["text"],
            relief="flat",
            highlightthickness=1,
            highlightbackground=C["border"],
            width=34,
            anchor="w"
        )
        # Style du menu déroulant (liste des options)
        opt["menu"].configure(
            font=("Georgia", 11),
            bg=C["white"], fg=C["text"],
            activebackground=C["accent"],
            activeforeground=C["white"]
        )
        opt.grid(row=2, column=0, sticky="w", pady=(0, 16))

        # ── Champ cible ──────────────────────────────────────
        tk.Label(
            card, text="Cible (IP ou plage)",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).grid(row=3, column=0, sticky="w", pady=(0, 4))

        self._target_entry = tk.Entry(
            card,
            font=("Georgia", 11),
            bg=C["bg"], fg=C["text"],
            insertbackground=C["accent"],   # couleur du curseur de saisie
            relief="flat", bd=0, width=38
        )
        # Valeur par défaut : réseau local commun
        self._target_entry.insert(0, "192.168.1.0/24")
        self._target_entry.grid(row=4, column=0, sticky="w", ipady=8)

        # Séparateur visuel sous le champ cible
        tk.Frame(card, bg=C["border"], height=1).grid(
            row=5, column=0, sticky="ew", pady=(2, 16))

        # ── Bouton de lancement ──────────────────────────────
        # Désactivé pendant le scan pour empêcher les lancements multiples.
        self._scan_btn = tk.Button(
            card, text="▶   Lancer le scan",
            font=("Georgia", 11, "bold"),
            bg=C["accent"], fg=C["white"],
            activebackground=C["accent_dark"],
            activeforeground=C["white"],
            relief="flat", cursor="hand2",
            padx=24, pady=10,
            command=self._start_scan
        )
        self._scan_btn.grid(row=6, column=0, sticky="w")

        # ── Barre de progression indéterminée ────────────────
        # Mode "indeterminate" : animation continue sans pourcentage,
        # car la durée du scan nmap est imprévisible.
        style = ttk.Style()
        style.configure(
            "Blue.Horizontal.TProgressbar",
            troughcolor=C["border"],
            background=C["accent"],
            thickness=4
        )
        self._progress = ttk.Progressbar(
            body, style="Blue.Horizontal.TProgressbar",
            mode="indeterminate"
        )
        self._progress.pack(fill="x", pady=(16, 0))

        # ── Console de logs ──────────────────────────────────
        # Widget Text en lecture seule (state="disabled") avec fond sombre
        # pour rappeler un terminal. Écritures gérées par _log().
        tk.Label(
            body, text="Console",
            font=("Georgia", 10, "bold"),
            bg=C["bg"], fg=C["text_muted"]
        ).pack(anchor="w", pady=(16, 4))

        console_frame = tk.Frame(body, bg=C["white"])
        console_frame.pack(fill="both", expand=True)

        self._console = tk.Text(
            console_frame,
            font=("Courier New", 10),
            bg=C["sidebar_bg"], fg="#A8D8A8",    # texte vert clair style terminal
            insertbackground=C["white"],
            relief="flat", bd=0,
            state="disabled",                    # lecture seule par défaut
            wrap="word"
        )
        scrollbar = tk.Scrollbar(
            console_frame, command=self._console.yview,
            bg=C["border"]
        )
        self._console.configure(yscrollcommand=scrollbar.set)
        scrollbar.pack(side="right", fill="y")
        self._console.pack(fill="both", expand=True, padx=12, pady=10)

    # ── Scan ─────────────────────────────────────────────────

    def _start_scan(self):
        """Valide les champs, désactive l'UI et lance le scan dans un thread daemon.
        
        Le thread daemon se termine automatiquement si la fenêtre est fermée,
        évitant de bloquer le processus Python.
        """
        target    = self._target_entry.get().strip()
        scan_type = self._scan_type_var.get()

        if not target:
            self._log("⚠  Veuillez saisir une cible.")
            return

        # Désactivation du bouton pour éviter les lancements en parallèle
        self._scan_btn.configure(state="disabled", text="⏳  Scan en cours...")
        self._progress.start(12)    # vitesse d'animation de la progressbar

        self._log(f"\n{'─'*48}")
        self._log(f"  Démarrage : {scan_type} → {target}")
        self._log(f"{'─'*48}")

        # Lancement dans un thread séparé pour ne pas figer la mainloop Tkinter
        thread = threading.Thread(
            target=self._run_scan,
            args=(scan_type, target),
            daemon=True
        )
        thread.start()

    def _run_scan(self, scan_type: str, target: str):
        """Exécute le scan et la sauvegarde DB dans le thread secondaire.
        
        Toute interaction avec Tkinter passe par self.after(0, …)
        car Tkinter n'est pas thread-safe.

        Args:
            scan_type : type de scan sélectionné (ex. "Host Discovery").
            target    : adresse IP ou plage CIDR cible.
        """
        try:
            # Créé ici et non au démarrage : si Nmap manque, le reste de
            # l'application (historique, exports) doit rester utilisable
            scanner = NetworkScanner(log_callback=self._log)
            result = scanner.run(scan_type, target)
        except Exception as e:
            self._sur_principal(self._on_error, str(e))
            return
        result["date"] = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        try:
            save_scan(self.user["id"], result)              # persistance MySQL
        except Exception as e:
            # Un long scan ne doit pas être perdu parce que la base est
            # indisponible : on l'affiche, il reste exportable
            self._log(f"⚠  Scan non enregistré dans l'historique : {e}")
        self._sur_principal(self._on_done, result)

    def _sur_principal(self, fonction, *args):
        """
        Exécute fonction(*args) dans le thread principal. Sans effet si
        la vue a été fermée entre-temps (déconnexion pendant un scan).
        """
        def executer():
            if self.winfo_exists():
                fonction(*args)
        try:
            self.after(0, executer)
        except (RuntimeError, tk.TclError):
            pass

    def _on_done(self, result: dict):
        """Appelé dans le thread principal après un scan réussi.
        
        Réinitialise l'UI, logue le résumé et notifie MainView
        via le callback on_scan_done pour basculer vers ResultsView.

        Args:
            result : dict structuré retourné par NetworkScanner.run().
        """
        self._progress.stop()
        self._scan_btn.configure(state="normal", text="▶   Lancer le scan")
        self._log(f"\n✅  Scan terminé — {len(result['hosts'])} hôte(s) trouvé(s).")
        self.on_scan_done(result)

    def _on_error(self, err: str):
        """Appelé dans le thread principal en cas d'exception pendant le scan.
        
        Réinitialise l'UI et affiche le message d'erreur dans la console.

        Args:
            err : message d'erreur converti en str depuis l'exception.
        """
        self._progress.stop()
        self._scan_btn.configure(state="normal", text="▶   Lancer le scan")
        self._log(f"\n❌  Erreur : {err}")

    # ── Console ──────────────────────────────────────────────

    def _log(self, msg: str):
        """Écrit un message dans la console de logs de façon thread-safe.
        
        Passe systématiquement par self.after(0, _write) pour garantir
        que l'écriture dans le widget Text s'effectue dans le thread
        principal, même si _log est appelé depuis le thread de scan.

        Args:
            msg : ligne de texte à ajouter à la console.
        """
        def _write():
            self._console.configure(state="normal")
            self._console.insert("end", msg + "\n")
            self._console.see("end")                # auto-scroll vers le bas
            self._console.configure(state="disabled")
        self._sur_principal(_write)