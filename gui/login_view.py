"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

import tkinter as tk
from pathlib import Path
from auth import login, register

BASE_DIR = Path(__file__).resolve().parent.parent


class LoginView(tk.Frame):
    """
    Vue d'authentification de CyberPyAudit.

    Occupe toute la fenêtre et propose deux modes commutables :
      - "login"    : connexion avec email + mot de passe
      - "register" : inscription avec username + email + mot de passe

    Le passage d'un mode à l'autre recharge le formulaire sans
    recréer la frame parente (_render_form reconstruit uniquement
    les widgets de la carte centrale).

    Args:
        parent     : widget Tkinter parent (le conteneur de App).
        colors     : dictionnaire COLORS importé depuis app.py.
        on_success : callback appelé avec le dict utilisateur
                     une fois la connexion/inscription validée.
    """

    def __init__(self, parent, colors: dict, on_success):
        super().__init__(parent, bg=colors["bg"])
        self.pack(fill="both", expand=True)

        self.C          = colors
        self.on_success = on_success
        self._mode      = "login"   # mode actif : "login" ou "register"

        self._build()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        """Construit la mise en page fixe : bandeau gauche + zone formulaire droite.
        
        Appelé une seule fois à l'instanciation.
        Le formulaire lui-même est délégué à _render_form()
        pour pouvoir être reconstruit lors des changements de mode.
        """

        # ── Colonne gauche : bandeau décoratif bleu marine ───
        left = tk.Frame(self, bg=self.C["sidebar_bg"], width=420)
        left.pack(side="left", fill="y")
        left.pack_propagate(False)  # empêche le frame de se redimensionner selon ses enfants

        # Logo PNG centré dans le bandeau (fallback emoji si fichier absent)
        try:
            from tkinter import PhotoImage
            self._logo = PhotoImage(file=str(BASE_DIR / "logo.png")).subsample(7, 7)
            tk.Label(
                left, image=self._logo,
                bg=self.C["sidebar_bg"],
                borderwidth=0
            ).place(relx=0.5, rely=0.38, anchor="center")
        except Exception:
            # Fallback : icône cadenas si logo.png est introuvable
            tk.Label(
                left, text="🔒", font=("Georgia", 52),
                bg=self.C["sidebar_bg"], fg=self.C["accent"]
            ).place(relx=0.5, rely=0.35, anchor="center")

        # Nom de l'application
        tk.Label(
            left, text="CyberPyAudit",
            font=("Georgia", 22, "bold"),
            bg=self.C["sidebar_bg"], fg=self.C["white"]
        ).place(relx=0.5, rely=0.58, anchor="center")

        # Sous-titre descriptif
        tk.Label(
            left, text="Outil d'audit réseau",
            font=("Georgia", 11, "italic"),
            bg=self.C["sidebar_bg"], fg=self.C["text_muted"]
        ).place(relx=0.5, rely=0.64, anchor="center")

        # ── Colonne droite : zone du formulaire ──────────────
        right = tk.Frame(self, bg=self.C["bg"])
        right.pack(side="left", fill="both", expand=True)

        # Carte blanche centrée qui contient les champs du formulaire
        self._card = tk.Frame(
            right, bg=self.C["white"],
            padx=48, pady=40,
            relief="flat", bd=0
        )
        self._card.place(relx=0.5, rely=0.5, anchor="center")

        self._render_form()

    def _render_form(self):
        """Reconstruit le formulaire dans la carte selon le mode actif.
        
        Détruit d'abord tous les widgets existants de la carte,
        puis recrée les champs adaptés au mode courant (login/register).
        Gère aussi le focus initial et la liaison de la touche Entrée.
        """
        # Nettoyage des widgets précédents avant reconstruction
        for w in self._card.winfo_children():
            w.destroy()

        C = self.C

        # ── Titre dynamique selon le mode ────────────────────
        title = "Connexion" if self._mode == "login" else "Créer un compte"
        tk.Label(
            self._card, text=title,
            font=("Georgia", 20, "bold"),
            bg=C["white"], fg=C["text"]
        ).grid(row=0, column=0, columnspan=2, pady=(0, 24), sticky="w")

        row = 1

        # ── Champ username (mode inscription uniquement) ─────
        if self._mode == "register":
            tk.Label(
                self._card, text="Nom d'utilisateur",
                font=("Georgia", 10), bg=C["white"], fg=C["text_muted"]
            ).grid(row=row, column=0, columnspan=2, sticky="w", pady=(0, 4))
            row += 1

            self._entry_username = self._make_entry(self._card, row)
            row += 1  # +1 supplémentaire absorbé par le séparateur dans _make_entry

        # ── Champ email ──────────────────────────────────────
        tk.Label(
            self._card, text="Adresse email",
            font=("Georgia", 10), bg=C["white"], fg=C["text_muted"]
        ).grid(row=row, column=0, columnspan=2, sticky="w", pady=(8, 4))
        row += 1

        self._entry_email = self._make_entry(self._card, row)
        row += 1

        # ── Champ mot de passe ───────────────────────────────
        tk.Label(
            self._card, text="Mot de passe",
            font=("Georgia", 10), bg=C["white"], fg=C["text_muted"]
        ).grid(row=row, column=0, columnspan=2, sticky="w", pady=(8, 4))
        row += 1

        # show="●" masque les caractères saisis
        self._entry_password = self._make_entry(self._card, row, show="●")
        row += 1

        # ── Zone message feedback (erreur / succès) ──────────
        # StringVar mis à jour par _set_msg() après chaque tentative
        self._msg_var = tk.StringVar()
        self._msg_lbl = tk.Label(
            self._card, textvariable=self._msg_var,
            font=("Georgia", 9), bg=C["white"], fg=C["danger"],
            wraplength=280  # retour à la ligne automatique si message long
        )
        self._msg_lbl.grid(row=row, column=0, columnspan=2,
                           pady=(10, 0), sticky="w")
        row += 1

        # ── Bouton de soumission principal ───────────────────
        btn_text = "Se connecter" if self._mode == "login" else "Créer le compte"
        btn = tk.Button(
            self._card, text=btn_text,
            font=("Georgia", 11, "bold"),
            bg=C["accent"], fg=C["white"],
            activebackground=C["accent_dark"],
            activeforeground=C["white"],
            relief="flat", cursor="hand2",
            width=28, pady=8,
            command=self._submit
        )
        btn.grid(row=row, column=0, columnspan=2, pady=(16, 8))
        row += 1

        # ── Lien de bascule entre les modes ─────────────────
        switch_text = (
            "Pas encore de compte ?  Créer un compte"
            if self._mode == "login"
            else "Déjà un compte ?  Se connecter"
        )
        link = tk.Label(
            self._card, text=switch_text,
            font=("Georgia", 9, "underline"),
            bg=C["white"], fg=C["accent"],
            cursor="hand2"
        )
        link.grid(row=row, column=0, columnspan=2, pady=(0, 4))
        link.bind("<Button-1>", lambda e: self._switch_mode())

        # ── Focus et raccourci clavier ───────────────────────
        # Place le focus sur le premier champ logique selon le mode
        if self._mode == "register":
            self._entry_username.focus()
        else:
            self._entry_email.focus()

        # Entrée soumet le formulaire depuis n'importe quel champ
        self.winfo_toplevel().bind("<Return>", lambda e: self._submit())

    # ── Helpers ──────────────────────────────────────────────

    def _make_entry(self, parent, row, show=""):
        """Crée un champ Entry stylisé avec un séparateur visuel en dessous.
        
        Le séparateur (frame de hauteur 1px) simule une bordure inférieure
        dans le style "material design" sans utiliser relief ni bd.

        Args:
            parent : widget parent (self._card).
            row    : ligne de la grille où insérer le champ.
            show   : caractère de masquage (ex. "●" pour mot de passe).

        Returns:
            tk.Entry : le widget Entry prêt à l'emploi.
        """
        entry = tk.Entry(
            parent,
            font=("Georgia", 11),
            bg=self.C["bg"],
            fg=self.C["text"],
            insertbackground=self.C["accent"],  # couleur du curseur de saisie
            relief="flat", bd=0,
            width=32,
            show=show
        )
        entry.grid(row=row, column=0, columnspan=2,
                   ipady=8, padx=2, sticky="ew")

        # Liseré bleu sous le champ (séparateur visuel)
        sep = tk.Frame(parent, bg=self.C["border"], height=1)
        sep.grid(row=row + 1, column=0, columnspan=2,
                 sticky="ew", padx=2)

        return entry

    def _set_msg(self, text: str, color: str = None):
        """Met à jour le label de feedback avec un message et une couleur.
        
        Args:
            text  : message à afficher.
            color : couleur hex du texte (défaut : rouge danger).
        """
        self._msg_var.set(text)
        self._msg_lbl.configure(fg=color or self.C["danger"])

    def _switch_mode(self):
        """Bascule entre le mode login et register, puis recharge le formulaire."""
        self._mode = "register" if self._mode == "login" else "login"
        self._render_form()

    # ── Actions ──────────────────────────────────────────────

    def _submit(self):
        """Redirige la soumission vers la méthode adaptée au mode actif."""
        if self._mode == "login":
            self._do_login()
        else:
            self._do_register()

    def _do_login(self):
        """Récupère les champs, appelle login() et traite le résultat.
        
        En cas de succès : affiche un message vert puis déclenche
        on_success(user) après 400 ms (laisse le temps de lire le message).
        En cas d'échec : affiche le message d'erreur renvoyé par auth.py.
        """
        email    = self._entry_email.get().strip()
        password = self._entry_password.get()

        res = login(email, password)
        if res["success"]:
            self._set_msg("Connexion réussie !", self.C["success"])
            # Délai court pour que l'utilisateur voie le message avant la transition
            self.after(400, lambda: self.on_success(res["user"]))
        else:
            self._set_msg(res["error"])

    def _do_register(self):
        """Récupère les champs, appelle register() et traite le résultat.
        
        En cas de succès : affiche un message vert et bascule
        automatiquement vers le mode login après 800 ms.
        En cas d'échec : affiche le message d'erreur renvoyé par auth.py.
        """
        username = self._entry_username.get().strip()
        email    = self._entry_email.get().strip()
        password = self._entry_password.get()

        res = register(username, email, password)
        if res["success"]:
            self._set_msg(
                "Compte créé ! Vous pouvez vous connecter.",
                self.C["success"]
            )
            # Redirection automatique vers login après lecture du message
            self.after(800, self._switch_mode)
        else:
            self._set_msg(res["error"])

    def destroy(self):
        """Retire le binding global avant la destruction de la vue."""
        try:
            self.winfo_toplevel().unbind("<Return>")
        except Exception:
            pass
        super().destroy()