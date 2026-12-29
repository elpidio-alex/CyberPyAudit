"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# gui/profile_view.py — Vue "Mon Profil"
# CyberPyAudit — Modification du nom d'utilisateur et mot de passe
# =============================================================

import tkinter as tk
from tkinter import messagebox
from db import update_user, get_password_hash
from auth import hash_password, verify_password


class ProfileView(tk.Frame):
    """
    Vue de gestion du profil utilisateur.

    Permet à l'utilisateur connecté de :
      - Modifier son nom d'utilisateur
      - Changer son mot de passe (avec vérification de l'ancien)

    Args:
        parent       : widget parent (zone de contenu de MainView).
        colors       : dictionnaire COLORS de app.py.
        user         : dict utilisateur connecté (id, username, email, …).
        on_profile_updated : callback(new_user: dict) appelé après
                             modification réussie pour mettre à jour
                             l'affichage sidebar.
    """

    def __init__(self, parent, colors: dict, user: dict, on_profile_updated):
        super().__init__(parent, bg=colors["bg"])

        self.C                  = colors
        self.user               = user
        self.on_profile_updated = on_profile_updated

        self._build()

    # ── Construction ─────────────────────────────────────────

    def _build(self):
        C = self.C

        # ── En-tête ──────────────────────────────────────────
        header = tk.Frame(self, bg=C["sidebar_bg"], height=56)
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header, text="👤  Mon Profil",
            font=("Georgia", 15, "bold"),
            bg=C["sidebar_bg"], fg=C["white"]
        ).pack(side="left", padx=24, pady=14)

        # ── Carte centrale ───────────────────────────────────
        card = tk.Frame(self, bg=C["white"], bd=0,
                        highlightbackground=C["border"],
                        highlightthickness=1)
        card.pack(padx=60, pady=40, fill="x")

        tk.Label(
            card, text="Modifier mes informations",
            font=("Georgia", 13, "bold"),
            bg=C["white"], fg=C["text"]
        ).pack(anchor="w", padx=24, pady=(20, 4))

        tk.Frame(card, bg=C["border"], height=1).pack(
            fill="x", padx=24, pady=(0, 16))

        # ── Champ : nom d'utilisateur ────────────────────────
        tk.Label(
            card, text="Nouveau nom d'utilisateur",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).pack(anchor="w", padx=24)

        self._username_var = tk.StringVar(value=self.user["username"])
        tk.Entry(
            card, textvariable=self._username_var,
            font=("Georgia", 11),
            bg=C["bg"], fg=C["text"],
            relief="flat",
            highlightbackground=C["border"],
            highlightthickness=1
        ).pack(fill="x", padx=24, pady=(4, 16), ipady=6)

        # ── Séparateur ───────────────────────────────────────
        tk.Frame(card, bg=C["border"], height=1).pack(
            fill="x", padx=24, pady=(0, 16))

        tk.Label(
            card, text="Changer le mot de passe",
            font=("Georgia", 13, "bold"),
            bg=C["white"], fg=C["text"]
        ).pack(anchor="w", padx=24, pady=(0, 4))

        # ── Champ : ancien mot de passe ──────────────────────
        tk.Label(
            card, text="Mot de passe actuel",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).pack(anchor="w", padx=24)

        self._old_pwd_var = tk.StringVar()
        tk.Entry(
            card, textvariable=self._old_pwd_var,
            show="•", font=("Georgia", 11),
            bg=C["bg"], fg=C["text"],
            relief="flat",
            highlightbackground=C["border"],
            highlightthickness=1
        ).pack(fill="x", padx=24, pady=(4, 12), ipady=6)

        # ── Champ : nouveau mot de passe ─────────────────────
        tk.Label(
            card, text="Nouveau mot de passe",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).pack(anchor="w", padx=24)

        self._new_pwd_var = tk.StringVar()
        tk.Entry(
            card, textvariable=self._new_pwd_var,
            show="•", font=("Georgia", 11),
            bg=C["bg"], fg=C["text"],
            relief="flat",
            highlightbackground=C["border"],
            highlightthickness=1
        ).pack(fill="x", padx=24, pady=(4, 12), ipady=6)

        # ── Champ : confirmation nouveau mot de passe ────────
        tk.Label(
            card, text="Confirmer le nouveau mot de passe",
            font=("Georgia", 10),
            bg=C["white"], fg=C["text_muted"]
        ).pack(anchor="w", padx=24)

        self._confirm_pwd_var = tk.StringVar()
        tk.Entry(
            card, textvariable=self._confirm_pwd_var,
            show="•", font=("Georgia", 11),
            bg=C["bg"], fg=C["text"],
            relief="flat",
            highlightbackground=C["border"],
            highlightthickness=1
        ).pack(fill="x", padx=24, pady=(4, 24), ipady=6)

        # ── Bouton Enregistrer ───────────────────────────────
        tk.Button(
            card, text="💾  Enregistrer les modifications",
            font=("Georgia", 11, "bold"),
            bg=C["accent"], fg=C["white"],
            activebackground=C["accent_dark"],
            activeforeground=C["white"],
            relief="flat", cursor="hand2",
            padx=20, pady=8,
            command=self._save
        ).pack(anchor="e", padx=24, pady=(0, 24))

    # ── Logique de sauvegarde ────────────────────────────────

    def _save(self):
        """
        Valide les champs et applique les modifications en base.

        Règles de validation :
          - Le username ne peut pas être vide.
          - Si un nouveau mot de passe est saisi :
              * L'ancien mot de passe doit être correct.
              * La confirmation doit correspondre au nouveau.
              * Le nouveau mot de passe doit faire au moins 6 caractères.
        """
        new_username = self._username_var.get().strip()
        old_pwd      = self._old_pwd_var.get()
        new_pwd      = self._new_pwd_var.get()
        confirm_pwd  = self._confirm_pwd_var.get()

        # ── Validation username ──────────────────────────────
        if not new_username:
            messagebox.showerror(
                "Erreur", "Le nom d'utilisateur ne peut pas être vide.")
            return

        # ── Validation mot de passe ──────────────────────────
        if len(new_username) < 3:
            messagebox.showerror(
                "Erreur", "Le nom d'utilisateur doit faire au moins 3 caractères.")
            return

        new_hash = None
        if new_pwd or old_pwd or confirm_pwd:
            # Vérification de l'ancien mot de passe
            try:
                current_hash = get_password_hash(self.user["id"]) or ""
            except Exception as e:
                messagebox.showerror("Erreur", str(e))
                return
            if not verify_password(current_hash, old_pwd):
                messagebox.showerror(
                    "Erreur", "Le mot de passe actuel est incorrect.")
                return

            if len(new_pwd) < 6:
                messagebox.showerror(
                    "Erreur",
                    "Le nouveau mot de passe doit contenir au moins 6 caractères.")
                return

            if new_pwd != confirm_pwd:
                messagebox.showerror(
                    "Erreur",
                    "La confirmation ne correspond pas au nouveau mot de passe.")
                return

            new_hash = hash_password(new_pwd)

        # ── Mise à jour en base ──────────────────────────────
        try:
            updated = update_user(
                self.user["id"],
                new_username=new_username if new_username != self.user["username"] else None,
                new_password_hash=new_hash
            )

            # Mise à jour du dict utilisateur en mémoire
            self.user["username"] = new_username

            messagebox.showinfo(
                "Succès", "Profil mis à jour avec succès !")

            # Notifier MainView pour rafraîchir la sidebar
            self.on_profile_updated(self.user)

            # Vider les champs mot de passe
            self._old_pwd_var.set("")
            self._new_pwd_var.set("")
            self._confirm_pwd_var.set("")

        except Exception as e:
            messagebox.showerror(
                "Erreur",
                f"Impossible de mettre à jour le profil :\n{e}")