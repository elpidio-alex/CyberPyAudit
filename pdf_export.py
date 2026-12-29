"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""

# =============================================================
# pdf_export.py — Génération de rapports PDF
# CyberPyAudit — Outil d'audit réseau
# =============================================================
# Ce module génère un rapport PDF structuré à partir du résultat
# d'un scan réseau. Il utilise la bibliothèque fpdf2.
#
# Structure du rapport généré :
#   1. En-tête  : bandeau bleu CyberPyAudit sur chaque page
#   2. Résumé   : date, utilisateur, type, cible, statistiques
#   3. Hôtes    : tableau de tous les hôtes détectés
#   4. Ports    : tableau des ports/services (si disponibles)
#   5. Vulnérab.: tableau des vulnérabilités (si détectées)
#   6. Pied     : numéro de page sur chaque page
#
# Palette couleurs (cohérente avec l'interface Tkinter) :
#   - Bleu marine #1A2C4E : en-têtes de tableaux, bandeau
#   - Bleu vif   #2563EB : titres de sections, labels
#   - Rouge      #DC2626 : lignes de vulnérabilités
#   - Gris clair #F0F4F8 : lignes paires des tableaux
#   - Gris moyen #CBD5E1 : lignes impaires des tableaux
# =============================================================

from fpdf import FPDF
from datetime import datetime
import os

# ── Palette de couleurs RGB ─────────────────────────────────
BLUE_DARK  = (26,  44,  78)   # #1A2C4E — bandeau / en-têtes
BLUE_MAIN  = (37,  99, 235)   # #2563EB — sections / labels
WHITE      = (255, 255, 255)   # #FFFFFF — texte sur fond sombre
GREY_LIGHT = (240, 244, 248)   # #F0F4F8 — lignes paires
GREY_ROW   = (203, 213, 225)   # #CBD5E1 — lignes impaires
TEXT_DARK  = (30,  41,  59)    # #1E293B — texte principal
RED        = (220,  38,  38)   # #DC2626 — vulnérabilités


# =============================================================
# HELPER — NETTOYAGE DES CARACTÈRES UNICODE
# =============================================================

def safe_text(text) -> str:
    """
    Nettoie une chaîne pour la rendre compatible avec l'encodage
    latin-1 utilisé par fpdf2 avec les polices Helvetica/Times.

    Remplace les caractères Unicode courants (tirets longs,
    guillemets typographiques, puces, etc.) par leurs équivalents
    ASCII, puis encode/décode en latin-1 pour éliminer tout
    caractère résiduel hors de la plage 0-255.

    Paramètres :
        text : valeur quelconque (sera convertie en str)

    Retourne :
        str : chaîne sûre pour fpdf2
    """
    if not isinstance(text, str):
        text = str(text)

    # Substitutions des caractères Unicode les plus fréquents
    replacements = {
        '\u2014': '-',   # tiret long      —
        '\u2013': '-',   # tiret moyen     -
        '\u2012': '-',   # tiret numérique -
        '\u2018': "'",   # guillemet '
        '\u2019': "'",   # guillemet '
        '\u201C': '"',   # guillemet "
        '\u201D': '"',   # guillemet "
        '\u2022': '*',   # puce            *
        '\u00B7': '.',   # point médian    .
        '\u2026': '...',  # points de suspension
        '\u00A0': ' ',   # espace insécable
    }
    for char, replacement in replacements.items():
        text = text.replace(char, replacement)

    # Fallback : supprime/remplace tout caractère hors latin-1
    return text.encode('latin-1', errors='replace').decode('latin-1')


# =============================================================
# CLASSE PDF PERSONNALISÉE
# =============================================================

class ScanPDF(FPDF):
    """
    Sous-classe de FPDF avec en-tête et pied de page
    personnalisés aux couleurs de CyberPyAudit.

    Les méthodes header() et footer() sont appelées
    automatiquement par fpdf2 à chaque nouvelle page.

    Attributs :
        logo_path (str) : chemin absolu vers logo.png (optionnel).
                          Si None ou fichier absent, le logo est ignoré.
    """

    # Chemin vers le logo PNG — à définir avant add_page()
    logo_path: str = None

    def header(self):
        """
        En-tête affiché en haut de chaque page du rapport.

        Composition :
            - Rectangle plein bleu marine (bandeau, 26mm de hauteur)
            - Logo PNG à gauche (14mm × 14mm, centré verticalement)
              si logo_path est défini et le fichier existe
            - Titre "CyberPyAudit - Rapport de scan" centré en blanc gras
        """
        # Bandeau bleu marine plein (légèrement plus haut pour loger le logo)
        self.set_fill_color(*BLUE_DARK)
        self.rect(0, 0, 210, 26, "F")

        # ── Logo à gauche ────────────────────────────────────
        if self.logo_path and os.path.isfile(self.logo_path):
            # Logo 14×14mm, centré verticalement dans le bandeau de 26mm
            self.image(self.logo_path, x=8, y=6, w=14, h=14)

        # ── Titre centré en blanc ────────────────────────────
        self.set_text_color(*WHITE)
        self.set_font("Helvetica", "B", 16)
        self.set_y(9)
        self.cell(
            0, 8,
            "CyberPyAudit - Rapport de scan",
            align="C"
        )
        self.ln(20)
        self.set_text_color(*TEXT_DARK)

    def footer(self):
        """
        Pied de page affiché en bas de chaque page.

        Affiche le numéro de page centré en gris italique.
        set_y(-12) positionne à 12mm du bas de la page.
        """
        self.set_y(-12)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(120, 120, 120)
        self.cell(
            0, 8,
            f"Page {self.page_no()}  -  CyberPyAudit",
            align="C"
        )


# =============================================================
# FONCTIONS INTERNES (helpers privés)
# =============================================================

def _section(pdf: ScanPDF, title: str):
    """
    Insère un titre de section avec bandeau bleu vif.

    Paramètres :
        pdf   (ScanPDF) : instance du document PDF en cours
        title (str)     : texte du titre de section
    """
    pdf.set_fill_color(*BLUE_MAIN)
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(0, 8, safe_text(f"  {title}"), ln=1, fill=True)
    pdf.set_text_color(*TEXT_DARK)
    pdf.ln(1)


def _table(pdf: ScanPDF, headers: list,
           rows: list,
           col_widths: list = None):
    """
    Génère un tableau structuré avec en-tête et lignes alternées.

    Paramètres :
        pdf        (ScanPDF) : instance du document PDF
        headers    (list)    : liste des titres de colonnes
        rows       (list)    : liste de listes de valeurs
        col_widths (list)    : largeurs en mm de chaque colonne.
                               Si None, toutes les colonnes ont
                               la même largeur (190/nb_colonnes).
                               La somme doit faire 190mm (A4 - marges).
    """
    # Largeurs par défaut : colonnes égales sur 190mm utilisables
    if col_widths is None:
        default_w = 190 / len(headers)
        col_widths = [default_w] * len(headers)

    # Nombre de caractères max par colonne selon la largeur
    # ~1 caractère ≈ 2.1mm en Helvetica 8pt
    def max_chars(w):
        return max(5, int(w / 2.1))

    # ── En-tête du tableau ───────────────────────────────────
    pdf.set_fill_color(*BLUE_DARK)
    pdf.set_text_color(*WHITE)
    pdf.set_font("Helvetica", "B", 8)
    for h, w in zip(headers, col_widths):
        pdf.cell(w, 7, safe_text(str(h)), border=1,
                 align="C", fill=True)
    pdf.ln()

    # ── Lignes de données ────────────────────────────────────
    pdf.set_font("Helvetica", "", 8)
    for i, row in enumerate(rows):
        pdf.set_fill_color(*(GREY_LIGHT if i % 2 == 0 else GREY_ROW))
        pdf.set_text_color(*TEXT_DARK)

        for val, w in zip(row, col_widths):
            # Troncature proportionnelle à la largeur de la colonne
            text = safe_text(str(val))[:max_chars(w)]
            pdf.cell(w, 6, text, border=1, fill=True)
        pdf.ln()

    pdf.ln(2)


def _info_line(pdf: ScanPDF, label: str, value: str):
    """
    Affiche une ligne de résumé de type "Label : Valeur".

    Paramètres :
        pdf   (ScanPDF) : instance du document PDF
        label (str)     : libellé (ex: "Type de scan :")
        value (str)     : valeur associée
    """
    pdf.set_font("Helvetica", "B", 10)
    pdf.set_text_color(*BLUE_MAIN)
    pdf.cell(50, 6, safe_text(label), ln=0)

    pdf.set_font("Helvetica", "", 10)
    pdf.set_text_color(*TEXT_DARK)
    pdf.cell(0, 6, safe_text(value), ln=1)


# =============================================================
# FONCTION PRINCIPALE
# =============================================================

def export_pdf(result: dict,
               filename: str,
               username: str = "",
               logo_path: str = "") -> str:
    """
    Génère le rapport PDF complet d'un résultat de scan.

    Paramètres :
        result    (dict) : résultat de scan (clés : type, target,
                           hosts, ports, vulns)
        filename  (str)  : chemin absolu du fichier .pdf à générer
        username  (str)  : nom de l'utilisateur connecté
        logo_path (str)  : chemin vers logo.png (optionnel)

    Retourne :
        str : chemin du fichier PDF généré (= filename)
    """
    # ── Initialisation du document ───────────────────────────
    pdf = ScanPDF()
    pdf.logo_path = logo_path or ""          # transmis au header()
    pdf.set_auto_page_break(auto=True, margin=15)
    pdf.add_page()

    # ── Section 1 : Résumé du scan ───────────────────────────
    _section(pdf, "Resume du scan")

    _info_line(pdf, "Date du scan :",
               result.get("date")
               or datetime.now().strftime("%Y-%m-%d %H:%M:%S"))
    _info_line(pdf, "Utilisateur :",
               username or "-")
    _info_line(pdf, "Type de scan :",
               result.get("type", "-"))
    _info_line(pdf, "Cible :",
               result.get("target", "-"))
    _info_line(pdf, "Hotes trouves :",
               str(len(result.get("hosts", []))))
    _info_line(pdf, "Ports analyses :",
               str(len(result.get("ports", []))))
    _info_line(pdf, "Vulnerabilites :",
               str(len(result.get("vulns", []))))
    pdf.ln(4)

    # ── Section 2 : Hôtes détectés ───────────────────────────
    _section(pdf, "Hotes detectes")
    hosts = result.get("hosts", [])

    if hosts:
        # IP:32  Hostname:42  Statut:18  MAC:38  Fabricant:60 = 190mm
        _table(
            pdf,
            ["IP", "Hostname", "Statut", "MAC", "Fabricant / OS"],
            [
                [h.get("ip",       "-"),
                 h.get("hostname", "-"),
                 h.get("status",   "-"),
                 h.get("mac",      "-"),
                 h.get("vendor",   "-")]
                for h in hosts
            ],
            col_widths=[32, 42, 18, 38, 60]
        )
    else:
        pdf.set_font("Helvetica", "I", 9)
        pdf.cell(0, 6, "  Aucun hote detecte.", ln=1)
        pdf.ln(2)

    # ── Section 3 : Ports / Services ─────────────────────────
    ports = result.get("ports", [])
    if ports:
        _section(pdf, "Ports / Services")
        # Hote:32  Port:14  Proto:14  Etat:18  Service:30  Version:82 = 190mm
        _table(
            pdf,
            ["Hote", "Port", "Proto",
             "Etat", "Service", "Version"],
            [
                [p.get("host",    "-"),
                 str(p.get("port", "-")),
                 p.get("proto",   "-"),
                 p.get("state",   "-"),
                 p.get("service", "-"),
                 p.get("version", "-")]
                for p in ports
            ],
            col_widths=[32, 14, 14, 18, 30, 82]
        )

    # ── Section 4 : Vulnérabilités détectées ─────────────────
    vulns = result.get("vulns", [])
    if vulns:
        _section(pdf, "Vulnerabilites detectees")
        # Un bloc par vulnérabilité : dans un tableau, les détails
        # étaient coupés à une cinquantaine de caractères
        for v in vulns:
            pdf.set_font("Helvetica", "B", 9)
            pdf.set_text_color(*RED)
            pdf.multi_cell(
                0, 6, safe_text(f"{v.get('cve') or '-'}  |  {v.get('host') or '-'}"),
                new_x="LMARGIN", new_y="NEXT")
            pdf.set_font("Helvetica", "", 8)
            pdf.set_text_color(*TEXT_DARK)
            pdf.multi_cell(
                0, 4, safe_text(v.get("details") or "-"),
                new_x="LMARGIN", new_y="NEXT")
            pdf.ln(2)

    # ── Génération du fichier PDF ────────────────────────────
    pdf.output(filename)
    return filename