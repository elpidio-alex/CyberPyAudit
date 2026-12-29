"""
Date : 08/07/2026
Auteur : Elpidio Alexis AMOUSSOU
Email : amoussouelpidioalexis@gmail.com

"""
# =============================================================
# scanner.py — Module de scan réseau
# CyberPyAudit — Outil d'audit réseau
# =============================================================
# Ce module encapsule les appels à Nmap via la bibliothèque
# python-nmap. Il expose trois types de scans réseau :
#
#   1. Host Discovery        : détection des hôtes actifs
#   2. OS Fingerprinting     : identification des systèmes
#   3. Audit Services & Vuln : ports, services, vulnérabilités
#
# Chaque scan retourne un dictionnaire standardisé compatible
# avec db.save_scan(), ResultsView.display() et export_pdf().
#
# Prérequis système :
#   - Nmap installé sur le système (https://nmap.org)
#   - Droits administrateur pour OS Fingerprinting et Audit
#
# Protocoles réseau utilisés :
#   - ICMP  : ping sweep (Host Discovery)
#   - TCP   : détection de ports et services
#   - UDP   : selon les scripts NSE activés
# =============================================================

import nmap
import re
import sys
import os

# ── Correction du PATH Windows ──────────────────────────────
# Sur Windows, Nmap n'est pas toujours dans le PATH système.
# On l'ajoute manuellement si nécessaire pour que python-nmap
# puisse trouver l'exécutable nmap.exe.
if sys.platform == "win32":
    for _dossier in (r"C:\Program Files (x86)\Nmap", r"C:\Program Files\Nmap"):
        if os.path.isdir(_dossier) and _dossier not in os.environ["PATH"]:
            os.environ["PATH"] += os.pathsep + _dossier


# Une cible part telle quelle sur la ligne de commande de Nmap, souvent
# lancé en administrateur : « --script=... » ou « -iL fichier » y seraient
# interprétés comme des options. Seuls IP, plages, CIDR et noms passent.
RE_CIBLE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_.:*,/-]*")
LONGUEUR_MAX_CIBLE = 100


def valider_cible(cible: str) -> str:
    """Retourne la cible nettoyée, ou lève ValueError si elle est invalide."""
    elements = cible.split()
    if not elements or not all(RE_CIBLE.fullmatch(e) for e in elements):
        raise ValueError(
            "Cible invalide. Exemples : 192.168.1.10, 192.168.1.0/24, serveur.local")
    cible = " ".join(elements)
    if len(cible) > LONGUEUR_MAX_CIBLE:
        raise ValueError(f"Cible trop longue ({LONGUEUR_MAX_CIBLE} caractères maximum).")
    return cible


def signale_vulnerabilite(sortie: str) -> bool:
    """
    True si la sortie d'un script NSE signale une vulnérabilité.
    « State: NOT VULNERABLE » contient aussi le mot VULNERABLE, et cite
    la CVE testée : ce cas doit être écarté en premier.
    """
    reste = sortie.replace("NOT VULNERABLE", "")
    if "VULNERABLE" in reste:
        return True
    return "CVE" in reste and "NOT VULNERABLE" not in sortie



# =============================================================
# CLASSE PRINCIPALE
# =============================================================

class NetworkScanner:
    """
    Encapsule les trois types de scans Nmap de CyberPyAudit.

    Attributs :
        nm  (nmap.PortScanner) : instance du scanner Nmap
        log (callable)         : fonction de log pour la console
                                 Tkinter (thread-safe via after())

    Utilisation :
        scanner = NetworkScanner(log_callback=ma_fonction_log)
        result  = scanner.run("Host Discovery", "192.168.1.0/24")
    """

    def __init__(self, log_callback=None):
        """
        Initialise le scanner Nmap.

        Paramètres :
            log_callback (callable) : fonction appelée avec un
                message str à chaque étape du scan.
                Si None, les logs sont ignorés (lambda vide).
        """
        # Instance du scanner Nmap (python-nmap)
        try:
            self.nm = nmap.PortScanner()
        except nmap.PortScannerError as e:
            raise RuntimeError(
                "Nmap introuvable. Installez-le depuis https://nmap.org "
                f"puis réessayez. Détail : {e}")

        # Callback de log — lambda vide si non fourni
        self.log = log_callback or (lambda msg: None)


    # =========================================================
    # SCAN 1 — HOST DISCOVERY
    # =========================================================

    def host_discovery(self, target: str) -> dict:
        """
        Détecte les hôtes actifs sur le réseau cible.

        Argument Nmap : -sn (Ping Scan)
            - Envoie des paquets ICMP Echo Request (ping)
            - N'analyse PAS les ports ouverts
            - Rapide et discret — idéal pour cartographier
              un réseau sans déclencher les IDS

        Informations collectées par hôte :
            - ip       : adresse IPv4
            - hostname : nom DNS résolu (ou "-")
            - status   : "up" ou "down"
            - mac      : adresse MAC (couche liaison)
            - vendor   : fabricant de la carte réseau

        Modèle OSI impliqué :
            - Couche 3 (Réseau)  : ICMP / IP
            - Couche 2 (Liaison) : ARP pour la résolution MAC

        Paramètres :
            target (str) : IP, plage CIDR ou hostname
                           ex: "192.168.1.0/24", "10.0.0.1"

        Retourne :
            dict : {type, target, hosts, ports=[], vulns=[]}
        """
        self.log(f"[*] Découverte d'hôtes sur {target}...")

        # Lancement du scan ping sweep
        self.nm.scan(hosts=target, arguments="-sn")

        hosts = []
        for h in self.nm.all_hosts():
            # Construction du dict d'informations de l'hôte
            info = {
                "ip":       h,
                "hostname": self.nm[h].hostname() or "-",
                "status":   self.nm[h].state(),
                # Adresse MAC depuis le dict "addresses" Nmap
                "mac":      self.nm[h]["addresses"].get("mac", "-"),
                "vendor":   "-",
            }

            # Extraction du fabricant (OUI de l'adresse MAC)
            # Nmap résout le fabricant via sa base de données OUI
            if "vendor" in self.nm[h] and self.nm[h]["vendor"]:
                info["vendor"] = list(
                    self.nm[h]["vendor"].values())[0]

            hosts.append(info)
            self.log(f"  -> {h} ({info['status']})")

        self.log(f"[+] {len(hosts)} hôte(s) trouvé(s).")

        # Structure de retour standardisée
        # ports et vulns sont vides : ce scan ne les analyse pas
        return {
            "type":   "Host Discovery",
            "target": target,
            "hosts":  hosts,
            "ports":  [],
            "vulns":  [],
        }


    # =========================================================
    # SCAN 2 — OS FINGERPRINTING
    # =========================================================

    def os_fingerprint(self, target: str) -> dict:
        """
        Identifie les systèmes d'exploitation des hôtes cibles.

        Argument Nmap : -O (OS Detection)
            - Analyse les réponses TCP/IP (TTL, taille fenêtre,
              flags TCP, options IP...) pour identifier l'OS
            - Utilise la base de données d'empreintes OS de Nmap
            - Retourne un score de confiance (accuracy %)

        ⚠ Nécessite des privilèges root/administrateur car
          l'envoi de paquets TCP SYN bruts requiert des droits
          sur la socket réseau.

        Informations collectées :
            - Même structure que host_discovery
            - Le champ "vendor" est réutilisé pour stocker
              le nom de l'OS détecté (osmatch[0]["name"])

        Modèle OSI impliqué :
            - Couche 4 (Transport)  : TCP (analyse des flags)
            - Couche 3 (Réseau)     : IP (TTL, options)

        Paramètres :
            target (str) : IP ou plage CIDR cible

        Retourne :
            dict : {type, target, hosts, ports=[], vulns=[]}
        """
        self.log(f"[*] OS Fingerprinting sur {target}...")

        # Lancement du scan de détection d'OS
        self.nm.scan(hosts=target, arguments="-O")

        hosts = []
        for h in self.nm.all_hosts():
            os_name = "-"

            # Extraction du premier match OS (le plus probable)
            # osmatch est une liste triée par score de confiance
            # osmatch[0] → OS le plus probable
            if "osmatch" in self.nm[h] and self.nm[h]["osmatch"]:
                os_name = self.nm[h]["osmatch"][0]["name"]

            info = {
                "ip":       h,
                "hostname": self.nm[h].hostname() or "-",
                "status":   self.nm[h].state(),
                "mac":      self.nm[h]["addresses"].get("mac", "-"),
                # "vendor" réutilisé pour afficher l'OS détecté
                # dans le tableau de ResultsView (colonne Fabricant/OS)
                "vendor":   os_name,
            }
            hosts.append(info)
            self.log(f"  -> {h} : {os_name}")

        self.log(f"[+] {len(hosts)} hôte(s) analysé(s).")

        return {
            "type":   "OS Fingerprinting",
            "target": target,
            "hosts":  hosts,
            "ports":  [],
            "vulns":  [],
        }


    # =========================================================
    # SCAN 3 — AUDIT SERVICES & VULNÉRABILITÉS
    # =========================================================

    def services_and_vulns(self, target: str) -> dict:
        """
        Scan complet des services et détection de vulnérabilités.

        Arguments Nmap : -sV --script vuln
            - -sV : Version Detection
                → Envoie des sondes sur les ports ouverts
                → Identifie le service et sa version exacte
                → ex: "Apache httpd 2.4.49"

            - --script vuln : Scripts NSE de vulnérabilités
                → NSE = Nmap Scripting Engine (Lua)
                → Exécute ~100 scripts de détection de vulnérabilités
                → Détecte CVE connus, misconfigurations, services
                   non patchés (EternalBlue, Shellshock, etc.)
                → Critère de détection : présence de "VULNERABLE"
                   ou "CVE" dans la sortie du script

        ⚠ Nécessite des privilèges root/administrateur.
        ⚠ Peut être long selon la taille du réseau cible.
        ⚠ Peut déclencher des alertes IDS/IPS.

        Modèle OSI impliqué :
            - Couche 7 (Application) : identification des services
            - Couche 4 (Transport)   : TCP SYN scan des ports
            - Couche 3 (Réseau)      : IP

        Paramètres :
            target (str) : IP ou plage CIDR cible

        Retourne :
            dict : {type, target, hosts, ports, vulns}
                   ports : liste de dicts
                           {host, port, proto, state,
                            service, version}
                   vulns : liste de dicts
                           {cve, host, details}
                           (uniquement si VULNERABLE/CVE détecté)
        """
        self.log(
            f"[*] Audit services & vulnérabilités sur {target}...")

        # Lancement du scan complet
        self.nm.scan(hosts=target, arguments="-sV --script vuln")

        hosts, ports, vulns = [], [], []

        for h in self.nm.all_hosts():

            # ── Enregistrement de l'hôte ─────────────────────
            hosts.append({
                "ip":       h,
                "hostname": self.nm[h].hostname() or "-",
                "status":   self.nm[h].state(),
                "mac":      self.nm[h]["addresses"].get("mac", "-"),
                "vendor":   "-",
            })

            # ── Scripts exécutés sur l'hôte, hors port ───────
            # C'est là que se trouvent les smb-vuln-* (EternalBlue...)
            for script in self.nm[h].get("hostscript", []):
                output = script.get("output", "")
                if signale_vulnerabilite(output):
                    vulns.append({
                        "cve":     script.get("id", ""),
                        "host":    h,
                        "details": output.strip()[:2000],
                    })

            # ── Analyse des protocoles (tcp, udp...) ─────────
            for proto in self.nm[h].all_protocols():

                # Itération sur chaque port détecté
                for port, data in self.nm[h][proto].items():

                    # ── Enregistrement du port/service ────────
                    ports.append({
                        "host":    h,
                        "port":    port,
                        "proto":   proto,
                        # État du port : open, closed, filtered
                        "state":   data.get("state",   "-"),
                        # Nom du service (http, ssh, ftp...)
                        "service": data.get("name",    "-"),
                        # Version : concaténation product+version
                        # ex: "OpenSSH 8.9p1"
                        "version": (
                            f"{data.get('product', '')} "
                            f"{data.get('version', '')}".strip()
                            or "-"
                        ),
                    })

                    # ── Détection des vulnérabilités NSE ──────
                    # La sortie des scripts NSE est dans data["script"]
                    # Clé = nom du script, Valeur = sortie texte
                    for script_name, output in \
                            data.get("script", {}).items():

                        # Critère : "VULNERABLE" ou "CVE" dans
                        # la sortie — indicateur de vulnérabilité
                        if signale_vulnerabilite(output):
                            vulns.append({
                                # Nom du script NSE (ex: vuln-ms17-010)
                                "cve":     script_name,
                                # Hôte:port concerné
                                "host":    f"{h}:{port}",
                                # Premiers 2000 caractères de la sortie
                                # (troncature pour éviter les entrées
                                #  trop longues en base de données)
                                "details": output.strip()[:2000],
                            })

            self.log(
                f"  -> {h} : {len(ports)} port(s) analysé(s)")

        self.log(
            f"[+] Terminé — {len(hosts)} hôte(s), "
            f"{len(ports)} port(s), "
            f"{len(vulns)} vulnérabilité(s)."
        )

        return {
            "type":   "Audit Services & Vulnérabilités",
            "target": target,
            "hosts":  hosts,
            "ports":  ports,
            "vulns":  vulns,
        }


    # =========================================================
    # DISPATCHER
    # =========================================================

    def run(self, scan_type: str, target: str) -> dict:
        """
        Point d'entrée unique — lance le scan approprié.

        Appelé par ScanView après validation de la saisie.
        Redirige vers la méthode correspondante selon scan_type.

        Paramètres :
            scan_type (str) : type de scan sélectionné dans l'UI
                              Valeurs acceptées :
                              - "Host Discovery"
                              - "OS Fingerprinting"
                              - "Audit Services & Vulnérabilités"
            target    (str) : cible IP ou plage CIDR

        Retourne :
            dict : résultat standardisé du scan

        Lève :
            ValueError : si scan_type est inconnu
        """
        target = valider_cible(target)

        if scan_type == "Host Discovery":
            return self.host_discovery(target)

        elif scan_type == "OS Fingerprinting":
            return self.os_fingerprint(target)

        elif scan_type == "Audit Services & Vulnérabilités":
            return self.services_and_vulns(target)

        else:
            raise ValueError(
                f"Type de scan inconnu : {scan_type}")