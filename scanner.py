#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# access-scan.py - Analysez le fichier access.log pour détecter les problèmes d'adresse IP.

import os
import re
import sys
import yaml
from collections import Counter

from pathlib import Path


# Source des données.
BASE_DIR = Path(__file__).resolve().parent
# Règles d’analyse
RULES_FILE = BASE_DIR / "rules.yaml"
# Données d’entraînement actuelles
LOG_FILE = BASE_DIR / "tests" / "tests.log"
# À remplacer une fois que la fusion via l'API sera disponible
# LOG_FILE = Path("/var/lib/detect-lab/merged.log")


# Chargement des règles
def load_rules(path=RULES_FILE):
    if not path.exists():
        return {}
    with path.open("r", encoding="utf-8") as handle:
        data = yaml.safe_load(handle)
    return data if isinstance(data, dict) else {}


# Ajouter des caractères d’échappement pour construire des variables d’expression régulière
def build_literal_pattern(patterns):
    cleaned = [p for p in (patterns or []) if p]
    if not cleaned:
        return None
    escaped = [re.escape(p) for p in cleaned]
    return re.compile("|".join(escaped))


def run_scanner(LOG_FILE_PATH, max_visits, window_seconds, allow_ips, ssh_bad_paths, other_ban_codes, bad_paths, bad_agents):
    """Examine les visites par adresse IP pour possible quarantaine.

    Lit, via une API sécurisée, des lignes de fichiers journaux correspondant
    au trafic vers plusieurs serveurs d’applications Web..

    Args:
        LOG_FILE_PATH  : Données d’entraînement actuelles.
        max_visits     : maximal numéro de visites
        window_seconds : Durant cette période 
        allow_ips      : Liste blanche d’adresses IP
        ssh_bad_paths  : Entraîne des bannissements SSH
        bad_paths      : Fichiers ou chemins masqués
        bad_agents     : Utilisation d’agents utilisateur vides

    Retours:
        Deux tableaux Bash contenant des adresses IP, destinés à être traités 
        par Fail2ban via une boucle « for » en Bash.
    """
    IMMEDIATE_FAILED_THRESHOLD = 0 # Limite d’accès aux fichiers masqués
    EXTENDED_FAILED_THRESHOLD  = max_visits # Limite d'alerte

    print("[*] Analyse des logs en cours (Ligne par ligne)...")

    # 2. SSH Regex ciblée pour attraper l'IP UNIQUEMENT lors d'un échec de connexion
    # S'adapte aux lignes contenant "Failed password" ou "rejected"
    ssh_brute_force_paths   = "|".join(ssh_bad_paths)
    # ssh_brute_force_paths = build_literal_pattern(ssh_bad_paths) 
    # # brute_force_pattern = re.compile(r"(?:" + ssh_brute_force_paths + ").*from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") #Auth.log
    # nginx Regex
    # # nginx_ip_pattern = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") #Nginx
    # Apache Regex - Format de journal combiné
    # Group 1 = IP, Group 2 = Request Method, Group 3 = URL Path, Group 4 = HTTP Status
    # # apache_regex = r'^(\S+) \S+ \S+ \[\S+ [+-]\d+\] "(\S+) (\S+) HTTP/\d\.\d" (\d{3})'
    # Mots-clés indiquant une phase de reconnaissance
    # Ne contient pas d'espaces dans l'User-Agent
    # par example : user_agent.strip() in ("", "-")
    hostile_keywords = build_literal_pattern(bad_paths)
    # Alternative pour nginx et Apache Regex
    MALICIOUS_REGEX = re.compile(
        rf'^([0-9a-fA-F.:]+)[^\s]*\s+.*?(?:{hostile_keywords})\b', 
        re.IGNORECASE
    )

    # Initialisation d'un compteur vide
    ip_counts = Counter()
    immediate_ban = Counter()

    try:
        # 3 & 4. Lecture ligne par ligne et comptage en temps réel
        with open(LOG_FILE_PATH, "r") as file:
            # print("DEBUG ssh_bad_paths : ", ssh_bad_paths)
            # print("DEBUG ssh_brute_force_paths : ", type(ssh_brute_force_paths), repr(ssh_brute_force_paths))
            patterns = [
                re.compile(r"(?:" + ssh_brute_force_paths + ").*from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"), # Auth.log
                re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})"), # Nginx
                re.compile(r'^(\S+) \S+ \S+ \[\S+ [+-]\d+\] "(\S+) (\S+) HTTP/\d\.\d" (\d{3})') # Apache
            ]
            for line in file:
                # TODO : Consolider, en prévoyant un seul fichier journal.
                for pat in patterns:
                    # Des éléments qui correspondent à SSH.
                    if pat.search(line):
                        match = pat.search(line)
                        if match:
                            ip_address = match.group(1)
                            ip_counts[ip_address] += 1  # On incrémente directement le Counter
                    # Des éléments qui correspondent à nginx.
                    elif pat.match(line):
                        match_1 = pat.match(line)
                        match_2 = re.search(MALICIOUS_REGEX, line)
                        if match_1:
                            ip_address = match_1.group(1)
                            ip_counts[ip_address] += 1  # On incrémente directement le Counter
                        if match_2:
                            ip_address = match_2.group(1)
                            immediate_ban[ip_address] += 1  # On incrémente directement le Counter
                    # Des éléments qui correspondent à l'Apache.
                    elif re.search(pat, line):
                        match_1 = re.search(pat, line)
                        match_2 = re.search(MALICIOUS_REGEX, line)
                        if match_1:
                            if match_1.group(4) in other_ban_codes:
                                ip_address = match_1.group(1)
                                immediate_ban[ip_address] += 1 # On incrémente directement le Counter
                        elif match_2:
                            ip_address = match_2.group(1)
                            immediate_ban[ip_address] += 1 # On incrémente directement le Counter
        # ip_counts compte-rendu :
        print("\n[+] Rapport d'analyse de sécurité - Seuil dépassé :")
        print("-" * 40)
        print("\n∑ : " + str(len(ip_counts)) + " adresses IP évaluées\n")
        print("-" * 40)
        # 5. Détection des anomalies (Reste identique à votre script !)
        suspicious_activity_detected = False
        ban_list_counts = []
        for ip, count in ip_counts.items():
            if count > EXTENDED_FAILED_THRESHOLD:
                print(f"[ALERT] Activité suspecte détectée depuis l'IP : {ip} ({count} requêtes)")
                ban_list_counts.append(str(ip))
                suspicious_activity_detected = True
        if not suspicious_activity_detected:
            print("[INFO] Aucune anomalie détectée. Toutes les IP sont sous le seuil critique.")
        # immediate_ban compte-rendu :
        print("\n[+] Rapport d'analyse de sécurité - Interdiction immédiate :")
        print("-" * 40)
        print("\n∑ : " + str(len(immediate_ban)) + " adresses IP évaluées\n")
        print("-" * 40)
        # 5. Détection des anomalies (Reste identique à votre script !)
        suspicious_activity_detected = False
        ban_list_immediate = []
        for ip, count in immediate_ban.items():
            if count > IMMEDIATE_FAILED_THRESHOLD:
                print(f"[ALERT] Activité suspecte détectée depuis l'IP : {ip} ({count} requêtes)")
                ban_list_immediate.append(str(ip))
                suspicious_activity_detected = True
        if not suspicious_activity_detected:
            print("[INFO] Aucune anomalie détectée. Toutes les IP sont sous le seuil critique.")
    except FileNotFoundError:
        print(f"[!] Erreur : Le fichier {LOG_FILE_PATH} est introuvable.")
    both_ban_lists = [ban_list_counts, ban_list_immediate]
    return both_ban_lists


if __name__ == "__main__":
    # des règles
    rules           = load_rules()
    threshold       = rules.get("threshold", {})
    max_visits      = threshold.get("max_visits", 50)
    window_seconds  = threshold.get("window_seconds", 3600)
    ssh_bans        = rules.get("ssh_ban", {})
    ssh_bad_paths   = ssh_bans.get("paths") or []
    other_codes     = rules.get("other_codes", {})
    other_ban_codes = other_codes.get("codes") or []
    allowlist       = rules.get("allowlist", {})
    allow_ips       = allowlist.get("ips") or [] # pas encore utilisé
    immediate       = rules.get("immediate_ban", {})
    bad_paths       = immediate.get("paths") or []
    bad_agents      = immediate.get("user_agents") or [] # pas encore utilisé

    LOG_FILE_PATH   = LOG_FILE
    # Contrôle de sécurité : vérifiez que le fichier existe bien avant d’exécuter l’analyseur de regex.
    if not os.path.isfile(LOG_FILE_PATH):
        print(f"[!] Erreur : Le chemin d’accès ne correspond pas à un fichier valide : {LOG_FILE_PATH}")
        sys.exit(1)
    bad_ips = run_scanner(LOG_FILE_PATH, max_visits, window_seconds, allow_ips, ssh_bad_paths, other_ban_codes, bad_paths, bad_agents)

    # Procéder avec des ban_list_counts
    counted_ips     = ["'" + ip + "'" for ip in bad_ips[0]]
    bash_command    = "BAD_IPS=(" + " ".join(counted_ips) + ")"
    print("-" * 40)
    print("\nBAD_IPS : Seuil dépassé :")
    print(bash_command)

    # Procéder avec des ban_list_immediate
    immediate_ips   = ["'" + ip + "'" for ip in bad_ips[1]]
    bash_command    = "BAD_IPS=(" + " ".join(immediate_ips) + ")"
    print("-" * 40)
    print("\nBAD_IPS : Interdiction immédiate :")
    print(bash_command)
