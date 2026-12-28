#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# access-scan.py - Analysez le fichier access.log pour détecter les problèmes d'adresse IP.

import sys
import os
import re
from collections import Counter


def analyze_security_logs(LOG_FILE_PATH):
    IMMEDIATE_FAILED_THRESHOLD = 0 # Adjust threshold for bots attempting to access hidden files
    EXTENDED_FAILED_THRESHOLD  = 50 # Seuil d'alerte

    print("[*] Analyse des logs en cours (Ligne par ligne)...")

    # 2. SSH Regex ciblée pour attraper l'IP UNIQUEMENT lors d'un échec de connexion
    # S'adapte aux lignes contenant "Failed password" ou "rejected"
    brute_force_pattern = re.compile(r"(?:Failed password|Invalid user).*from (\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") #Auth.log
    # nginx Regex
    nginx_ip_pattern = re.compile(r"^(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})") #Nginx
    # Apache Regex - Combined Log format
    # Group 1 = IP, Group 2 = Request Method, Group 3 = URL Path, Group 4 = HTTP Status
    apache_regex = r'^(\S+) \S+ \S+ \[\S+ [+-]\d+\] "(\S+) (\S+) HTTP/\d\.\d" (\d{3})'
    # Specific path keywords that indicate deliberate reconnaissance
    hostile_keywords = [
        r'\.env', 
        r'wp-admin', 
        r'wp-login\.php', 
        r'config\.php', 
        r'\.git', 
        r'xmlrpc\.php',
        r'QlyzeBot'
    ]
    # Alt nginx and Apache regex
    combined_keywords = "|".join(hostile_keywords)
    MALICIOUS_REGEX = re.compile(
        rf'^([0-9a-fA-F.:]+)[^\s]*\s+.*?(?:{combined_keywords})\b', 
        re.IGNORECASE
    )

    # Initialisation d'un compteur vide
    ip_counts = Counter()
    immediate_ban = Counter()

    try:
        # 3 & 4. Lecture ligne par ligne et comptage en temps réel
        with open(LOG_FILE_PATH, "r") as file:
            for line in file:
                # SSH match
                if LOG_FILE_PATH == '/var/log/auth.log':
                    match = brute_force_pattern.search(line)
                    if match:
                        ip_address = match.group(1)
                        ip_counts[ip_address] += 1  # On incrémente directement le Counter
                # nginx match
                if LOG_FILE_PATH == '/var/log/nginx/access.log':
                    match_1 = nginx_ip_pattern.match(line)
                    match_2 = re.search(MALICIOUS_REGEX, line)
                    if match_1:
                        ip_address = match_1.group(1)
                        ip_counts[ip_address] += 1  # On incrémente directement le Counter
                    if match_2:
                        ip_address = match_2.group(1)
                        immediate_ban[ip_address] += 1  # On incrémente directement le Counter
                # Apache match
                if LOG_FILE_PATH == '/var/log/apache2/access.log':
                    match_1 = re.search(apache_regex, line)
                    match_2 = re.search(MALICIOUS_REGEX, line)
                    if match_1:
                        if match_1.group(4) in ['404', '403', '400']:
                            ip_address = match_1.group(1)
                            immediate_ban[ip_address] += 1 # On incrémente directement le Counter
                    elif match_2:
                        ip_address = match_2.group(1)
                        immediate_ban[ip_address] += 1 # On incrémente directement le Counter
        # ip_counts report-back :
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
        # immediate_ban report-back :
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
    if len(sys.argv) > 1:
        LOG_FILE_PATH = sys.argv[1]
    else:
        # Fallback to a local mock file in the same directory for testing
        print("Which log file do you wish to scan ?")
        print(" - /var/log/auth.log")
        print(" - /var/log/nginx/access.log")
        print(" - /var/log/apache2/access.log")
        LOG_FILE_PATH = input('Please provide the full path and log file to be scanned ?\n')
    # Contrôle de sécurité : vérifiez que le fichier existe bien avant d’exécuter l’analyseur de regex.
    if not os.path.isfile(LOG_FILE_PATH):
        print(f"[!] Erreur : Le chemin spécifié n'est pas un fichier valide : {LOG_FILE_PATH}")
        sys.exit(1)
    bad_ips = analyze_security_logs(LOG_FILE_PATH)
    # if isinstance(bad_ips, dict):
    #     ip_strings = [str(ip) for ip in bad_ips.keys()]
    # else:
    #     ip_strings = [str(item[0]) if isinstance(item, tuple) else str(item) for item in bad_ips]
    # print(" ".join(ip_strings)) # Génère une liste propre, séparée par des espaces, pour Bash
    # processing ban_list_counts
    counted_ips = ["'" + ip + "'" for ip in bad_ips[0]]
    bash_command = "BAD_IPS=(" + " ".join(counted_ips) + ")"
    print("-" * 40)
    print("\nBAD_IPS : Seuil dépassé :")
    print(bash_command)
    # processing ban_list_immediate
    immediate_ips = ["'" + ip + "'" for ip in bad_ips[1]]
    bash_command = "BAD_IPS=(" + " ".join(immediate_ips) + ")"
    print("-" * 40)
    print("\nBAD_IPS : Interdiction immédiate :")
    print(bash_command)
