#!/usr/bin/env python3
"""
================================================================================
  CONFIGURATION - DÉTECTEUR D'ANOMALIES
================================================================================
  Rôle : Centralise tous les paramètres de configuration du détecteur IA.
  
  Pourquoi ce fichier ?
  - Évite de modifier plusieurs fichiers quand on change un seuil
  - Facilite l'adaptation des règles métier (recommandations du professeur)
  - Centralise les connexions Kafka et les chemins de fichiers
  
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

# ============================================================================
# KAFKA - Configuration du bus de messages
# ============================================================================
# KAFKA_BOOTSTRAP : Adresse du serveur Kafka (nom du conteneur Docker)
# KAFKA_TOPIC : Topic où les événements Keycloak sont envoyés
# KAFKA_GROUP_ID : Identifiant du groupe de consommateurs (permet de reprendre la lecture)
KAFKA_BOOTSTRAP = "kafka:9092"
KAFKA_TOPIC = "keycloak-events"
KAFKA_GROUP_ID = "anomaly-detector-group"

# ============================================================================
# SEUILS DE DÉTECTION - Recommandations du professeur
# ============================================================================

# 1. BRUTE FORCE : 50 tentatives en 2 minutes
#    Une attaque par force brute essaie de deviner un mot de passe
#    en testant un grand nombre de combinaisons rapidement.
BRUTE_FORCE_ATTEMPTS = 50          # 50 tentatives
BRUTE_FORCE_WINDOW_SECONDS = 120   # en 2 minutes (120 secondes)

# 2. HEURE SUSPECTE : Connexion entre 2h et 5h du matin
#    Un utilisateur normal ne se connecte pas à ces heures.
#    Une connexion à 3h du matin peut indiquer un compte compromis.
SUSPICIOUS_HOURS = [2, 3, 4, 5]    # 2h, 3h, 4h, 5h

# 3. MULTI-IP : 5 IPs différentes en 10 minutes
#    Un attaquant peut utiliser un réseau de proxys (VPN, Tor, bots)
#    pour changer d'IP à chaque tentative.
MAX_IPS_PER_USER = 5               # 5 IPs différentes
MULTI_IP_WINDOW_SECONDS = 600      # en 10 minutes (600 secondes)

# ============================================================================
# SEUILS D'ALERTE - Niveaux de criticité
# ============================================================================
# WARNING  : 3-5 échecs → Surveillance (comportement anormal léger)
# CRITICAL : 5-10 échecs → Attaque probable (blocage temporaire recommandé)
# URGENT   : 10+ échecs → Attaque confirmée (blocage immédiat + notification admin)
WARNING_THRESHOLD = 3      # 3 échecs
CRITICAL_THRESHOLD = 5     # 5 échecs
URGENT_THRESHOLD = 10      # 10 échecs

# ============================================================================
# CHEMINS DES FICHIERS - Persistance du modèle IA
# ============================================================================
# MODEL_PATH : Fichier où l'algorithme Isolation Forest est sauvegardé
# SCALER_PATH : Fichier de normalisation des données (moyenne/écart-type)
# NORMAL_EVENTS_FILE : Fichier contenant les événements normaux pour l'entraînement
MODEL_PATH = "/app/models/isolation_forest.pkl"
SCALER_PATH = "/app/models/scaler.pkl"
NORMAL_EVENTS_FILE = "/app/data/normal_events.json"

# ============================================================================
# ENTRAÎNEMENT - Paramètres du Machine Learning
# ============================================================================
# NORMAL_TRAINING_SAMPLES : Nombre d'événements normaux pour l'entraînement
# Plus il y a de données, meilleure est la détection (200 est un bon compromis)
NORMAL_TRAINING_SAMPLES = 200
