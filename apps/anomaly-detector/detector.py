#!/usr/bin/env python3
"""
================================================================================
  DÉTECTEUR D'ANOMALIES - PHASE 2 (TEMPS RÉEL)
================================================================================
  Rôle : Lit les événements Keycloak depuis Kafka et détecte les anomalies.
  
  Méthodes de détection (4 niveaux) :
  1. Règle Brute Force   : 50 tentatives en 2 minutes
  2. Règle Heure suspecte : Connexion entre 2h et 5h du matin
  3. Règle Multi-IP      : 5 IPs différentes en 10 minutes
  4. Modèle ML           : Isolation Forest (score négatif = anomalie)
  
  Niveaux d'alerte :
  - WARNING  : Comportement suspect (surveillance)
  - CRITICAL : Attaque probable (blocage recommandé)
  - URGENT   : Attaque confirmée (blocage immédiat)
  
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import json
import time
import sys
from datetime import datetime
from collections import defaultdict, deque
from confluent_kafka import Consumer, KafkaError

# Import des modules du projet
sys.path.append('/app')
from config import *
from models.isolation_forest import AnomalyDetectorModel


class RealtimeDetector:
    """
    Détecteur temps réel qui combine règles métier et Machine Learning.
    """
    
    def __init__(self):
        # Chargement du modèle IA entraîné
        self.model = AnomalyDetectorModel()
        self.model.load()
        
        # Stockage pour la détection brute force
        # user_attempts["alice"] = [timestamp1, timestamp2, ...]
        self.user_attempts = defaultdict(lambda: deque(maxlen=BRUTE_FORCE_ATTEMPTS * 2))
        
        # Stockage pour la détection multi-IP
        # user_ips["alice"]["192.168.1.1"] = {timestamp1, timestamp2}
        self.user_ips = defaultdict(lambda: defaultdict(set))
        
        # Affichage de la configuration
        print("=" * 70)
        print("🤖 DÉTECTEUR D'ANOMALIES - PFE DEVSECOPS")
        print("=" * 70)
        print(f"📡 Kafka: {KAFKA_BOOTSTRAP}")
        print(f"📦 Topic: {KAFKA_TOPIC}")
        print(f"\n📋 Règles actives:")
        print(f"   1️⃣ Brute Force: {BRUTE_FORCE_ATTEMPTS} tentatives en {BRUTE_FORCE_WINDOW_SECONDS}s")
        print(f"   2️⃣ Heure suspecte: {SUSPICIOUS_HOURS}h")
        print(f"   3️⃣ Multi-IP: {MAX_IPS_PER_USER} IPs en {MULTI_IP_WINDOW_SECONDS}s")
        print(f"   4️⃣ ML: Isolation Forest")
        print("=" * 70)
    
    def check_brute_force(self, username, event_time):
        """
        Détecte une attaque par brute force.
        
        Principe : Compter le nombre de tentatives échouées dans une fenêtre de temps.
        - 3-5 tentatives  → WARNING
        - 5-10 tentatives → CRITICAL
        - 10+ tentatives  → URGENT
        """
        now = event_time / 1000.0
        cutoff = now - BRUTE_FORCE_WINDOW_SECONDS
        
        # Ajoute cette tentative à l'historique
        self.user_attempts[username].append(now)
        
        # Compte les tentatives dans la fenêtre de temps
        attempts = [t for t in self.user_attempts[username] if t > cutoff]
        count = len(attempts)
        
        # Détermine le niveau d'alerte
        if count >= URGENT_THRESHOLD:
            return "URGENT", f"🔥 {count} tentatives en {BRUTE_FORCE_WINDOW_SECONDS}s"
        elif count >= CRITICAL_THRESHOLD:
            return "CRITICAL", f"⚠️ {count} tentatives en {BRUTE_FORCE_WINDOW_SECONDS}s"
        elif count >= WARNING_THRESHOLD:
            return "WARNING", f"⚡ {count} tentatives en {BRUTE_FORCE_WINDOW_SECONDS}s"
        
        return None, None
    
    def check_suspicious_hour(self, event_time, event_type):
        """
        Détecte une connexion à une heure suspecte (2h-5h du matin).
        
        Principe : Un utilisateur normal ne se connecte pas à ces heures.
        Une connexion à 3h du matin peut indiquer un compte compromis.
        """
        dt = datetime.fromtimestamp(event_time / 1000.0)
        
        if dt.hour in SUSPICIOUS_HOURS and event_type == 'LOGIN':
            return "WARNING", f"🕒 Connexion à {dt.hour}h (activité inhabituelle)"
        
        return None, None
    
    def check_multi_ip(self, username, ip_address, event_time):
        """
        Détecte une connexion depuis plusieurs IPs différentes.
        
        Principe : Un attaquant peut utiliser un réseau de proxys (VPN, Tor)
        pour changer d'IP à chaque tentative.
        """
        now = event_time / 1000.0
        cutoff = now - MULTI_IP_WINDOW_SECONDS
        
        # Ajoute cette IP à l'historique
        self.user_ips[username][ip_address].add(now)
        
        # Nettoie les anciennes entrées (hors fenêtre de temps)
        for ip in list(self.user_ips[username].keys()):
            self.user_ips[username][ip] = {t for t in self.user_ips[username][ip] if t > cutoff}
            if not self.user_ips[username][ip]:
                del self.user_ips[username][ip]
        
        # Compte le nombre d'IPs uniques
        unique_ips = len(self.user_ips[username])
        
        if unique_ips >= MAX_IPS_PER_USER:
            return "CRITICAL", f"🌐 {unique_ips} IPs différentes en {MULTI_IP_WINDOW_SECONDS}s"
        
        return None, None
    
    def check_ml_model(self, event):
        """
        Détection par Machine Learning (Isolation Forest).
        
        Le modèle a été entraîné sur des données normales.
        Si l'événement est différent de la normale, il est marqué comme anomalie.
        """
        if not self.model.is_trained:
            return None, None
        
        is_anomaly, score = self.model.predict(event)
        
        if is_anomaly:
            level = "WARNING" if score > -0.3 else "CRITICAL"
            return level, f"🤖 ML: Score {score:.2f} (anomalie détectée)"
        
        return None, None
    
    def process_event(self, event):
        """
        Traite un événement avec TOUTES les règles de détection.
        
        Retourne la liste des alertes avec leurs niveaux.
        """
        username = event.get('username', 'unknown')
        event_type = event.get('type', 'UNKNOWN')
        ip_address = event.get('ip_address', 'unknown')
        event_time = int(event.get('event_time', 0))
        
        alerts = []
        
        # Règle 1 : Brute Force (uniquement sur les échecs)
        if event_type == 'LOGIN_ERROR':
            level, msg = self.check_brute_force(username, event_time)
            if level:
                alerts.append((level, msg))
        
        # Règle 2 : Heure suspecte (uniquement sur les succès)
        if event_type == 'LOGIN':
            level, msg = self.check_suspicious_hour(event_time, event_type)
            if level:
                alerts.append((level, msg))
        
        # Règle 3 : Multi-IP (uniquement sur les succès)
        if event_type == 'LOGIN':
            level, msg = self.check_multi_ip(username, ip_address, event_time)
            if level:
                alerts.append((level, msg))
        
        # Règle 4 : Machine Learning (tous les événements)
        level, msg = self.check_ml_model(event)
        if level:
            alerts.append((level, msg))
        
        return alerts
    
    def run(self):
        """
        Boucle principale : écoute Kafka et analyse les événements en temps réel.
        """
        print("\n🟢 Surveillance active...\n")
        print("-" * 70)
        
        # Configuration du consommateur Kafka (Confluent)
        conf = {
            'bootstrap.servers': KAFKA_BOOTSTRAP,
            'group.id': KAFKA_GROUP_ID,
            'auto.offset.reset': 'latest',  # Commence à la fin du topic
            'enable.auto.commit': True
        }
        
        consumer = Consumer(conf)
        consumer.subscribe([KAFKA_TOPIC])
        
        try:
            while True:
                # Attend un message Kafka (timeout 1 seconde)
                msg = consumer.poll(timeout=1.0)
                
                if msg is None:
                    continue
                
                if msg.error():
                    if msg.error().code() == KafkaError._PARTITION_EOF:
                        continue
                    else:
                        print(f"Erreur: {msg.error()}")
                        continue
                
                # Parse le message JSON
                try:
                    event = json.loads(msg.value().decode('utf-8'))
                except:
                    continue
                
                # Extraction des informations
                dt = datetime.fromtimestamp(int(event.get('event_time', 0)) / 1000.0)
                username = event.get('username', 'unknown')
                event_type = event.get('type', 'UNKNOWN')
                ip_address = event.get('ip_address', 'unknown')
                
                # Détection des anomalies
                alerts = self.process_event(event)
                
                # Affichage des résultats
                if alerts:
                    # Événement ANORMAL - Alerte
                    print(f"\n{'='*60}")
                    print(f"🚨 [{dt.strftime('%H:%M:%S')}] ALERTE - {username}")
                    print(f"   📝 {event_type} | 🌍 {ip_address}")
                    print(f"   📋 Alertes:")
                    for level, msg in alerts:
                        print(f"      [{level}] {msg}")
                    print(f"{'='*60}")
                else:
                    # Événement NORMAL - Log simple
                    print(f"[{dt.strftime('%H:%M:%S')}] ✅ {event_type:12} | {username:10} | {ip_address:15}")
                    
        except KeyboardInterrupt:
            print("\n⏹️ Arrêt du détecteur")
        finally:
            consumer.close()


if __name__ == "__main__":
    detector = RealtimeDetector()
    
    # Vérifie que le modèle est entraîné avant de démarrer
    if not detector.model.is_trained:
        print("⚠️ Modèle non entraîné.")
        print("   Exécutez d'abord: python train_model.py")
        sys.exit(1)
    
    detector.run()
