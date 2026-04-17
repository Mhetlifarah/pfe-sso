#!/usr/bin/env python3
"""
================================================================================
  SIMULATION DES SCÉNARIOS D'ATTAQUE
================================================================================
  Rôle : Génère des événements artificiels pour tester le détecteur.
  
  Scénarios implémentés (recommandations du professeur) :
  1. BRUTE FORCE    : 50 tentatives de connexion en 2 minutes
  2. HEURE SUSPECTE : Connexion à 3h du matin
  3. MULTI-IP       : Connexions depuis 5 IPs différentes en 10 minutes
  
  Utilisation :
  - Tous les scénarios : python test_scenarios.py --scenario all
  - Un seul scénario   : python test_scenarios.py --scenario brute-force
  - Changer la cible   : python test_scenarios.py --scenario all --username hacker
  
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import json
import time
import random
import argparse
from datetime import datetime, timedelta
from confluent_kafka import Producer

from config import *


def delivery_report(err, msg):
    """Callback appelé après l'envoi d'un message (confirmation ou erreur)"""
    if err is not None:
        print(f"❌ Erreur d'envoi: {err}")


class ScenarioTester:
    """Simulateur de scénarios d'attaque"""
    
    def __init__(self):
        # Connexion à Kafka
        conf = {'bootstrap.servers': KAFKA_BOOTSTRAP}
        self.producer = Producer(conf)
        print("✅ Connecté à Kafka")
    
    def send_event(self, event):
        """Envoie un événement vers le topic Kafka"""
        self.producer.produce(
            KAFKA_TOPIC,
            json.dumps(event, default=str).encode('utf-8'),
            callback=delivery_report
        )
        self.producer.flush()  # Attend la confirmation d'envoi
    
    def test_brute_force(self, username="charlie"):
        """
        Scénario 1 : Brute Force
        
        Simule 50 tentatives de connexion échouées en 2 minutes.
        Chaque tentative utilise une IP différente pour contourner le blocage.
        """
        print(f"\n🔥 TEST BRUTE FORCE - {username}")
        print(f"   📊 {BRUTE_FORCE_ATTEMPTS} tentatives en {BRUTE_FORCE_WINDOW_SECONDS}s")
        
        base_time = datetime.now().timestamp() * 1000
        interval = (BRUTE_FORCE_WINDOW_SECONDS * 1000) / BRUTE_FORCE_ATTEMPTS
        
        for i in range(BRUTE_FORCE_ATTEMPTS):
            # IP aléatoire pour chaque tentative
            fake_ip = f"192.168.{random.randint(1,254)}.{random.randint(1,254)}"
            
            event = {
                "event_id": f"brute-{i}",
                "type": "LOGIN_ERROR",
                "user_id": "unknown",
                "username": username,
                "event_time": base_time + (i * interval),
                "ip_address": fake_ip,
                "session_id": "none",
                "source": "keycloak"
            }
            self.send_event(event)
            
            if (i + 1) % 10 == 0:
                print(f"   📤 {i+1}/{BRUTE_FORCE_ATTEMPTS} tentatives envoyées")
            
            time.sleep(interval / 1000)
        
        print(f"✅ Test brute force terminé\n")
    
    def test_suspicious_hour(self, username="bob", hour=3):
        """
        Scénario 2 : Heure suspecte
        
        Simule une connexion réussie à 3h du matin (heure anormale).
        """
        print(f"\n🕒 TEST HEURE SUSPECTE - {username} à {hour}h")
        
        # Crée une date à l'heure spécifiée
        dt = datetime.now().replace(hour=hour, minute=0, second=0, microsecond=0)
        
        # Si l'heure est déjà passée, on prend demain
        if dt < datetime.now():
            dt += timedelta(days=1)
        
        event = {
            "event_id": f"suspicious-{int(time.time())}",
            "type": "LOGIN",
            "user_id": "unknown",
            "username": username,
            "event_time": dt.timestamp() * 1000,
            "ip_address": "192.168.1.100",
            "session_id": "suspicious-session",
            "source": "keycloak"
        }
        self.send_event(event)
        print(f"✅ Événement envoyé à {dt.strftime('%H:%M:%S')}\n")
    
    def test_multi_ip(self, username="alice", ip_count=MAX_IPS_PER_USER):
        """
        Scénario 3 : Multi-IP
        
        Simule des connexions réussies depuis plusieurs IPs différentes.
        Un utilisateur légitime utilise généralement une seule IP.
        """
        print(f"\n🌐 TEST MULTI-IP - {username}")
        print(f"   📊 {ip_count} IPs différentes en {MULTI_IP_WINDOW_SECONDS}s")
        
        base_time = datetime.now().timestamp() * 1000
        interval = (MULTI_IP_WINDOW_SECONDS * 1000) / ip_count
        
        for i in range(ip_count):
            # IP différente à chaque connexion
            ip_address = f"10.0.{i+1}.{random.randint(1,254)}"
            
            event = {
                "event_id": f"multi-{i}",
                "type": "LOGIN",
                "user_id": "unknown",
                "username": username,
                "event_time": base_time + (i * interval),
                "ip_address": ip_address,
                "session_id": f"session-{i}",
                "source": "keycloak"
            }
            self.send_event(event)
            print(f"   📤 Connexion {i+1}/{ip_count} depuis {ip_address}")
            
            time.sleep(interval / 1000)
        
        print(f"✅ Test multi-IP terminé\n")


def main():
    # Configuration des arguments en ligne de commande
    parser = argparse.ArgumentParser(description="Simulateur de scénarios d'attaque")
    parser.add_argument("--scenario", 
                        choices=["brute-force", "suspicious-hour", "multi-ip", "all"],
                        default="all",
                        help="Scénario à exécuter")
    parser.add_argument("--username", 
                        default="test_user",
                        help="Nom d'utilisateur cible")
    
    args = parser.parse_args()
    
    print("=" * 70)
    print("🎯 SIMULATION DES TESTS - PFE DEVSECOPS")
    print("=" * 70)
    print(f"👤 Utilisateur cible: {args.username}")
    print(f"🎬 Scénario: {args.scenario}")
    print("=" * 70)
    
    # Création du simulateur
    tester = ScenarioTester()
    
    # Exécution des scénarios demandés
    if args.scenario in ["brute-force", "all"]:
        tester.test_brute_force(args.username)
        time.sleep(2)
    
    if args.scenario in ["suspicious-hour", "all"]:
        tester.test_suspicious_hour(args.username)
        time.sleep(2)
    
    if args.scenario in ["multi-ip", "all"]:
        tester.test_multi_ip(args.username)
    
    print("=" * 70)
    print("✅ TOUS LES TESTS SONT TERMINÉS")
    print("📊 Vérifiez les alertes dans le détecteur:")
    print("   docker logs -f pfe-anomaly-detector")
    print("=" * 70)


if __name__ == "__main__":
    main()
