#!/usr/bin/env python3
"""
================================================================================
  ENTRAÎNEMENT DU MODÈLE IA - PHASE 1
================================================================================
  Rôle : Générer des données normales, entraîner le modèle et calculer l'accuracy.
  
  Cette phase doit être exécutée AVANT le détecteur temps réel.
  
  Étapes :
  1. Génération d'événements NORMAUX (connexions de jour, peu d'erreurs)
  2. Génération d'événements ANORMAUX (pour tester le modèle)
  3. Entraînement du modèle sur les données normales
  4. Calcul des métriques (accuracy, precision, recall, F1-score)
  5. Sauvegarde du modèle pour une utilisation ultérieure
  
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import json
import sys
import os
from datetime import datetime
import random
import numpy as np
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

# Import des modules du projet
sys.path.append('/app')
from config import *
from models.isolation_forest import AnomalyDetectorModel


def generate_normal_events(username="alice", count=200):
    """
    Génère des événements AUTHENTIQUEMENT NORMAUX.
    
    Caractéristiques du comportement NORMAL :
    - Connexions entre 8h et 18h (heures de bureau)
    - 90% de succès, 10% d'erreurs (taux normal de mots de passe oubliés)
    - IPs dans le même sous-réseau (192.168.1.x - réseau interne)
    - Connexions espacées dans le temps
    
    Pourquoi ces choix ? Parce que c'est le comportement TYPE d'un utilisateur légitime.
    """
    events = []
    for i in range(count):
        # Heure de bureau (8h-18h)
        hour = random.randint(8, 18)
        minute = random.randint(0, 59)
        dt = datetime.now().replace(hour=hour, minute=minute, second=0, microsecond=0)
        
        # 90% succès, 10% erreur (taux réaliste)
        event_type = "LOGIN" if random.random() > 0.1 else "LOGIN_ERROR"
        
        # IP dans le réseau interne
        ip_address = f"192.168.1.{random.randint(1, 50)}"
        
        events.append({
            "event_id": f"train-{i}",
            "type": event_type,
            "user_id": "unknown",
            "username": username,
            "event_time": dt.timestamp() * 1000,
            "ip_address": ip_address,
            "session_id": f"session-{i}",
            "source": "keycloak"
        })
    print(f"📊 {len(events)} événements NORMAUX générés")
    return events


def generate_abnormal_events(username="charlie", count=50):
    """
    Génère des événements ANORMAUX pour valider le modèle.
    
    Caractéristiques du comportement ANORMAL :
    - Connexions à 3h du matin (heure suspecte)
    - 80% d'échecs (taux anormalement élevé)
    - IPs externes (hors réseau interne)
    """
    events = []
    for i in range(count):
        # Heure suspecte (3h du matin)
        dt = datetime.now().replace(hour=3, minute=random.randint(0, 59), second=0)
        
        # 80% d'échecs (taux anormal)
        event_type = "LOGIN_ERROR" if random.random() > 0.2 else "LOGIN"
        
        # IP externe (hors réseau 192.168.x.x)
        ip_address = f"{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}.{random.randint(1,255)}"
        
        events.append({
            "event_id": f"abnormal-{i}",
            "type": event_type,
            "user_id": "unknown",
            "username": username,
            "event_time": dt.timestamp() * 1000,
            "ip_address": ip_address,
            "session_id": f"abnormal-{i}",
            "source": "keycloak"
        })
    print(f"📊 {len(events)} événements ANORMAUX générés")
    return events


def calculate_accuracy(model, normal_events, abnormal_events):
    """
    Calcule les métriques de performance du modèle.
    
    Métriques calculées :
    - Accuracy  : (TP + TN) / Total → Pourcentage de bonnes prédictions
    - Precision : TP / (TP + FP)    → Exactitude des alertes
    - Recall    : TP / (TP + FN)    → Taux de détection des vraies anomalies
    - F1-Score  : 2 * (P * R) / (P + R) → Équilibre entre Precision et Recall
    
    Matrice de confusion :
    - TP (True Positives)   : Anomalies bien détectées
    - TN (True Negatives)   : Normaux bien classés
    - FP (False Positives)  : Fausses alertes (normaux classés comme anomalies)
    - FN (False Negatives)  : Anomalies non détectées
    """
    y_true = []
    y_pred = []
    
    # Événements normaux doivent être prédits comme NORMAUX (0)
    for event in normal_events:
        is_anomaly, _ = model.predict(event)
        y_true.append(0)      # 0 = normal
        y_pred.append(1 if is_anomaly else 0)
    
    # Événements anormaux doivent être prédits comme ANORMAUX (1)
    for event in abnormal_events:
        is_anomaly, _ = model.predict(event)
        y_true.append(1)      # 1 = anomalie
        y_pred.append(1 if is_anomaly else 0)
    
    return {
        'accuracy': accuracy_score(y_true, y_pred),
        'precision': precision_score(y_true, y_pred, zero_division=0),
        'recall': recall_score(y_true, y_pred, zero_division=0),
        'f1_score': f1_score(y_true, y_pred, zero_division=0),
        'total_samples': len(y_true),
        'true_normal': sum(1 for i in range(len(y_true)) if y_true[i]==0 and y_pred[i]==0),
        'true_anomaly': sum(1 for i in range(len(y_true)) if y_true[i]==1 and y_pred[i]==1),
        'false_normal': sum(1 for i in range(len(y_true)) if y_true[i]==0 and y_pred[i]==1),
        'false_anomaly': sum(1 for i in range(len(y_true)) if y_true[i]==1 and y_pred[i]==0),
    }


def main():
    print("=" * 70)
    print("🎓 ENTRAÎNEMENT DU MODÈLE IA")
    print("=" * 70)
    
    # ========================================================================
    # ÉTAPE 1 : Génération des données d'entraînement
    # ========================================================================
    print("\n📚 ÉTAPE 1: Génération des données...")
    normal_events = generate_normal_events("alice", NORMAL_TRAINING_SAMPLES)
    abnormal_events = generate_abnormal_events("charlie", 50)
    
    # ========================================================================
    # ÉTAPE 2 : Entraînement du modèle
    # ========================================================================
    print("\n🧠 ÉTAPE 2: Entraînement du modèle...")
    model = AnomalyDetectorModel()
    model.train(normal_events)
    
    # ========================================================================
    # ÉTAPE 3 : Sauvegarde du modèle
    # ========================================================================
    print("\n💾 ÉTAPE 3: Sauvegarde du modèle...")
    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    model.save()
    
    # ========================================================================
    # ÉTAPE 4 : Calcul des métriques de performance
    # ========================================================================
    print("\n📊 ÉTAPE 4: Calcul des métriques...")
    metrics = calculate_accuracy(model, normal_events, abnormal_events)
    
    # ========================================================================
    # AFFICHAGE DES RÉSULTATS
    # ========================================================================
    print("\n" + "=" * 70)
    print("📈 RÉSULTATS DU MODÈLE")
    print("=" * 70)
    print(f"""
    🎯 ACCURACY:     {metrics['accuracy']*100:.2f}%   ← Plus haut = meilleur
    📍 PRECISION:    {metrics['precision']*100:.2f}%   ← Évite les fausses alertes
    🔍 RECALL:       {metrics['recall']*100:.2f}%      ← Détecte les vraies attaques
    ⚖️ F1-SCORE:     {metrics['f1_score']*100:.2f}%    ← Équilibre global
    
    📊 MATRICE DE CONFUSION:
                    ┌─────────────────────┬─────────────────────┐
                    │   Prédit Normal     │   Prédit Anomalie   │
    ┌───────────────┼─────────────────────┼─────────────────────┤
    │ Réel Normal   │      {metrics['true_normal']:3} (TN)       │        {metrics['false_normal']:3} (FP)        │
    ├───────────────┼─────────────────────┼─────────────────────┤
    │ Réel Anomalie │        {metrics['false_anomaly']:3} (FN)       │         {metrics['true_anomaly']:3} (TP)       │
    └───────────────┴─────────────────────┴─────────────────────┘
    
    📖 INTERPRÉTATION:
    - TN (Vrais Négatifs)  : Événements normaux bien classés ✅
    - TP (Vrais Positifs)  : Attaques bien détectées 🚨
    - FP (Faux Positifs)   : Fausses alertes (à surveiller) ⚠️
    - FN (Faux Négatifs)   : Attaques non détectées (à améliorer) ❌
    """)
    
    # Sauvegarde des métriques pour Grafana
    with open("/app/models/metrics.json", 'w') as f:
        json.dump(metrics, f, indent=2)
    
    print("=" * 70)
    print(f"✅ ENTRAÎNEMENT TERMINÉ - ACCURACY: {metrics['accuracy']*100:.2f}%")
    print("=" * 70)


if __name__ == "__main__":
    main()
