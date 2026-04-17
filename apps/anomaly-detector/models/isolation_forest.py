#!/usr/bin/env python3
"""
================================================================================
  MODÈLE ISOLATION FOREST - CŒUR DE L'IA
================================================================================
  Rôle : Implémente l'algorithme de Machine Learning pour la détection d'anomalies.
  
  Qu'est-ce que Isolation Forest ?
  - Algorithme non supervisé (n'a pas besoin d'exemples d'attaques)
  - Principe : Les anomalies sont "plus faciles à isoler" que les données normales
  - Score négatif = anomalie, Score positif = normal
  
  Pourquoi cet algorithme ?
  - Efficace pour la détection d'anomalies en temps réel
  - Ne nécessite pas de données d'attaque pour l'entraînement
  - Rapide et léger (fonctionne bien sur des flux de données)
  
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import numpy as np
import pickle
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler
from datetime import datetime
import sys
import os

# Ajout du chemin pour importer la configuration
sys.path.append('/app')
from config import MODEL_PATH, SCALER_PATH


class AnomalyDetectorModel:
    """
    Classe principale du détecteur d'anomalies.
    Elle gère l'entraînement, la prédiction et la persistance du modèle.
    """
    
    def __init__(self):
        self.model = None      # Modèle Isolation Forest
        self.scaler = None     # Normalisateur des données
        self.is_trained = False # Flag indiquant si le modèle est entraîné
    
    def extract_features(self, event):
        """
        Extrait les caractéristiques NUMÉRIQUES d'un événement.
        Le modèle ML ne comprend que des nombres, pas du texte.
        
        Features extraites :
        1. hour (0-23)     : Heure de la connexion
        2. weekday (0-6)   : Jour de la semaine (0=lundi)
        3. is_weekend (0/1): Si c'est le weekend ou non
        4. is_login (0/1)  : 1 si connexion réussie
        5. is_error (0/1)  : 1 si échec de connexion
        
        Pourquoi ces features ?
        - Heure : Les attaques ont souvent lieu la nuit
        - Weekend : Le trafic est différent le weekend
        - Succès/Échec : Une attaque génère beaucoup d'échecs
        """
        event_time_val = int(event[.event_time.]) if isinstance(event[.event_time.], str) else event[.event_time.]
        dt = datetime.fromtimestamp(event_time_val / 1000.0)
        features = [
            dt.hour,                                    # Heure (0-23)
            dt.weekday(),                               # Jour semaine (0-6)
            1 if dt.weekday() >= 5 else 0,              # Weekend ? (1 oui, 0 non)
            1 if event['type'] == 'LOGIN' else 0,       # Succès ?
            1 if event['type'] == 'LOGIN_ERROR' else 0, # Échec ?
        ]
        # Reshape en format attendu par scikit-learn (1 ligne, N colonnes)
        return np.array(features).reshape(1, -1)
    
    def train(self, normal_events):
        """
        Entraîne le modèle sur des événements NORMAUX uniquement.
        Le modèle apprend ce qui est "normal" pour ensuite détecter les "anormaux".
        
        Processus :
        1. Extraire les features de chaque événement normal
        2. Normaliser les données (moyenne=0, écart-type=1)
        3. Entraîner l'Isolation Forest sur ces données
        """
        print(f"📚 Entraînement sur {len(normal_events)} événements...")
        
        # Étape 1 : Extraction des features
        X = []
        for event in normal_events:
            features = self.extract_features(event)
            X.append(features[0])
        X = np.array(X)
        
        # Étape 2 : Normalisation (StandardScaler)
        # Pourquoi normaliser ? Pour que toutes les features aient le même poids
        # Sinon, "hour" (0-23) dominerait sur "is_weekend" (0-1)
        self.scaler = StandardScaler()
        X_scaled = self.scaler.fit_transform(X)
        
        # Étape 3 : Entraînement de l'Isolation Forest
        # contamination=0.1 : On s'attend à 10% d'anomalies max
        # random_state=42 : Pour reproduire les mêmes résultats
        # n_estimators=100 : 100 arbres de décision
        self.model = IsolationForest(
            contamination=0.1,
            random_state=42,
            n_estimators=100
        )
        self.model.fit(X_scaled)
        self.is_trained = True
        
        print("✅ Modèle entraîné")
        return self
    
    def predict(self, event):
        """
        Prédit si un événement est ANORMAL.
        
        Retourne :
        - is_anomaly (bool) : True si l'événement est suspect
        - score (float) : Négatif = anormal, Positif = normal
        
        Le score permet de quantifier la "gravité" de l'anomalie :
        - Score < -0.5 : Très suspect
        - Score entre -0.5 et 0 : Modérément suspect
        - Score > 0 : Normal
        """
        if not self.is_trained or self.model is None:
            return False, 0.0
        
        # Extraction et normalisation
        features = self.extract_features(event)
        features_scaled = self.scaler.transform(features)
        
        # Prédiction (-1 = anomalie, 1 = normal)
        prediction = self.model.predict(features_scaled)[0]
        score = self.model.score_samples(features_scaled)[0]
        
        # True si anomalie, False si normal
        return (prediction == -1), score
    
    def save(self):
        """Sauvegarde le modèle et le normalisateur sur disque."""
        if self.model is not None:
            with open(MODEL_PATH, 'wb') as f:
                pickle.dump(self.model, f)
        if self.scaler is not None:
            with open(SCALER_PATH, 'wb') as f:
                pickle.dump(self.scaler, f)
        print("💾 Modèle sauvegardé")
    
    def load(self):
        """Charge un modèle sauvegardé depuis le disque."""
        try:
            with open(MODEL_PATH, 'rb') as f:
                self.model = pickle.load(f)
            with open(SCALER_PATH, 'rb') as f:
                self.scaler = pickle.load(f)
            self.is_trained = True
            print("📂 Modèle chargé")
            return True
        except FileNotFoundError:
            print("⚠️ Aucun modèle trouvé")
            return False
