#!/usr/bin/env python3
"""
================================================================================
  PONT UNIFIÉ KEYCLOAK + IAM + TICKETING + AUDIT → KAFKA
================================================================================
  Rôle : Ce script lit TOUTES les sources :
        1. Keycloak (événements d'authentification : LOGIN, LOGOUT, etc.)
        2. IAM (actions utilisateur : VIEW_DASHBOARD, VIEW_USERS, etc.)
        3. Ticketing (actions tickets : CREATE_TICKET, VIEW_TICKET, etc.)
        4. Audit (actions audit : VIEW_DASHBOARD, VIEW_LOGS, etc.)
        Et les envoie TOUS dans le même topic Kafka.

  Pourquoi unifier ?
  - L'IA peut corréler authentification ET actions utilisateur
  - Détection d'anomalies plus riche (ex: user qui fait trop d'actions)
  - User-Agent réel depuis les logs IAM, Ticketing et Audit

  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import psycopg2
import json
import time
import sys
import os
from kafka import KafkaProducer
from datetime import datetime

# Forcer l'affichage immédiat des logs (pour docker logs)
sys.stdout = sys.stderr

# ============================================================================
# CONFIGURATION
# ============================================================================

# Kafka
KAFKA_BOOTSTRAP = "kafka:9092"
KAFKA_TOPIC = "keycloak-events"

# PostgreSQL Keycloak (événements d'authentification)
KEYCLOAK_DB_HOST = "postgres"
KEYCLOAK_DB_NAME = "keycloak"
KEYCLOAK_DB_USER = "pfe"
KEYCLOAK_DB_PASSWORD = "pfe_secret"

# PostgreSQL IAM (actions utilisateur)
IAM_DB_HOST = "postgres"
IAM_DB_NAME = "iam_db"
IAM_DB_USER = "pfe"
IAM_DB_PASSWORD = "pfe_secret"

# PostgreSQL Ticketing (actions tickets)
TICKETING_DB_HOST = "postgres"
TICKETING_DB_NAME = "ticketing_db"
TICKETING_DB_USER = "pfe"
TICKETING_DB_PASSWORD = "pfe_secret"

# PostgreSQL Audit (actions audit)
AUDIT_DB_HOST = "postgres"
AUDIT_DB_NAME = "audit_db"
AUDIT_DB_USER = "pfe"
AUDIT_DB_PASSWORD = "pfe_secret"

# Fichiers de persistance (pour reprendre là où on s'était arrêté)
KEYCLOAK_LAST_TIME_FILE = "/app/last_time_keycloak.txt"
IAM_LAST_ID_FILE = "/app/last_id_iam.txt"
TICKETING_LAST_ID_FILE = "/app/last_id_ticketing.txt"
AUDIT_LAST_ID_FILE = "/app/last_id_audit.txt"

# ============================================================================
# FONCTIONS DE PERSISTANCE
# ============================================================================

def load_keycloak_last_time():
    """Charge le dernier timestamp des événements Keycloak traités"""
    if os.path.exists(KEYCLOAK_LAST_TIME_FILE):
        with open(KEYCLOAK_LAST_TIME_FILE, 'r') as f:
            return int(f.read().strip())
    return 0

def save_keycloak_last_time(last_time):
    """Sauvegarde le dernier timestamp des événements Keycloak"""
    with open(KEYCLOAK_LAST_TIME_FILE, 'w') as f:
        f.write(str(last_time))

def load_iam_last_id():
    """Charge le dernier ID des actions IAM traitées"""
    if os.path.exists(IAM_LAST_ID_FILE):
        with open(IAM_LAST_ID_FILE, 'r') as f:
            return int(f.read().strip())
    return 0

def save_iam_last_id(last_id):
    """Sauvegarde le dernier ID des actions IAM"""
    with open(IAM_LAST_ID_FILE, 'w') as f:
        f.write(str(last_id))

def load_ticketing_last_id():
    """Charge le dernier ID des actions Ticketing traitées"""
    if os.path.exists(TICKETING_LAST_ID_FILE):
        with open(TICKETING_LAST_ID_FILE, 'r') as f:
            return int(f.read().strip())
    return 0

def save_ticketing_last_id(last_id):
    """Sauvegarde le dernier ID des actions Ticketing"""
    with open(TICKETING_LAST_ID_FILE, 'w') as f:
        f.write(str(last_id))

def load_audit_last_id():
    """Charge le dernier ID des actions Audit traitées"""
    if os.path.exists(AUDIT_LAST_ID_FILE):
        with open(AUDIT_LAST_ID_FILE, 'r') as f:
            return int(f.read().strip())
    return 0

def save_audit_last_id(last_id):
    """Sauvegarde le dernier ID des actions Audit"""
    with open(AUDIT_LAST_ID_FILE, 'w') as f:
        f.write(str(last_id))

# ============================================================================
# INITIALISATION
# ============================================================================

print("=" * 70, flush=True)
print("🚀 PONT UNIFIÉ KEYCLOAK + IAM + TICKETING + AUDIT → KAFKA", flush=True)
print("=" * 70, flush=True)
print(f"📡 Kafka: {KAFKA_BOOTSTRAP}", flush=True)
print(f"📦 Topic: {KAFKA_TOPIC}", flush=True)
print("=" * 70, flush=True)

# Connexion à Kafka
try:
    producer = KafkaProducer(
        bootstrap_servers=KAFKA_BOOTSTRAP,
        value_serializer=lambda v: json.dumps(v, default=str).encode('utf-8')
    )
    print("✅ Connecté à Kafka", flush=True)
except Exception as e:
    print(f"❌ Erreur connexion Kafka: {e}", flush=True)
    sys.exit(1)

# Connexion à PostgreSQL Keycloak
try:
    conn_keycloak = psycopg2.connect(
        host=KEYCLOAK_DB_HOST,
        database=KEYCLOAK_DB_NAME,
        user=KEYCLOAK_DB_USER,
        password=KEYCLOAK_DB_PASSWORD
    )
    print("✅ Connecté à PostgreSQL (Keycloak)", flush=True)
except Exception as e:
    print(f"❌ Erreur connexion Keycloak DB: {e}", flush=True)
    sys.exit(1)

# Connexion à PostgreSQL IAM
try:
    conn_iam = psycopg2.connect(
        host=IAM_DB_HOST,
        database=IAM_DB_NAME,
        user=IAM_DB_USER,
        password=IAM_DB_PASSWORD
    )
    print("✅ Connecté à PostgreSQL (IAM)", flush=True)
except Exception as e:
    print(f"⚠️ Erreur connexion IAM DB: {e}", flush=True)
    conn_iam = None

# Connexion à PostgreSQL Ticketing
try:
    conn_ticketing = psycopg2.connect(
        host=TICKETING_DB_HOST,
        database=TICKETING_DB_NAME,
        user=TICKETING_DB_USER,
        password=TICKETING_DB_PASSWORD
    )
    print("✅ Connecté à PostgreSQL (Ticketing)", flush=True)
except Exception as e:
    print(f"⚠️ Erreur connexion Ticketing DB: {e}", flush=True)
    conn_ticketing = None

# Connexion à PostgreSQL Audit
try:
    conn_audit = psycopg2.connect(
        host=AUDIT_DB_HOST,
        database=AUDIT_DB_NAME,
        user=AUDIT_DB_USER,
        password=AUDIT_DB_PASSWORD
    )
    print("✅ Connecté à PostgreSQL (Audit)", flush=True)
except Exception as e:
    print(f"⚠️ Erreur connexion Audit DB: {e}", flush=True)
    conn_audit = None

print("=" * 70, flush=True)
print("🔄 Surveillance des événements en cours...", flush=True)
print("=" * 70, flush=True)

# Chargement des derniers points de reprise
keycloak_last_time = load_keycloak_last_time()
iam_last_id = load_iam_last_id()
ticketing_last_id = load_ticketing_last_id()
audit_last_id = load_audit_last_id()

print(f"📌 Keycloak - Dernier timestamp: {keycloak_last_time}", flush=True)
print(f"📌 IAM - Dernier ID: {iam_last_id}", flush=True)
print(f"📌 Ticketing - Dernier ID: {ticketing_last_id}", flush=True)
print(f"📌 Audit - Dernier ID: {audit_last_id}", flush=True)
print("=" * 70, flush=True)

# ============================================================================
# FONCTION POUR ENVOYER UN ÉVÉNEMENT À KAFKA
# ============================================================================

def send_to_kafka(event, event_type_desc):
    """Envoie un événement à Kafka et affiche un log"""
    try:
        producer.send(KAFKA_TOPIC, event)
        producer.flush()
        print(f"📤 {event_type_desc}", flush=True)
        return True
    except Exception as e:
        print(f"❌ Erreur envoi Kafka: {e}", flush=True)
        return False

# ============================================================================
# BOUCLE PRINCIPALE (tourne en continu)
# ============================================================================

while True:
    
    # ----------------------------------------------------------------------
    # PARTIE 1 : ÉVÉNEMENTS KEYCLOAK (authentification)
    # ----------------------------------------------------------------------
    cur_keycloak = conn_keycloak.cursor()
    
    cur_keycloak.execute("""
        SELECT 
            e.id, e.type, e.user_id, e.event_time, 
            e.ip_address, e.session_id, u.username
        FROM event_entity e
        LEFT JOIN user_entity u ON e.user_id = u.id
        WHERE e.event_time > %s
        ORDER BY e.event_time
    """, (keycloak_last_time,))
    
    keycloak_rows = cur_keycloak.fetchall()
    
    if keycloak_rows:
        print(f"\n🔐 [{datetime.now().strftime('%H:%M:%S')}] {len(keycloak_rows)} événement(s) Keycloak détecté(s)", flush=True)
    
    for row in keycloak_rows:
        event = {
            "event_id": row[0],
            "type": row[1],                    # LOGIN, LOGOUT, LOGIN_ERROR, CODE_TO_TOKEN
            "user_id": str(row[2]) if row[2] else "unknown",
            "username": row[6] if row[6] else "unknown",
            "event_time": str(row[3]),
            "ip_address": row[4] if row[4] else "unknown",
            "session_id": row[5] if row[5] else "none",
            "user_agent": "unknown",           # Keycloak ne stocke pas le User-Agent
            "source": "keycloak"
        }
        
        send_to_kafka(event, f"{row[1]:12} | User: {(row[6] or 'unknown')[:10]:10} | IP: {row[4] or 'unknown':15} | source: keycloak")
        
        if row[3] > keycloak_last_time:
            keycloak_last_time = row[3]
            save_keycloak_last_time(keycloak_last_time)
    
    cur_keycloak.close()
    
    # ----------------------------------------------------------------------
    # PARTIE 2 : ACTIONS IAM (utilisateur) - Table: audit_log
    # ----------------------------------------------------------------------
    
    if conn_iam is not None:
        cur_iam = conn_iam.cursor()
        
        cur_iam.execute("""
            SELECT 
                id, username, action, ip_address, user_agent, 
                timestamp, keycloak_id, session_id
            FROM audit_log
            WHERE id > %s
            ORDER BY id
        """, (iam_last_id,))
        
        iam_rows = cur_iam.fetchall()
        
        if iam_rows:
            print(f"\n📱 [{datetime.now().strftime('%H:%M:%S')}] {len(iam_rows)} action(s) IAM détectée(s)", flush=True)
        
        for row in iam_rows:
            event = {
                "event_id": f"iam-{row[0]}",
                "type": row[2],                    # VIEW_DASHBOARD, VIEW_USERS, LOGIN, etc.
                "username": row[1] if row[1] else "unknown",
                "user_id": row[6] if row[6] else "unknown",
                "event_time": str(row[5]),
                "ip_address": row[3] if row[3] else "unknown",
                "user_agent": row[4] if row[4] else "unknown",
                "session_id": row[7] if row[7] else "none",
                "source": "app-iam"
            }
            
            ua_display = (row[4][:30] + "..." if row[4] and len(row[4]) > 30 else row[4] or "unknown")
            send_to_kafka(event, f"{row[2]:20} | User: {(row[1] or 'unknown')[:10]:10} | UA: {ua_display}")
            
            if row[0] > iam_last_id:
                iam_last_id = row[0]
                save_iam_last_id(iam_last_id)
        
        cur_iam.close()
    
    # ----------------------------------------------------------------------
    # PARTIE 3 : ACTIONS TICKETING (tickets) - Table: audit_log
    # ----------------------------------------------------------------------
    
    if conn_ticketing is not None:
        cur_ticketing = conn_ticketing.cursor()
        
        cur_ticketing.execute("""
            SELECT 
                id, username, action, ip_address, user_agent, 
                timestamp, keycloak_id, session_id
            FROM audit_log
            WHERE id > %s
            ORDER BY id
        """, (ticketing_last_id,))
        
        ticketing_rows = cur_ticketing.fetchall()
        
        if ticketing_rows:
            print(f"\n🎫 [{datetime.now().strftime('%H:%M:%S')}] {len(ticketing_rows)} action(s) Ticketing détectée(s)", flush=True)
        
        for row in ticketing_rows:
            event = {
                "event_id": f"ticketing-{row[0]}",
                "type": row[2],                    # CREATE_TICKET, VIEW_TICKET, VIEW_DASHBOARD, etc.
                "username": row[1] if row[1] else "unknown",
                "user_id": row[6] if row[6] else "unknown",
                "event_time": str(row[5]),
                "ip_address": row[3] if row[3] else "unknown",
                "user_agent": row[4] if row[4] else "unknown",
                "session_id": row[7] if row[7] else "none",
                "source": "app-ticketing"
            }
            
            ua_display = (row[4][:30] + "..." if row[4] and len(row[4]) > 30 else row[4] or "unknown")
            send_to_kafka(event, f"{row[2]:20} | User: {(row[1] or 'unknown')[:10]:10} | UA: {ua_display}")
            
            if row[0] > ticketing_last_id:
                ticketing_last_id = row[0]
                save_ticketing_last_id(ticketing_last_id)
        
        cur_ticketing.close()
    
    # ======================================================================
    # PARTIE 4 : ACTIONS AUDIT - Table: action_logs (CORRIGÉE AVEC SESSION_ID)
    # ======================================================================
    
    if conn_audit is not None:
        cur_audit = conn_audit.cursor()
        
        # ================================================================
        # CORRECTION : AJOUT DE session_id DANS LA REQUÊTE SQL
        # ================================================================
        # Avant : 7 colonnes (sans session_id)
        # Après : 8 colonnes (avec session_id)
        # ================================================================
        cur_audit.execute("""
            SELECT 
                id, username, action, ip_address, user_agent, 
                timestamp, keycloak_id, session_id
            FROM action_logs
            WHERE id > %s
            ORDER BY id
        """, (audit_last_id,))
        
        audit_rows = cur_audit.fetchall()
        
        if audit_rows:
            print(f"\n📋 [{datetime.now().strftime('%H:%M:%S')}] {len(audit_rows)} action(s) Audit détectée(s)", flush=True)
        
        for row in audit_rows:
            # ================================================================
            # CORRECTION : UTILISATION DU SESSION_ID DE LA BASE
            # ================================================================
            # Avant : "session_id": "none" (forcé)
            # Après : session_id = row[7] (valeur réelle depuis la base)
            # ================================================================
            event = {
                "event_id": f"audit-{row[0]}",
                "type": row[2],                    # VIEW_DASHBOARD, VIEW_LOGS, LOGIN, LOGOUT
                "username": row[1] if row[1] else "unknown",
                "user_id": row[6] if row[6] else "unknown",
                "event_time": str(row[5]),
                "ip_address": row[3] if row[3] else "unknown",
                "user_agent": row[4] if row[4] else "unknown",
                "session_id": row[7] if row[7] else "none",  # ← SESSION_ID RÉEL !
                "source": "app-audit"
            }
            
            ua_display = (row[4][:30] + "..." if row[4] and len(row[4]) > 30 else row[4] or "unknown")
            send_to_kafka(event, f"{row[2]:20} | User: {(row[1] or 'unknown')[:10]:10} | UA: {ua_display}")
            
            if row[0] > audit_last_id:
                audit_last_id = row[0]
                save_audit_last_id(audit_last_id)
        
        cur_audit.close()
    
    # ----------------------------------------------------------------------
    # PAUSE AVANT LA PROCHAINE ITÉRATION
    # ----------------------------------------------------------------------
    time.sleep(3)
