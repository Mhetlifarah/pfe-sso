"""
================================================================================
  APPLICATION IAM – Gestion des accès
================================================================================
  Rôle : Gestion des utilisateurs, rôles et authentification
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import os
import sys
import datetime

sys.path.insert(0, "/app/shared")

from flask import Flask, render_template, redirect, flash, request
from oidc import init_oidc, login_redirect, handle_callback, logout, login_required, require_role, get_current_user
from database import query, execute, log_action_with_details

app = Flask(__name__, template_folder="templates")
app.secret_key = os.environ.get("APP_SECRET_KEY", "dev")
app.config["APP_NAME"] = "IAM"

init_oidc(app)


def get_client_ip():
    """
    Récupère l'IP réelle du client (derrière Nginx)
    Priorité à X-Forwarded-For car Nginx proxy
    """
    forwarded = request.headers.get('X-Forwarded-For')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return request.remote_addr


def log_user_action(user, action):
    """
    Enregistre une action avec IP, User-Agent et SESSION_ID
    Le session_id permet de corréler toutes les actions d'une même session
    
    NOTE: Le session_id est TRONQUÉ à 100 caractères pour éviter
    l'erreur PostgreSQL "value too long for type character varying(128)"
    """
    ip_address = get_client_ip()
    user_agent = request.headers.get('User-Agent', 'unknown')
    session_id = request.cookies.get('session', 'none')
    
    # ================================================================
    # TRONCATURE DU SESSION_ID (pour éviter l'erreur PostgreSQL)
    # ================================================================
    # Le cookie de session Flask peut être très long (>128 caractères)
    # On le tronque à 100 caractères pour qu'il rentre dans VARCHAR(128)
    if len(session_id) > 100:
        session_id = session_id[:100]  # Garde seulement les 100 premiers caractères
        print(f"⚠️ Session_id tronqué à 100 caractères")
    # ================================================================
    
    log_action_with_details(
        dbname="iam_db",
        table_name="audit_log",
        username=user["username"],
        action=action,
        ip_address=ip_address,
        user_agent=user_agent,
        keycloak_id=user["sub"],
        session_id=session_id
    )


def log_action(user, action):
    """Version simplifiée pour compatibilité"""
    log_user_action(user, action)


# ============================================================================
# ROUTES D'AUTHENTIFICATION
# ============================================================================

@app.route("/login")
def login():
    return login_redirect()


@app.route("/callback")
def callback():
    result = handle_callback()
    user = get_current_user()
    if user:
        existing = query("SELECT id FROM users WHERE keycloak_id = %s", (user["sub"],))
        if not existing:
            execute(
                "INSERT INTO users (keycloak_id, username, email) VALUES (%s, %s, %s)",
                (user["sub"], user["username"], user["email"]),
            )
        log_action(user, "LOGIN")
    return result


@app.route("/logout")
def do_logout():
    user = get_current_user()
    if user:
        log_action(user, "LOGOUT")
    return logout()


# ============================================================================
# ROUTES PRINCIPALES
# ============================================================================

@app.route("/")
@login_required
def index():
    user = get_current_user()
    log_action(user, "VIEW_DASHBOARD")
    users_count = query("SELECT COUNT(*) as cnt FROM users")[0]["cnt"]
    logs_count = query("SELECT COUNT(*) as cnt FROM audit_log")[0]["cnt"]
    return render_template(
        "index.html",
        app_name="IAM",
        user=user,
        users_count=users_count,
        logs_count=logs_count,
    )


@app.route("/users")
@require_role("admin", "manager")
def users_list():
    user = get_current_user()
    log_action(user, "VIEW_USERS_LIST")
    users = query("SELECT * FROM users ORDER BY created_at DESC")
    return render_template("users.html", app_name="IAM", user=user, users=users)


@app.route("/audit")
@require_role("admin")
def audit_log():
    user = get_current_user()
    log_action(user, "VIEW_AUDIT_LOG")
    logs = query("SELECT * FROM audit_log ORDER BY timestamp DESC LIMIT 100")
    return render_template("audit.html", app_name="IAM", user=user, logs=logs)


@app.route("/profile")
@login_required
def profile():
    user = get_current_user()
    log_action(user, "VIEW_PROFILE")
    return render_template("profile.html", app_name="IAM", user=user)


if __name__ == "__main__":
    port = int(os.environ.get("FLASK_PORT", 5001))
    app.run(host="0.0.0.0", port=port, debug=True)
