"""
================================================================================
  APPLICATION TICKETING / HELPDESK
================================================================================
  Rôle : Gestion des tickets de support avec SSO Keycloak
  Auteur : Projet PFE DevSecOps
  Date : 2026
================================================================================
"""

import os
import sys
import datetime

sys.path.insert(0, "/app/shared")

from flask import Flask, render_template, request as flask_request, redirect, url_for, flash
from oidc import init_oidc, login_redirect, handle_callback, logout, login_required, require_role, get_current_user
from database import query, execute, execute_on_db

app = Flask(__name__, template_folder="templates")
app.secret_key = os.environ.get("APP_SECRET_KEY", "dev")
app.config["APP_NAME"] = "Ticketing"

init_oidc(app)


def get_client_ip():
    """
    Récupère l'IP réelle du client (derrière Nginx)
    Priorité à X-Forwarded-For car Nginx proxy
    """
    forwarded = flask_request.headers.get('X-Forwarded-For')
    if forwarded:
        return forwarded.split(',')[0].strip()
    return flask_request.remote_addr


def log_audit(user, action, request):
    """
    ============================================================================
    LOG AVEC SESSION_ID - VERSION AMÉLIORÉE
    ============================================================================
    Enregistre une action avec IP, User-Agent et SESSION_ID
    Le session_id permet de corréler toutes les actions d'une même session
    """
    try:
        import psycopg2
        conn = psycopg2.connect(
            host="postgres", database="ticketing_db",
            user="pfe", password="pfe_secret"
        )
        cur = conn.cursor()
        
        # Récupération de l'IP réelle
        ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        if ip:
            ip = ip.split(',')[0].strip()
        
        # Récupération du User-Agent
        ua = request.headers.get('User-Agent', 'unknown')
        
        # ================================================================
        # RÉCUPÉRATION ET TRONCATURE DU SESSION_ID
        # ================================================================
        session_id = request.cookies.get('session', 'none')
        if len(session_id) > 100:
            session_id = session_id[:100]
        # ================================================================
        
        # Insertion dans la table audit_log avec session_id
        cur.execute("""
            INSERT INTO audit_log (keycloak_id, username, action, ip_address, user_agent, session_id, timestamp)
            VALUES (%s, %s, %s, %s, %s, %s, NOW())
        """, (user.get('sub'), user.get('username'), action, ip, ua, session_id))
        
        conn.commit()
        cur.close()
        conn.close()
    except Exception as e:
        print(f"Erreur log: {e}")


def ensure_user(user):
    """Crée l'utilisateur dans la base s'il n'existe pas"""
    existing = query("SELECT id FROM users WHERE keycloak_id = %s", (user["sub"],))
    if not existing:
        execute("INSERT INTO users (keycloak_id, username, email) VALUES (%s, %s, %s)",
                (user["sub"], user["username"], user["email"]))


def log_ticket_action(ticket_id, username, new_status, ip_address, user_agent):
    """
    Enregistre un changement de statut sur un ticket dans ticket_history
    (table spécifique pour l'historique des statuts)
    """
    execute_on_db("ticketing_db", """
        INSERT INTO ticket_history (ticket_id, changed_by, status, ip_address, user_agent, changed_at)
        VALUES (%s, %s, %s, %s, %s, NOW())
    """, (ticket_id, username, new_status, ip_address, user_agent))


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
        ensure_user(user)
    return result


@app.route("/logout")
def do_logout():
    return logout()


# ============================================================================
# ROUTES PRINCIPALES
# ============================================================================

@app.route("/")
@login_required
def index():
    """
    Page d'accueil : liste des tickets selon le rôle
    - Admin/Manager : voient tous les tickets
    - Utilisateur normal : voit seulement ses tickets
    """
    user = get_current_user()
    ensure_user(user)
    
    # 🔍 LOG : Consultation du tableau de bord
    log_audit(user, "VIEW_DASHBOARD", flask_request)
    
    # Récupération des tickets selon le rôle
    if "admin" in user.get("roles", []) or "manager" in user.get("roles", []):
        tickets = query("SELECT * FROM tickets ORDER BY created_at DESC")
    else:
        tickets = query("SELECT * FROM tickets WHERE created_by = %s ORDER BY created_at DESC", (user["sub"],))
    
    # Statistiques des tickets
    stats = {
        "open": len([t for t in tickets if t["status"] == "open"]),
        "in_progress": len([t for t in tickets if t["status"] == "in_progress"]),
        "closed": len([t for t in tickets if t["status"] == "closed"])
    }
    
    return render_template("index.html", 
                         app_name="Ticketing", 
                         user=user, 
                         tickets=tickets, 
                         stats=stats)


@app.route("/ticket/new", methods=["GET", "POST"])
@login_required
def new_ticket():
    """
    Création d'un nouveau ticket
    GET  : Affiche le formulaire
    POST : Enregistre le ticket
    """
    user = get_current_user()
    
    if flask_request.method == "POST":
        title = flask_request.form.get("title", "").strip()
        description = flask_request.form.get("description", "").strip()
        priority = flask_request.form.get("priority", "medium")
        
        if not title:
            flash("Le titre est obligatoire.", "danger")
            return render_template("new_ticket.html", app_name="Ticketing", user=user)
        
        # Insertion du ticket dans la table tickets
        execute("""
            INSERT INTO tickets (title, description, priority, status, created_by, created_by_name) 
            VALUES (%s, %s, %s, 'open', %s, %s)
        """, (title, description, priority, user["sub"], user["username"]))
        
        # Récupérer l'ID du nouveau ticket
        ticket = query("SELECT id FROM tickets ORDER BY id DESC LIMIT 1")[0]
        
        # Ajouter l'entrée dans l'historique des statuts
        execute("""
            INSERT INTO ticket_history (ticket_id, status, changed_by, changed_at) 
            VALUES (%s, 'open', %s, %s)
        """, (ticket["id"], user["username"], datetime.datetime.utcnow()))
        
        # 🔍 LOG : Création d'un ticket
        log_audit(user, "CREATE_TICKET", flask_request)
        
        flash("✅ Ticket créé avec succès !", "success")
        return redirect("/")
    
    return render_template("new_ticket.html", app_name="Ticketing", user=user)


@app.route("/ticket/<int:ticket_id>")
@login_required
def view_ticket(ticket_id):
    """
    Affiche les détails d'un ticket
    - Vérifie les droits d'accès
    - Affiche l'historique des statuts
    """
    user = get_current_user()
    tickets = query("SELECT * FROM tickets WHERE id = %s", (ticket_id,))
    
    if not tickets:
        flash("Ticket introuvable.", "danger")
        return redirect("/")
    
    ticket = tickets[0]
    
    # Vérification des droits d'accès
    if ticket["created_by"] != user["sub"] and "admin" not in user.get("roles", []) and "manager" not in user.get("roles", []):
        flash("Accès refusé. Vous ne pouvez voir que vos propres tickets.", "danger")
        return redirect("/")
    
    history = query("SELECT * FROM ticket_history WHERE ticket_id = %s ORDER BY changed_at DESC", (ticket_id,))
    
    # 🔍 LOG : Visualisation d'un ticket
    log_audit(user, f"VIEW_TICKET_{ticket_id}", flask_request)
    
    return render_template("view_ticket.html", 
                         app_name="Ticketing", 
                         user=user, 
                         ticket=ticket, 
                         history=history)


@app.route("/ticket/<int:ticket_id>/status", methods=["POST"])
@require_role("admin", "manager")
def change_status(ticket_id):
    """
    Change le statut d'un ticket (admin/manager seulement)
    Statuts possibles : open, in_progress, closed
    """
    user = get_current_user()
    new_status = flask_request.form.get("status")
    ip_address = get_client_ip()
    user_agent = flask_request.headers.get('User-Agent', 'unknown')
    
    if new_status not in ("open", "in_progress", "closed"):
        flash("Statut invalide.", "danger")
        return redirect(f"/ticket/{ticket_id}")
    
    # Mise à jour du statut dans la table tickets
    execute("UPDATE tickets SET status = %s WHERE id = %s", (new_status, ticket_id))
    
    # Ajout dans l'historique avec IP et User-Agent
    log_ticket_action(ticket_id, user["username"], new_status, ip_address, user_agent)
    
    # 🔍 LOG : Changement de statut
    log_audit(user, f"CHANGE_STATUS_{new_status}", flask_request)
    
    flash(f"✅ Statut changé en « {new_status} ».", "success")
    return redirect(f"/ticket/{ticket_id}")


if __name__ == "__main__":
    port = int(os.environ.get("FLASK_PORT", 5002))
    app.run(host="0.0.0.0", port=port, debug=True)
