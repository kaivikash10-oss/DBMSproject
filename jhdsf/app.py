# =============================================================
#   CyberTrack — University Cyber Incident Management System
#   Final Integrated app.py  |  Run: python app.py
# =============================================================

from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify
from functools import wraps
import mysql.connector
from werkzeug.security import generate_password_hash, check_password_hash
from datetime import datetime
import os

from chatbot import chat as chatbot_chat   # our spaCy NLP engine

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'cybertrack-secret-2024')

# ─────────────────────────────────────────────────────────────
# DATABASE  (edit password, or set DB_PASSWORD env variable)
# ─────────────────────────────────────────────────────────────
DB_CONFIG = {
    'host':     os.environ.get('DB_HOST',     'localhost'),
    'user':     os.environ.get('DB_USER',     'root'),
    'password': os.environ.get('DB_PASSWORD', 'Vikash@1502'),   # ← your MySQL root password
    'database': 'cybertrack'
}

def get_db():
    return mysql.connector.connect(**DB_CONFIG)

# ─────────────────────────────────────────────────────────────
# ROLE → PERMISSIONS
# ─────────────────────────────────────────────────────────────
ROLE_PERMISSIONS = {
    'admin':   ['view_all', 'add_incident', 'edit_incident', 'delete_incident',
                'manage_users', 'view_reports', 'view_audit', 'use_chatbot'],
    'staff':   ['add_incident', 'view_own', 'use_chatbot'],
    'analyst': ['view_all', 'view_reports', 'use_chatbot'],
    'guest':   ['view_limited'],
}

def has_permission(permission):
    return permission in ROLE_PERMISSIONS.get(session.get('role', ''), [])

# ─────────────────────────────────────────────────────────────
# DECORATORS
# ─────────────────────────────────────────────────────────────
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please log in to continue.', 'warning')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def role_required(*roles):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if session.get('role') not in roles:
                flash('Access denied — insufficient role.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator

def permission_required(permission):
    def decorator(f):
        @wraps(f)
        def decorated(*args, **kwargs):
            if not has_permission(permission):
                flash('Access denied — you do not have this permission.', 'danger')
                return redirect(url_for('dashboard'))
            return f(*args, **kwargs)
        return decorated
    return decorator

# ─────────────────────────────────────────────────────────────
# AUDIT LOGGER
# ─────────────────────────────────────────────────────────────
def log_action(user_id, action, table_name=None, record_id=None, details=None):
    try:
        db  = get_db()
        cur = db.cursor()
        cur.execute(
            "INSERT INTO audit_log (user_id,action,table_name,record_id,details,ip_address) "
            "VALUES (%s,%s,%s,%s,%s,%s)",
            (user_id, action, table_name, record_id, details, request.remote_addr)
        )
        db.commit()
        cur.close(); db.close()
    except Exception as e:
        print(f"[Audit log error] {e}")

# ─────────────────────────────────────────────────────────────
# CONTEXT PROCESSOR — inject permissions into every template
# ─────────────────────────────────────────────────────────────
@app.context_processor
def inject_globals():
    role = session.get('role', '')
    return {
        'permissions': ROLE_PERMISSIONS.get(role, []),
        'session':     session
    }

# =============================================================
#   AUTH
# =============================================================

@app.route('/')
def index():
    return redirect(url_for('dashboard') if 'user_id' in session else url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))

    if request.method == 'POST':
        username = request.form.get('username', '').strip()
        password = request.form.get('password', '')

        if not username or not password:
            flash('Please enter both username and password.', 'danger')
            return render_template('login.html')

        db  = get_db()
        cur = db.cursor(dictionary=True)
        cur.execute("""
            SELECT u.*, r.role_name FROM users u
            JOIN roles r ON u.role_id = r.role_id
            WHERE u.username = %s AND u.is_active = 1
        """, (username,))
        user = cur.fetchone()

        if user and check_password_hash(user['password_hash'], password):
            session.update({
                'user_id':   user['user_id'],
                'username':  user['username'],
                'full_name': user['full_name'],
                'role':      user['role_name'],
                'email':     user['email'],
            })
            cur.execute("UPDATE users SET last_login=%s WHERE user_id=%s",
                        (datetime.now(), user['user_id']))
            db.commit()
            log_action(user['user_id'], 'LOGIN', details=f"from {request.remote_addr}")
            flash(f"Welcome back, {user['full_name']}!", 'success')
            cur.close(); db.close()
            return redirect(url_for('dashboard'))

        flash('Invalid username or password.', 'danger')
        cur.close(); db.close()

    return render_template('login.html')

@app.route('/logout')
@login_required
def logout():
    log_action(session['user_id'], 'LOGOUT')
    session.clear()
    flash('Logged out successfully.', 'info')
    return redirect(url_for('login'))

# =============================================================
#   DASHBOARD
# =============================================================

@app.route('/dashboard')
@login_required
def dashboard():
    db      = get_db()
    cur     = db.cursor(dictionary=True)
    role    = session['role']
    user_id = session['user_id']

    if role in ('admin', 'analyst'):
        cur.execute("SELECT COUNT(*) AS n FROM incidents"); total = cur.fetchone()['n']
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE status='Open'"); open_count = cur.fetchone()['n']
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE severity='Critical'"); critical_count = cur.fetchone()['n']
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE status='Resolved'"); resolved_count = cur.fetchone()['n']
        cur.execute("""
            SELECT i.*, it.type_name, d.dept_name FROM incidents i
            JOIN incident_types it ON i.type_id=it.type_id
            LEFT JOIN departments d ON i.affected_dept_id=d.dept_id
            ORDER BY i.reported_date DESC LIMIT 6
        """)
        recent = cur.fetchall()

    elif role == 'staff':
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE reported_by=%s", (user_id,)); total = cur.fetchone()['n']
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE reported_by=%s AND status='Open'", (user_id,)); open_count = cur.fetchone()['n']
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE reported_by=%s AND status='Resolved'", (user_id,)); resolved_count = cur.fetchone()['n']
        critical_count = 0
        cur.execute("""
            SELECT i.*, it.type_name, d.dept_name FROM incidents i
            JOIN incident_types it ON i.type_id=it.type_id
            LEFT JOIN departments d ON i.affected_dept_id=d.dept_id
            WHERE i.reported_by=%s ORDER BY i.reported_date DESC LIMIT 6
        """, (user_id,))
        recent = cur.fetchall()

    else:  # guest
        cur.execute("SELECT COUNT(*) AS n FROM incidents WHERE status='Resolved'"); total = cur.fetchone()['n']
        open_count = critical_count = resolved_count = 0
        cur.execute("""
            SELECT i.title, i.severity, i.status, i.incident_date, it.type_name, d.dept_name
            FROM incidents i JOIN incident_types it ON i.type_id=it.type_id
            LEFT JOIN departments d ON i.affected_dept_id=d.dept_id
            WHERE i.status='Resolved' ORDER BY i.incident_date DESC LIMIT 6
        """)
        recent = cur.fetchall()

    cur.close(); db.close()
    return render_template('dashboard.html',
        total=total, open_count=open_count,
        critical_count=critical_count, resolved_count=resolved_count,
        recent=recent)

# =============================================================
#   INCIDENTS
# =============================================================

@app.route('/incidents')
@login_required
@permission_required('view_all')
def incidents():
    db  = get_db()
    cur = db.cursor(dictionary=True)
    severity = request.args.get('severity', '')
    status   = request.args.get('status', '')
    type_id  = request.args.get('type_id', '')

    query = """
        SELECT i.*, it.type_name, d.dept_name, u.full_name AS reporter_name
        FROM incidents i
        JOIN incident_types it ON i.type_id=it.type_id
        LEFT JOIN departments d ON i.affected_dept_id=d.dept_id
        JOIN users u ON i.reported_by=u.user_id WHERE 1=1
    """
    params = []
    if severity: query += " AND i.severity=%s"; params.append(severity)
    if status:   query += " AND i.status=%s";   params.append(status)
    if type_id:  query += " AND i.type_id=%s";  params.append(type_id)
    query += " ORDER BY i.reported_date DESC"

    cur.execute(query, params)
    all_incidents = cur.fetchall()
    cur.execute("SELECT * FROM incident_types")
    types = cur.fetchall()
    cur.close(); db.close()
    return render_template('incidents.html', incidents=all_incidents, types=types,
        filters={'severity': severity, 'status': status, 'type_id': type_id})

@app.route('/incidents/add', methods=['GET', 'POST'])
@login_required
@permission_required('add_incident')
def add_incident():
    db  = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM incident_types"); types = cur.fetchall()
    cur.execute("SELECT * FROM departments");    depts = cur.fetchall()

    if request.method == 'POST':
        title    = request.form.get('title', '').strip()
        desc     = request.form.get('description', '').strip()
        type_id  = request.form.get('type_id')
        dept_id  = request.form.get('dept_id') or None
        severity = request.form.get('severity')
        inc_date = request.form.get('incident_date')
        ip_addr  = request.form.get('ip_address', '').strip() or None
        systems  = request.form.get('affected_systems', '').strip() or None

        if not all([title, desc, type_id, severity, inc_date]):
            flash('Please fill in all required fields.', 'danger')
            return render_template('add_incident.html', types=types, depts=depts)

        cur.execute("""
            INSERT INTO incidents
              (title,description,type_id,affected_dept_id,severity,status,
               reported_by,incident_date,ip_address,affected_systems)
            VALUES (%s,%s,%s,%s,%s,'Open',%s,%s,%s,%s)
        """, (title, desc, type_id, dept_id, severity,
              session['user_id'], inc_date, ip_addr, systems))
        db.commit()
        new_id = cur.lastrowid
        log_action(session['user_id'], 'ADD_INCIDENT', 'incidents', new_id, f"Reported: {title}")
        flash('✅ Incident reported successfully!', 'success')
        cur.close(); db.close()
        return redirect(url_for('incidents') if has_permission('view_all') else url_for('dashboard'))

    cur.close(); db.close()
    return render_template('add_incident.html', types=types, depts=depts)

@app.route('/incidents/<int:iid>')
@login_required
def view_incident(iid):
    db  = get_db()
    cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM v_incident_details WHERE incident_id=%s", (iid,))
    inc = cur.fetchone()
    if not inc:
        flash('Incident not found.', 'danger')
        cur.close(); db.close()
        return redirect(url_for('dashboard'))

    if session['role'] == 'staff':
        cur.execute("SELECT reported_by FROM incidents WHERE incident_id=%s", (iid,))
        row = cur.fetchone()
        if not row or row['reported_by'] != session['user_id']:
            flash('Access denied.', 'danger')
            cur.close(); db.close()
            return redirect(url_for('dashboard'))

    cur.execute("""
        SELECT c.*, u.full_name FROM incident_comments c
        JOIN users u ON c.user_id=u.user_id
        WHERE c.incident_id=%s ORDER BY c.created_at ASC
    """, (iid,))
    comments = cur.fetchall()
    cur.close(); db.close()
    return render_template('view_incident.html', inc=inc, comments=comments)

@app.route('/incidents/<int:iid>/status', methods=['POST'])
@login_required
@permission_required('view_all')
def update_status(iid):
    new_status = request.form.get('status')
    notes      = request.form.get('resolution_notes', '')
    resolved   = datetime.now() if new_status in ('Resolved', 'Closed') else None
    db  = get_db(); cur = db.cursor()
    cur.execute("UPDATE incidents SET status=%s,resolution_notes=%s,resolved_date=%s WHERE incident_id=%s",
                (new_status, notes, resolved, iid))
    db.commit()
    log_action(session['user_id'], 'UPDATE_STATUS', 'incidents', iid, f"→ {new_status}")
    flash(f'Status updated to {new_status}.', 'success')
    cur.close(); db.close()
    return redirect(url_for('view_incident', iid=iid))

@app.route('/incidents/<int:iid>/comment', methods=['POST'])
@login_required
def add_comment(iid):
    comment = request.form.get('comment', '').strip()
    if comment:
        db  = get_db(); cur = db.cursor()
        cur.execute("INSERT INTO incident_comments (incident_id,user_id,comment) VALUES (%s,%s,%s)",
                    (iid, session['user_id'], comment))
        db.commit(); cur.close(); db.close()
        flash('Comment added.', 'success')
    return redirect(url_for('view_incident', iid=iid))

@app.route('/incidents/<int:iid>/delete', methods=['POST'])
@login_required
@role_required('admin')
def delete_incident(iid):
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("SELECT title FROM incidents WHERE incident_id=%s", (iid,))
    row = cur.fetchone()
    if row:
        cur.execute("DELETE FROM incidents WHERE incident_id=%s", (iid,))
        db.commit()
        log_action(session['user_id'], 'DELETE_INCIDENT', 'incidents', iid, f"Deleted: {row['title']}")
        flash('Incident deleted.', 'info')
    cur.close(); db.close()
    return redirect(url_for('incidents'))

# =============================================================
#   USER MANAGEMENT  (admin only)
# =============================================================

@app.route('/users')
@login_required
@role_required('admin')
def manage_users():
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("""
        SELECT u.*, r.role_name, d.dept_name FROM users u
        JOIN roles r ON u.role_id=r.role_id
        LEFT JOIN departments d ON u.dept_id=d.dept_id
        ORDER BY u.created_at DESC
    """)
    users = cur.fetchall()
    cur.execute("SELECT * FROM roles"); roles = cur.fetchall()
    cur.close(); db.close()
    return render_template('users.html', users=users, roles=roles)

@app.route('/users/<int:uid>/role', methods=['POST'])
@login_required
@role_required('admin')
def update_role(uid):
    new_role_id = request.form.get('role_id')
    db  = get_db(); cur = db.cursor()
    cur.execute("UPDATE users SET role_id=%s WHERE user_id=%s", (new_role_id, uid))
    db.commit()
    log_action(session['user_id'], 'ROLE_CHANGE', 'users', uid, f"role_id → {new_role_id}")
    flash('User role updated.', 'success')
    cur.close(); db.close()
    return redirect(url_for('manage_users'))

@app.route('/users/<int:uid>/toggle', methods=['POST'])
@login_required
@role_required('admin')
def toggle_user(uid):
    if uid == session['user_id']:
        flash("You can't deactivate your own account.", 'danger')
        return redirect(url_for('manage_users'))
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("SELECT is_active, username FROM users WHERE user_id=%s", (uid,))
    user = cur.fetchone()
    new_state = 0 if user['is_active'] else 1
    cur.execute("UPDATE users SET is_active=%s WHERE user_id=%s", (new_state, uid))
    db.commit()
    log_action(session['user_id'], 'ACTIVATE_USER' if new_state else 'DEACTIVATE_USER',
               'users', uid, user['username'])
    flash(f"User {'activated' if new_state else 'deactivated'}.", 'success')
    cur.close(); db.close()
    return redirect(url_for('manage_users'))

# =============================================================
#   REPORTS  (admin + analyst)
# =============================================================

@app.route('/reports')
@login_required
@permission_required('view_reports')
def reports():
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("SELECT * FROM v_monthly_stats LIMIT 12");         monthly      = cur.fetchall()
    cur.execute("SELECT * FROM v_dept_incident_summary");          dept_summary = cur.fetchall()
    cur.execute("""
        SELECT it.type_name, COUNT(*) AS total FROM incidents i
        JOIN incident_types it ON i.type_id=it.type_id
        GROUP BY it.type_name ORDER BY total DESC
    """); by_type = cur.fetchall()
    cur.execute("""
        SELECT severity, COUNT(*) AS total FROM incidents
        GROUP BY severity ORDER BY FIELD(severity,'Critical','High','Medium','Low')
    """); by_severity = cur.fetchall()
    cur.close(); db.close()
    return render_template('reports.html',
        monthly=monthly, dept_summary=dept_summary,
        by_type=by_type, by_severity=by_severity)

# =============================================================
#   AUDIT LOG  (admin only)
# =============================================================

@app.route('/audit')
@login_required
@role_required('admin')
def audit_log():
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("""
        SELECT a.*, u.full_name, u.username FROM audit_log a
        JOIN users u ON a.user_id=u.user_id
        ORDER BY a.performed_at DESC LIMIT 200
    """)
    logs = cur.fetchall()
    cur.close(); db.close()
    return render_template('audit.html', logs=logs)

# =============================================================
#   AI CHATBOT
# =============================================================

@app.route('/chat')
@login_required
@permission_required('use_chatbot')
def chat_page():
    return render_template('chat.html')

@app.route('/api/chat', methods=['POST'])
@login_required
@permission_required('use_chatbot')
def api_chat():
    data       = request.get_json()
    user_input = (data.get('message') or '').strip()
    if not user_input:
        return jsonify({'type': 'error', 'message': 'Please type a message.', 'data': []})

    db = get_db()
    try:
        result = chatbot_chat(
            user_input = user_input,
            role       = session['role'],
            user_id    = session['user_id'],
            db_conn    = db
        )
        cur = db.cursor()
        cur.execute(
            "INSERT INTO chatbot_logs (user_id,user_query,response_text,was_successful) VALUES (%s,%s,%s,%s)",
            (session['user_id'], user_input, result.get('message',''), result['type'] != 'error')
        )
        db.commit(); cur.close()
    except Exception as e:
        result = {'type': 'error', 'message': f'Server error: {str(e)}', 'data': []}
    finally:
        db.close()
    return jsonify(result)

# =============================================================
#   QUICK JSON APIS
# =============================================================

@app.route('/api/me')
@login_required
def api_me():
    return jsonify({
        'user_id':     session['user_id'],
        'username':    session['username'],
        'full_name':   session['full_name'],
        'role':        session['role'],
        'permissions': ROLE_PERMISSIONS.get(session['role'], [])
    })

@app.route('/api/stats')
@login_required
def api_stats():
    db  = get_db(); cur = db.cursor(dictionary=True)
    cur.execute("""
        SELECT COUNT(*) AS total, SUM(status='Open') AS open,
               SUM(status='In Progress') AS in_progress,
               SUM(status='Resolved') AS resolved,
               SUM(severity='Critical') AS critical,
               SUM(severity='High') AS high
        FROM incidents
    """)
    stats = cur.fetchone(); cur.close(); db.close()
    return jsonify(stats)

# =============================================================
#   ERROR HANDLERS
# =============================================================

@app.errorhandler(404)
def not_found(e):
    return render_template('error.html', code=404, message="Page not found."), 404

@app.errorhandler(403)
def forbidden(e):
    return render_template('error.html', code=403, message="Access forbidden."), 403

@app.errorhandler(500)
def server_error(e):
    return render_template('error.html', code=500, message="Internal server error."), 500

# =============================================================

if __name__ == '__main__':
    from waitress import serve
    print("Starting CyberTrack on http://127.0.0.1:5001")
    serve(app, host='127.0.0.1', port=5001)