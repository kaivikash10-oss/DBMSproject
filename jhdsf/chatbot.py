"""
chatbot.py — CyberTrack NLP Chatbot Engine
Uses spaCy for NLP + rule-based intent matching to convert
natural language queries into MySQL queries.

No paid API needed. Works fully offline.
"""

import re
import spacy
from datetime import datetime, timedelta

# Load spaCy English model (small, lightweight)
try:
    nlp = spacy.load("en_core_web_sm")
except OSError:
    raise RuntimeError("Run: python -m spacy download en_core_web_sm")


# ─────────────────────────────────────────────────────────────
# ROLE → ALLOWED ACTIONS MAP
# ─────────────────────────────────────────────────────────────
ROLE_ALLOWED = {
    'admin':    ['fetch', 'count', 'report', 'status', 'add', 'update'],
    'analyst':  ['fetch', 'count', 'report', 'status'],
    'staff':    ['fetch_own', 'count_own', 'add'],
    'guest':    ['fetch_resolved'],
}

# ─────────────────────────────────────────────────────────────
# KEYWORD MAPS
# ─────────────────────────────────────────────────────────────
SEVERITY_MAP = {
    'critical': 'Critical', 'serious': 'Critical',
    'high':     'High',     'important': 'High',
    'medium':   'Medium',   'moderate': 'Medium',
    'low':      'Low',      'minor': 'Low',
}

STATUS_MAP = {
    'open':        'Open',
    'pending':     'Open',
    'unresolved':  'Open',
    'in progress': 'In Progress',
    'ongoing':     'In Progress',
    'active':      'In Progress',
    'resolved':    'Resolved',
    'fixed':       'Resolved',
    'done':        'Resolved',
    'closed':      'Closed',
    'completed':   'Closed',
}

TYPE_MAP = {
    'phishing':        1,
    'malware':         2,
    'ransomware':      2,
    'ddos':            3,
    'denial of service': 3,
    'unauthorized':    4,
    'unauthorized access': 4,
    'data breach':     5,
    'breach':          5,
    'social engineering': 6,
    'insider':         7,
    'insider threat':  7,
    'password':        8,
    'network intrusion': 9,
    'intrusion':       9,
    'vulnerability':   10,
    'software vulnerability': 10,
}

DEPT_MAP = {
    'computer science': 1, 'cs': 1,
    'information technology': 2, 'it': 2,
    'electronics': 3, 'ec': 3,
    'library': 4,
    'administration': 5, 'admin dept': 5,
    'finance': 6,
}

TIME_MAP = {
    'today':        0,
    'yesterday':    1,
    'this week':    7,
    'last week':    14,
    'this month':   30,
    'last month':   60,
    'this year':    365,
}


# ─────────────────────────────────────────────────────────────
# INTENT DETECTION
# ─────────────────────────────────────────────────────────────
def detect_intent(text: str) -> str:
    t = text.lower()

    # Count / stats
    if any(w in t for w in ['how many', 'count', 'total', 'number of', 'statistics', 'stats']):
        return 'count'

    # Reports / summary
    if any(w in t for w in ['report', 'summary', 'summarize', 'overview', 'breakdown', 'analysis']):
        return 'report'

    # Status check
    if any(w in t for w in ['status of', 'what is the status', 'update on', 'progress of']):
        return 'status'

    # Latest / recent
    if any(w in t for w in ['latest', 'recent', 'last', 'newest', 'just reported']):
        return 'recent'

    # Fetch / show / list
    if any(w in t for w in ['show', 'list', 'get', 'find', 'fetch', 'display',
                             'tell me', 'what are', 'give me', 'all incidents']):
        return 'fetch'

    # Worst / most severe
    if any(w in t for w in ['worst', 'most severe', 'most critical', 'dangerous']):
        return 'worst'

    # Greeting
    if any(w in t for w in ['hello', 'hi', 'hey', 'good morning', 'good evening', 'help']):
        return 'greet'

    return 'fetch'  # default


# ─────────────────────────────────────────────────────────────
# ENTITY EXTRACTION
# ─────────────────────────────────────────────────────────────
def extract_entities(text: str) -> dict:
    t = text.lower()
    doc = nlp(text)
    entities = {
        'severity':   None,
        'status':     None,
        'type_id':    None,
        'type_name':  None,
        'dept_id':    None,
        'dept_name':  None,
        'days_back':  None,
        'month':      None,
        'year':       None,
        'limit':      5,
    }

    # Severity
    for kw, val in SEVERITY_MAP.items():
        if kw in t:
            entities['severity'] = val
            break

    # Status (check multi-word first)
    for kw in sorted(STATUS_MAP.keys(), key=len, reverse=True):
        if kw in t:
            entities['status'] = STATUS_MAP[kw]
            break

    # Incident type (check multi-word first)
    for kw in sorted(TYPE_MAP.keys(), key=len, reverse=True):
        if kw in t:
            entities['type_id']   = TYPE_MAP[kw]
            entities['type_name'] = kw.title()
            break

    # Department (check multi-word first)
    for kw in sorted(DEPT_MAP.keys(), key=len, reverse=True):
        if kw in t:
            entities['dept_id']   = DEPT_MAP[kw]
            entities['dept_name'] = kw.title()
            break

    # Time expressions
    for phrase, days in TIME_MAP.items():
        if phrase in t:
            entities['days_back'] = days
            break

    # Specific month names
    months = ['january','february','march','april','may','june',
              'july','august','september','october','november','december']
    for i, m in enumerate(months, 1):
        if m in t or m[:3] in t:
            entities['month'] = i
            break

    # Year (4-digit number)
    year_match = re.search(r'\b(202[0-9]|203[0-9])\b', t)
    if year_match:
        entities['year'] = int(year_match.group())

    # Limit (e.g. "top 10", "last 5")
    limit_match = re.search(r'\b(top|last|first|show)\s+(\d+)\b', t)
    if limit_match:
        entities['limit'] = int(limit_match.group(2))

    return entities


# ─────────────────────────────────────────────────────────────
# SQL BUILDER
# ─────────────────────────────────────────────────────────────
def build_query(intent: str, entities: dict, role: str, user_id: int) -> tuple:
    """Returns (sql, params, description)"""

    base = """
        SELECT i.incident_id, i.title, it.type_name,
               d.dept_name, i.severity, i.status,
               i.incident_date, i.reported_date,
               u.full_name AS reporter
        FROM incidents i
        JOIN incident_types it  ON i.type_id = it.type_id
        LEFT JOIN departments d ON i.affected_dept_id = d.dept_id
        JOIN users u            ON i.reported_by = u.user_id
    """

    count_base = """
        SELECT COUNT(*) AS total
        FROM incidents i
        JOIN incident_types it  ON i.type_id = it.type_id
        LEFT JOIN departments d ON i.affected_dept_id = d.dept_id
    """

    conditions = []
    params = []
    desc_parts = []

    # ── Role-based restrictions ──
    if role == 'staff':
        conditions.append("i.reported_by = %s")
        params.append(user_id)
        desc_parts.append("your")
    elif role == 'guest':
        conditions.append("i.status = 'Resolved'")
        desc_parts.append("resolved")

    # ── Filters from entities ──
    if entities['severity']:
        conditions.append("i.severity = %s")
        params.append(entities['severity'])
        desc_parts.append(entities['severity'].lower())

    if entities['status']:
        conditions.append("i.status = %s")
        params.append(entities['status'])
        desc_parts.append(entities['status'].lower())

    if entities['type_id']:
        conditions.append("i.type_id = %s")
        params.append(entities['type_id'])
        desc_parts.append(entities['type_name'])

    if entities['dept_id']:
        conditions.append("i.affected_dept_id = %s")
        params.append(entities['dept_id'])
        desc_parts.append(f"in {entities['dept_name']}")

    if entities['days_back'] is not None:
        cutoff = datetime.now() - timedelta(days=entities['days_back'])
        conditions.append("i.incident_date >= %s")
        params.append(cutoff.strftime('%Y-%m-%d'))
        if entities['days_back'] == 0:
            desc_parts.append("today")
        elif entities['days_back'] <= 7:
            desc_parts.append("this week")
        elif entities['days_back'] <= 30:
            desc_parts.append("this month")

    if entities['month']:
        conditions.append("MONTH(i.incident_date) = %s")
        params.append(entities['month'])
        months = ['','January','February','March','April','May','June',
                  'July','August','September','October','November','December']
        desc_parts.append(f"in {months[entities['month']]}")

    if entities['year']:
        conditions.append("YEAR(i.incident_date) = %s")
        params.append(entities['year'])
        desc_parts.append(f"in {entities['year']}")

    where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

    # ── Intent-specific SQL ──
    if intent == 'count':
        sql = count_base + where
        label = ' '.join(desc_parts) if desc_parts else 'total'
        return sql, params, f"Counting {label} incidents"

    elif intent == 'report':
        sql = f"""
            SELECT it.type_name,
                   COUNT(*) AS total,
                   SUM(i.severity='Critical') AS critical,
                   SUM(i.severity='High')     AS high,
                   SUM(i.status='Open')       AS open,
                   SUM(i.status='Resolved')   AS resolved
            FROM incidents i
            JOIN incident_types it ON i.type_id = it.type_id
            {where}
            GROUP BY it.type_name
            ORDER BY total DESC
        """
        return sql, params, "Generating incident type report"

    elif intent == 'recent':
        sql = base + where + " ORDER BY i.reported_date DESC LIMIT %s"
        params.append(entities['limit'])
        return sql, params, f"Fetching {entities['limit']} most recent incidents"

    elif intent == 'worst':
        order = "ORDER BY FIELD(i.severity,'Critical','High','Medium','Low'), i.incident_date DESC"
        sql = base + where + f" {order} LIMIT %s"
        params.append(entities['limit'])
        return sql, params, "Fetching most severe incidents"

    elif intent == 'status':
        sql = f"""
            SELECT i.incident_id, i.title, i.status, i.severity,
                   i.incident_date, i.resolved_date, i.resolution_notes,
                   u.full_name AS assigned_to
            FROM incidents i
            LEFT JOIN users u ON i.assigned_to = u.user_id
            {where}
            ORDER BY i.incident_date DESC
            LIMIT %s
        """
        params.append(entities['limit'])
        label = ' '.join(desc_parts) if desc_parts else ''
        return sql, params, f"Checking status of {label} incidents"

    else:  # fetch (default)
        sql = base + where + " ORDER BY i.reported_date DESC LIMIT %s"
        params.append(entities['limit'])
        label = ' '.join(desc_parts) if desc_parts else 'all'
        return sql, params, f"Fetching {label} incidents"


# ─────────────────────────────────────────────────────────────
# RESPONSE FORMATTER
# ─────────────────────────────────────────────────────────────
def format_response(intent: str, rows, description: str) -> dict:
    if not rows and intent != 'greet':
        return {
            'type': 'empty',
            'message': '🔍 No incidents found matching your query.',
            'data': []
        }

    if intent == 'count':
        total = rows[0]['total'] if rows else 0
        return {
            'type': 'count',
            'message': f"📊 Found **{total}** incident(s).",
            'data': [{'label': description.replace('Counting ', '').title(), 'value': total}]
        }

    if intent == 'report':
        lines = []
        for r in rows:
            lines.append({
                'type':     r['type_name'],
                'total':    r['total'],
                'critical': r['critical'],
                'high':     r['high'],
                'open':     r['open'],
                'resolved': r['resolved'],
            })
        return {
            'type': 'report',
            'message': f"📈 Incident breakdown by type:",
            'data': lines
        }

    # Default table response
    formatted = []
    for r in rows:
        formatted.append({
            'id':       r.get('incident_id', '—'),
            'title':    r.get('title', '—'),
            'type':     r.get('type_name', '—'),
            'dept':     r.get('dept_name', '—'),
            'severity': r.get('severity', '—'),
            'status':   r.get('status', '—'),
            'date':     r['incident_date'].strftime('%d %b %Y') if r.get('incident_date') else '—',
        })
    return {
        'type':    'table',
        'message': f"✅ {description} — found **{len(rows)}** result(s):",
        'data':    formatted
    }


# ─────────────────────────────────────────────────────────────
# MAIN CHATBOT FUNCTION (called from Flask)
# ─────────────────────────────────────────────────────────────
def chat(user_input: str, role: str, user_id: int, db_conn) -> dict:
    text = user_input.strip()

    # Greeting
    t = text.lower()
    if any(w in t for w in ['hello', 'hi', 'hey', 'help']):
        examples = {
            'admin':    ["Show all critical incidents",
                         "How many phishing incidents this month?",
                         "List open incidents in CS department",
                         "Show report by incident type"],
            'analyst':  ["Summary of incidents this year",
                         "How many incidents were resolved last month?",
                         "Show all high severity incidents"],
            'staff':    ["Show my recent incidents",
                         "How many incidents have I reported?"],
            'guest':    ["Show resolved incidents",
                         "List recent resolved incidents"],
        }
        tips = examples.get(role, examples['guest'])
        return {
            'type': 'greet',
            'message': f"👋 Hello! I'm CyberTrack AI Assistant.\nYou're logged in as **{role}**. Here are some things you can ask me:",
            'data': [{'example': e} for e in tips]
        }

    # Check permissions
    intent   = detect_intent(text)
    allowed  = ROLE_ALLOWED.get(role, [])
    if intent == 'fetch'  and role == 'staff':   intent = 'fetch_own'
    if intent == 'count'  and role == 'staff':   intent = 'count_own'
    if role == 'guest' and intent not in ['fetch', 'count', 'recent', 'greet']:
        return {
            'type': 'error',
            'message': '🔒 Sorry, you only have access to view resolved incidents.',
            'data': []
        }

    entities = extract_entities(text)
    sql, params, description = build_query(intent, entities, role, user_id)

    try:
        cursor = db_conn.cursor(dictionary=True)
        cursor.execute(sql, params)
        rows = cursor.fetchall()
        cursor.close()
        return format_response(intent, rows, description)
    except Exception as e:
        return {
            'type':    'error',
            'message': f'⚠️ Database error: {str(e)}',
            'data':    []
        }
