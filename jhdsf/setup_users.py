"""
setup_users.py
Run this ONCE after importing schema.sql to set real password hashes.
Usage: python setup_users.py
"""
import mysql.connector
from werkzeug.security import generate_password_hash

DB_CONFIG = {
    'host':     'localhost',
    'user':     'root',
    'password': 'Vikash@1502',          # <-- change to your MySQL password
    'database': 'cybertrack'
}

# username → plaintext password (change these before production!)
USERS = [
    ('admin_arjun',   'admin123'),
    ('staff_meena',   'staff123'),
    ('staff_kiran',   'staff456'),
    ('analyst_divya', 'analyst123'),
    ('analyst_rohan', 'analyst456'),
    ('guest_user',    'guest123'),
]

def setup():
    db = mysql.connector.connect(**DB_CONFIG)
    cursor = db.cursor()
    for username, password in USERS:
        hashed = generate_password_hash(password)
        cursor.execute(
            "UPDATE users SET password_hash = %s WHERE username = %s",
            (hashed, username)
        )
        print(f"✓ Password set for {username}")
    db.commit()
    cursor.close()
    db.close()
    print("\n✅ All passwords updated successfully!")
    print("\nDemo login credentials:")
    for u, p in USERS:
        print(f"  {u:<20} → {p}")

if __name__ == '__main__':
    setup()
