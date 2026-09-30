"""
create_admin.py - one-time script to create an administrator account.

Run: py create_admin.py
"""

import getpass
from werkzeug.security import generate_password_hash

from db import get_connection


def main():
    username = input("Admin username: ").strip()
    email = input("Admin email: ").strip().lower()
    password = getpass.getpass("Admin password: ")

    if not username or "@" not in email or len(password) < 8:
        print("Username and a valid email are required, and the password must be at least 8 characters.")
        return

    conn = get_connection()
    cur = conn.cursor()
    try:
        cur.execute(
            "INSERT INTO admins (username, email, password_hash) VALUES (%s, %s, %s)",
            (username, email, generate_password_hash(password))
        )
        conn.commit()
        print(f"Admin account '{username}' created.")
    except Exception as err:
        print(f"Could not create admin: {err}")
    finally:
        cur.close()
        conn.close()


if __name__ == "__main__":
    main()