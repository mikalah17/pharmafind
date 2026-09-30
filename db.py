"""
db.py - shared MySQL connection helper.

Both app.py and notifications.py import get_connection() from here.
Connection details come from the .env file (next to app.py) so no
password is stored in the source code.
"""

import os

import mysql.connector
from dotenv import load_dotenv

load_dotenv()


def get_connection():
    return mysql.connector.connect(
        host=os.environ.get("DB_HOST", "localhost"),
        user=os.environ.get("DB_USER", "root"),
        password=os.environ.get("DB_PASSWORD", ""),
        database=os.environ.get("DB_NAME", "pharmafind"),
    )