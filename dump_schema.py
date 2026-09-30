"""
pang load ng db structure
"""
import re
from dotenv import load_dotenv

load_dotenv()

from db import get_connection

conn = get_connection()
cur = conn.cursor()

cur.execute("SHOW FULL TABLES WHERE Table_type = 'BASE TABLE'")
tables = [row[0] for row in cur.fetchall()]

parts = []
for table in sorted(tables):
    cur.execute(f"SHOW CREATE TABLE `{table}`")
    ddl = cur.fetchone()[1]
    # Drop the running AUTO_INCREMENT counter so the file only changes when the structure does.
    ddl = re.sub(r" AUTO_INCREMENT=\d+", "", ddl)
    parts.append(ddl + ";")

cur.close()
conn.close()

with open("schema.sql", "w", encoding="utf-8") as f:
    f.write("\n\n".join(parts) + "\n")

print(f"Wrote schema.sql ({len(tables)} tables)")