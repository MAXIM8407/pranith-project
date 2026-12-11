
import sqlite3
import os

database_path = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "incident_database.db"
)

connection = sqlite3.connect(database_path)
cursor = connection.cursor()

# Count incidents before removing duplicates
cursor.execute("SELECT COUNT(*) FROM incidents")
before = cursor.fetchone()[0]

# Remove duplicate descriptions with the same severity
cursor.execute("""
DELETE FROM incidents
WHERE incident_id NOT IN (
    SELECT MIN(incident_id)
    FROM incidents
    GROUP BY description, severity
)
""")

connection.commit()

# Count incidents after removing duplicates
cursor.execute("SELECT COUNT(*) FROM incidents")
after = cursor.fetchone()[0]

print("Duplicates removed:", before - after)
print("Incidents remaining:", after)

connection.close()

print("Database cleaned successfully!")
