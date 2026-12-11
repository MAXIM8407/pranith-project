
import sqlite3

import os

database_path = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "incident_database.db"
)

connection = sqlite3.connect(database_path)

print("Database location:", database_path)
cursor = connection.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS incidents (
    incident_id INTEGER PRIMARY KEY AUTOINCREMENT,
    description TEXT NOT NULL,
    severity TEXT NOT NULL
)
""")

historical_incidents = [
    ("Company database stolen by attacker", "critical"),
    ("Ransomware encrypted company files", "critical"),
    ("Sensitive customer information exposed", "critical"),
    ("A cyberattack destroyed critical business information", "critical"),
    ("A malicious insider deliberately deleted important company databases", "critical"),
    ("An attacker maintained unauthorised access to critical infrastructure", "critical"),
    ("Confidential employee information was leaked publicly", "critical"),
    ("Severe failure of computer systems", "critical"),
    ("Exfiltration of stored data", "critical"),
    ("Unauthorised access to company servers", "high"),
    ("Employee credentials compromised", "high"),
    ("Malware infected company computer", "high"),
    ("An attacker accessed confidential internal documents", "high"),
    ("Suspicious administrator activity was confirmed as unauthorised", "high"),
    ("A keylogger was discovered on a company device", "high"),
    ("A trojan was discovered on an employee computer", "high"),
    ("Spyware was detected on a corporate laptop", "high"),
    ("An employee downloaded an infected attachment", "high"),
    ("Suspicious email received by employee", "medium"),
    ("Multiple failed login attempts", "medium"),
    ("Suspicious network activity detected", "medium"),
    ("An employee reported an unexpected password reset notification", "medium"),
    ("An unknown device attempted to connect to the company network", "medium"),
    ("An employee received a suspicious phishing email", "medium"),
    ("A possible malware download was blocked by antivirus software", "medium"),
    ("An unknown application attempted to request elevated permissions", "medium"),
    ("An employee received an unexpected request for confidential information", "medium"),
    ("Minor software malfunction", "low"),
    ("Routine computer maintenance required", "low"),
    ("Printer stopped working", "low"),
    ("An employee reported a slow internet connection", "low"),
    ("A software application required restarting", "low"),
    ("A computer experienced a temporary storage warning", "low"),
]



cursor.executemany("""
INSERT INTO incidents (description, severity)
SELECT ?, ?
WHERE NOT EXISTS (
    SELECT 1 FROM incidents
    WHERE description = ? AND severity = ?
)
""", [
    (description, severity, description, severity)
    for description, severity in historical_incidents
])

connection.commit()

# Check how many records are stored
cursor.execute("SELECT COUNT(*) FROM incidents")
total = cursor.fetchone()[0]

print("Total incidents stored:", total)

# Display stored incidents
cursor.execute("SELECT * FROM incidents")

for incident in cursor.fetchall():
    print(incident)

connection.close()

print("Database updated successfully!")
