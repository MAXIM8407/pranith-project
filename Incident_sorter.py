# Digital Forensics Case Severity Sorter

import sqlite3
import os

from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity


# 1. Severity ranking

severity_order = {
    "critical": 4,
    "high": 3,
    "medium": 2,
    "low": 1
}


# 2. Database connection

database_path = os.path.join(
    os.path.dirname(os.path.abspath(__file__)),
    "incident_database.db"
)


# 3. Compare incident against historical database

def incident_class(description):

    connection = sqlite3.connect(database_path)
    cursor = connection.cursor()

    cursor.execute("""
        SELECT description, severity
        FROM incidents
    """)

    historical_incidents = cursor.fetchall()
    connection.close()

    if len(historical_incidents) < 5:
        raise ValueError("At least five historical incidents are required.")

    descriptions = [
        incident[0] for incident in historical_incidents
    ]

    # Convert descriptions into numerical data

    vectorizer = TfidfVectorizer(ngram_range=(1, 2))

    vectors = vectorizer.fit_transform(
        descriptions + [description]
    )

    # Calculate similarity

    similarities = cosine_similarity(
        vectors[-1],
        vectors[:-1]
    )[0]

    # Find five closest incidents

    top_five = similarities.argsort()[-5:][::-1]

    matches = []

    for index in top_five:

        matches.append({
            "description": descriptions[index],
            "severity": historical_incidents[index][1],
            "similarity": similarities[index]
        })

    # Calculate weighted severity

    total_similarity = sum(
        match["similarity"] for match in matches
    )

    if total_similarity < 0.01:
        return "manual review required", matches

    weighted_score = sum(
        severity_order[match["severity"]] *
        match["similarity"]
        for match in matches
    ) / total_similarity

    if weighted_score >= 3.5:
        severity = "critical"

    elif weighted_score >= 2.5:
        severity = "high"

    elif weighted_score >= 1.5:
        severity = "medium"

    else:
        severity = "low"

    return severity, matches


# 4. Merge sort algorithm

def merge_sort(data):

    if len(data) <= 1:
        return data

    middle = len(data) // 2

    left = merge_sort(data[:middle])
    right = merge_sort(data[middle:])

    return merge(left, right)


# 5. Merge two sorted lists

def merge(left, right):

    result = []

    while left and right:

        if severity_order.get(
            left[0]["severity"], 0
        ) >= severity_order.get(
            right[0]["severity"], 0
        ):
            result.append(left.pop(0))

        else:
            result.append(right.pop(0))

    result.extend(left)
    result.extend(right)

    return result


# 6. User enters incidents

incidents = []

print("DIGITAL FORENSICS INCIDENT SORTER")
print("---------------------------------")
print("Enter 'done' when finished.\n")

while True:

    description = input("Describe the incident: ")

    if description.lower() == "done":
        break

    if not description.strip():
        print("Please enter an incident description.\n")
        continue

    severity, matches = incident_class(description)

    incidents.append({
        "description": description,
        "severity": severity,
        "matches": matches
    })

    print("\nFIVE MOST SIMILAR HISTORICAL INCIDENTS")

    for match in matches:

        print("\nIncident:", match["description"])
        print("Severity:", match["severity"])
        print("Similarity:", round(
            match["similarity"] * 100, 2
        ), "%")

    print("\nRecommended severity:", severity.upper())
    print()


# 7. Sort incidents

sorted_incidents = merge_sort(incidents.copy())


# 8. Display results

print("\nSORTED FORENSIC INCIDENTS")
print("===========================")

for incident in sorted_incidents:

    print("Incident:", incident["description"])
    print("Severity:", incident["severity"].upper())
    print("--------------------------------")


# 9. Save results to a new text file

file_number = 1

while os.path.exists(
    f"incident_output_{file_number}.txt"
):
    file_number += 1

filename = f"incident_output_{file_number}.txt"

with open(filename, "w", encoding="utf-8") as file:

    file.write("DIGITAL FORENSICS CASE SEVERITY SORTER\n")
    file.write("======================================\n\n")

    for index, incident in enumerate(
        sorted_incidents, start=1
    ):

        file.write(f"Incident {index}\n")
        file.write(
            f"Description: {incident['description']}\n"
        )

        file.write(
            f"Severity: {incident['severity'].upper()}\n"
        )

        file.write("\nSimilar historical incidents:\n")

        for match in incident["matches"]:

            file.write(
                f"- {match['description']} "
                f"({match['severity']}, "
                f"{match['similarity']:.2%} similarity)\n"
            )

        file.write("--------------------------------------\n")

    file.write(
        f"\nTotal incidents detected: {len(sorted_incidents)}\n"
    )

print(f"\nResults successfully saved to {filename}")
print(f"Total incidents saved: {len(sorted_incidents)}")

def process_incident(description):

    severity, matches = incident_class(description)

    return severity, matches