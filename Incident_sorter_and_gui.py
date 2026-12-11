# Digital Forensics Case Severity Sorter

import sqlite3
import os
import tkinter as tk
from tkinter import ttk, messagebox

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

    cursor.execute("SELECT description, severity FROM incidents")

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


# 6. Save results to a new text file

def save_results(sorted_incidents):

    folder = os.path.dirname(database_path)
    file_number = 1

    while os.path.exists(
        os.path.join(folder, f"incident_output_{file_number}.txt")
    ):
        file_number += 1

    filename = os.path.join(folder, f"incident_output_{file_number}.txt")

    with open(filename, "w", encoding="utf-8") as file:

        file.write("DIGITAL FORENSICS CASE SEVERITY SORTER\n")
        file.write("======================================\n\n")

        for index, incident in enumerate(sorted_incidents, start=1):

            file.write(f"Incident {index}\n")
            file.write(f"Description: {incident['description']}\n")
            file.write(f"Severity: {incident['severity'].upper()}\n")
            file.write("\nSimilar historical incidents:\n")

            for match in incident["matches"]:
                file.write(
                    f"- {match['description']} "
                    f"({match['severity']}, "
                    f"{match['similarity']:.2%} similarity)\n"
                )

            file.write("--------------------------------------\n")

        file.write(f"\nTotal incidents detected: {len(sorted_incidents)}\n")

    return filename


def process_incident(description):

    severity, matches = incident_class(description)

    return severity, matches


# 7. User interface

severity_colours = {
    "critical": "#f6c1c1",
    "high": "#fbd9b0",
    "medium": "#fdf0b3",
    "low": "#d4ecd0",
    "manual review required": "#dcdcec"
}


class IncidentSorterApp:

    def __init__(self, root):
        self.root = root
        self.incidents = []         # in the order entered
        self.sorted_incidents = []  # in severity order

        root.title("Digital Forensics Incident Sorter")
        root.geometry("820x600")
        root.minsize(640, 480)

        frame = ttk.Frame(root, padding=12)
        frame.pack(fill="both", expand=True)
        frame.columnconfigure(0, weight=1)
        frame.rowconfigure(3, weight=3)
        frame.rowconfigure(6, weight=2)

        # Incident entry
        ttk.Label(frame, text="Describe the incident").grid(
            row=0, column=0, sticky="w")

        self.entry = ttk.Entry(frame)
        self.entry.grid(row=1, column=0, sticky="ew", pady=4)
        self.entry.bind("<Return>", lambda event: self.add_incident())
        self.entry.focus()

        ttk.Button(frame, text="Add incident", command=self.add_incident).grid(
            row=1, column=1, padx=(8, 0))

        self.status = ttk.Label(frame, text="No incidents added yet.")
        self.status.grid(row=2, column=0, columnspan=2, sticky="w", pady=4)

        # Sorted queue
        self.queue = self.make_table(
            frame, 3, ("Severity", "Description"), (190, 560))
        self.queue.bind("<<TreeviewSelect>>", self.show_matches)

        for severity, colour in severity_colours.items():
            self.queue.tag_configure(
                severity, background=colour, foreground="black")

        # Similar historical incidents
        ttk.Label(frame, text="Five most similar historical incidents").grid(
            row=5, column=0, sticky="w", pady=(12, 4))

        self.matches = self.make_table(
            frame, 6, ("Similarity", "Severity", "Historical incident"),
            (90, 90, 570))

        # Buttons
        buttons = ttk.Frame(frame)
        buttons.grid(row=7, column=0, columnspan=2, sticky="e", pady=(10, 0))

        ttk.Button(buttons, text="Save results",
                   command=self.save).pack(side="left", padx=(0, 8))
        ttk.Button(buttons, text="Clear all",
                   command=self.clear).pack(side="left")

    def make_table(self, parent, row, headings, widths):
        table = ttk.Treeview(
            parent, columns=headings, show="headings",
            height=5, selectmode="browse")

        for heading, width in zip(headings, widths):
            table.heading(heading, text=heading, anchor="w")
            table.column(heading, width=width,
                         stretch=(heading == headings[-1]))

        table.grid(row=row, column=0, columnspan=2, sticky="nsew")

        scrollbar = ttk.Scrollbar(parent, command=table.yview)
        scrollbar.grid(row=row, column=2, sticky="ns")
        table.configure(yscrollcommand=scrollbar.set)

        return table

    def add_incident(self):
        description = self.entry.get().strip()

        if not description:
            messagebox.showwarning(
                "Missing description",
                "Please enter an incident description.")
            return

        try:
            severity, matches = process_incident(description)
        except (sqlite3.Error, ValueError) as error:
            messagebox.showerror(
                "Database problem",
                f"{error}\n\nRun create_database.py, then try again.")
            return

        incident = {
            "description": description,
            "severity": severity,
            "matches": matches
        }

        self.incidents.append(incident)
        self.sorted_incidents = merge_sort(self.incidents.copy())
        self.refresh_queue(incident)

        self.entry.delete(0, tk.END)
        self.status.config(
            text=f"Recommended severity: {severity.upper()}. "
                 f"Incidents in queue: {len(self.incidents)}")

    def refresh_queue(self, selected):
        self.queue.delete(*self.queue.get_children())

        for index, incident in enumerate(self.sorted_incidents):
            self.queue.insert(
                "", "end", iid=str(index),
                values=(incident["severity"].upper(), incident["description"]),
                tags=(incident["severity"],))

            if incident is selected:
                self.queue.selection_set(str(index))
                self.queue.see(str(index))

    def show_matches(self, event=None):
        self.matches.delete(*self.matches.get_children())
        selection = self.queue.selection()

        if not selection:
            return

        for match in self.sorted_incidents[int(selection[0])]["matches"]:
            self.matches.insert("", "end", values=(
                f"{match['similarity']:.2%}",
                match["severity"].upper(),
                match["description"]))

    def save(self):
        if not self.sorted_incidents:
            messagebox.showinfo(
                "Nothing to save", "Add at least one incident first.")
            return

        try:
            filename = save_results(self.sorted_incidents)
        except OSError as error:
            messagebox.showerror("Could not save", str(error))
            return

        messagebox.showinfo("Results saved", f"Saved to:\n{filename}")

    def clear(self):
        if not self.incidents or not messagebox.askyesno(
                "Clear all", "Remove every incident from the queue?"):
            return

        self.incidents.clear()
        self.sorted_incidents = []
        self.queue.delete(*self.queue.get_children())
        self.matches.delete(*self.matches.get_children())
        self.status.config(text="No incidents added yet.")


# All incidents page (added on top of the code above)

class AppWithAllIncidentsPage(IncidentSorterApp):

    def __init__(self, root):
        super().__init__(root)
        main_frame = root.pack_slaves()[0]

        ttk.Button(root, text="View all incidents",
                   command=self.show_all_page).pack(
            before=main_frame, anchor="e", padx=12, pady=(10, 0))

        self.all_page = ttk.Frame(root, padding=12)
        self.all_page.columnconfigure(0, weight=1)
        self.all_page.rowconfigure(1, weight=1)

        ttk.Label(self.all_page,
                  text="All incidents, most severe first").grid(
            row=0, column=0, sticky="w", pady=(0, 8))

        ttk.Button(self.all_page, text="Back",
                   command=self.all_page.place_forget).grid(
            row=0, column=1, sticky="e", pady=(0, 8))

        self.all_table = self.make_table(
            self.all_page, 1, ("Severity", "Source", "Description"),
            (190, 100, 470))

        for severity, colour in severity_colours.items():
            self.all_table.tag_configure(
                severity, background=colour, foreground="black")

    def show_all_page(self):
        try:
            connection = sqlite3.connect(database_path)
            rows = connection.execute(
                "SELECT description, severity FROM incidents").fetchall()
            connection.close()
        except sqlite3.Error as error:
            messagebox.showerror("Database problem", str(error))
            return

        everything = [
            {"description": description, "severity": severity,
             "source": "Historical"}
            for description, severity in rows
        ]

        everything += [
            {**incident, "source": "Entered now"}
            for incident in self.incidents
        ]

        self.all_table.delete(*self.all_table.get_children())

        for incident in merge_sort(everything):
            self.all_table.insert(
                "", "end",
                values=(incident["severity"].upper(), incident["source"],
                        incident["description"]),
                tags=(incident["severity"],))

        self.all_page.place(x=0, y=0, relwidth=1, relheight=1)
        self.all_page.lift()


# Use the extended app when the program starts
IncidentSorterApp = AppWithAllIncidentsPage


# 8. Start the program

if __name__ == "__main__":
    window = tk.Tk()
    IncidentSorterApp(window)
    window.mainloop()
