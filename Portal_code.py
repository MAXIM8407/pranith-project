"""
Digital Forensic Investigation Portal
-------------------------------------
Case intake & sorting module with role-based login (tkinter GUI).

Roles
  * user   - can add cases and sees ONLY the cases they own
  * expert - sees ONLY the cases an admin has assigned to them
  * admin  - sees every case, assigns experts to cases, creates accounts

Algorithms
  * Sorting  - hand-written MERGE SORT (stable, O(n log n)), highest severity first.
               Swap in your RP1 algorithm inside sort_cases() if you chose another.
  * Search   - hand-written LINEAR SEARCH by reference number (only ever run over the
               cases the logged-in account is allowed to see).

Persistence
  * Accounts and cases are saved to portal_data.json (next to this script) after every
    change and loaded on start-up. Writes are atomic (temp file + replace) so a crash
    mid-save cannot corrupt the file. A damaged file is moved aside to
    portal_data.json.corrupt and the portal starts fresh with a warning.

Security
  * Passwords stored as salted PBKDF2-HMAC-SHA256 hashes (never plain text)
  * Constant-time hash comparison; identical error for bad username / bad password
  * Temporary lockout after repeated failed logins
  * Access control enforced in the Store (data layer), not only by hiding GUI tabs
  * Input validation on every form

Run:  python forensic_portal.py
"""

import os
import re
import json
import time
import hmac
import hashlib
import tkinter as tk
from tkinter import ttk, messagebox
from dataclasses import dataclass, asdict
from datetime import datetime

# ----------------------------------------------------------------------------
# Constants
# ----------------------------------------------------------------------------
ROLE_USER = "user"
ROLE_EXPERT = "expert"
ROLE_ADMIN = "admin"
ROLES = (ROLE_USER, ROLE_EXPERT, ROLE_ADMIN)

MIN_SEVERITY = 1
MAX_SEVERITY = 10
MAX_NAME_LEN = 60
MAX_DESC_LEN = 500
MIN_PASSWORD_LEN = 8
MAX_PASSWORD_LEN = 64
USERNAME_PATTERN = re.compile(r"^[A-Za-z0-9_]{3,20}$")

MAX_FAILED_LOGINS = 3
LOCKOUT_SECONDS = 30
PBKDF2_ROUNDS = 200_000

SHOW_DEMO_HINT = True      # shows demo credentials on the login screen
SEED_DEMO_DATA = True      # first run only: creates demo accounts and cases
DATA_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "portal_data.json")
BOOTSTRAP_ADMIN = ("admin", "Administrator", "ChangeMe123!")   # used if SEED_DEMO_DATA is False

SEVERITY_LABELS = {
    range(1, 4): "Low",
    range(4, 7): "Medium",
    range(7, 9): "High",
    range(9, 11): "Critical",
}


def severity_label(value: int) -> str:
    for r, label in SEVERITY_LABELS.items():
        if value in r:
            return label
    return "Unknown"


# ----------------------------------------------------------------------------
# Data model
# ----------------------------------------------------------------------------
@dataclass
class Account:
    username: str       # stored lower-case
    full_name: str
    role: str
    salt: bytes
    pw_hash: bytes


@dataclass
class Case:
    ref: str            # e.g. "DF-0001"
    number: int
    client: str
    description: str
    severity: int
    logged: str
    owner: str          # username of the user who owns the case
    expert: str = ""    # username of the assigned expert ("" = unassigned)


# ----------------------------------------------------------------------------
# Algorithms
# ----------------------------------------------------------------------------
def merge_sort(items: list) -> list:
    """Stable merge sort, highest severity first (ties keep intake order)."""
    if len(items) <= 1:
        return items[:]

    mid = len(items) // 2
    left = merge_sort(items[:mid])
    right = merge_sort(items[mid:])

    merged = []
    i = j = 0
    while i < len(left) and j < len(right):
        if left[i].severity >= right[j].severity:   # descending order
            merged.append(left[i])
            i += 1
        else:
            merged.append(right[j])
            j += 1
    merged.extend(left[i:])
    merged.extend(right[j:])
    return merged


def sort_cases(cases: list) -> list:
    """Single entry point for sorting - replace the body to use a different algorithm."""
    return merge_sort(cases)


def linear_search(cases: list, ref: str):
    """Return the Case whose reference matches `ref`, or None."""
    target = ref.strip().upper()
    for case in cases:
        if case.ref.upper() == target:
            return case
    return None


# ----------------------------------------------------------------------------
# Validation
# ----------------------------------------------------------------------------
def validate_case_input(client: str, description: str, severity_raw: str):
    """Return (clean_client, clean_description, severity_int, error_message)."""
    client = " ".join(client.split())
    description = " ".join(description.split())
    severity_raw = severity_raw.strip()

    if not client:
        return None, None, None, "Client name cannot be empty."
    if len(client) > MAX_NAME_LEN:
        return None, None, None, f"Client name must be {MAX_NAME_LEN} characters or fewer."
    if not description:
        return None, None, None, "Case details cannot be empty."
    if len(description) > MAX_DESC_LEN:
        return None, None, None, f"Case details must be {MAX_DESC_LEN} characters or fewer."
    if not severity_raw:
        return None, None, None, "Severity cannot be empty."

    try:
        severity = int(severity_raw)
    except ValueError:
        return None, None, None, "Severity must be a whole number."

    if severity < 0:
        return None, None, None, "Severity cannot be negative."
    if not (MIN_SEVERITY <= severity <= MAX_SEVERITY):
        return None, None, None, f"Severity must be between {MIN_SEVERITY} and {MAX_SEVERITY}."

    return client, description, severity, None


def validate_account_input(username: str, full_name: str, password: str, confirm: str = None):
    """Return (clean_username, clean_full_name, error_message)."""
    username = username.strip().lower()
    full_name = " ".join(full_name.split())

    if not USERNAME_PATTERN.match(username):
        return None, None, "Username must be 3-20 characters: letters, numbers or underscore."
    if not full_name:
        return None, None, "Full name cannot be empty."
    if len(full_name) > MAX_NAME_LEN:
        return None, None, f"Full name must be {MAX_NAME_LEN} characters or fewer."
    if len(password) < MIN_PASSWORD_LEN:
        return None, None, f"Password must be at least {MIN_PASSWORD_LEN} characters."
    if len(password) > MAX_PASSWORD_LEN:
        return None, None, f"Password must be {MAX_PASSWORD_LEN} characters or fewer."
    if confirm is not None and password != confirm:
        return None, None, "Passwords do not match."
    return username, full_name, None


def normalise_ref(text: str):
    """Accept 'DF-0007', 'df-7' or '7' and return 'DF-0007'. None if invalid."""
    text = text.strip().upper()
    if text.startswith("DF-"):
        text = text[3:]
    if not text.isdigit():
        return None
    return f"DF-{int(text):04d}"


# ----------------------------------------------------------------------------
# Data layer (accounts, cases and access control)
# ----------------------------------------------------------------------------
def hash_password(password: str, salt: bytes) -> bytes:
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ROUNDS)


class Store:
    def __init__(self, path: str = DATA_FILE):
        self.path = path
        self.accounts = {}       # username -> Account
        self.cases = []
        self.next_number = 1
        self.load_warning = None     # shown to the user once by the GUI
        self.save_error = None       # set if the last save failed
        self._suspend_save = False
        # Used so an unknown username takes as long to reject as a wrong password.
        self._dummy_salt = os.urandom(16)
        self._dummy_hash = hash_password("not-a-real-password", self._dummy_salt)

        if os.path.exists(self.path):
            self._load()
        else:
            self._fresh_start()

    # ---- persistence -------------------------------------------------------
    def _fresh_start(self):
        self.accounts, self.cases, self.next_number = {}, [], 1
        self._suspend_save = True
        if SEED_DEMO_DATA:
            self._seed()
        else:
            username, name, password = BOOTSTRAP_ADMIN
            self.create_account(username, name, ROLE_ADMIN, password)
        self._suspend_save = False
        self._save()

    def _save(self):
        """Write everything to disk atomically. Failure is recorded, not raised."""
        if self._suspend_save:
            return
        data = {
            "version": 1,
            "next_number": self.next_number,
            "accounts": [
                {"username": a.username, "full_name": a.full_name, "role": a.role,
                 "salt": a.salt.hex(), "pw_hash": a.pw_hash.hex()}
                for a in self.accounts.values()
            ],
            "cases": [asdict(c) for c in self.cases],
        }
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as fh:
                json.dump(data, fh, indent=2)
            os.replace(tmp, self.path)
            self.save_error = None
        except OSError as exc:
            self.save_error = f"Could not save data to {self.path}: {exc}"

    def _load(self):
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)

            accounts = {}
            for a in data["accounts"]:
                if a["role"] not in ROLES:
                    raise ValueError("unknown role in data file")
                accounts[a["username"]] = Account(
                    a["username"], a["full_name"], a["role"],
                    bytes.fromhex(a["salt"]), bytes.fromhex(a["pw_hash"]))

            cases = []
            for c in data["cases"]:
                case = Case(**c)
                if not isinstance(case.severity, int) or not (
                        MIN_SEVERITY <= case.severity <= MAX_SEVERITY):
                    raise ValueError("invalid severity in data file")
                cases.append(case)

            next_number = int(data["next_number"])
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            backup = self.path + ".corrupt"
            try:
                os.replace(self.path, backup)
                where = f"The damaged file was kept as {backup}."
            except OSError:
                where = "The damaged file could not be moved aside."
            self.load_warning = (f"Saved data could not be read ({exc}). "
                                 f"Starting with a fresh data set. {where}")
            self._fresh_start()
            return

        self.accounts, self.cases, self.next_number = accounts, cases, next_number

    # ---- accounts ----------------------------------------------------------
    def create_account(self, username, full_name, role, password):
        if role not in ROLES:
            raise ValueError("Unknown role.")
        if username in self.accounts:
            raise ValueError("That username is already taken.")
        salt = os.urandom(16)
        self.accounts[username] = Account(
            username, full_name, role, salt, hash_password(password, salt))
        self._save()

    def authenticate(self, username: str, password: str):
        """Return the Account on success, else None (same work either way)."""
        account = self.accounts.get(username.strip().lower())
        salt = account.salt if account else self._dummy_salt
        expected = account.pw_hash if account else self._dummy_hash
        supplied = hash_password(password, salt)
        if hmac.compare_digest(supplied, expected) and account:
            return account
        return None

    def accounts_with_role(self, role):
        return sorted(a.username for a in self.accounts.values() if a.role == role)

    # ---- cases (every method checks who is asking) ------------------------
    def visible_cases(self, actor: Account):
        if actor.role == ROLE_ADMIN:
            return list(self.cases)
        if actor.role == ROLE_EXPERT:
            return [c for c in self.cases if c.expert == actor.username]
        return [c for c in self.cases if c.owner == actor.username]

    def add_case(self, actor: Account, owner: str, client, description, severity):
        if actor.role not in (ROLE_USER, ROLE_ADMIN):
            raise PermissionError("Your role cannot add cases.")
        if actor.role == ROLE_USER:
            owner = actor.username                      # users can only file for themselves
        owner_acct = self.accounts.get(owner)
        if owner_acct is None or owner_acct.role != ROLE_USER:
            raise ValueError("Case owner must be an existing user account.")
        case = self._insert_case(owner, client, description, severity)
        self._save()
        return case

    def assign_expert(self, actor: Account, ref: str, expert: str):
        if actor.role != ROLE_ADMIN:
            raise PermissionError("Only admins can assign experts.")
        case = linear_search(self.cases, ref)
        if case is None:
            raise ValueError("Case not found.")
        if expert:
            acct = self.accounts.get(expert)
            if acct is None or acct.role != ROLE_EXPERT:
                raise ValueError("Selected account is not an expert.")
        case.expert = expert
        self._save()
        return case

    def _insert_case(self, owner, client, description, severity):
        case = Case(
            ref=f"DF-{self.next_number:04d}",
            number=self.next_number,
            client=client,
            description=description,
            severity=severity,
            logged=datetime.now().strftime("%Y-%m-%d %H:%M"),
            owner=owner,
        )
        self.next_number += 1
        self.cases.append(case)
        return case

    def _seed(self):
        self.create_account("admin", "Mathew johnson", ROLE_ADMIN, "Admin123!")
        self.create_account("expert1", "Erin heron", ROLE_EXPERT, "Expert123!")
        self.create_account("expert2", "Eli pilkington", ROLE_EXPERT, "Expert123!")
        self.create_account("user1", "Mary yates", ROLE_USER, "User1234!")
        self.create_account("user2", "henry vesma", ROLE_USER, "User1234!")

        c1 = self._insert_case("user1", "Mary yates", "Suspected ransomware on finance laptop.", 9)
        c1.expert = "expert1"
        c2 = self._insert_case("user2", "henry vesma", "Phishing email reported by staff member.", 5)
        c2.expert = "expert2"
        self._insert_case("user1", "Mary yates", "Lost USB drive containing client files.", 3)


# ----------------------------------------------------------------------------
# GUI
# ----------------------------------------------------------------------------
class ForensicPortal(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("Digital Forensic Investigation Portal")
        self.geometry("980x640")
        self.minsize(820, 540)

        self.store = Store()
        self.current = None                 # logged-in Account
        self.failed_logins = 0
        self.locked_until = 0.0

        self.container = ttk.Frame(self)
        self.container.pack(fill="both", expand=True)
        self.show_login()
        if self.store.load_warning:
            self.after(200, lambda: messagebox.showwarning(
                "Data file problem", self.store.load_warning))

    def warn_if_save_failed(self):
        if self.store.save_error:
            messagebox.showwarning("Changes not saved", self.store.save_error)

    def clear_container(self):
        for child in self.container.winfo_children():
            child.destroy()

    # ======================================================================
    # Login screen
    # ======================================================================
    def show_login(self):
        self.current = None
        self.clear_container()

        tk.Frame(self.container, bg="#1f2a37", height=60).pack(fill="x")
        tk.Label(self.container.winfo_children()[0],
                 text="Digital Forensic Investigation Portal",
                 bg="#1f2a37", fg="white", font=("Segoe UI", 16, "bold")).pack(pady=14)

        box = ttk.LabelFrame(self.container, text=" Sign in ", padding=20)
        box.place(relx=0.5, rely=0.48, anchor="center")

        ttk.Label(box, text="Username:").grid(row=0, column=0, sticky="w", pady=5)
        self.login_user = tk.StringVar()
        user_entry = ttk.Entry(box, textvariable=self.login_user, width=28)
        user_entry.grid(row=0, column=1, pady=5)

        ttk.Label(box, text="Password:").grid(row=1, column=0, sticky="w", pady=5)
        self.login_pass = tk.StringVar()
        pass_entry = ttk.Entry(box, textvariable=self.login_pass, show="*", width=28)
        pass_entry.grid(row=1, column=1, pady=5)
        pass_entry.bind("<Return>", lambda e: self.attempt_login())
        user_entry.bind("<Return>", lambda e: pass_entry.focus())

        self.login_msg = tk.StringVar()
        ttk.Label(box, textvariable=self.login_msg, foreground="#b91c1c").grid(
            row=2, column=0, columnspan=2, pady=(4, 0))

        btns = ttk.Frame(box)
        btns.grid(row=3, column=0, columnspan=2, pady=(10, 0))
        ttk.Button(btns, text="Log in", command=self.attempt_login).pack(side="left")
        ttk.Button(btns, text="Register (user account)",
                   command=self.open_register).pack(side="left", padx=8)

        if SHOW_DEMO_HINT:
            ttk.Label(
                self.container, foreground="#6b7280", justify="center",
                text=("Demo accounts:  admin / Admin123!   expert1 / Expert123!   "
                      "user1 / User1234!\n(set SHOW_DEMO_HINT = False to hide this)"),
            ).pack(side="bottom", pady=14)

        user_entry.focus()

    def attempt_login(self):
        remaining = self.locked_until - time.monotonic()
        if remaining > 0:
            self.login_msg.set(f"Too many failed attempts. Try again in {int(remaining) + 1}s.")
            return

        account = self.store.authenticate(self.login_user.get(), self.login_pass.get())
        if account is None:
            self.failed_logins += 1
            self.login_pass.set("")
            if self.failed_logins >= MAX_FAILED_LOGINS:
                self.locked_until = time.monotonic() + LOCKOUT_SECONDS
                self.failed_logins = 0
                self.login_msg.set(f"Too many failed attempts. Locked for {LOCKOUT_SECONDS}s.")
            else:
                self.login_msg.set("Invalid username or password.")
            return

        self.failed_logins = 0
        self.current = account
        self.show_main()

    def open_register(self):
        win = tk.Toplevel(self)
        win.title("Register")
        win.resizable(False, False)
        win.transient(self)
        win.grab_set()

        frm = ttk.Frame(win, padding=18)
        frm.pack()
        vars_ = {k: tk.StringVar() for k in ("username", "name", "pw", "confirm")}
        rows = [("Username:", "username", False), ("Full name:", "name", False),
                ("Password:", "pw", True), ("Confirm password:", "confirm", True)]
        for r, (label, key, secret) in enumerate(rows):
            ttk.Label(frm, text=label).grid(row=r, column=0, sticky="w", pady=4)
            ttk.Entry(frm, textvariable=vars_[key], width=28,
                      show="*" if secret else "").grid(row=r, column=1, pady=4)

        def submit():
            username, name, error = validate_account_input(
                vars_["username"].get(), vars_["name"].get(),
                vars_["pw"].get(), vars_["confirm"].get())
            if error:
                messagebox.showerror("Invalid input", error, parent=win)
                return
            try:
                self.store.create_account(username, name, ROLE_USER, vars_["pw"].get())
            except ValueError as exc:
                messagebox.showerror("Cannot register", str(exc), parent=win)
                return
            self.warn_if_save_failed()
            messagebox.showinfo("Registered", "Account created. You can now log in.", parent=win)
            self.login_user.set(username)
            win.destroy()

        ttk.Button(frm, text="Create account", command=submit).grid(
            row=4, column=0, columnspan=2, pady=(10, 0))

    # ======================================================================
    # Main application (after login)
    # ======================================================================
    def show_main(self):
        self.clear_container()
        acct = self.current

        header = tk.Frame(self.container, bg="#1f2a37")
        header.pack(fill="x")
        tk.Label(header, text="Digital Forensic Investigation Portal",
                 bg="#1f2a37", fg="white", font=("Segoe UI", 15, "bold"),
                 pady=10).pack(side="left", padx=14)
        ttk.Button(header, text="Log out", command=self.show_login).pack(side="right", padx=12)
        tk.Label(header, text=f"{acct.full_name}  |  {acct.role.upper()}",
                 bg="#1f2a37", fg="#9ca3af", font=("Segoe UI", 10)).pack(side="right")

        self.status = tk.StringVar(value="Ready.")
        ttk.Label(self.container, textvariable=self.status, relief="sunken",
                  anchor="w", padding=(8, 3)).pack(fill="x", side="bottom")

        self.tabs = ttk.Notebook(self.container)
        self.tabs.pack(fill="both", expand=True, padx=10, pady=10)

        if acct.role in (ROLE_USER, ROLE_ADMIN):
            self.add_tab = ttk.Frame(self.tabs, padding=16)
            self.tabs.add(self.add_tab, text="  Add Case  ")
            self._build_add_tab()

        queue_title = {ROLE_USER: "  My Cases  ",
                       ROLE_EXPERT: "  Assigned Cases  ",
                       ROLE_ADMIN: "  All Cases  "}[acct.role]
        self.queue_tab = ttk.Frame(self.tabs, padding=10)
        self.tabs.add(self.queue_tab, text=queue_title)
        self._build_queue_tab()

        self.search_tab = ttk.Frame(self.tabs, padding=16)
        self.tabs.add(self.search_tab, text="  Search by Reference  ")
        self._build_search_tab()

        if acct.role == ROLE_ADMIN:
            self.users_tab = ttk.Frame(self.tabs, padding=16)
            self.tabs.add(self.users_tab, text="  Manage Accounts  ")
            self._build_users_tab()

        self.tabs.bind("<<NotebookTabChanged>>", lambda e: self.refresh_all())
        self.refresh_all()

    def refresh_all(self):
        self.refresh_queue()
        if self.current.role == ROLE_ADMIN:
            self.owner_combo["values"] = self.store.accounts_with_role(ROLE_USER)
            self.expert_combo["values"] = [""] + self.store.accounts_with_role(ROLE_EXPERT)
            self.refresh_users()

    # ---- Add case tab ------------------------------------------------------
    def _build_add_tab(self):
        f = self.add_tab
        f.columnconfigure(1, weight=1)
        row = 0

        if self.current.role == ROLE_ADMIN:
            ttk.Label(f, text="Case owner (user):").grid(row=row, column=0, sticky="w", pady=6)
            self.owner_var = tk.StringVar()
            self.owner_combo = ttk.Combobox(f, textvariable=self.owner_var,
                                            state="readonly", width=24)
            self.owner_combo.grid(row=row, column=1, sticky="w", pady=6)
            row += 1

        ttk.Label(f, text="Client name:").grid(row=row, column=0, sticky="w", pady=6)
        self.client_var = tk.StringVar(
            value=self.current.full_name if self.current.role == ROLE_USER else "")
        ttk.Entry(f, textvariable=self.client_var).grid(row=row, column=1, sticky="ew", pady=6)
        row += 1

        ttk.Label(f, text="Case / incident details:").grid(row=row, column=0, sticky="nw", pady=6)
        self.desc_text = tk.Text(f, height=6, wrap="word", font=("Segoe UI", 10))
        self.desc_text.grid(row=row, column=1, sticky="ew", pady=6)
        row += 1

        ttk.Label(f, text=f"Severity ({MIN_SEVERITY}-{MAX_SEVERITY}):").grid(
            row=row, column=0, sticky="w", pady=6)
        sev_frame = ttk.Frame(f)
        sev_frame.grid(row=row, column=1, sticky="w", pady=6)
        self.severity_var = tk.StringVar()
        ttk.Entry(sev_frame, textvariable=self.severity_var, width=8).pack(side="left")
        ttk.Label(sev_frame, text="  1-3 Low   4-6 Medium   7-8 High   9-10 Critical",
                  foreground="#6b7280").pack(side="left")
        row += 1

        btns = ttk.Frame(f)
        btns.grid(row=row, column=1, sticky="w", pady=14)
        ttk.Button(btns, text="Add Case", command=self.add_case).pack(side="left")
        ttk.Button(btns, text="Clear", command=self.clear_form).pack(side="left", padx=8)

    def clear_form(self):
        self.client_var.set(self.current.full_name if self.current.role == ROLE_USER else "")
        self.desc_text.delete("1.0", "end")
        self.severity_var.set("")

    def add_case(self):
        client, desc, severity, error = validate_case_input(
            self.client_var.get(),
            self.desc_text.get("1.0", "end"),
            self.severity_var.get(),
        )
        if error:
            messagebox.showerror("Invalid input", error)
            self.status.set(f"Rejected: {error}")
            return

        owner = self.owner_var.get() if self.current.role == ROLE_ADMIN else self.current.username
        if self.current.role == ROLE_ADMIN and not owner:
            messagebox.showerror("Invalid input", "Choose which user owns this case.")
            return

        try:
            case = self.store.add_case(self.current, owner, client, desc, severity)
        except (PermissionError, ValueError) as exc:
            messagebox.showerror("Cannot add case", str(exc))
            return

        self.clear_form()
        self.refresh_all()
        self.warn_if_save_failed()
        self.status.set(f"Case {case.ref} added (severity {case.severity}).")
        messagebox.showinfo("Case added", f"Case logged with reference {case.ref}.")

    # ---- Queue tab ---------------------------------------------------------
    def _queue_columns(self):
        cols = [("ref", "Reference", 80), ("severity", "Severity", 65),
                ("level", "Level", 75), ("client", "Client", 120)]
        if self.current.role == ROLE_ADMIN:
            cols += [("owner", "Owner", 80), ("expert", "Expert", 80)]
        elif self.current.role == ROLE_USER:
            cols += [("expert", "Assigned expert", 110)]
        else:
            cols += [("owner", "Owner", 80)]
        cols += [("description", "Details", 260), ("logged", "Logged", 110)]
        return cols

    def _build_queue_tab(self):
        f = self.queue_tab
        self.queue_cols = self._queue_columns()
        keys = [c[0] for c in self.queue_cols]

        tree_frame = ttk.Frame(f)
        tree_frame.pack(fill="both", expand=True)
        self.tree = ttk.Treeview(tree_frame, columns=keys, show="headings", selectmode="browse")
        for key, text, width in self.queue_cols:
            self.tree.heading(key, text=text)
            self.tree.column(key, width=width, anchor="w", stretch=(key == "description"))

        self.tree.tag_configure("critical", background="#fecaca")
        self.tree.tag_configure("high", background="#fed7aa")
        self.tree.tag_configure("medium", background="#fef08a")
        self.tree.tag_configure("low", background="#d1fae5")

        scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.pack(side="left", fill="both", expand=True)
        scroll.pack(side="right", fill="y")

        if self.current.role == ROLE_ADMIN:
            bar = ttk.Frame(f, padding=(0, 10, 0, 0))
            bar.pack(fill="x")
            ttk.Label(bar, text="Assign selected case to expert:").pack(side="left")
            self.expert_var = tk.StringVar()
            self.expert_combo = ttk.Combobox(bar, textvariable=self.expert_var,
                                             state="readonly", width=18)
            self.expert_combo.pack(side="left", padx=8)
            ttk.Button(bar, text="Assign", command=self.assign_selected).pack(side="left")
            ttk.Label(bar, text="(blank = unassign)", foreground="#6b7280").pack(
                side="left", padx=8)

    def refresh_queue(self):
        for row in self.tree.get_children():
            self.tree.delete(row)

        visible = self.store.visible_cases(self.current)
        for case in sort_cases(visible):
            level = severity_label(case.severity)
            data = {
                "ref": case.ref, "severity": case.severity, "level": level,
                "client": case.client, "owner": case.owner,
                "expert": case.expert or "-", "description": case.description,
                "logged": case.logged,
            }
            self.tree.insert("", "end",
                             values=[data[c[0]] for c in self.queue_cols],
                             tags=(level.lower(),))

    def assign_selected(self):
        selection = self.tree.selection()
        if not selection:
            messagebox.showwarning("No case selected", "Select a case in the list first.")
            return
        ref = str(self.tree.item(selection[0])["values"][0])
        try:
            self.store.assign_expert(self.current, ref, self.expert_var.get())
        except (PermissionError, ValueError) as exc:
            messagebox.showerror("Cannot assign", str(exc))
            return
        self.refresh_queue()
        self.warn_if_save_failed()
        who = self.expert_var.get() or "nobody"
        self.status.set(f"Case {ref} assigned to {who}.")

    # ---- Search tab --------------------------------------------------------
    def _build_search_tab(self):
        f = self.search_tab
        f.columnconfigure(1, weight=1)

        ttk.Label(f, text="Reference number:").grid(row=0, column=0, sticky="w", pady=6)
        self.search_var = tk.StringVar()
        entry = ttk.Entry(f, textvariable=self.search_var, width=20)
        entry.grid(row=0, column=1, sticky="w", pady=6)
        entry.bind("<Return>", lambda e: self.search_case())
        ttk.Button(f, text="Search", command=self.search_case).grid(row=0, column=2, padx=8)
        ttk.Label(f, text="e.g. DF-0001 or just 1", foreground="#6b7280").grid(
            row=1, column=1, sticky="w")

        self.result_box = tk.Text(f, height=10, wrap="word", state="disabled",
                                  font=("Segoe UI", 10), bg="#f9fafb")
        self.result_box.grid(row=2, column=0, columnspan=3, sticky="nsew", pady=14)
        f.rowconfigure(2, weight=1)

    def _show_result(self, text: str):
        self.result_box.configure(state="normal")
        self.result_box.delete("1.0", "end")
        self.result_box.insert("1.0", text)
        self.result_box.configure(state="disabled")

    def search_case(self):
        ref = normalise_ref(self.search_var.get())
        if ref is None:
            messagebox.showerror("Invalid reference",
                                 "Enter a reference like DF-0001 (or just the number).")
            self.status.set("Search rejected: invalid reference format.")
            return

        # Search ONLY the cases this account may see. A case that exists but is
        # not visible gives the same answer as one that does not exist.
        case = linear_search(self.store.visible_cases(self.current), ref)
        if case is None:
            self._show_result(f"No case found with reference {ref} that you can access.")
            self.status.set(f"No match for {ref}.")
            return

        self._show_result(
            f"Reference : {case.ref}\n"
            f"Client    : {case.client}\n"
            f"Owner     : {case.owner}\n"
            f"Expert    : {case.expert or 'unassigned'}\n"
            f"Severity  : {case.severity} ({severity_label(case.severity)})\n"
            f"Logged    : {case.logged}\n\n"
            f"Details:\n{case.description}"
        )
        self.status.set(f"Found {case.ref}.")

    # ---- Manage accounts tab (admin) --------------------------------------
    def _build_users_tab(self):
        f = self.users_tab
        form = ttk.LabelFrame(f, text=" Create account ", padding=12)
        form.pack(fill="x")

        self.new_user = tk.StringVar()
        self.new_name = tk.StringVar()
        self.new_pw = tk.StringVar()
        self.new_role = tk.StringVar(value=ROLE_USER)

        fields = [("Username:", self.new_user, ""), ("Full name:", self.new_name, ""),
                  ("Password:", self.new_pw, "*")]
        for r, (label, var, show) in enumerate(fields):
            ttk.Label(form, text=label).grid(row=r, column=0, sticky="w", pady=3)
            ttk.Entry(form, textvariable=var, show=show, width=28).grid(
                row=r, column=1, sticky="w", pady=3)
        ttk.Label(form, text="Role:").grid(row=3, column=0, sticky="w", pady=3)
        ttk.Combobox(form, textvariable=self.new_role, values=ROLES,
                     state="readonly", width=12).grid(row=3, column=1, sticky="w", pady=3)
        ttk.Button(form, text="Create account", command=self.create_account).grid(
            row=4, column=1, sticky="w", pady=(8, 0))

        self.users_tree = ttk.Treeview(f, columns=("username", "name", "role"),
                                       show="headings", height=8)
        for key, text, width in (("username", "Username", 140), ("name", "Full name", 220),
                                 ("role", "Role", 100)):
            self.users_tree.heading(key, text=text)
            self.users_tree.column(key, width=width, anchor="w")
        self.users_tree.pack(fill="both", expand=True, pady=(14, 0))

    def refresh_users(self):
        for row in self.users_tree.get_children():
            self.users_tree.delete(row)
        for acct in sorted(self.store.accounts.values(), key=lambda a: (a.role, a.username)):
            self.users_tree.insert("", "end", values=(acct.username, acct.full_name, acct.role))

    def create_account(self):
        if self.current.role != ROLE_ADMIN:         # defence in depth
            messagebox.showerror("Denied", "Only admins can create accounts.")
            return
        username, name, error = validate_account_input(
            self.new_user.get(), self.new_name.get(), self.new_pw.get())
        if error:
            messagebox.showerror("Invalid input", error)
            return
        try:
            self.store.create_account(username, name, self.new_role.get(), self.new_pw.get())
        except ValueError as exc:
            messagebox.showerror("Cannot create account", str(exc))
            return
        self.new_user.set("")
        self.new_name.set("")
        self.new_pw.set("")
        self.refresh_all()
        self.warn_if_save_failed()
        self.status.set(f"Account '{username}' created as {self.new_role.get()}.")


if __name__ == "__main__":
    ForensicPortal().mainloop()
