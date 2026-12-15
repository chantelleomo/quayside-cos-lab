"""SQLite storage and seed data for the Quayside lab.

Everything is fictional. Data is reset every time the quayside service starts
(and from the lab console), so a scan that changes things never sticks.
"""
import os
import sqlite3
import time

from werkzeug.security import generate_password_hash

DB_PATH = os.environ.get("QUAYSIDE_DB", "/data/quayside.db")

SCHEMA = """
CREATE TABLE IF NOT EXISTS tenants (
    id INTEGER PRIMARY KEY, name TEXT NOT NULL, slug TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, email TEXT UNIQUE NOT NULL,
    name TEXT NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL,
    mfa_secret TEXT NOT NULL, api_key TEXT NOT NULL, job_title TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS invoices (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, number TEXT NOT NULL,
    customer TEXT NOT NULL, amount_pence INTEGER NOT NULL, status TEXT NOT NULL,
    due_date TEXT NOT NULL, notes TEXT DEFAULT ''
);
CREATE TABLE IF NOT EXISTS shipments (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, ref TEXT NOT NULL,
    origin TEXT NOT NULL, destination TEXT NOT NULL, status TEXT NOT NULL,
    eta TEXT NOT NULL, container TEXT NOT NULL, value_pence INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS documents (
    id INTEGER PRIMARY KEY, tenant_id INTEGER NOT NULL, title TEXT NOT NULL,
    body TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_codes (
    code TEXT PRIMARY KEY, user_id INTEGER NOT NULL, client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL, nonce TEXT, created REAL NOT NULL, used INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS refresh_tokens (
    token TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS magic_links (
    token TEXT PRIMARY KEY, email TEXT NOT NULL, created REAL NOT NULL, used INTEGER DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mailbox (
    id INTEGER PRIMARY KEY AUTOINCREMENT, to_email TEXT NOT NULL, subject TEXT NOT NULL,
    body TEXT NOT NULL, link TEXT NOT NULL, created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_events (
    id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id INTEGER, actor TEXT, action TEXT,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS request_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, host TEXT, method TEXT,
    path TEXT, status INTEGER, user_email TEXT, auth_kind TEXT, bypass_header INTEGER,
    client_ip TEXT, user_agent TEXT
);
"""

TENANTS = [
    (1, "Brightwater Freight", "brightwater"),
    (2, "Kestrel Logistics", "kestrel"),
]

# Fixed values so the README and the lab console can list them.
USERS = [
    # id, tenant, email, name, password, role, TOTP secret, api key, title
    (1, 1, "alice.admin@brightwater.test", "Alice Moreno", "Brightwater-Admin-26!", "admin",
     "3IQLRVIBN6PTTBRRQ5V7GFF34PUIKKHP", "qs_live_bw_a1f0c29e7d", "Finance Director"),
    (2, 1, "ben.ops@brightwater.test", "Ben Okafor", "Brightwater-Ops-26!", "member",
     "FBFD5TUF5CF5TKNKWJIJ4EM3EEUN55UQ", "qs_live_bw_b7c31d08aa", "Operations Coordinator"),
    (3, 2, "cara.ops@kestrel.test", "Cara Lindqvist", "Kestrel-Ops-26!", "member",
     "5EPDKX7EBRDMJRVQZWIJ3VVUZUXNF3QY", "qs_live_ks_c94e2b61f3", "Logistics Analyst"),
    (4, 2, "dan.admin@kestrel.test", "Dan Achterberg", "Kestrel-Admin-26!", "admin",
     "TOOQDSHXKRI7YKRG3EV6E2ISDWY5LKRT", "qs_live_ks_d05a87e4c2", "Head of Finance"),
]

INVOICES = [
    (1001, 1, "BW-2026-0412", "Harrow Grain Co", 1849500, "Paid", "2026-10-31", "Annual grain contract, Q3 instalment."),
    (1002, 1, "BW-2026-0433", "Pelham Timber", 623000, "Open", "2026-12-15", "Reefer surcharge agreed with J. Pelham."),
    (1003, 1, "BW-2026-0451", "Northgate Ceramics", 112550, "Overdue", "2026-11-20", "Chased twice. Escalate to Alice."),
    (1004, 1, "BW-2026-0460", "Oakmere Beverages", 2975000, "Open", "2027-01-05", "Includes demurrage at Felixstowe."),
    (1005, 1, "BW-2026-0472", "Silverline Pharma", 4410000, "Draft", "2027-01-20", "Cold chain. Bank details on file: 40-11-62 / 71829304."),
    (2001, 2, "KS-2026-1107", "Arden Motors", 3320000, "Open", "2026-12-22", "Kestrel confidential: margin 31%."),
    (2002, 2, "KS-2026-1119", "Blythe Textiles", 287400, "Paid", "2026-11-02", "Settled by BACS."),
    (2003, 2, "KS-2026-1124", "Corrin Medical", 5168000, "Open", "2027-01-10", "Contract renewal pending with procurement."),
    (2004, 2, "KS-2026-1131", "Dunmore Steel", 1496000, "Overdue", "2026-11-28", "Disputed weight on BL 88213."),
]

SHIPMENTS = [
    (501, 1, "BW-SHP-7781", "Rotterdam", "Felixstowe", "In transit", "2026-12-11", "MSKU 482911-3", 1450000),
    (502, 1, "BW-SHP-7790", "Antwerp", "Southampton", "At port", "2026-12-09", "TGHU 771204-8", 860000),
    (503, 1, "BW-SHP-7802", "Hamburg", "Tilbury", "Booked", "2026-12-18", "CMAU 330157-2", 2210000),
    (601, 2, "KS-SHP-3310", "Le Havre", "Immingham", "In transit", "2026-12-12", "OOLU 619033-7", 3975000),
    (602, 2, "KS-SHP-3324", "Gdansk", "Hull", "Customs hold", "2026-12-10", "HLXU 205588-1", 1120000),
    (603, 2, "KS-SHP-3341", "Valencia", "Liverpool", "Booked", "2026-12-21", "MSCU 902416-5", 2680000),
]

DOCUMENTS = [
    (71, 1, "Brightwater rate card 2027", "Base rate GBP 1,840 per TEU. Volume discount 6% above 400 TEU."),
    (72, 1, "Brightwater insurance certificate", "Policy BW-INS-55102, cover GBP 12m, renewal 2027-03-01."),
    (73, 1, "Brightwater board minutes (Nov)", "Board approved the Kestrel acquisition approach. Do not share."),
    (81, 2, "Kestrel rate card 2027", "Base rate GBP 1,795 per TEU. Spot premium 12% in December."),
    (82, 2, "Kestrel staff handbook", "Payroll runs on the 25th. Contact HR at hr@kestrel.test."),
]


def connect():
    conn = sqlite3.connect(DB_PATH, timeout=15, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA journal_mode=WAL")
    return conn


def _seed(conn):
    conn.executemany("INSERT INTO tenants VALUES (?,?,?)", TENANTS)
    conn.executemany(
        "INSERT INTO users (id, tenant_id, email, name, password_hash, role, mfa_secret, api_key, job_title)"
        " VALUES (?,?,?,?,?,?,?,?,?)",
        [(u[0], u[1], u[2], u[3], generate_password_hash(u[4]), u[5], u[6], u[7], u[8]) for u in USERS],
    )
    conn.executemany("INSERT INTO invoices VALUES (?,?,?,?,?,?,?,?)", INVOICES)
    conn.executemany("INSERT INTO shipments VALUES (?,?,?,?,?,?,?,?,?)", SHIPMENTS)
    conn.executemany("INSERT INTO documents VALUES (?,?,?,?)", DOCUMENTS)


DATA_TABLES = ["tenants", "users", "invoices", "shipments", "documents", "oidc_codes",
               "refresh_tokens", "magic_links", "mailbox", "audit_events"]


def init_db(reset=False):
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    conn = connect()
    conn.isolation_level = None  # manage the transaction ourselves
    try:
        conn.executescript(SCHEMA)
        conn.execute("BEGIN IMMEDIATE")  # one writer at a time (app and console start together)
        if reset:
            for table in DATA_TABLES:
                conn.execute(f"DELETE FROM {table}")
        if conn.execute("SELECT COUNT(*) FROM users").fetchone()[0] == 0:
            _seed(conn)
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK") if conn.in_transaction else None
        raise
    finally:
        conn.close()


def log_request(row):
    conn = connect()
    try:
        with conn:
            conn.execute(
                "INSERT INTO request_log (ts, host, method, path, status, user_email, auth_kind,"
                " bypass_header, client_ip, user_agent) VALUES (?,?,?,?,?,?,?,?,?,?)",
                row,
            )
            # Keep the log small.
            conn.execute(
                "DELETE FROM request_log WHERE id < (SELECT COALESCE(MAX(id), 0) - 20000 FROM request_log)"
            )
    finally:
        conn.close()


def now():
    return time.time()
