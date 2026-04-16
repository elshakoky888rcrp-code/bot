import os
import re
import secrets
import stat
import threading
import sqlite3
import psutil
import uvicorn
import paramiko
import jinja2  # Import diretto per bypassare Starlette
from datetime import datetime, timedelta
from typing import List, Optional
from passlib.context import CryptContext
from fastapi import FastAPI, Depends, HTTPException, status, Request, Form
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware

# --- CONFIGURAZIONE ---
ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "admin123!")
SECRET_KEY = os.getenv("SECRET_KEY", "chiave-segreta-molto-lunga-e-casuale-per-sessioni")
ALGORITHM = "HS256"

app = FastAPI(title="Antivirus Remote SaaS")
app.add_middleware(SessionMiddleware, secret_key=SECRET_KEY)

# --- SETUP PERCORSI ASSOLUTI (FIX ERRORE TEMPLATES) ---
# Questo dice a Python: "Prendi la cartella dove sta questo file, e cerca 'templates' dentro"
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
TEMPLATES_DIR = os.path.join(BASE_DIR, "templates")

# Verifica se la cartella esiste (debug)
if not os.path.exists(TEMPLATES_DIR):
    print(f"!!! ATTENZIONE: Cartella templates non trovata in: {TEMPLATES_DIR}")
    print("!!! Assicurati di aver creato la cartella 'templates' nella stessa posizione di main.py")
else:
    print(f"✅ Cartella templates trovata in: {TEMPLATES_DIR}")

env = jinja2.Environment(
    loader=jinja2.FileSystemLoader(TEMPLATES_DIR),
    autoescape=jinja2.select_autoescape(['html', 'xml'])
)

# Helper per renderizzare i template facilmente
def render_template(name, request, **kwargs):
    kwargs["request"] = request
    return HTMLResponse(env.get_template(name).render(**kwargs))

pwd_context = CryptContext(schemes=["bcrypt"], deprecated="auto")

DB_NAME = "antivirus_saas.db"
scanning_status = {"is_scanning": False, "progress": 0, "server_name": ""}
_counter_lock = threading.Lock()

# --- DATABASE ---
def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # Utenti con sistema licenze
    c.execute('''CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT UNIQUE,
                    password TEXT,
                    license_key TEXT UNIQUE,
                    expiration_date TEXT,
                    role TEXT DEFAULT 'client'
                )''')
    # Server remoti dei clienti
    c.execute('''CREATE TABLE IF NOT EXISTS remote_servers (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    user_id INTEGER,
                    name TEXT,
                    host TEXT,
                    port INTEGER,
                    user TEXT,
                    password TEXT,
                    remote_path TEXT
                )''')
    # Report scansioni
    c.execute('''CREATE TABLE IF NOT EXISTS scans (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    timestamp TEXT,
                    server_name TEXT,
                    total_files INTEGER,
                    suspicious_files INTEGER,
                    threats TEXT
                )''')

    # Crea Admin se non esiste
    try:
        hashed_pw = pwd_context.hash(ADMIN_PASSWORD)
        admin_key = f"ADM-{secrets.token_hex(4).upper()}"
        c.execute("INSERT INTO users (username, password, license_key, role) VALUES (?, ?, ?, ?)",
                  (ADMIN_USERNAME, hashed_pw, admin_key, 'admin'))
        conn.commit()
    except sqlite3.IntegrityError:
        pass
    conn.close()

init_db()

# --- HELPER DATABASE & AUTH ---
def get_db_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn

def verify_password(plain_password, hashed_password):
    return pwd_context.verify(plain_password, hashed_password)

def get_user(username):
    conn = get_db_connection()
    user = conn.execute("SELECT * FROM users WHERE username = ?", (username,)).fetchone()
    conn.close()
    return user

def check_license_expiration(user_row):
    if user_row['role'] == 'admin': return True
    if not user_row['expiration_date']: return False
    exp_date = datetime.strptime(user_row['expiration_date'], '%Y-%m-%d')
    return datetime.now() <= exp_date

# --- LOGICA SCANSIONE SSH ---
def remote_scan_logic(server_id, user_id):
    global scanning_status
    conn = get_db_connection()
    server = conn.execute("SELECT * FROM remote_servers WHERE id = ?", (server_id,)).fetchone()
    conn.close()

    if not server: return

    with _counter_lock:
        scanning_status["is_scanning"] = True
        scanning_status["progress"] = 0
        scanning_status["server_name"] = server['name']

    total_files = 0
    suspicious_count = 0
    threats_found = []
    files_to_check = []

    try:
        ssh = paramiko.SSHClient()
        ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        ssh.connect(server['host'], port=server['port'], username=server['user'], password=server['password'], timeout=10)
        sftp = ssh.open_sftp()

        def get_remote_files(path):
            try:
                for item in sftp.listdir_attr(path):
                    full_path = os.path.join(path, item.filename)
                    if stat.S_ISDIR(item.st_mode):
                        get_remote_files(full_path)
                    else:
                        if item.filename.endswith(('.lua', '.js', '.py', '.sql')):
                            if item.st_size < 5 * 1024 * 1024:
                                files_to_check.append(full_path)
            except Exception as e:
                print(f"Errore accesso {path}: {e}")

        get_remote_files(server['remote_path'])
        total_files = len(files_to_check)

        obfuscated_var_pattern = re.compile(r"local\s+[a-zA-Z]{20,}\s*=\s*\{[^}]*\\x[0-9A-Fa-f]{2}")

        for i, file_path in enumerate(files_to_check):
            try:
                with sftp.file(file_path, 'r') as remote_file:
                    content = remote_file.read().decode('utf-8', errors='ignore')
                    if obfuscated_var_pattern.search(content):
                        suspicious_count += 1
                        threats_found.append(file_path)
            except Exception: pass

            if i % 5 == 0:
                with _counter_lock:
                    scanning_status["progress"] = int((i / total_files) * 100)

        sftp.close()
        ssh.close()
    except Exception as e:
        threats_found.append(f"ERRORE CONNESSIONE: {str(e)}")

    conn = get_db_connection()
    conn.execute(
        "INSERT INTO scans (timestamp, server_name, total_files, suspicious_files, threats) VALUES (?, ?, ?, ?, ?)",
        (datetime.now().strftime('%Y-%m-%d %H:%M:%S'), server['name'], total_files, suspicious_count, str(threats_found))
    )
    conn.commit()
    conn.close()

    with _counter_lock:
        scanning_status["is_scanning"] = False
        scanning_status["progress"] = 100

# --- ROTTE WEB ---

@app.get("/", response_class=HTMLResponse)
async def root(request: Request):
    return RedirectResponse(url="/login")

@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return render_template("login.html", request)

@app.post("/login")
async def login(request: Request, username: str = Form(...), password: str = Form(...)):
    user = get_user(username)
    if not user or not verify_password(password, user['password']):
        return render_template("login.html", request, error="Credenziali non valide")

    request.session["user"] = username
    request.session["role"] = user['role']
    return RedirectResponse(url="/dashboard", status_code=303)

@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request):
    if "user" not in request.session: return RedirectResponse(url="/login")

    user = get_user(request.session.get("user"))
    if not check_license_expiration(user):
        return render_template("license_expired.html", request)

    conn = get_db_connection()
    logs = conn.execute("SELECT * FROM scans ORDER BY id DESC LIMIT 10").fetchall()

    servers_query = "SELECT * FROM remote_servers"
    if user['role'] == 'client':
        servers_query += " WHERE user_id = ?"
        servers = conn.execute(servers_query, (user['id'],)).fetchall()
    else:
        servers = conn.execute(servers_query).fetchall()

    conn.close()

    return render_template("dashboard.html", request,
                          logs=logs,
                          servers=servers,
                          status=scanning_status,
                          user=request.session.get("user"),
                          role=user['role'],
                          license_key=user['license_key'],
                          exp_date=user['expiration_date'])

@app.get("/manage-servers", response_class=HTMLResponse)
async def manage_servers(request: Request):
    if "user" not in request.session: return RedirectResponse(url="/login")
    user = get_user(request.session.get("user"))

    conn = get_db_connection()
    query = "SELECT * FROM remote_servers"
    if user['role'] == 'client':
        query += " WHERE user_id = ?"
        servers = conn.execute(query, (user['id'],)).fetchall()
    else:
        servers = conn.execute(query).fetchall()
    conn.close()

    return render_template("manage_servers.html", request, servers=servers, role=user['role'])

@app.post("/add-server")
async def add_server(request: Request, name: str = Form(...), host: str = Form(...), port: int = Form(22), user: str = Form(...), password: str = Form(...), remote_path: str = Form(...)):
    if "user" not in request.session: raise HTTPException(403)
    db_user = get_user(request.session.get("user"))

    conn = get_db_connection()
    target_user_id = db_user['id']
    conn.execute("INSERT INTO remote_servers (user_id, name, host, port, user, password, remote_path) VALUES (?, ?, ?, ?, ?, ?, ?)",
                  (target_user_id, name, host, port, user, password, remote_path))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/manage-servers", status_code=303)

@app.post("/delete-server/{server_id}")
async def delete_server(request: Request, server_id: int):
    if "user" not in request.session: raise HTTPException(403)
    user = get_user(request.session.get("user"))
    conn = get_db_connection()
    server = conn.execute("SELECT * FROM remote_servers WHERE id = ?", (server_id,)).fetchone()

    if not server or (server['user_id'] != user['id'] and user['role'] != 'admin'):
        conn.close()
        raise HTTPException(403)

    conn.execute("DELETE FROM remote_servers WHERE id = ?", (server_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/manage-servers", status_code=303)

# --- ADMIN PANEL ROUTES ---
@app.get("/admin", response_class=HTMLResponse)
async def admin_panel(request: Request):
    if "user" not in request.session: return RedirectResponse(url="/login")
    user = get_user(request.session.get("user"))
    if user['role'] != 'admin': return RedirectResponse(url="/dashboard")

    conn = get_db_connection()
    clients = conn.execute("SELECT id, username, license_key, expiration_date FROM users WHERE role='client'").fetchall()
    conn.close()

    return render_template("admin_panel.html", request, clients=clients)

@app.post("/admin/add-client")
async def add_client(request: Request, username: str = Form(...), password: str = Form(...), days_valid: int = Form(30)):
    if "user" not in request.session: raise HTTPException(403)
    user = get_user(request.session.get("user"))
    if user['role'] != 'admin': raise HTTPException(403)

    hashed_pw = pwd_context.hash(password)
    license_key = f"ANT-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}"
    exp_date = (datetime.now() + timedelta(days=days_valid)).strftime('%Y-%m-%d')

    conn = get_db_connection()
    try:
        conn.execute("INSERT INTO users (username, password, license_key, expiration_date, role) VALUES (?, ?, ?, ?, ?)",
                      (username, hashed_pw, license_key, exp_date, 'client'))
        conn.commit()
    except sqlite3.IntegrityError:
        return HTMLResponse("Errore: Username esistente! <a href='/admin'>Indietro</a>")
    conn.close()
    return RedirectResponse(url="/admin", status_code=303)

@app.post("/admin/delete-client/{client_id}")
async def delete_client(request: Request, client_id: int):
    if "user" not in request.session: raise HTTPException(403)
    user = get_user(request.session.get("user"))
    if user['role'] != 'admin': raise HTTPException(403)

    conn = get_db_connection()
    conn.execute("DELETE FROM users WHERE id = ?", (client_id,))
    conn.commit()
    conn.close()
    return RedirectResponse(url="/admin", status_code=303)

# --- API ENDPOINTS ---
@app.post("/api/scan")
async def start_scan(request: Request, server_id: int = Form(...)):
    if "user" not in request.session: raise HTTPException(403)
    if scanning_status["is_scanning"]: return {"message": "Scansione già in corso"}

    db_user = get_user(request.session.get("user"))
    conn = get_db_connection()
    server = conn.execute("SELECT * FROM remote_servers WHERE id = ?", (server_id,)).fetchone()
    conn.close()

    if not server or (server['user_id'] != db_user['id'] and db_user['role'] != 'admin'):
        raise HTTPException(403)

    threading.Thread(target=remote_scan_logic, args=(server_id, db_user['id'])).start()
    return {"message": "Scansione avviata in remoto"}

@app.get("/api/status")
async def get_status(request: Request):
    if "user" not in request.session: raise HTTPException(403)
    process = psutil.Process()
    return {
        "scanning": scanning_status["is_scanning"],
        "progress": scanning_status["progress"],
        "server_name": scanning_status["server_name"],
        "cpu": process.cpu_percent(interval=0.1),
        "memory": round(process.memory_info().rss / (1024 * 1024), 2)
    }

if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)
