from fastapi import FastAPI, Depends, HTTPException, status, Request, Query
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
import secrets
import hashlib
import os
import socket
import json
from dotenv import load_dotenv
from typing import Optional

load_dotenv()

app = FastAPI(title="SIEM Система — Практика 4")

security = HTTPBasic()
templates = Jinja2Templates(directory="templates")
app.mount("/data", StaticFiles(directory="data"), name="data")

DB_HOST = "127.0.0.1"
DB_PORT = 8080
DATABASE_NAME = "security"
COLLECTION_NAME = "security_events"
TIMEOUT = 15

USERNAME = os.getenv("APP_USERNAME")
PASSWORD_HASH = os.getenv("APP_PASSWORD_HASH")

if not USERNAME or not PASSWORD_HASH:
    raise RuntimeError("Задай APP_USERNAME и APP_PASSWORD_HASH в .env")

def verify_credentials(credentials: HTTPBasicCredentials = Depends(security)):
    username_correct = secrets.compare_digest(credentials.username.encode(), USERNAME.encode())
    password_hash = hashlib.sha256(credentials.password.encode()).hexdigest()
    password_correct = secrets.compare_digest(password_hash.encode(), PASSWORD_HASH.encode())

    if not (username_correct and password_correct):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Неверный логин или пароль",
            headers={"WWW-Authenticate": 'Basic realm="SIEM"'},
        )
    return credentials.username


def db_find(query: dict) -> list:
    try:
        with socket.create_connection((DB_HOST, DB_PORT), timeout=TIMEOUT) as sock:
            request = {
                "database": DATABASE_NAME,
                "collection": COLLECTION_NAME,
                "operation": "find",
                "query": query
            }
            sock.sendall(json.dumps(request).encode("utf-8"))

            response = b""
            while True:
                chunk = sock.recv(8192)
                if not chunk:
                    break
                response += chunk

            if not response:
                return []

            result = json.loads(response.decode("utf-8"))
            if "error" in result:
                raise Exception(result["error"])

            return result.get("data", [])
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Ошибка БД: {str(e)}")


@app.get("/", response_class=HTMLResponse)
@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request):
    return templates.TemplateResponse("login.html", {"request": request})


@app.get("/dashboard", response_class=HTMLResponse)
async def dashboard(request: Request, user: str = Depends(verify_credentials)):
    return templates.TemplateResponse("dashboard.html", {"request": request, "user": user})


@app.get("/events", response_class=HTMLResponse)
async def events_page(request: Request, user: str = Depends(verify_credentials)):
    return templates.TemplateResponse("events.html", {"request": request, "user": user})


@app.get("/logout")
async def logout():
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        headers={"WWW-Authenticate": 'Basic realm="SIEM Dashboard"'},
    )

@app.get("/", include_in_schema=False)
async def root_redirect(user: str = Depends(verify_credentials)):
    return RedirectResponse(url="/dashboard")


@app.get("/api/events")
async def api_events(
    user: str = Depends(verify_credentials),
    page: int = Query(1, ge=1),
    limit: int = Query(25, ge=1, le=100),
    search: Optional[str] = Query(None),
    user_filter: Optional[str] = Query(None, alias="user"),
    host: Optional[str] = Query(None),
    event_type: Optional[str] = Query(None, alias="type"),
    severity: Optional[str] = Query(None)
):
    query = {}

    if search:
        query["$or"] = [
            {"user": {"$like": f"%{search}%"}},
            {"hostname": {"$like": f"%{search}%"}},
            {"raw_log": {"$like": f"%{search}%"}},
            {"command": {"$like": f"%{search}%"}}
        ]

    if user_filter:
        query["user"] = {"$like": f"%{user_filter}%"}
    if host:
        query["hostname"] = {"$like": f"%{host}%"}
    if event_type:
        query["event_type"] = event_type
    if severity:
        query["severity"] = severity

    all_events = db_find(query)

    all_events.sort(key=lambda x: x.get("timestamp", ""), reverse=True)

    total = len(all_events)
    start = (page - 1) * limit
    end = start + limit
    paginated_events = all_events[start:end]

    return {
        "events": paginated_events,
        "total": total,
        "page": page,
        "pages": (total + limit - 1) // limit,
        "limit": limit
    }