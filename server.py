from fastapi import FastAPI, WebSocket, WebSocketDisconnect, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from jose import jwt
from passlib.context import CryptContext
import sqlite3
import uvicorn
import datetime

SECRET_KEY = "SUPER_SECRET_123"
ALGORITHM = "HS256"

app = FastAPI()
pwd_context = CryptContext(schemes=["bcrypt"])

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- DATABASE ----------
conn = sqlite3.connect("chat.db", check_same_thread=False)
cursor = conn.cursor()

cursor.execute("""
CREATE TABLE IF NOT EXISTS users(
id INTEGER PRIMARY KEY AUTOINCREMENT,
username TEXT UNIQUE,
password TEXT
)
""")

cursor.execute("""
CREATE TABLE IF NOT EXISTS messages(
id INTEGER PRIMARY KEY AUTOINCREMENT,
sender TEXT,
receiver TEXT,
text TEXT,
time TEXT
)
""")

conn.commit()

# ---------- STATIC ----------
app.mount("/static", StaticFiles(directory="static"), name="static")

# ---------- AUTH ----------
def create_token(username):
    return jwt.encode({"sub": username}, SECRET_KEY, algorithm=ALGORITHM)

def verify_token(token):
    try:
        data = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return data["sub"]
    except:
        return None

# ---------- REGISTER ----------
@app.post("/register")
def register(data: dict):
    username = data["username"]
    password = pwd_context.hash(data["password"])
    try:
        cursor.execute("INSERT INTO users(username,password) VALUES(?,?)",
                       (username, password))
        conn.commit()
        return {"status": "ok"}
    except:
        raise HTTPException(status_code=400, detail="User exists")

# ---------- LOGIN ----------
@app.post("/login")
def login(data: dict):
    username = data["username"]
    password = data["password"]

    cursor.execute("SELECT password FROM users WHERE username=?", (username,))
    result = cursor.fetchone()

    if result and pwd_context.verify(password, result[0]):
        return {"token": create_token(username)}

    raise HTTPException(status_code=401, detail="Invalid")

# ---------- WEBSOCKET ----------
connections = {}

@app.websocket("/ws/{token}")
async def websocket_endpoint(websocket: WebSocket, token: str):
    username = verify_token(token)
    if not username:
        await websocket.close()
        return

    await websocket.accept()
    connections[username] = websocket

    try:
        while True:
            data = await websocket.receive_json()
            to = data["to"]
            text = data["text"]
            time = str(datetime.datetime.now())

            cursor.execute(
                "INSERT INTO messages(sender,receiver,text,time) VALUES(?,?,?,?)",
                (username, to, text, time)
            )
            conn.commit()

            if to in connections:
                await connections[to].send_json({
                    "from": username,
                    "text": text,
                    "time": time
                })

    except WebSocketDisconnect:
        del connections[username]

# ---------- RUN ----------
if __name__ == "__main__":
    uvicorn.run(app, host="0.0.0.0", port=8000)