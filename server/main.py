
from fastapi import FastAPI, Depends, HTTPException, UploadFile, File, Form
from fastapi import status
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy.orm import Session
from .db import SessionLocal, init_db, User, StoredFile
from .security import hash_password, verify_password, new_totp_secret, totp_uri, check_totp
import secrets, os, uuid, shutil

app = FastAPI(title="Cloud 2FA AES-GCM Server")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"], allow_credentials=True, allow_methods=["*"], allow_headers=["*"],
)

STORAGE_DIR = os.path.join(os.path.dirname(__file__), "storage")
os.makedirs(STORAGE_DIR, exist_ok=True)

# In-memory challenges and sessions (para simplificar a demo)
PWD_CHALLENGES: dict[str, int] = {}   # challenge_id -> user_id
SESSIONS: dict[str, int] = {}         # session_token -> user_id

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()

@app.on_event("startup")
def on_startup():
    init_db()

class RegisterReq(BaseModel):
    username: str
    password: str
    phone: str | None = None

class RegisterResp(BaseModel):
    message: str
    otpauth_url: str

@app.post("/register", response_model=RegisterResp)
def register(req: RegisterReq, db: Session = Depends(get_db)):
    if db.query(User).filter(User.username == req.username).first():
        raise HTTPException(status_code=400, detail="Username already exists")
    secret = new_totp_secret()
    user = User(
        username=req.username,
        password_hash=hash_password(req.password),
        totp_secret=secret,
        phone=req.phone
    )
    db.add(user)
    db.commit()
    db.refresh(user)
    return RegisterResp(message="User created. Enrole o TOTP no seu app.", otpauth_url=totp_uri(user.totp_secret, user.username))

class LoginPwReq(BaseModel):
    username: str
    password: str

class LoginPwResp(BaseModel):
    challenge_id: str

@app.post("/login/password", response_model=LoginPwResp)
def login_password(req: LoginPwReq, db: Session = Depends(get_db)):
    user = db.query(User).filter(User.username == req.username).first()
    if not user or not verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    challenge_id = secrets.token_urlsafe(24)
    PWD_CHALLENGES[challenge_id] = user.id
    return LoginPwResp(challenge_id=challenge_id)

class LoginTotpReq(BaseModel):
    challenge_id: str
    code: str

class LoginTotpResp(BaseModel):
    session_token: str

@app.post("/login/totp", response_model=LoginTotpResp)
def login_totp(req: LoginTotpReq, db: Session = Depends(get_db)):
    uid = PWD_CHALLENGES.pop(req.challenge_id, None)
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid challenge")
    user = db.query(User).get(uid)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    if not check_totp(user.totp_secret, req.code):
        raise HTTPException(status_code=401, detail="Invalid TOTP code")
    session_token = secrets.token_urlsafe(32)
    SESSIONS[session_token] = uid
    return LoginTotpResp(session_token=session_token)

def require_auth(session_token: str | None, db: Session) -> User:
    if not session_token:
        raise HTTPException(status_code=401, detail="Missing session_token")
    uid = SESSIONS.get(session_token)
    if not uid:
        raise HTTPException(status_code=401, detail="Invalid session")
    user = db.query(User).get(uid)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user

@app.post("/files/upload")
def upload_file(
    session_token: str = Form(...),
    remote_name: str = Form(...),
    f: UploadFile = File(...),
    db: Session = Depends(get_db)
):
    user = require_auth(session_token, db)
    # sobrescrever se já existir
    existing = db.query(StoredFile).filter(StoredFile.owner_id==user.id, StoredFile.name==remote_name).first()
    # Salvar como veio (já cifrado pelo cliente). O servidor não lê.
    filename = f"{uuid.uuid4().hex}.bin"
    path = os.path.join(STORAGE_DIR, filename)
    with open(path, "wb") as out:
        shutil.copyfileobj(f.file, out)
    if existing:
        # atualiza path
        try:
            os.remove(existing.path)
        except OSError:
            pass
        existing.path = path
        db.commit()
        return {"message": "updated"}
    else:
        entry = StoredFile(owner_id=user.id, name=remote_name, path=path)
        db.add(entry)
        db.commit()
        return {"message": "uploaded"}

from fastapi.responses import FileResponse

@app.get("/files/download")
def download_file(session_token: str, remote_name: str, db: Session = Depends(get_db)):
    user = require_auth(session_token, db)
    entry = db.query(StoredFile).filter(StoredFile.owner_id==user.id, StoredFile.name==remote_name).first()
    if not entry:
        raise HTTPException(status_code=404, detail="File not found")
    return FileResponse(path=entry.path, filename=entry.name, media_type="application/octet-stream")
