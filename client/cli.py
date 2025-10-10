
import argparse, requests, os, sys, base64, time, json
from getpass import getpass
from typing import Tuple
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, hmac
from cryptography.hazmat.backends import default_backend
from cryptography.exceptions import InvalidTag
import qrcode
from io import BytesIO

SERVER = os.environ.get("CLOUD_SERVER", "http://127.0.0.1:8000")
CONFIG_FILE = ".cloud2fa_session.json"

# Simple session cache in memory only for this process
SESSION_TOKEN = None
CHALLENGE_ID = None
OTP_AUTH_URLS = {}

def load_session():
    """Carrega session_token e challenge_id do arquivo de configuração"""
    global SESSION_TOKEN, CHALLENGE_ID
    try:
        if os.path.exists(CONFIG_FILE):
            with open(CONFIG_FILE, 'r') as f:
                config = json.load(f)
                SESSION_TOKEN = config.get('session_token')
                CHALLENGE_ID = config.get('challenge_id')
    except Exception:
        pass  # Se der erro, continua com None

def save_session():
    """Salva session_token e challenge_id no arquivo de configuração"""
    try:
        config = {
            'session_token': SESSION_TOKEN,
            'challenge_id': CHALLENGE_ID
        }
        with open(CONFIG_FILE, 'w') as f:
            json.dump(config, f)
    except Exception:
        pass  # Se der erro, continua sem salvar

def clear_session():
    """Limpa o arquivo de configuração"""
    try:
        if os.path.exists(CONFIG_FILE):
            os.remove(CONFIG_FILE)
    except Exception:
        pass

def derive_key_scrypt(password: str, salt: bytes, length: int = 32) -> bytes:
    kdf = Scrypt(salt=salt, length=length, n=2**14, r=8, p=1)
    return kdf.derive(password.encode("utf-8"))

def aesgcm_encrypt(key: bytes, plaintext: bytes, aad: bytes=b"") -> Tuple[bytes, bytes, bytes]:
    aesgcm = AESGCM(key)
    nonce = os.urandom(12)
    ciphertext = aesgcm.encrypt(nonce, plaintext, aad)
    # AESGCM outputs ciphertext||tag; we will keep it together and split when writing file
    # We'll store format: b"v1" || salt(16) || nonce(12) || ciphertext
    return nonce, ciphertext, b""

def aesgcm_decrypt(key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes=b"") -> bytes:
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext, aad)

def pack_encrypted(salt: bytes, nonce: bytes, ciphertext: bytes) -> bytes:
    return b"v1" + salt + nonce + ciphertext

def unpack_encrypted(blob: bytes) -> Tuple[bytes, bytes, bytes]:
    if not blob.startswith(b"v1"):
        raise ValueError("Formato desconhecido")
    salt = blob[2:18]
    nonce = blob[18:30]
    ciphertext = blob[30:]
    return salt, nonce, ciphertext

def cmd_register(args):
    global OTP_AUTH_URLS
    data = {
        "username": args.username,
        "password": args.password if args.password else getpass("Password: "),
        "phone": args.phone
    }
    r = requests.post(f"{SERVER}/register", json=data, timeout=10)
    r.raise_for_status()
    resp = r.json()
    print("Registrado com sucesso! Cadastre no Google Authenticator.")
    print("otpauth URL:", resp["otpauth_url"])
    OTP_AUTH_URLS[args.username] = resp["otpauth_url"]

def cmd_show_qr(args):
    # gets otpauth URL from server by doing a password login and reading it? Simpler: ask user to paste or fetch via register step.
    url = OTP_AUTH_URLS.get(args.username)
    if not url:
        print("Dica: rode 'register' neste processo e eu guardo a URL em memória; ou cole a URL abaixo.")
        url = input("Cole a otpauth:// URL: ").strip()
    img = qrcode.make(url)
    if args.outfile:
        img.save(args.outfile)
        print("QR salvo em:", args.outfile)
    # ASCII preview
    try:
        import numpy as np
        arr = img.convert("1")
        w, h = arr.size
        arr = arr.load()
        for y in range(h):
            line = ""
            for x in range(w):
                line += "  " if arr[x, y] else "##"
            print(line)
    except Exception:
        print("Visualização ASCII indisponível.")

def cmd_login_pw(args):
    global CHALLENGE_ID
    data = {"username": args.username, "password": args.password if args.password else getpass("Password: ")}
    r = requests.post(f"{SERVER}/login/password", json=data, timeout=10)
    if r.status_code != 200:
        print("Falha no login de senha:", r.text)
        sys.exit(1)
    CHALLENGE_ID = r.json()["challenge_id"]
    save_session()  # Salva o challenge_id
    print("Challenge ID:", CHALLENGE_ID)

def cmd_login_totp(args):
    global SESSION_TOKEN, CHALLENGE_ID
    challenge_id = args.challenge_id if hasattr(args, 'challenge_id') and args.challenge_id else CHALLENGE_ID
    if not challenge_id:
        print("Execute 'login-pw' primeiro ou forneça --challenge-id.")
        sys.exit(1)
    data = {"challenge_id": challenge_id, "code": args.code}
    r = requests.post(f"{SERVER}/login/totp", json=data, timeout=10)
    if r.status_code != 200:
        print("Falha no TOTP:", r.text)
        sys.exit(1)
    SESSION_TOKEN = r.json()["session_token"]
    save_session()  # Salva o session_token
    print("Autenticado! Session token:", SESSION_TOKEN)

def ensure_session(session_token=None):
    global SESSION_TOKEN
    # Se não tem token na memória, tenta carregar do arquivo
    if not SESSION_TOKEN:
        load_session()
    
    token = session_token if session_token else SESSION_TOKEN
    if not token:
        print("Faça login primeiro: login-pw + login-totp")
        print("Ou forneça --session-token se preferir usar token manual")
        sys.exit(1)
    return token

def cmd_upload(args):
    session_token = ensure_session(args.session_token if hasattr(args, 'session_token') else None)
    password = args.password if args.password else getpass("Password (para derivar chave): ")
    # read file
    with open(args.infile, "rb") as f:
        data = f.read()
    # derive key with random salt per encryption
    salt = os.urandom(16)
    key = derive_key_scrypt(password, salt)
    nonce, ciphertext, _ = aesgcm_encrypt(key, data, aad=b"cloud2fa")
    blob = pack_encrypted(salt, nonce, ciphertext)
    files = {
        "f": ("blob.bin", blob, "application/octet-stream")
    }
    form = {
        "session_token": session_token,
        "remote_name": args.remote_name
    }
    r = requests.post(f"{SERVER}/files/upload", data=form, files=files, timeout=30)
    print("Upload:", r.status_code, r.text)

def cmd_download(args):
    session_token = ensure_session(args.session_token if hasattr(args, 'session_token') else None)
    r = requests.get(f"{SERVER}/files/download", params={"session_token": session_token, "remote_name": args.remote_name}, timeout=30)
    if r.status_code != 200:
        print("Erro no download:", r.text)
        sys.exit(1)
    blob = r.content
    # save raw
    if args.outfile:
        with open(args.outfile, "wb") as f:
            f.write(blob)
        print("Arquivo cifrado salvo em:", args.outfile)
    else:
        print("Baixado (cifrado) - use 'show' para decifrar e imprimir.")

def cmd_show(args):
    session_token = ensure_session(args.session_token if hasattr(args, 'session_token') else None)
    # download
    r = requests.get(f"{SERVER}/files/download", params={"session_token": session_token, "remote_name": args.remote_name}, timeout=30)
    if r.status_code != 200:
        print("Erro no download:", r.text)
        sys.exit(1)
    blob = r.content
    password = args.password if args.password else getpass("Password (para derivar chave): ")
    salt, nonce, ciphertext = unpack_encrypted(blob)
    key = derive_key_scrypt(password, salt)
    try:
        plaintext = aesgcm_decrypt(key, nonce, ciphertext, aad=b"cloud2fa")
    except InvalidTag:
        print("Falha na autenticação do GCM (senha incorreta ou arquivo alterado).")
        sys.exit(2)
    if args.outfile:
        with open(args.outfile, "wb") as f:
            f.write(plaintext)
        print("Decifrado salvo em:", args.outfile)
    else:
        try:
            print(plaintext.decode("utf-8"))
        except UnicodeDecodeError:
            print("(binário) tamanho:", len(plaintext), "bytes")

def cmd_logout(args):
    """Limpa a sessão salva"""
    clear_session()
    print("Sessão limpa. Faça login novamente para continuar.")

def main():
    # Carrega sessão salva no início
    load_session()
    
    parser = argparse.ArgumentParser(prog="cloud2fa-client", description="Cliente para servidor simulado com 2FA e cifragem AES-GCM")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p = sub.add_parser("register")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.add_argument("--phone")
    p.set_defaults(func=cmd_register)

    p = sub.add_parser("show-qr")
    p.add_argument("--username", required=True)
    p.add_argument("--outfile")
    p.set_defaults(func=cmd_show_qr)

    p = sub.add_parser("login-pw")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.set_defaults(func=cmd_login_pw)

    p = sub.add_parser("login-totp")
    p.add_argument("--code", required=True)
    p.add_argument("--challenge-id")
    p.set_defaults(func=cmd_login_totp)

    p = sub.add_parser("upload")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.add_argument("--infile", required=True)
    p.add_argument("--remote-name", required=True)
    p.add_argument("--session-token")
    p.set_defaults(func=cmd_upload)

    p = sub.add_parser("download")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.add_argument("--remote-name", required=True)
    p.add_argument("--outfile")
    p.add_argument("--session-token")
    p.set_defaults(func=cmd_download)

    p = sub.add_parser("show")
    p.add_argument("--username", required=True)
    p.add_argument("--password")
    p.add_argument("--remote-name", required=True)
    p.add_argument("--outfile")
    p.add_argument("--session-token")
    p.set_defaults(func=cmd_show)

    p = sub.add_parser("logout")
    p.set_defaults(func=cmd_logout)

    args = parser.parse_args()
    args.func(args)

if __name__ == "__main__":
    main()
