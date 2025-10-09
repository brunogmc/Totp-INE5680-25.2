
import secrets
import pyotp
from passlib.hash import argon2

def hash_password(password: str) -> str:
    return argon2.using(rounds=3).hash(password)

def verify_password(password: str, password_hash: str) -> bool:
    try:
        return argon2.verify(password, password_hash)
    except Exception:
        return False

def new_totp_secret() -> str:
    # Base32 secret compatible com Google Authenticator
    return pyotp.random_base32()

def totp_uri(secret: str, username: str, issuer: str = "Cloud2FA") -> str:
    return pyotp.totp.TOTP(secret).provisioning_uri(name=username, issuer_name=issuer)

def check_totp(secret: str, code: str) -> bool:
    totp = pyotp.TOTP(secret)
    return totp.verify(code, valid_window=1)  # tolerância de 1 passo
