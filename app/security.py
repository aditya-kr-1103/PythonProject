from itsdangerous import BadSignature, URLSafeSerializer
import bcrypt

from app.config import get_settings


def hash_password(password: str) -> str:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        raise ValueError("Password must be 72 bytes or fewer.")
    return bcrypt.hashpw(password_bytes, bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, password_hash: str) -> bool:
    password_bytes = password.encode("utf-8")
    if len(password_bytes) > 72:
        return False
    return bcrypt.checkpw(password_bytes, password_hash.encode("utf-8"))


def get_serializer() -> URLSafeSerializer:
    return URLSafeSerializer(get_settings().secret_key, salt="projectflow-auth")


def make_session_token(user_id: int) -> str:
    return get_serializer().dumps({"user_id": user_id})


def read_session_token(token: str | None) -> int | None:
    if not token:
        return None
    try:
        payload = get_serializer().loads(token)
    except BadSignature:
        return None
    return payload.get("user_id")
