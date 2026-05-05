import os
from functools import lru_cache


class Settings:
    app_name = "ProjectFlow"
    secret_key = os.getenv("SECRET_KEY", "dev-secret-change-me")
    database_url = os.getenv("DATABASE_URL", "sqlite:///./projectflow.db")
    session_cookie = "projectflow_session"
    secure_cookies = os.getenv("APP_ENV", "").lower() == "production"

    def __init__(self) -> None:
        if self.secure_cookies and self.secret_key == "dev-secret-change-me":
            raise RuntimeError("SECRET_KEY must be set when APP_ENV=production.")
        if self.database_url.startswith("postgresql://"):
            self.database_url = self.database_url.replace("postgresql://", "postgresql+psycopg://", 1)


@lru_cache
def get_settings() -> Settings:
    return Settings()
