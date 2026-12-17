"""Configuration de l'application (lue depuis les variables d'environnement / .env)."""
from __future__ import annotations

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict

INSECURE_JWT_VALUES = {"", "change-me", "changeme", "secret", "password"}


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=(".env", "../.env"), extra="ignore")

    # --- Application ---
    environment: str = "development"
    cors_origins: str = "http://localhost:5173"
    # Documentation interactive (/docs) : active en développement, désactivée en production sauf ENABLE_DOCS=true
    enable_docs: bool | None = None

    # --- Base de donnees ---
    database_url: str = ""

    # --- Securite ---
    jwt_secret: str = ""
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60

    # --- Comptes initiaux (voir app/seed.py) ---
    admin_email: str = ""
    admin_password: str = ""
    admin_name: str = "Administrateur"
    demo_password: str = ""

    # --- LLM / embeddings ---
    groq_api_key: str = ""
    groq_model: str = "llama-3.3-70b-versatile"
    embedding_provider: str = "mistral"
    embedding_model: str = "mistral-embed"
    embedding_dim: int = 1024
    mistral_api_key: str = ""
    cohere_api_key: str = ""

    # --- Sources CTI ---
    nvd_api_key: str = ""
    abusech_auth_key: str = ""
    abuseipdb_api_key: str = ""
    otx_api_key: str = ""

    # --- SOC ---
    thehive_url: str = "http://localhost:9000"
    thehive_api_key: str = ""

    @property
    def docs_enabled(self) -> bool:
        return self.enable_docs if self.enable_docs is not None else self.environment.lower() != "production"

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.cors_origins.split(",") if o.strip()]

    def startup_errors(self) -> list[str]:
        """Verifications obligatoires au demarrage (exigence de securite du TDR)."""
        errors: list[str] = []
        if not self.database_url:
            errors.append("DATABASE_URL est manquant.")
        if self.jwt_secret in INSECURE_JWT_VALUES or len(self.jwt_secret) < 32:
            errors.append(
                "JWT_SECRET est manquant ou trop faible (32 caracteres minimum). "
                'Genere-le avec : python -c "import secrets; print(secrets.token_urlsafe(48))"'
            )
        if "*" in self.cors_origin_list:
            errors.append("CORS_ORIGINS ne doit pas contenir '*'.")
        return errors

    def missing_optional_keys(self) -> list[str]:
        """Cles non indispensables au demarrage, mais necessaires a certains modules."""
        optional = {
            "GROQ_API_KEY": self.groq_api_key,
            "MISTRAL_API_KEY / COHERE_API_KEY": self.mistral_api_key or self.cohere_api_key,
            "NVD_API_KEY": self.nvd_api_key,
            "ABUSECH_AUTH_KEY": self.abusech_auth_key,
            "THEHIVE_API_KEY": self.thehive_api_key,
        }
        return [name for name, value in optional.items() if not value]


@lru_cache
def get_settings() -> Settings:
    return Settings()
