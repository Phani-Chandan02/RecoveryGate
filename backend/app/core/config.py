"""Application configuration using Pydantic Settings."""
from __future__ import annotations

import json

from pydantic import field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=(".env", "../.env"),
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    # API
    API_ENV: str = "development"
    SQL_ECHO: bool = False
    SECRET_KEY: str = "CHANGE_ME"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ALLOWED_ORIGINS: str | list[str] = [
        "http://localhost:5173",
        "http://127.0.0.1:5173",
    ]

    @property
    def allowed_origins_list(self) -> list[str]:
        if isinstance(self.ALLOWED_ORIGINS, list):
            return self.ALLOWED_ORIGINS
        return [o.strip() for o in self.ALLOWED_ORIGINS.split(",") if o.strip()]

    # PostgreSQL
    POSTGRES_HOST: str = "localhost"
    POSTGRES_PORT: int = 5432
    POSTGRES_DB: str = "recoverygate"
    POSTGRES_USER: str = "recoverygate"
    POSTGRES_PASSWORD: str = "changeme"

    @property
    def database_url(self) -> str:
        return (
            f"postgresql+asyncpg://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    @property
    def database_url_sync(self) -> str:
        return (
            f"postgresql://{self.POSTGRES_USER}:{self.POSTGRES_PASSWORD}"
            f"@{self.POSTGRES_HOST}:{self.POSTGRES_PORT}/{self.POSTGRES_DB}"
        )

    # Redis
    REDIS_URL: str = "redis://localhost:6379/0"

    # Worker
    WORKER_CONCURRENCY: int = 2
    WORKER_JOB_TIMEOUT: int = 1800

    # Kubernetes
    RECOVERY_KUBECONFIG: str = "./infrastructure/recovery-environment/kubeconfig.yaml"
    SOURCE_KUBECONFIG: str = "./infrastructure/kubernetes/source-cluster/kubeconfig.yaml"
    RECOVERY_CLUSTER_ID: str = "kind-recoverygate-recovery"
    KUBECTL_BINARY: str = "kubectl"

    # Velero
    VELERO_NAMESPACE: str = "velero"
    VELERO_BACKUP_STORAGE_LOCATION: str = "default"
    VELERO_BINARY: str = "velero"

    # MinIO
    MINIO_ENDPOINT: str = "http://localhost:9000"
    MINIO_ACCESS_KEY: str = "minio_admin"
    MINIO_SECRET_KEY: str = "changeme"
    MINIO_BUCKET: str = "velero"

    # Evidence signing
    EVIDENCE_SIGNING_KEY_PATH: str = "./keys/evidence_signing.key"
    EVIDENCE_SIGNING_KEY_ID: str = "recoverygate-evidence-v1"

    # Contract signing (separate key)
    CONTRACT_SIGNING_KEY_PATH: str = "./keys/contract_signing.key"
    CONTRACT_SIGNING_KEY_ID: str = "recoverygate-contract-v1"
    CONTRACT_PUBLIC_KEYS_DIR: str = "./keys"

    # HMAC fingerprinting (Add-On 4)
    HMAC_FINGERPRINT_KEY_PATH: str = "./keys/hmac_fingerprint.key"
    HMAC_FINGERPRINT_KEY_ID: str = "recoverygate-fingerprint-key-v1"

    # Trivy
    TRIVY_BINARY: str = "trivy"
    TRIVY_TIMEOUT: int = 300

    # Cosign
    COSIGN_BINARY: str = "cosign"

    @field_validator("ALLOWED_ORIGINS", mode="before")
    @classmethod
    def parse_origins(cls, v: str | list[str]) -> list[str]:
        if isinstance(v, str):
            stripped = v.strip()
            if stripped.startswith("["):
                loaded = json.loads(stripped)
                return [str(origin).strip() for origin in loaded]
            return [origin.strip() for origin in stripped.split(",") if origin.strip()]
        return v

    @model_validator(mode="after")
    def validate_production_secret_key(self) -> Settings:
        if self.API_ENV.lower() == "production":
            placeholders = {
                "",
                "CHANGE_ME",
                "changeme",
                "change_me_in_production",
                "change_me_to_a_long_random_string",
                "secret",
            }
            if self.SECRET_KEY in placeholders or len(self.SECRET_KEY) < 32:
                raise ValueError(
                    "SECRET_KEY must be a unique >=32-character secret when API_ENV=production."
                )
        return self


settings = Settings()
