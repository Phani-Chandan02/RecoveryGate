"""Application configuration using Pydantic Settings."""
from __future__ import annotations

from pydantic import field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
    )

    # API
    API_ENV: str = "development"
    SECRET_KEY: str = "CHANGE_ME"
    ACCESS_TOKEN_EXPIRE_MINUTES: int = 60
    ALLOWED_ORIGINS: list[str] = ["http://localhost:5173"]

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

    # Velero
    VELERO_NAMESPACE: str = "velero"
    VELERO_BACKUP_STORAGE_LOCATION: str = "default"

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
            return [origin.strip() for origin in v.split(",")]
        return v


settings = Settings()
