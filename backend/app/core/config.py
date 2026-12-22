"""Application configuration, paths, and runtime settings.

All core analytical and verification features run fully offline without
requiring any external LLM API credentials.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path

BASE_BACKEND_DIR = Path(__file__).resolve().parents[2]
PROJECT_ROOT_DIR = BASE_BACKEND_DIR.parent
SAMPLE_DATA_DIR = PROJECT_ROOT_DIR / "sample_data"


def _parse_bool(value: str | None, default: bool = False) -> bool:
    if value is None:
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _parse_csv(value: str | None, default: list[str]) -> list[str]:
    if not value:
        return default
    return [item.strip() for item in value.split(",") if item.strip()]


@dataclass
class Settings:
    app_name: str = "SENTINEL-X"
    app_subtitle: str = "AI Cybersecurity Research, Recovery & Forensics Agent"
    tagline: str = "Intelligent Security Analysis. Evidence-Based Investigation. Verified Recovery."
    version: str = "1.0.0"
    env: str = field(default_factory=lambda: os.getenv("SENTINEL_ENV", "development"))
    host: str = field(default_factory=lambda: os.getenv("SENTINEL_HOST", "127.0.0.1"))
    port: int = field(default_factory=lambda: int(os.getenv("SENTINEL_PORT", "8000")))
    debug: bool = field(default_factory=lambda: _parse_bool(os.getenv("SENTINEL_DEBUG"), False))

    data_dir: Path = field(
        default_factory=lambda: Path(os.getenv("SENTINEL_DATA_DIR", str(BASE_BACKEND_DIR / "data"))).resolve()
    )
    db_url: str = field(
        default_factory=lambda: os.getenv(
            "SENTINEL_DB_URL", f"sqlite:///{(BASE_BACKEND_DIR / 'data' / 'sentinel_x.db').as_posix()}"
        )
    )
    max_upload_bytes: int = field(
        default_factory=lambda: int(os.getenv("SENTINEL_MAX_UPLOAD_BYTES", str(25 * 1024 * 1024)))
    )
    # Hard safety switch: never execute real host OS recovery commands implicitly.
    allow_real_system_exec: bool = field(
        default_factory=lambda: _parse_bool(os.getenv("SENTINEL_ALLOW_REAL_SYSTEM_EXEC"), False)
    )
    cors_origins: list[str] = field(
        default_factory=lambda: _parse_csv(
            os.getenv("SENTINEL_CORS_ORIGINS"),
            [
                "http://127.0.0.1:5173",
                "http://localhost:5173",
                "http://127.0.0.1:4173",
                "http://localhost:4173",
            ],
        )
    )

    # Optional LLM settings (never required for core functionality)
    llm_enabled: bool = field(default_factory=lambda: _parse_bool(os.getenv("SENTINEL_LLM_ENABLED"), False))
    llm_provider: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_PROVIDER", "none"))
    llm_api_url: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_API_URL", ""))
    llm_api_key: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_API_KEY", ""))
    llm_model: str = field(default_factory=lambda: os.getenv("SENTINEL_LLM_MODEL", ""))

    @property
    def evidence_dir(self) -> Path:
        return self.data_dir / "evidence_store"

    @property
    def reports_dir(self) -> Path:
        return self.data_dir / "reports"

    @property
    def workspace_dir(self) -> Path:
        return self.data_dir / "workspace"

    def ensure_directories(self) -> None:
        self.data_dir.mkdir(parents=True, exist_ok=True)
        self.evidence_dir.mkdir(parents=True, exist_ok=True)
        self.reports_dir.mkdir(parents=True, exist_ok=True)
        self.workspace_dir.mkdir(parents=True, exist_ok=True)

    def public_dict(self) -> dict:
        """Return non-sensitive settings suitable for display in the UI."""
        return {
            "app_name": self.app_name,
            "app_subtitle": self.app_subtitle,
            "tagline": self.tagline,
            "version": self.version,
            "env": self.env,
            "offline_mode": not self.llm_enabled,
            "max_upload_bytes": self.max_upload_bytes,
            "allow_real_system_exec": False,  # Always enforce safe simulation mode in API
            "llm_enabled": self.llm_enabled,
            "llm_provider": self.llm_provider,
            "llm_api_url": self.llm_api_url,
            "llm_model": self.llm_model,
            "llm_api_key_configured": bool(self.llm_api_key),
            "sample_data_available": SAMPLE_DATA_DIR.exists(),
        }


settings = Settings()
settings.ensure_directories()
