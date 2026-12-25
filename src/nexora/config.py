from dataclasses import dataclass, field
import os
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PROFILES = ("core", "soc", "hardening", "pentest", "grc", "integrated")

@dataclass(frozen=True)
class Settings:
    profile: str = "core"
    db_enabled: bool = False
    db_host: str = "127.0.0.1"
    db_port: int = 5432
    db_name: str = "nexora_dev"
    db_user: str = "nexora_app"
    db_password: str = field(default="", repr=False)

    @classmethod
    def from_env(cls):
        profile = os.environ.get("NEXORA_PROFILE", "core")
        if profile not in PROFILES:
            raise ValueError("Invalid NEXORA_PROFILE")
        return cls(profile=profile, db_enabled=os.environ.get("NEXORA_DB_ENABLED") == "1",
                   db_host=os.environ.get("NEXORA_DB_HOST", "127.0.0.1"),
                   db_port=int(os.environ.get("NEXORA_DB_PORT", "5432")),
                   db_name=os.environ.get("NEXORA_DB_NAME", "nexora_dev"),
                   db_user=os.environ.get("NEXORA_DB_USER", "nexora_app"),
                   db_password=os.environ.get("NEXORA_DB_PASSWORD", ""))
