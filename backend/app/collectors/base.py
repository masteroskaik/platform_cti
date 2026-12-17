"""Socle commun des connecteurs de collecte (synchrones : lancés par GitHub Actions ou en tâche de fond)."""
from __future__ import annotations

import re
import time
from abc import ABC, abstractmethod
from dataclasses import dataclass, field

import httpx
import psycopg
from psycopg.rows import tuple_row

from app.config import Settings

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


@dataclass
class CollectResult:
    fetched: int = 0
    new: int = 0
    updated: int = 0
    truncated: bool = False
    details: dict = field(default_factory=dict)


class BaseConnector(ABC):
    name: str
    required_key: str | None = None  # nom du paramètre de configuration qui contient la clé d'API obligatoire
    heavy = False  # True : collecte lourde, réservée à GitHub Actions / ligne de commande
    retry_statuses: tuple[int, ...] = (429, 500, 502, 503, 504)
    max_attempts = 3
    backoff_seconds = 5.0

    def __init__(self, source: dict, settings: Settings, client: httpx.Client | None = None, job_id: int | None = None) -> None:
        self.source = source
        self.settings = settings
        self.job_id = job_id
        self.requests_made = 0
        self.client = client or httpx.Client(timeout=60, headers={"User-Agent": "cti-platform-pfe/0.1"})

    @abstractmethod
    def run(self, conn: psycopg.Connection) -> CollectResult: ...

    @property
    def config(self) -> dict:
        return self.source.get("config") or {}

    def request_json(
        self, method: str, url: str, *, params: dict | None = None, headers: dict | None = None,
        json: dict | None = None, timeout: float | None = None,
    ) -> dict | list:
        last_error: Exception | None = None
        extra = {"timeout": timeout} if timeout else {}
        for attempt in range(1, self.max_attempts + 1):
            self.requests_made += 1
            try:
                response = self.client.request(method, url, params=params, headers=headers, json=json, **extra)
                if response.status_code in self.retry_statuses:
                    last_error = RuntimeError(f"HTTP {response.status_code} depuis {self.name}")
                else:
                    response.raise_for_status()
                    return response.json()
            except httpx.TransportError as exc:
                last_error = exc
            time.sleep(self.backoff_seconds * attempt)
        raise RuntimeError(f"Source {self.name} indisponible après {self.max_attempts} tentatives : {last_error}")

    def get_json(self, url: str, params: dict | None = None, headers: dict | None = None, timeout: float | None = None):
        return self.request_json("GET", url, params=params, headers=headers, timeout=timeout)

    @staticmethod
    def existing_cve_ids(conn: psycopg.Connection, cve_ids: list[str]) -> set[str]:
        with conn.cursor(row_factory=tuple_row) as cur:
            cur.execute("SELECT cve_id FROM vulnerabilities WHERE cve_id = ANY(%s)", (cve_ids,))
            return {r[0] for r in cur.fetchall()}
