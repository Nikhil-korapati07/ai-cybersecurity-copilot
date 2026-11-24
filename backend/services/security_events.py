import asyncio
import time
from collections import defaultdict
from datetime import datetime, timezone
from urllib.parse import urlparse

from fastapi import WebSocket


DUPLICATE_WINDOW_SECONDS = 10
MAX_RECENT_EVENTS = 4096


class SecurityEventHub:
    def __init__(self):
        self._clients: dict[str, set[WebSocket]] = defaultdict(set)
        self._recent: dict[tuple[str, str, str, int | None], float] = {}
        self._lock = asyncio.Lock()

    async def connect(self, user_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            self._clients[user_id].add(websocket)

    async def disconnect(self, user_id: str, websocket: WebSocket) -> None:
        async with self._lock:
            clients = self._clients.get(user_id)
            if clients is None:
                return
            clients.discard(websocket)
            if not clients:
                self._clients.pop(user_id, None)

    @staticmethod
    def _dedupe_key(event: dict):
        user_id = event.get("user_id")
        if not isinstance(user_id, str) or not user_id:
            return None

        try:
            raw_score = event.get("risk_score")
            score = int(raw_score) if raw_score is not None else None
            subject = str(event.get("url") or event.get("subject") or "")
            verdict = str(event["verdict"])
        except (KeyError, TypeError, ValueError):
            return None
        if not subject:
            return None
        return user_id, subject, verdict, score

    async def reserve(self, event: dict) -> bool:
        dedupe_key = self._dedupe_key(event)
        if dedupe_key is None:
            return False
        now = time.monotonic()
        async with self._lock:
            self._recent = {
                key: timestamp
                for key, timestamp in self._recent.items()
                if now - timestamp < DUPLICATE_WINDOW_SECONDS
            }
            previous = self._recent.get(dedupe_key)
            if previous is not None and now - previous < DUPLICATE_WINDOW_SECONDS:
                return False
            if len(self._recent) >= MAX_RECENT_EVENTS:
                oldest = min(self._recent, key=self._recent.get)
                self._recent.pop(oldest, None)
            self._recent[dedupe_key] = now
        return True

    async def release(self, event: dict) -> None:
        dedupe_key = self._dedupe_key(event)
        if dedupe_key is None:
            return
        async with self._lock:
            self._recent.pop(dedupe_key, None)

    async def broadcast(self, event: dict) -> int:
        user_id = event.get("user_id")
        if not isinstance(user_id, str) or not user_id:
            return 0
        async with self._lock:
            recipients = tuple(self._clients.get(user_id, ()))

        payload = {key: value for key, value in event.items() if key != "user_id"}
        delivered = 0
        for websocket in recipients:
            try:
                await asyncio.wait_for(websocket.send_json(payload), timeout=3)
                delivered += 1
            except Exception:
                await self.disconnect(user_id, websocket)
        return delivered

    async def publish(self, event: dict) -> int:
        if not await self.reserve(event):
            return 0
        return await self.broadcast(event)

    async def client_count(self, user_id: str | None = None) -> int:
        async with self._lock:
            if user_id is not None:
                return len(self._clients.get(user_id, ()))
            return sum(len(clients) for clients in self._clients.values())


def build_security_event(user_id: str, event_id: str, analysis: dict) -> dict:
    risk = analysis.get("risk") or {}
    verdict = str(risk.get("verdict_category") or "NO_KNOWN_THREAT")
    event_type = {
        "KNOWN_MALICIOUS": "MALICIOUS_SITE",
        "LIKELY_MALICIOUS": "PHISHING_DETECTED",
        "SUSPICIOUS": "SUSPICIOUS_SITE",
        "LOW_RISK": "SAFE_SITE",
        "NO_KNOWN_THREAT": "SAFE_SITE",
    }.get(verdict, "URL_ANALYSIS")
    url = str(analysis.get("url") or "")
    try:
        domain = urlparse(url).hostname
    except ValueError:
        domain = None

    reasons = [
        item.get("message")
        for item in risk.get("reasons", [])
        if isinstance(item, dict) and isinstance(item.get("message"), str)
    ]
    return {
        "event_id": event_id,
        "user_id": user_id,
        "event_type": event_type,
        "severity": str(risk.get("level") or "LOW"),
        "risk_score": int(risk.get("score") or 0),
        "verdict": verdict,
        "url": url,
        "domain": domain,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": "risk_engine",
        "reasons": reasons,
    }


def build_activity_event(
    *,
    user_id: str,
    event_id: str,
    event_type: str,
    severity: str,
    verdict: str,
    subject: str,
    source: str,
    reasons: list[str],
    risk_score: int | None = None,
) -> dict:
    return {
        "event_id": event_id,
        "user_id": user_id,
        "event_type": event_type,
        "severity": severity,
        "risk_score": risk_score,
        "verdict": verdict,
        "url": None,
        "subject": subject,
        "domain": None,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "source": source,
        "reasons": reasons,
    }
