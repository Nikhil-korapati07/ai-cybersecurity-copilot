# Live Security Events

Authenticated URL analyses continue through the existing `/analyze-url` pipeline and risk engine. After the result is computed, the backend builds one `security_event` from that risk result, stores it within the user’s existing `security_analyses` record, then broadcasts the same payload to sockets authenticated as that user. Anonymous analyses remain unchanged and do not create persisted or live user events.

## WebSocket

Connect to `/ws/security-events` using the same backend origin as the API. The browser `Origin` must match an entry in `CORS_ORIGINS`. After connecting, send the existing JWT in the first frame:

```json
{"type":"authenticate","token":"<JWT>"}
```

A successful authentication receives `{"type":"ready"}`. The client may send `{"type":"ping"}` and receives `{"type":"pong"}`. Invalid tokens are closed with code `4401`; disallowed origins use `4403`. The server unregisters disconnected clients. The endpoint uses the existing `AuthService`; it does not introduce a second authentication mechanism.

## Event payload

```json
{
  "event_id": "<analysis event UUID>",
  "event_type": "SUSPICIOUS_SITE",
  "severity": "MEDIUM",
  "risk_score": 35,
  "verdict": "SUSPICIOUS",
  "url": "https://example.com/path",
  "domain": "example.com",
  "timestamp": "2026-09-29T12:00:00+00:00",
  "source": "risk_engine",
  "reasons": ["Existing risk-engine explanation"]
}
```

The `user_id` is used internally for routing and persistence, but is not sent to clients. The event verdict, score, and severity are copied from the existing risk result; the event layer does not calculate risk.

## Persistence and duplicates

The event is embedded in the existing user-scoped `security_analyses` document as `security_event`; no new collection, migration, or infrastructure service is required. Existing `/auth/history` remains the retrieval interface. Identical user/URL/verdict/score events are broadcast once within a 10-second window in the in-process hub; normal analysis persistence and API responses are not deduplicated.

## Dashboard client

`AuthProvider` owns one WebSocket per authenticated session. It authenticates with the existing JWT, validates frames, keeps at most 50 recent live events, and retries unexpected disconnects with capped exponential backoff. Logout and provider teardown close the socket and cancel pending retries. The existing activity panel merges live events with REST history by event/analysis ID, so the dashboard remains usable when WebSockets are unavailable.

## Run and test

Start the backend with the existing app command, then run the React app as usual. Sign in to the dashboard and open the activity panel. Extension scans are attributed only when the extension is separately signed in with the same account; anonymous extension scans remain anonymous.

Focused backend tests:

```powershell
.\backend\.venv\Scripts\python.exe -m pytest backend/tests/test_security_events.py -q
```
