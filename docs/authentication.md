# Authentication and MongoDB

Phase 4 adds optional MongoDB persistence and JWT authentication. MongoDB and authentication configuration are loaded from the repository `.env` file; the real `.env` file is never committed.

## Configuration

```text
MONGODB_URI=mongodb+srv://<username>:<password>@<cluster>/<database>
MONGODB_DATABASE=cyber_copilot
MONGODB_SERVER_SELECTION_TIMEOUT_MS=1500
JWT_SECRET_KEY=<generate-a-strong-secret>
JWT_ALGORITHM=HS256
JWT_ACCESS_TOKEN_EXPIRE_MINUTES=60
```

`MONGODB_URI` and `JWT_SECRET_KEY` are required for persistence and authentication. The application still starts without them so anonymous analysis remains available. MongoDB connections use bounded server-selection, connection, and socket timeouts.

## Authentication

- `POST /auth/register` accepts an email and password of at least eight characters.
- `POST /auth/login` returns a JWT bearer token and safe user information.
- `GET /auth/me` requires `Authorization: Bearer <token>`.
- `GET /auth/history` requires authentication and supports `limit` and `offset` pagination.
- `WS /ws/security-events` requires the same JWT in its first JSON frame: `{"type":"authenticate","token":"<JWT>"}`. The server also checks the browser `Origin` against `CORS_ORIGINS`; it sends a `{"type":"ready"}` frame after authentication.

Passwords are hashed with Argon2id through `argon2-cffi`. Passwords, password hashes, JWT secrets, and tokens are not returned in API responses.

## Analysis behavior

Anonymous `POST /analyze-url` continues to perform local ML, threat intelligence, and deterministic risk analysis without persistence. An authenticated request to the same endpoint stores a user-scoped record in `security_analyses`. History queries always derive `user_id` from the verified JWT; client-supplied user IDs cannot override ownership.

Authenticated URL analyses also store their user-scoped `security_event` payload inside that analysis record and broadcast it only to WebSocket clients authenticated as the same user. Anonymous scans are not persisted or broadcast. Repeated identical user/URL/verdict/score events are suppressed from the live stream for 10 seconds; analysis history writes are unchanged.

## Collections and indexes

The application uses `users` and `security_analyses`. It creates a unique index on normalized user email and a compound index on `security_analyses.user_id` plus descending `created_at`.

## Failure behavior

Missing MongoDB configuration reports `DATABASE_NOT_CONFIGURED`; connection failures report `DATABASE_UNAVAILABLE`. Anonymous URL analysis does not require MongoDB. Authenticated persistence is never reported as successful when the database write fails.