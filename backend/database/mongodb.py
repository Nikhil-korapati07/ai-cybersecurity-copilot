import logging

try:
    import certifi
except ImportError:
    certifi = None

from pymongo import ASCENDING, DESCENDING, MongoClient
from pymongo.errors import PyMongoError


LOGGER = logging.getLogger(__name__)


class DatabaseNotConfiguredError(RuntimeError):
    pass


class MongoDatabase:
    def __init__(self, uri: str, database_name: str, server_selection_timeout_ms: int):
        self.uri = uri
        self.database_name = database_name
        self.server_selection_timeout_ms = server_selection_timeout_ms
        self.client = None
        self.database = None
        self.status = "not_configured" if not uri else "unavailable"

    def connect(self):
        if not self.uri:
            self.status = "not_configured"
            raise DatabaseNotConfiguredError("MongoDB is not configured")
        if self.database is not None:
            return self.database

        try:
            client_kwargs = {
                "serverSelectionTimeoutMS": self.server_selection_timeout_ms,
            }
            if certifi is not None:
                client_kwargs["tlsCAFile"] = certifi.where()

            self.client = MongoClient(
                self.uri,
                **client_kwargs,
            )
            self.client.admin.command("ping")
            self.database = self.client[self.database_name]
            self.database["users"].create_index(
                [("email", ASCENDING)],
                unique=True,
                name="users_email_unique",
            )
            self.database["security_analyses"].create_index(
                [("user_id", ASCENDING), ("created_at", DESCENDING)],
                name="security_analyses_user_created",
            )
            self.status = "connected"
            return self.database
        except PyMongoError as error:
            self.status = "unavailable"
            LOGGER.warning("MongoDB connection unavailable: %s", type(error).__name__)
            self.close()
            try:
                from services.auth.auth_service import DatabaseUnavailableError
            except ImportError:
                from ..services.auth.auth_service import DatabaseUnavailableError

            raise DatabaseUnavailableError("Database is unavailable") from error

    def collection(self, name: str):
        return self.connect()[name]

    def health_status(self) -> str:
        if not self.uri:
            self.status = "not_configured"
            return self.status
        try:
            self.connect()
        except (DatabaseNotConfiguredError, RuntimeError):
            pass
        return self.status

    def close(self):
        if self.client is not None:
            self.client.close()
        self.client = None
        self.database = None
