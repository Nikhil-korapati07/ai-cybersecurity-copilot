from datetime import datetime, timedelta, timezone
import re
from typing import Any

import jwt
from bson import ObjectId
from pymongo.errors import DuplicateKeyError, PyMongoError

try:
    from database import DatabaseNotConfiguredError
except ModuleNotFoundError:
    from ...database import DatabaseNotConfiguredError

from .password import hash_password, verify_password


class AuthenticationError(RuntimeError):
    pass


class DatabaseUnavailableError(RuntimeError):
    pass


class InvalidTokenError(AuthenticationError):
    pass


class TokenExpiredError(AuthenticationError):
    pass


class UserAlreadyExistsError(RuntimeError):
    pass


class UserNotFoundError(RuntimeError):
    pass


class InvalidEmailError(ValueError):
    pass


class WeakPasswordError(ValueError):
    pass


class AuthService:
    def __init__(self, database, jwt_secret: str, algorithm: str, expires_minutes: int):
        self.database = database
        self.jwt_secret = jwt_secret
        self.algorithm = algorithm
        self.expires_minutes = expires_minutes

    @property
    def configured(self) -> bool:
        return bool(self.jwt_secret)

    @staticmethod
    def normalize_email(email: str) -> str:
        return email.strip().lower()

    @staticmethod
    def validate_credentials(email: str, password: str) -> str:
        normalized_email = AuthService.normalize_email(email)
        if not re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", normalized_email):
            raise InvalidEmailError("Email address is invalid")
        if len(password) < 8:
            raise WeakPasswordError("Password must be at least 8 characters")
        return normalized_email

    @staticmethod
    def safe_user(user: dict) -> dict:
        created_at = user.get("created_at")
        if isinstance(created_at, datetime):
            created_at = created_at.astimezone(timezone.utc).isoformat()
        return {
            "id": str(user["_id"]),
            "email": user["email"],
            "full_name": user.get("full_name"),
            "created_at": str(created_at),
        }

    def _users(self):
        try:
            return self.database.collection("users")
        except DatabaseNotConfiguredError:
            raise
        except Exception as error:
            raise DatabaseUnavailableError("Database is unavailable") from error

    def register(self, email: str, password: str, full_name: str | None = None) -> dict:
        normalized_email = self.validate_credentials(email, password)
        normalized_name = (full_name or "").strip()
        now = datetime.now(timezone.utc)
        document = {
            "email": normalized_email,
            "password_hash": hash_password(password),
            "full_name": normalized_name or None,
            "created_at": now,
            "updated_at": now,
        }
        try:
            result = self._users().insert_one(document)
        except DuplicateKeyError as error:
            raise UserAlreadyExistsError("User already exists") from error
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        document["_id"] = result.inserted_id
        return self.safe_user(document)

    def authenticate(self, email: str, password: str) -> dict:
        normalized_email = self.normalize_email(email)
        try:
            user = self._users().find_one({"email": normalized_email})
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        if not user or not verify_password(password, user.get("password_hash", "")):
            raise AuthenticationError("Invalid credentials")
        return user

    def create_access_token(self, user: dict) -> str:
        if not self.configured:
            raise DatabaseUnavailableError("Authentication is not configured")
        expires = datetime.now(timezone.utc) + timedelta(minutes=self.expires_minutes)
        return jwt.encode(
            {"sub": str(user["_id"]), "exp": expires},
            self.jwt_secret,
            algorithm=self.algorithm,
        )

    def decode_access_token(self, token: str) -> str:
        if not self.configured:
            raise DatabaseUnavailableError("Authentication is not configured")
        try:
            payload = jwt.decode(token, self.jwt_secret, algorithms=[self.algorithm])
        except jwt.ExpiredSignatureError as error:
            raise TokenExpiredError("Token has expired") from error
        except jwt.InvalidTokenError as error:
            raise InvalidTokenError("Token is invalid") from error

        subject = payload.get("sub")
        if not isinstance(subject, str) or not ObjectId.is_valid(subject):
            raise InvalidTokenError("Token is invalid")
        return subject

    def get_user_by_id(self, user_id: str) -> dict:
        if not ObjectId.is_valid(user_id):
            raise UserNotFoundError("User not found")
        try:
            user = self._users().find_one({"_id": ObjectId(user_id)})
        except PyMongoError as error:
            raise DatabaseUnavailableError("Database is unavailable") from error
        if not user:
            raise UserNotFoundError("User not found")
        return user