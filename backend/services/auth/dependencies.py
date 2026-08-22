from fastapi import Header

from .auth_service import AuthService, AuthenticationError


def build_current_user_dependency(auth_service: AuthService, optional: bool = False):
    def get_current_user(authorization: str | None = Header(default=None)):
        if not authorization:
            if optional:
                return None
            raise AuthenticationError("Authorization is required")
        scheme, separator, token = authorization.partition(" ")
        if scheme.lower() != "bearer" or not separator or not token.strip():
            raise AuthenticationError("Authorization header is malformed")
        user_id = auth_service.decode_access_token(token.strip())
        return auth_service.get_user_by_id(user_id)

    return get_current_user