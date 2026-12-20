"""Typed errors for the Gmail inbox feature."""


class GmailInboxError(Exception):
    """Base error for the gmail_inbox package."""


class AuthError(GmailInboxError):
    """OAuth or session error."""


class AuthExpired(AuthError):
    """Stored token is missing, expired, or rejected by Google."""


class ScopeDenied(AuthError):
    """Granted scopes did not match the required read-only scope."""


class TokenRevocationFailed(AuthError):
    """Token revocation could not be confirmed."""


class FetchError(GmailInboxError):
    """Base error for Gmail fetch operations."""


class FetchTimeout(FetchError):
    """A Gmail HTTP request timed out."""


class GmailUnavailable(FetchError):
    """Gmail returned a transient or non-auth error."""