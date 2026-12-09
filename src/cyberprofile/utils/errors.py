"""Exception hierarchy. Every error shown to the user derives from :class:`CyberProfileError`."""

from __future__ import annotations


class CyberProfileError(Exception):
    """Base class for expected, user-presentable errors."""


class ValidationError(CyberProfileError):
    """User input failed validation."""


class AuthorizationError(CyberProfileError):
    """An action was blocked because it is not confirmed or is outside the authorized scope."""


class NetworkError(CyberProfileError):
    """A network request (DNS, HTTP, TLS, ...) failed."""


class StorageError(CyberProfileError):
    """Reading or writing local files / the database failed."""


class DependencyError(CyberProfileError):
    """A required external tool or library is missing."""


class ScanError(CyberProfileError):
    """An Nmap scan failed or produced unusable output."""
