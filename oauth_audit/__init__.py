"""oauth-audit: OAuth 2.0 / OIDC misconfiguration auditor (stdlib only)."""

__version__ = "0.1.0"

from .checks.authorization import check_authorization_url
from .checks.discovery import check_discovery
from .checks.token_endpoint import analyze_token_response
from .models import Finding

__all__ = [
    "__version__",
    "Finding",
    "analyze_token_response",
    "check_authorization_url",
    "check_discovery",
]
