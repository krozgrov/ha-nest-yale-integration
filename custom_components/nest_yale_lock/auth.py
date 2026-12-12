import aiohttp
import asyncio
import urllib.parse
import logging
from .const import (
    API_TIMEOUT_SECONDS,
    TOKEN_URL,
    CLIENT_ID,
    CLIENT_ID_FT,
    USER_AGENT_STRING,
    PRODUCTION_HOSTNAME,
    API_AUTH_FAIL_RETRY_DELAY_SECONDS,
    parse_cookies,
)

_LOGGER = logging.getLogger(__name__)


class SessionExpired(ValueError):
    """Google explicitly reported that the browser session ended."""


class TokenUnavailable(Exception):
    """The token exchange failed without evidence of an expired session."""


async def _read_token_response(response, provider, key):
    """Return validated token data without exposing response bodies in errors."""
    status = response.status
    if status != 200 and not (provider == "Google" and status in (400, 401, 403)):
        raise TokenUnavailable(f"{provider} HTTP {status}")
    try:
        data = await response.json()
    except (ValueError, aiohttp.ClientError):
        raise TokenUnavailable(f"{provider} HTTP {status}, unreadable response") from None
    if not isinstance(data, dict):
        raise TokenUnavailable(f"{provider} HTTP {status}, unexpected response")
    if provider == "Google" and not data.get(key):
        if data.get("error") == "USER_LOGGED_OUT" or "No active session" in str(data.get("detail", "")):
            raise SessionExpired("Google reported no active session")
    if status != 200 or not isinstance(data.get(key), str) or not data[key].strip():
        raise TokenUnavailable(f"{provider} HTTP {status}, missing token")
    return data


class NestAuthenticator:
    """Handles authentication with Google for Nest integration."""

    def __init__(self, issue_token, api_key, cookies):
        self.issue_token = issue_token
        self.api_key = api_key
        if isinstance(cookies, str):
            self.cookies = parse_cookies(cookies)
        elif isinstance(cookies, dict):
            self.cookies = cookies
        else:
            _LOGGER.warning(f"Invalid cookies type: {type(cookies)}. Defaulting to empty dict.")
            self.cookies = {}
        self.access_token = None
        # also capture id_token from Google response
        self.id_token = None
        _LOGGER.debug("NestAuthenticator initialized")

    @staticmethod
    def generate_token(ft=False):
        """Generate OAuth URL for user authorization."""
        data = {
            "access_type": "offline",
            "response_type": "code",
            "scope": "openid profile email https://www.googleapis.com/auth/nest-account",
            "redirect_uri": "urn:ietf:wg:oauth:2.0:oob",
            "client_id": CLIENT_ID_FT if ft else CLIENT_ID
        }
        return f"https://accounts.google.com/o/oauth2/auth/oauthchooseaccount?{urllib.parse.urlencode(data)}"

    async def get_refresh_token(self, code, ft=False):
        """Exchange authorization code for a refresh token."""
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS)) as session:
            headers = {
                "Content-Type": "application/x-www-form-urlencoded",
                "User-Agent": USER_AGENT_STRING
            }
            data = {
                "code": code,
                "redirect_uri": "urn:ietf:wg:oauth:2.0:oob",
                "client_id": CLIENT_ID_FT if ft else CLIENT_ID,
                "grant_type": "authorization_code"
            }
            try:
                async with session.post(TOKEN_URL, headers=headers, data=data) as response:
                    result = await response.json()
                    if "refresh_token" in result:
                        return result["refresh_token"]
                    else:
                        raise ValueError(f"Error retrieving refresh token: {result.get('error_description', result)}")
            except Exception as e:
                _LOGGER.error(f"Failed to get refresh token: {e}")
                return None

    async def authenticate(self, session=None):
        """Perform authentication and get an access token using Google OAuth."""
        _LOGGER.debug("Running updated authenticate method in auth.py")
        headers = {
            "Sec-Fetch-Mode": "cors",
            "User-Agent": USER_AGENT_STRING,
            "X-Requested-With": "XmlHttpRequest",
            "Referer": "https://accounts.google.com/o/oauth2/iframe"
        }

        # Validate or create session
        if session is None or not isinstance(session, aiohttp.ClientSession):
            _LOGGER.warning("Received invalid session, creating a new one")
            session = aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS))
            own_session = True
        else:
            _LOGGER.debug("Using provided session")
            own_session = False

        try:
            for attempt in range(3):
                try:
                    provider = "Google"
                    async with session.get(
                        self.issue_token,
                        headers=headers,
                        cookies=self.cookies,
                        timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS),
                    ) as resp:
                        google_data = await _read_token_response(resp, provider, "access_token")
                    google_token = google_data["access_token"]
                    provider = "Nest"
                    nest_url = "https://nestauthproxyservice-pa.googleapis.com/v1/issue_jwt"
                    nest_headers = {
                        "Authorization": f"Bearer {google_token}",
                        "User-Agent": USER_AGENT_STRING,
                        "Referer": f"https://{PRODUCTION_HOSTNAME['api_hostname']}"
                    }
                    if self.api_key:
                        nest_headers["x-goog-api-key"] = self.api_key

                    nest_data = {
                        "embed_google_oauth_access_token": True,
                        "expire_after": "3600s",
                        "google_oauth_access_token": google_token,
                        "policy_id": "authproxy-oauth-policy"
                    }

                    _LOGGER.debug("Exchanging Google token for Nest JWT at %s", nest_url)
                    async with session.post(
                        nest_url,
                        headers=nest_headers,
                        json=nest_data,
                        timeout=aiohttp.ClientTimeout(total=API_TIMEOUT_SECONDS)
                    ) as nest_resp:
                        result = await _read_token_response(nest_resp, provider, "jwt")
                    self.access_token = result["jwt"]
                    self.id_token = google_data.get("id_token")
                    return {
                        "access_token": self.access_token,
                        "id_token": self.id_token,
                        "userid": "unknown",
                        "urls": {"transport_url": f"https://{PRODUCTION_HOSTNAME['api_hostname']}"},
                    }
                except SessionExpired:
                    raise
                except (TokenUnavailable, aiohttp.ClientError, asyncio.TimeoutError, ValueError) as err:
                    # Network exceptions can contain the full issueToken URL.
                    reason = str(err) if isinstance(err, TokenUnavailable) else f"{provider} {type(err).__name__}"
                    if attempt == 2:
                        raise TokenUnavailable(reason) from None
                    delay = API_AUTH_FAIL_RETRY_DELAY_SECONDS * 2**attempt
                    _LOGGER.warning("Token exchange failed (%s), retrying in %ss", reason, delay)
                    await asyncio.sleep(delay)
        finally:
            if own_session:
                await session.close()
