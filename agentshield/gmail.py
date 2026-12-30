"""Google OAuth and Gmail API client for user-initiated email screening."""
from __future__ import annotations

import base64
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass
from email import message_from_bytes
from email.header import decode_header, make_header
from email.policy import default
from email.utils import parseaddr
from html.parser import HTMLParser
from typing import Any

from cryptography.fernet import Fernet, InvalidToken

from database.database import Database

GMAIL_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
OAUTH_AUTHORIZE_URL = "https://accounts.google.com/o/oauth2/v2/auth"
OAUTH_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
OAUTH_STATE_TTL_SECONDS = 600
MAX_EMAIL_BODY_CHARS = 100_000


class GmailIntegrationError(RuntimeError):
    """Expected Gmail configuration, OAuth, or API failure."""

    def __init__(self, message: str, *, status_code: int = 502) -> None:
        super().__init__(message)
        self.status_code = status_code


@dataclass(frozen=True)
class GmailMessage:
    message_id: str
    subject: str
    sender: str
    date: str
    snippet: str
    body: str = ""

    def list_payload(self) -> dict[str, str]:
        return {
            "id": self.message_id,
            "subject": self.subject,
            "from": self.sender,
            "date": self.date,
            "snippet": self.snippet,
        }


class _TextExtractor(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.parts: list[str] = []

    def handle_data(self, data: str) -> None:
        self.parts.append(data)


class GmailService:
    """Per-user Gmail OAuth and read-only API operations."""

    def __init__(self, db: Database) -> None:
        self.db = db

    @property
    def client_id(self) -> str:
        return os.getenv("GOOGLE_CLIENT_ID", "").strip()

    @property
    def client_secret(self) -> str:
        return os.getenv("GOOGLE_CLIENT_SECRET", "").strip()

    @property
    def redirect_uri(self) -> str:
        return os.getenv(
            "GOOGLE_REDIRECT_URI", "http://localhost:8000/api/gmail/oauth/callback"
        ).strip()

    def _cipher(self) -> Fernet:
        key = os.getenv("GMAIL_TOKEN_ENCRYPTION_KEY", "").strip()
        if not key:
            raise GmailIntegrationError(
                "GMAIL_TOKEN_ENCRYPTION_KEY is not configured.", status_code=503
            )
        try:
            return Fernet(key.encode("ascii"))
        except (ValueError, UnicodeEncodeError) as exc:
            raise GmailIntegrationError(
                "GMAIL_TOKEN_ENCRYPTION_KEY is not a valid Fernet key.", status_code=503
            ) from exc

    def _require_oauth_config(self) -> None:
        if not self.client_id or not self.client_secret:
            raise GmailIntegrationError(
                "Google OAuth is not configured on the backend.", status_code=503
            )
        self._cipher()

    def build_authorization_url(self, user_id: str) -> str:
        self._require_oauth_config()
        state = base64.urlsafe_b64encode(os.urandom(32)).decode("ascii").rstrip("=")
        self.db.create_gmail_oauth_state(
            state, user_id, int(time.time()) + OAUTH_STATE_TTL_SECONDS
        )
        params = {
            "client_id": self.client_id,
            "redirect_uri": self.redirect_uri,
            "response_type": "code",
            "scope": GMAIL_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "true",
            "state": state,
        }
        return f"{OAUTH_AUTHORIZE_URL}?{urllib.parse.urlencode(params)}"

    def consume_authorization_state(self, state: str) -> str | None:
        if not state or len(state) > 256:
            return None
        return self.db.consume_gmail_oauth_state(state, int(time.time()))

    @staticmethod
    def _request_json(
        url: str, *, method: str = "GET", data: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> dict[str, Any]:
        request = urllib.request.Request(
            url, data=data, headers=headers or {}, method=method
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                payload = response.read(2_000_001)
        except urllib.error.HTTPError as exc:
            status = exc.code
            if status in {401, 403}:
                raise GmailIntegrationError(
                    "Google rejected the Gmail authorization; reconnect the account.",
                    status_code=401,
                ) from exc
            raise GmailIntegrationError(
                f"Google API request failed with status {status}.", status_code=502
            ) from exc
        except (urllib.error.URLError, TimeoutError) as exc:
            raise GmailIntegrationError(
                "Could not reach Google APIs.", status_code=502
            ) from exc
        if len(payload) > 2_000_000:
            raise GmailIntegrationError("Google API response exceeded the size limit.")
        try:
            decoded = json.loads(payload)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise GmailIntegrationError("Google API returned invalid JSON.") from exc
        if not isinstance(decoded, dict):
            raise GmailIntegrationError("Google API returned an invalid response.")
        return decoded

    def complete_authorization(self, user_id: str, code: str) -> str:
        self._require_oauth_config()
        form = urllib.parse.urlencode(
            {
                "code": code,
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "redirect_uri": self.redirect_uri,
                "grant_type": "authorization_code",
            }
        ).encode("utf-8")
        token_data = self._request_json(
            OAUTH_TOKEN_URL,
            method="POST",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        refresh_token = token_data.get("refresh_token")
        access_token = token_data.get("access_token")
        if not isinstance(refresh_token, str) or not refresh_token or not isinstance(access_token, str):
            raise GmailIntegrationError(
                "Google did not return the required OAuth tokens; try connecting again.",
                status_code=502,
            )
        profile = self._request_json(
            f"{GMAIL_API_BASE}/profile",
            headers={"Authorization": f"Bearer {access_token}"},
        )
        email_address = profile.get("emailAddress")
        if not isinstance(email_address, str) or not email_address:
            raise GmailIntegrationError("Google did not return an account email address.")
        encrypted = self._cipher().encrypt(refresh_token.encode("utf-8")).decode("ascii")
        self.db.save_gmail_connection(user_id, email_address, encrypted)
        return email_address

    def connection_status(self, user_id: str) -> dict[str, Any]:
        row = self.db.get_gmail_connection(user_id)
        return {
            "connected": row is not None,
            "email": row["email_address"] if row else None,
        }

    def disconnect(self, user_id: str) -> bool:
        return self.db.delete_gmail_connection(user_id)

    def _access_token(self, user_id: str) -> str:
        self._require_oauth_config()
        row = self.db.get_gmail_connection(user_id)
        if row is None:
            raise GmailIntegrationError("Connect a Gmail account first.", status_code=409)
        try:
            refresh_token = self._cipher().decrypt(
                row["encrypted_refresh_token"].encode("ascii")
            ).decode("utf-8")
        except (InvalidToken, UnicodeDecodeError, ValueError) as exc:
            raise GmailIntegrationError(
                "Stored Gmail credentials could not be decrypted; reconnect the account.",
                status_code=503,
            ) from exc
        form = urllib.parse.urlencode(
            {
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "refresh_token": refresh_token,
                "grant_type": "refresh_token",
            }
        ).encode("utf-8")
        token_data = self._request_json(
            OAUTH_TOKEN_URL,
            method="POST",
            data=form,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
        )
        access_token = token_data.get("access_token")
        if not isinstance(access_token, str) or not access_token:
            raise GmailIntegrationError("Google did not return an access token.")
        return access_token

    def _gmail_get(self, user_id: str, path: str, access_token: str | None = None) -> dict[str, Any]:
        token = access_token or self._access_token(user_id)
        return self._request_json(
            f"{GMAIL_API_BASE}/{path}",
            headers={"Authorization": f"Bearer {token}"},
        )

    def list_messages(self, user_id: str, limit: int = 20) -> list[GmailMessage]:
        access_token = self._access_token(user_id)
        list_data = self._gmail_get(
            user_id,
            f"messages?{urllib.parse.urlencode({'maxResults': min(max(limit, 1), 30), 'q': 'in:inbox'})}",
            access_token,
        )
        items = list_data.get("messages") or []
        messages: list[GmailMessage] = []
        for item in items:
            if not isinstance(item, dict) or not isinstance(item.get("id"), str):
                continue
            metadata = self._gmail_get(
                user_id,
                "messages/"
                + urllib.parse.quote(item["id"], safe="")
                + "?"
                + urllib.parse.urlencode(
                    {
                        "format": "metadata",
                        "metadataHeaders": ["From", "Subject", "Date"],
                    },
                    doseq=True,
                ),
                access_token,
            )
            headers = {
                str(header.get("name", "")).lower(): self._decode_header(
                    str(header.get("value", ""))
                )
                for header in (metadata.get("payload") or {}).get("headers", [])
                if isinstance(header, dict)
            }
            messages.append(
                GmailMessage(
                    message_id=item["id"],
                    subject=headers.get("subject", "(no subject)"),
                    sender=headers.get("from", ""),
                    date=headers.get("date", ""),
                    snippet=str(metadata.get("snippet", ""))[:500],
                )
            )
        return messages

    def get_message(self, user_id: str, message_id: str) -> GmailMessage:
        if not message_id or len(message_id) > 256 or any(ord(char) < 32 for char in message_id):
            raise GmailIntegrationError("Invalid Gmail message ID.", status_code=400)
        data = self._gmail_get(
            user_id,
            "messages/" + urllib.parse.quote(message_id, safe="") + "?format=raw",
        )
        raw = data.get("raw")
        if not isinstance(raw, str):
            raise GmailIntegrationError("Gmail did not return the selected message.")
        try:
            raw_bytes = base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4))
            parsed = message_from_bytes(raw_bytes, policy=default)
        except (ValueError, TypeError) as exc:
            raise GmailIntegrationError("Gmail returned an unreadable message.") from exc

        plain_parts: list[str] = []
        html_parts: list[str] = []
        for part in parsed.walk():
            if part.is_multipart():
                continue
            content_type = part.get_content_type()
            if content_type not in {"text/plain", "text/html"}:
                continue
            try:
                content = part.get_content()
            except (LookupError, UnicodeDecodeError):
                continue
            if not isinstance(content, str):
                continue
            (plain_parts if content_type == "text/plain" else html_parts).append(content)
        body = "\n".join(plain_parts)
        if not body and html_parts:
            extractor = _TextExtractor()
            extractor.feed("\n".join(html_parts))
            body = " ".join(" ".join(extractor.parts).split())
        body = body[:MAX_EMAIL_BODY_CHARS]
        sender = parseaddr(self._decode_header(str(parsed.get("From", ""))))[1]
        return GmailMessage(
            message_id=message_id,
            subject=self._decode_header(str(parsed.get("Subject", ""))) or "(no subject)",
            sender=sender,
            date=self._decode_header(str(parsed.get("Date", ""))),
            snippet=str(data.get("snippet", ""))[:500],
            body=body,
        )

    @staticmethod
    def _decode_header(value: str) -> str:
        try:
            return str(make_header(decode_header(value)))
        except (LookupError, UnicodeDecodeError, ValueError):
            return value
