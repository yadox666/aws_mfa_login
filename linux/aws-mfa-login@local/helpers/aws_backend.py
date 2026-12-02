#!/usr/bin/env python3
"""Secure AWS profile/session backend for the GNOME AWS MFA Login extension.

This module deliberately uses only the Python standard library. AWS requests use
Signature Version 4 directly, so the extension never needs boto3, the AWS CLI, or
credentials on a command line.

SECURITY NOTES:
- Long-term credentials remain exclusively in ~/.aws/credentials (mode 0600).
- Secrets and session tokens are never returned by the status CLI or written to logs.
- AWS errors are reduced to code/message before reaching the UI.
- All credential writes are atomic and force owner-only permissions.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import configparser
import contextlib
import dataclasses
import datetime as dt
import fcntl
import hashlib
import hmac
import json
import os
import pathlib
import re
import sys
import tempfile
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from typing import Any, Iterable


APP_ID = "aws-mfa-login"
LONG_TERM_SUFFIX = "-long-term"
DEFAULT_REGION = "us-east-1"
EXPIRATION_FORMAT = "%Y-%m-%d %H:%M:%S"
TOKEN_LENGTH = 6
MAX_ATTEMPTS = 3
PLACEHOLDERS = {"AKIA_KEY_HERE", "YOUR_SECRET_HERE", "MFA_ARN_HERE"}

HOME = pathlib.Path.home()
AWS_DIR = HOME / ".aws"
CREDENTIALS_PATH = AWS_DIR / "credentials"
CONFIG_PATH = AWS_DIR / "config"
DEACTIVATED_PATH = AWS_DIR / "credentials.deactivated"

XDG_CONFIG_HOME = pathlib.Path(os.environ.get("XDG_CONFIG_HOME", HOME / ".config"))
XDG_STATE_HOME = pathlib.Path(os.environ.get("XDG_STATE_HOME", HOME / ".local/state"))
APP_CONFIG_DIR = XDG_CONFIG_HOME / APP_ID
APP_STATE_DIR = XDG_STATE_HOME / APP_ID
SETTINGS_PATH = APP_CONFIG_DIR / "settings.json"
METADATA_PATH = APP_STATE_DIR / "metadata.json"
LOG_DIR = APP_STATE_DIR / "logs"


DEFAULT_SETTINGS: dict[str, Any] = {
    "session_duration_seconds": 43_200,
    "key_expiration_days": 365,
    "key_warning_days": 30,
    "extra_key_policy": "prompt",
    "notifications_enabled": True,
    "notifications_lead_minutes": 15,
    "auto_sign_in_on_expire": False,
}

_METADATA_LOCK = threading.Lock()


class AWSMFAError(RuntimeError):
    """User-safe application error."""


class AWSAPIError(AWSMFAError):
    def __init__(self, code: str, message: str, status: int | None = None):
        self.code = code or "AWS error"
        self.status = status
        super().__init__(message or self.code)


def _utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def _iso_z(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def _date_stamp(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime("%Y%m%d")


def _parse_aws_time(value: str) -> dt.datetime:
    normalized = value.strip().replace("Z", "+00:00")
    parsed = dt.datetime.fromisoformat(normalized)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=dt.timezone.utc)
    return parsed.astimezone(dt.timezone.utc)


def parse_expiration(value: str | None) -> dt.datetime | None:
    if not value:
        return None
    try:
        parsed = dt.datetime.strptime(value.strip(), EXPIRATION_FORMAT)
        return parsed.replace(tzinfo=dt.timezone.utc)
    except ValueError:
        try:
            return _parse_aws_time(value)
        except (ValueError, TypeError):
            return None


def expiration_string(value: dt.datetime) -> str:
    return value.astimezone(dt.timezone.utc).strftime(EXPIRATION_FORMAT)


def _local_name(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def _find_text(root: ET.Element, name: str) -> str | None:
    for element in root.iter():
        if _local_name(element.tag) == name and element.text:
            return element.text.strip()
    return None


def _children_named(root: ET.Element, name: str) -> Iterable[ET.Element]:
    return (element for element in root.iter() if _local_name(element.tag) == name)


def _atomic_write(path: pathlib.Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix=f".{path.name}.", dir=path.parent)
    temporary_path = pathlib.Path(temporary)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            handle.write(text)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, mode)
        os.replace(temporary_path, path)
        os.chmod(path, mode)
        directory_fd = os.open(path.parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary_path.unlink(missing_ok=True)


@contextlib.contextmanager
def _file_lock(directory: pathlib.Path, name: str):
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    lock_path = directory / name
    descriptor = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        os.chmod(lock_path, 0o600)
        fcntl.flock(descriptor, fcntl.LOCK_EX)
        yield
    finally:
        fcntl.flock(descriptor, fcntl.LOCK_UN)
        os.close(descriptor)


def credential_file_lock():
    return _file_lock(AWS_DIR, ".aws-mfa-login.lock")


def metadata_file_lock():
    return _file_lock(APP_STATE_DIR, ".metadata.lock")


def _new_ini() -> configparser.RawConfigParser:
    parser = configparser.RawConfigParser(interpolation=None, strict=False)
    parser.optionxform = str.lower
    return parser


def load_ini(path: pathlib.Path) -> configparser.RawConfigParser:
    parser = _new_ini()
    if path.exists():
        try:
            parser.read(path, encoding="utf-8")
        except (configparser.Error, OSError) as error:
            raise AWSMFAError(f"Could not read {path}: {error}") from error
    return parser


def save_ini(parser: configparser.RawConfigParser, path: pathlib.Path) -> None:
    from io import StringIO

    output = StringIO()
    parser.write(output, space_around_delimiters=True)
    _atomic_write(path, output.getvalue(), 0o600)


def load_json(path: pathlib.Path, default: Any) -> Any:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except (FileNotFoundError, json.JSONDecodeError, OSError):
        return default


def save_json(path: pathlib.Path, value: Any) -> None:
    _atomic_write(path, json.dumps(value, indent=2, sort_keys=True) + "\n", 0o600)


def load_settings() -> dict[str, Any]:
    settings = DEFAULT_SETTINGS.copy()
    saved = load_json(SETTINGS_PATH, {})
    if isinstance(saved, dict):
        settings.update({key: value for key, value in saved.items() if key in settings})
    def safe_int(key: str, minimum: int, maximum: int | None = None) -> int:
        try:
            value = int(settings[key])
        except (TypeError, ValueError):
            value = int(DEFAULT_SETTINGS[key])
        value = max(minimum, value)
        return min(maximum, value) if maximum is not None else value

    settings["session_duration_seconds"] = safe_int(
        "session_duration_seconds", 900, 129_000
    )
    settings["key_expiration_days"] = safe_int(
        "key_expiration_days", 1, 365
    )
    settings["key_warning_days"] = safe_int("key_warning_days", 1)
    settings["notifications_lead_minutes"] = safe_int(
        "notifications_lead_minutes", 1, 120
    )
    for key in ("notifications_enabled", "auto_sign_in_on_expire"):
        if not isinstance(settings[key], bool):
            settings[key] = DEFAULT_SETTINGS[key]
    if settings["extra_key_policy"] not in {"prompt", "deactivate", "delete"}:
        settings["extra_key_policy"] = "prompt"
    return settings


def save_settings(settings: dict[str, Any]) -> dict[str, Any]:
    merged = DEFAULT_SETTINGS.copy()
    merged.update({key: value for key, value in settings.items() if key in merged})
    save_json(SETTINGS_PATH, merged)
    return load_settings()


def log(level: str, message: str) -> None:
    """Write operational events only. Callers must never pass credentials or tokens."""
    LOG_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    path = LOG_DIR / f"aws_mfa_{dt.datetime.now():%Y%m%d}.log"
    safe = message.replace("\r", " ").replace("\n", " ")
    line = f"{_utcnow().isoformat()} {level.upper()} {safe}\n"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        os.write(fd, line.encode("utf-8", errors="replace"))
    finally:
        os.close(fd)
    os.chmod(path, 0o600)


def display_name(long_term_name: str) -> str:
    if long_term_name.endswith(LONG_TERM_SUFFIX):
        return long_term_name[: -len(LONG_TERM_SUFFIX)]
    return long_term_name


def config_section_name(profile: str) -> str:
    return "default" if profile == "default" else f"profile {profile}"


def long_term_profiles(credentials: configparser.RawConfigParser) -> list[str]:
    result: list[str] = []
    for name in credentials.sections():
        if not name.endswith(LONG_TERM_SUFFIX):
            continue
        keys = credentials[name]
        if not keys.get("aws_access_key_id", "").strip():
            continue
        if not keys.get("aws_secret_access_key", "").strip():
            continue
        if keys.get("aws_session_token", "").strip():
            continue
        result.append(name)
    return sorted(result, key=str.casefold)


def resolve_region(profile: str, config: configparser.RawConfigParser) -> str:
    section = config_section_name(profile)
    if config.has_section(section):
        region = config[section].get("region", "").strip()
        if region:
            return validate_region(region)
    return validate_region((
        os.environ.get("AWS_REGION")
        or os.environ.get("AWS_DEFAULT_REGION")
        or DEFAULT_REGION
    ).strip())


def validate_region(region: str) -> str:
    value = region.strip().lower()
    if not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{1,30}[a-z0-9])?", value):
        raise AWSMFAError("The configured AWS region is invalid.")
    return value


def resolve_mfa_serial(
    profile: str,
    credentials: configparser.RawConfigParser,
    config: configparser.RawConfigParser,
) -> str | None:
    section = config_section_name(profile)
    for parser, name in ((config, section), (credentials, profile)):
        if not parser.has_section(name):
            continue
        for key in ("mfa_serial", "aws_mfa_device"):
            value = parser[name].get(key, "").strip()
            if value:
                return value
    return None


def is_totp_serial(serial: str) -> bool:
    value = serial.strip().lower()
    if not value:
        return False
    if not value.startswith("arn:"):
        return True
    return (
        ":mfa/" in value
        and ":u2f/" not in value
        and ":webauthn/" not in value
        and ":sms-mfa/" not in value
    )


def account_from_serial(serial: str | None) -> str | None:
    if not serial:
        return None
    parts = serial.split(":")
    if len(parts) >= 5 and re.fullmatch(r"\d{12}", parts[4] or ""):
        return parts[4]
    return None


@dataclasses.dataclass(slots=True)
class ProfileStatus:
    long_term_name: str
    name: str
    state: str
    session_valid: bool
    expiration: dt.datetime | None
    status_label: str
    account_id: str | None = None
    user_name: str | None = None
    key_age_days: int | None = None

    def public_dict(self) -> dict[str, Any]:
        return {
            "longTermName": self.long_term_name,
            "name": self.name,
            "state": self.state,
            "sessionValid": self.session_valid,
            "expiration": self.expiration.isoformat() if self.expiration else None,
            "statusLabel": self.status_label,
            "accountId": self.account_id,
            "userName": self.user_name,
            "keyAgeDays": self.key_age_days,
        }


def profile_statuses() -> list[ProfileStatus]:
    credentials = load_ini(CREDENTIALS_PATH)
    metadata = load_json(METADATA_PATH, {})
    now = _utcnow()
    result: list[ProfileStatus] = []
    for long_term in long_term_profiles(credentials):
        name = display_name(long_term)
        expiration = None
        session_complete = False
        if credentials.has_section(name):
            session = credentials[name]
            expiration = parse_expiration(session.get("expiration"))
            session_complete = all(
                session.get(key, "").strip()
                for key in (
                    "aws_access_key_id",
                    "aws_secret_access_key",
                    "aws_session_token",
                )
            )
        valid = session_complete and expiration is not None and expiration > now
        if valid:
            seconds = max(0, int((expiration - now).total_seconds()))
            status_label = f"Signed in · {seconds // 3600}h {(seconds % 3600) // 60}m left"
            state = "active"
        elif expiration is not None and session_complete:
            status_label = "Session expired — sign in again"
            state = "expired"
        else:
            status_label = "Not signed in — MFA session missing"
            state = "needs-sign-in"
        item = metadata.get(long_term, {}) if isinstance(metadata, dict) else {}
        result.append(
            ProfileStatus(
                long_term_name=long_term,
                name=name,
                state=state,
                session_valid=valid,
                expiration=expiration,
                status_label=status_label,
                account_id=item.get("accountId"),
                user_name=item.get("userName"),
                key_age_days=item.get("keyAgeDays"),
            )
        )
    return result


class SigV4QueryClient:
    """Minimal AWS Query API client with fixed service endpoints."""

    def __init__(
        self,
        service: str,
        region: str,
        access_key_id: str,
        secret_access_key: str,
        session_token: str | None = None,
        timeout: float = 20.0,
    ):
        if not access_key_id or not secret_access_key:
            raise AWSMFAError("AWS credentials are incomplete.")
        self.service = service
        self.region = validate_region(region)
        self.access_key_id = access_key_id
        self.secret_access_key = secret_access_key
        self.session_token = session_token
        self.timeout = timeout

    @property
    def endpoint(self) -> str:
        if self.service == "iam":
            return "https://iam.amazonaws.com/"
        if self.service == "sts" and self.region == "us-east-1":
            return "https://sts.amazonaws.com/"
        return f"https://sts.{self.region}.amazonaws.com/"

    def call(self, action: str, params: dict[str, Any] | None = None) -> ET.Element:
        payload_params = {
            "Action": action,
            "Version": "2011-06-15" if self.service == "sts" else "2010-05-08",
        }
        if params:
            payload_params.update(
                {key: str(value) for key, value in params.items() if value is not None}
            )
        body = urllib.parse.urlencode(payload_params).encode("utf-8")
        parsed = urllib.parse.urlsplit(self.endpoint)
        now = _utcnow()
        amz_date = _iso_z(now)
        date_stamp = _date_stamp(now)
        payload_hash = hashlib.sha256(body).hexdigest()
        headers = {
            "content-type": "application/x-www-form-urlencoded; charset=utf-8",
            "host": parsed.netloc,
            "x-amz-date": amz_date,
        }
        if self.session_token:
            headers["x-amz-security-token"] = self.session_token
        signed_names = ";".join(sorted(headers))
        canonical_headers = "".join(
            f"{name}:{headers[name].strip()}\n" for name in sorted(headers)
        )
        canonical_request = "\n".join(
            ["POST", parsed.path or "/", "", canonical_headers, signed_names, payload_hash]
        )
        scope = f"{date_stamp}/{self.region}/{self.service}/aws4_request"
        string_to_sign = "\n".join(
            [
                "AWS4-HMAC-SHA256",
                amz_date,
                scope,
                hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
            ]
        )

        def sign(key: bytes, value: str) -> bytes:
            return hmac.new(key, value.encode("utf-8"), hashlib.sha256).digest()

        date_key = sign(("AWS4" + self.secret_access_key).encode("utf-8"), date_stamp)
        region_key = sign(date_key, self.region)
        service_key = sign(region_key, self.service)
        signing_key = sign(service_key, "aws4_request")
        signature = hmac.new(
            signing_key, string_to_sign.encode("utf-8"), hashlib.sha256
        ).hexdigest()
        authorization = (
            f"AWS4-HMAC-SHA256 Credential={self.access_key_id}/{scope}, "
            f"SignedHeaders={signed_names}, Signature={signature}"
        )
        request_headers = {name.title(): value for name, value in headers.items()}
        request_headers["Authorization"] = authorization
        request_headers["User-Agent"] = "aws-mfa-login-gnome/1.0"
        request = urllib.request.Request(
            self.endpoint, data=body, headers=request_headers, method="POST"
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                data = response.read()
        except urllib.error.HTTPError as error:
            data = error.read()
            try:
                root = ET.fromstring(data)
                code = _find_text(root, "Code") or f"HTTP {error.code}"
                message = _find_text(root, "Message") or "AWS rejected the request."
            except ET.ParseError:
                code, message = f"HTTP {error.code}", "AWS rejected the request."
            raise AWSAPIError(code, message, error.code) from None
        except urllib.error.URLError as error:
            reason = getattr(error, "reason", "network unavailable")
            raise AWSMFAError(f"Could not reach AWS: {reason}") from None
        try:
            return ET.fromstring(data)
        except ET.ParseError:
            raise AWSMFAError("AWS returned an unreadable response.") from None


def _base_credentials(
    profile: str, credentials: configparser.RawConfigParser
) -> tuple[str, str]:
    if not credentials.has_section(profile):
        raise AWSMFAError(f"Profile {display_name(profile)} does not exist.")
    access_key = credentials[profile].get("aws_access_key_id", "").strip()
    secret = credentials[profile].get("aws_secret_access_key", "").strip()
    if not access_key or not secret:
        raise AWSMFAError(f"Long-term keys are incomplete for {display_name(profile)}.")
    if access_key in PLACEHOLDERS or secret in PLACEHOLDERS:
        raise AWSMFAError(
            f"Profile {display_name(profile)} still contains placeholder credentials."
        )
    return access_key, secret


def _ensure_session_section_available(
    credentials: configparser.RawConfigParser,
    long_term_profile: str,
) -> None:
    name = display_name(long_term_profile)
    if not credentials.has_section(name):
        return
    section = credentials[name]
    has_permanent_keys = bool(
        section.get("aws_access_key_id", "").strip()
        and section.get("aws_secret_access_key", "").strip()
    )
    is_managed_session = bool(
        section.get("aws_session_token", "").strip()
        or section.get("aws_security_token", "").strip()
        or section.get("expiration", "").strip()
    )
    if has_permanent_keys and not is_managed_session:
        raise AWSMFAError(
            f"Cannot create the {name} MFA session because an unrelated "
            f"[{name}] credentials profile already exists."
        )


def discover_mfa_devices(profile: str) -> list[str]:
    credentials = load_ini(CREDENTIALS_PATH)
    access_key, secret = _base_credentials(profile, credentials)
    root = SigV4QueryClient("iam", "us-east-1", access_key, secret).call(
        "ListMFADevices"
    )
    devices: list[str] = []
    for member in _children_named(root, "member"):
        serial = _find_text(member, "SerialNumber")
        if serial:
            devices.append(serial)
    return devices


@dataclasses.dataclass(slots=True)
class SessionCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str
    expiration: dt.datetime


def create_session(
    profile: str, serial: str, token_code: str, duration_seconds: int
) -> SessionCredentials:
    if not re.fullmatch(r"\d{6}", token_code):
        raise AWSMFAError("Enter the 6-digit code from your authenticator app.")
    credentials = load_ini(CREDENTIALS_PATH)
    config = load_ini(CONFIG_PATH)
    access_key, secret = _base_credentials(profile, credentials)
    region = resolve_region(profile, config)
    root = SigV4QueryClient("sts", region, access_key, secret).call(
        "GetSessionToken",
        {
            "DurationSeconds": min(129_000, max(900, int(duration_seconds))),
            "SerialNumber": serial,
            "TokenCode": token_code,
        },
    )
    temporary = SessionCredentials(
        access_key_id=_find_text(root, "AccessKeyId") or "",
        secret_access_key=_find_text(root, "SecretAccessKey") or "",
        session_token=_find_text(root, "SessionToken") or "",
        expiration=_parse_aws_time(_find_text(root, "Expiration") or ""),
    )
    if not all(
        [
            temporary.access_key_id,
            temporary.secret_access_key,
            temporary.session_token,
        ]
    ):
        raise AWSMFAError("AWS returned incomplete temporary credentials.")
    name = display_name(profile)
    with credential_file_lock():
        # Reload after the network request so another completed sign-in is merged,
        # not overwritten by this operation's stale pre-request snapshot.
        credentials = load_ini(CREDENTIALS_PATH)
        if not credentials.has_section(profile):
            raise AWSMFAError(f"Profile {name} was removed during sign-in.")
        current_access_key, current_secret = _base_credentials(profile, credentials)
        if current_access_key != access_key or current_secret != secret:
            raise AWSMFAError(
                f"Profile {name} changed during sign-in. Please try again."
            )
        _ensure_session_section_available(credentials, profile)
        if not credentials.has_section(name):
            credentials.add_section(name)
        section = credentials[name]
        section["aws_access_key_id"] = temporary.access_key_id
        section["aws_secret_access_key"] = temporary.secret_access_key
        section["aws_session_token"] = temporary.session_token
        section["aws_security_token"] = temporary.session_token
        section["expiration"] = expiration_string(temporary.expiration)
        save_ini(credentials, CREDENTIALS_PATH)
    log("INFO", f"Authenticated profile {name}")
    return temporary


def persist_mfa_serial(profile: str, serial: str) -> None:
    if not is_totp_serial(serial):
        raise AWSMFAError("Only TOTP virtual or hardware MFA devices are supported.")
    with credential_file_lock():
        credentials = load_ini(CREDENTIALS_PATH)
        if not credentials.has_section(profile):
            raise AWSMFAError(f"Profile {display_name(profile)} does not exist.")
        credentials[profile]["aws_mfa_device"] = serial.strip()
        save_ini(credentials, CREDENTIALS_PATH)


def session_client(profile: str, service: str) -> SigV4QueryClient:
    credentials = load_ini(CREDENTIALS_PATH)
    config = load_ini(CONFIG_PATH)
    name = display_name(profile)
    if not credentials.has_section(name):
        raise AWSMFAError(f"No MFA session exists for {name}.")
    section = credentials[name]
    if not all(
        section.get(key, "").strip()
        for key in (
            "aws_access_key_id",
            "aws_secret_access_key",
            "aws_session_token",
        )
    ):
        raise AWSMFAError(f"The MFA session for {name} is incomplete.")
    return SigV4QueryClient(
        service,
        "us-east-1" if service == "iam" else resolve_region(profile, config),
        section.get("aws_access_key_id", "").strip(),
        section.get("aws_secret_access_key", "").strip(),
        section.get("aws_session_token", "").strip(),
    )


def refresh_metadata(profile: str) -> dict[str, Any]:
    credentials = load_ini(CREDENTIALS_PATH)
    config = load_ini(CONFIG_PATH)
    base_access_key, base_secret = _base_credentials(profile, credentials)
    name = display_name(profile)
    session = credentials[name] if credentials.has_section(name) else None
    session_expiration = (
        parse_expiration(session.get("expiration")) if session is not None else None
    )
    use_session = bool(
        session
        and session_expiration
        and session_expiration > _utcnow()
        and all(
            session.get(key, "").strip()
            for key in (
                "aws_access_key_id",
                "aws_secret_access_key",
                "aws_session_token",
            )
        )
    )
    access_key = (
        session.get("aws_access_key_id", "").strip() if use_session else base_access_key
    )
    secret = (
        session.get("aws_secret_access_key", "").strip() if use_session else base_secret
    )
    token = session.get("aws_session_token", "").strip() if use_session else None
    region = resolve_region(profile, config)
    with _METADATA_LOCK, metadata_file_lock():
        stored = load_json(METADATA_PATH, {})
        existing = (
            stored.get(profile, {}).copy()
            if isinstance(stored, dict)
            and isinstance(stored.get(profile), dict)
            else {}
        )
    item: dict[str, Any] = existing
    refreshed = False
    try:
        identity = SigV4QueryClient(
            "sts", region, access_key, secret, token
        ).call("GetCallerIdentity")
        refreshed = True
        item["accountId"] = _find_text(identity, "Account")
        arn = _find_text(identity, "Arn") or ""
        if ":user/" in arn:
            item["userName"] = arn.split(":user/", 1)[1]
        elif "/" in arn:
            item["userName"] = arn.rsplit("/", 1)[-1]
    except AWSMFAError:
        pass
    try:
        root = SigV4QueryClient(
            "iam", "us-east-1", access_key, secret, token
        ).call("ListAccessKeys")
        refreshed = True
        for member in _children_named(root, "member"):
            key_id = _find_text(member, "AccessKeyId")
            if key_id != base_access_key:
                continue
            created = _find_text(member, "CreateDate")
            if created:
                created_at = _parse_aws_time(created)
                item["keyAgeDays"] = max(
                    0, int((_utcnow() - created_at).total_seconds() / 86_400)
                )
                item["keyCreatedAt"] = created_at.isoformat()
            item["accessKeyId"] = key_id
            if not item.get("userName"):
                item["userName"] = _find_text(member, "UserName")
            break
    except AWSMFAError:
        pass
    if not refreshed:
        return existing
    item["lastFetched"] = _utcnow().isoformat()
    with _METADATA_LOCK, metadata_file_lock():
        all_metadata = load_json(METADATA_PATH, {})
        if not isinstance(all_metadata, dict):
            all_metadata = {}
        all_metadata[profile] = item
        save_json(METADATA_PATH, all_metadata)
    return item


def refresh_metadata_if_stale(
    profile: str, freshness_seconds: int = 60
) -> dict[str, Any]:
    metadata = load_json(METADATA_PATH, {})
    item = metadata.get(profile, {}) if isinstance(metadata, dict) else {}
    last_fetched = item.get("lastFetched") if isinstance(item, dict) else None
    if last_fetched:
        try:
            fetched_at = _parse_aws_time(last_fetched)
            if (_utcnow() - fetched_at).total_seconds() < freshness_seconds:
                return item
        except (TypeError, ValueError):
            pass
    return refresh_metadata(profile)


def refresh_all_metadata() -> None:
    profiles = long_term_profiles(load_ini(CREDENTIALS_PATH))
    if not profiles:
        return
    with concurrent.futures.ThreadPoolExecutor(
        max_workers=min(4, len(profiles))
    ) as executor:
        futures = [executor.submit(refresh_metadata_if_stale, profile) for profile in profiles]
        for future in futures:
            try:
                future.result()
            except AWSMFAError:
                # Metadata is best-effort: local session state remains usable offline
                # and when IAM policies require MFA.
                pass


def list_access_keys(profile: str) -> list[dict[str, Any]]:
    root = session_client(profile, "iam").call("ListAccessKeys")
    keys: list[dict[str, Any]] = []
    for member in _children_named(root, "member"):
        key_id = _find_text(member, "AccessKeyId")
        if not key_id:
            continue
        created = _find_text(member, "CreateDate")
        keys.append(
            {
                "accessKeyId": key_id,
                "status": _find_text(member, "Status") or "Unknown",
                "createDate": created,
                "ageDays": (
                    max(
                        0,
                        int(
                            (_utcnow() - _parse_aws_time(created)).total_seconds()
                            / 86_400
                        ),
                    )
                    if created
                    else None
                ),
            }
        )
    return keys


def update_access_key(profile: str, access_key_id: str, status: str) -> None:
    if status not in {"Active", "Inactive"}:
        raise AWSMFAError("Invalid access-key status.")
    session_client(profile, "iam").call(
        "UpdateAccessKey", {"AccessKeyId": access_key_id, "Status": status}
    )
    log("INFO", f"Changed access-key status for profile {display_name(profile)}")


def delete_access_key(profile: str, access_key_id: str) -> None:
    session_client(profile, "iam").call(
        "DeleteAccessKey", {"AccessKeyId": access_key_id}
    )
    log("INFO", f"Deleted an extra access key for profile {display_name(profile)}")


def rotate_access_key(profile: str) -> str:
    """Create and persist a replacement key. The old key remains active for safe rollback."""
    credentials = load_ini(CREDENTIALS_PATH)
    old_access_key, old_secret = _base_credentials(profile, credentials)
    root = session_client(profile, "iam").call("CreateAccessKey")
    new_access_key = _find_text(root, "AccessKeyId") or ""
    new_secret = _find_text(root, "SecretAccessKey") or ""
    if not new_access_key or not new_secret:
        raise AWSMFAError("AWS returned an incomplete replacement key.")

    try:
        with credential_file_lock():
            credentials = load_ini(CREDENTIALS_PATH)
            current_access_key, current_secret = _base_credentials(
                profile, credentials
            )
            if current_access_key != old_access_key or current_secret != old_secret:
                raise AWSMFAError(
                    "The profile changed during rotation; the replacement was cancelled."
                )
            backup = load_ini(DEACTIVATED_PATH)
            stamp = dt.datetime.now().strftime("%Y%m%d_%H%M%S")
            backup_section = f"{profile}_deactivated_{stamp}"
            backup.add_section(backup_section)
            backup[backup_section].update(
                {
                    "aws_access_key_id": old_access_key,
                    "aws_secret_access_key": old_secret,
                    "deactivated_at": _utcnow().strftime(
                        "%Y-%m-%d %H:%M:%S UTC"
                    ),
                    "original_profile": profile,
                }
            )
            save_ini(backup, DEACTIVATED_PATH)
            credentials[profile]["aws_access_key_id"] = new_access_key
            credentials[profile]["aws_secret_access_key"] = new_secret
            save_ini(credentials, CREDENTIALS_PATH)
    except Exception:
        # Do not leave an untracked active key if the local atomic write fails.
        try:
            session_client(profile, "iam").call(
                "DeleteAccessKey", {"AccessKeyId": new_access_key}
            )
        except AWSMFAError:
            log(
                "ERROR",
                f"Could not roll back replacement key for {display_name(profile)}",
            )
        raise
    log("INFO", f"Rotated access key for profile {display_name(profile)}")
    return old_access_key


def upsert_profile(
    name: str,
    access_key_id: str,
    secret_access_key: str,
    mfa_serial: str,
    *,
    allow_existing: bool = False,
) -> str:
    clean_name = name.strip()
    if clean_name.endswith(LONG_TERM_SUFFIX):
        clean_name = clean_name[: -len(LONG_TERM_SUFFIX)]
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,126}", clean_name):
        raise AWSMFAError(
            "Profile names may contain letters, numbers, dot, underscore, and hyphen."
        )
    if not access_key_id.strip() or not secret_access_key.strip():
        raise AWSMFAError("Access key ID and secret access key are required.")
    if not is_totp_serial(mfa_serial):
        raise AWSMFAError("Enter a TOTP-compatible MFA device ARN.")
    long_term = clean_name + LONG_TERM_SUFFIX
    with credential_file_lock():
        credentials = load_ini(CREDENTIALS_PATH)
        if credentials.has_section(long_term) and not allow_existing:
            raise AWSMFAError(f"Profile {clean_name} already exists.")
        _ensure_session_section_available(credentials, long_term)
        if not credentials.has_section(long_term):
            credentials.add_section(long_term)
        credentials[long_term].update(
            {
                "aws_access_key_id": access_key_id.strip(),
                "aws_secret_access_key": secret_access_key.strip(),
                "aws_mfa_device": mfa_serial.strip(),
            }
        )
        save_ini(credentials, CREDENTIALS_PATH)
    log("INFO", f"Saved profile {clean_name}")
    return long_term


def delete_profile(profile: str) -> None:
    name = display_name(profile)
    with credential_file_lock():
        credentials = load_ini(CREDENTIALS_PATH)
        config = load_ini(CONFIG_PATH)
        changed = False
        for section in (profile, name):
            if credentials.remove_section(section):
                changed = True
        if changed:
            save_ini(credentials, CREDENTIALS_PATH)
        config_changed = False
        for section in (
            config_section_name(profile),
            config_section_name(name),
            profile,
            name,
        ):
            if config.remove_section(section):
                config_changed = True
        if config_changed:
            save_ini(config, CONFIG_PATH)
    if changed or config_changed:
        log("INFO", f"Deleted profile {name}")


def close_session(profile: str) -> bool:
    if not profile.endswith(LONG_TERM_SUFFIX):
        raise AWSMFAError("Invalid long-term profile name.")
    name = display_name(profile)
    with credential_file_lock():
        credentials = load_ini(CREDENTIALS_PATH)
        if not credentials.has_section(profile):
            raise AWSMFAError(f"Profile {name} was not found.")
        changed = credentials.remove_section(name)
        if changed:
            save_ini(credentials, CREDENTIALS_PATH)
    if changed:
        log("INFO", f"Closed session for {name}")
    return changed


def status_payload() -> dict[str, Any]:
    profiles = profile_statuses()
    return {
        "version": 1,
        "credentialsFileMissing": not CREDENTIALS_PATH.exists(),
        "profiles": [profile.public_dict() for profile in profiles],
        "signedInCount": sum(profile.session_valid for profile in profiles),
        "settings": load_settings(),
    }


def _main() -> int:
    parser = argparse.ArgumentParser(description="AWS MFA Login GNOME backend")
    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("status")
    subparsers.add_parser("refresh-all-metadata")
    metadata_parser = subparsers.add_parser("refresh-metadata")
    metadata_parser.add_argument("profile")
    close_session_parser = subparsers.add_parser("close-session")
    close_session_parser.add_argument("profile")
    args = parser.parse_args()
    try:
        if args.command == "status":
            json.dump(status_payload(), sys.stdout, separators=(",", ":"))
            sys.stdout.write("\n")
        elif args.command == "refresh-metadata":
            # Public metadata only; never print credentials.
            json.dump(refresh_metadata(args.profile), sys.stdout, separators=(",", ":"))
            sys.stdout.write("\n")
        elif args.command == "refresh-all-metadata":
            refresh_all_metadata()
            sys.stdout.write('{"ok":true}\n')
        elif args.command == "close-session":
            changed = close_session(args.profile)
            json.dump({"ok": True, "changed": changed}, sys.stdout, separators=(",", ":"))
            sys.stdout.write("\n")
        return 0
    except AWSMFAError as error:
        json.dump({"error": str(error)}, sys.stdout, separators=(",", ":"))
        sys.stdout.write("\n")
        return 1


if __name__ == "__main__":
    raise SystemExit(_main())
