from __future__ import annotations

import datetime as dt
import importlib.util
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
from unittest import mock


BACKEND_PATH = (
    pathlib.Path(__file__).resolve().parents[1]
    / "aws-mfa-login@local"
    / "helpers"
    / "aws_backend.py"
)
SPEC = importlib.util.spec_from_file_location("aws_backend_under_test", BACKEND_PATH)
backend = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
sys.modules[SPEC.name] = backend
SPEC.loader.exec_module(backend)


class FakeResponse:
    def __init__(self, body: bytes):
        self.body = body

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        return False

    def read(self) -> bytes:
        return self.body


class BackendTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        root = pathlib.Path(self.temporary.name)
        backend.AWS_DIR = root / ".aws"
        backend.CREDENTIALS_PATH = backend.AWS_DIR / "credentials"
        backend.CONFIG_PATH = backend.AWS_DIR / "config"
        backend.DEACTIVATED_PATH = backend.AWS_DIR / "credentials.deactivated"
        backend.APP_CONFIG_DIR = root / ".config" / backend.APP_ID
        backend.APP_STATE_DIR = root / ".state" / backend.APP_ID
        backend.SETTINGS_PATH = backend.APP_CONFIG_DIR / "settings.json"
        backend.METADATA_PATH = backend.APP_STATE_DIR / "metadata.json"
        backend.LOG_DIR = backend.APP_STATE_DIR / "logs"

    def tearDown(self):
        self.temporary.cleanup()

    def _write_credentials(self, expiration: str | None = None):
        parser = backend._new_ini()
        parser.add_section("demo-long-term")
        parser["demo-long-term"].update(
            {
                "aws_access_key_id": "AKIATESTONLY000000",
                "aws_secret_access_key": "TEST_SECRET_NOT_REAL",
                "aws_mfa_device": "arn:aws:iam::123456789012:mfa/test.user",
            }
        )
        if expiration is not None:
            parser.add_section("demo")
            parser["demo"].update(
                {
                    "aws_access_key_id": "ASIATESTSESSION",
                    "aws_secret_access_key": "TEST_SESSION_SECRET",
                    "aws_session_token": "TEST_SESSION_TOKEN",
                    "expiration": expiration,
                }
            )
        backend.save_ini(parser, backend.CREDENTIALS_PATH)

    def test_public_status_never_contains_credentials(self):
        future = backend.expiration_string(
            backend._utcnow() + dt.timedelta(hours=2)
        )
        self._write_credentials(future)
        encoded = json.dumps(backend.status_payload())
        self.assertIn('"sessionValid": true', encoded)
        self.assertNotIn("TEST_SECRET", encoded)
        self.assertNotIn("TEST_SESSION_TOKEN", encoded)
        self.assertNotIn("AKIATEST", encoded)

    def test_expired_and_missing_sessions_are_distinct(self):
        past = backend.expiration_string(
            backend._utcnow() - dt.timedelta(minutes=1)
        )
        self._write_credentials(past)
        statuses = backend.profile_statuses()
        self.assertEqual(statuses[0].state, "expired")

        parser = backend.load_ini(backend.CREDENTIALS_PATH)
        parser.remove_section("demo")
        backend.save_ini(parser, backend.CREDENTIALS_PATH)
        self.assertEqual(backend.profile_statuses()[0].state, "needs-sign-in")

    def test_credential_files_are_owner_only(self):
        self._write_credentials()
        mode = os.stat(backend.CREDENTIALS_PATH).st_mode & 0o777
        self.assertEqual(mode, 0o600)

    def test_profile_validation_and_totp_filtering(self):
        backend.upsert_profile(
            "new-profile",
            "AKIATESTONLY000000",
            "TEST_SECRET_NOT_REAL",
            "arn:aws:iam::123456789012:mfa/test.user",
        )
        profiles = backend.long_term_profiles(
            backend.load_ini(backend.CREDENTIALS_PATH)
        )
        self.assertEqual(profiles, ["new-profile-long-term"])
        self.assertFalse(
            backend.is_totp_serial(
                "arn:aws:iam::123456789012:webauthn/user/test"
            )
        )

    def test_delete_profile_removes_session_and_config_sections(self):
        self._write_credentials()
        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        credentials.add_section("demo")
        credentials["demo"]["expiration"] = "2026-01-01 00:00:00"
        backend.save_ini(credentials, backend.CREDENTIALS_PATH)
        config = backend._new_ini()
        config.add_section("profile demo-long-term")
        config["profile demo-long-term"]["region"] = "eu-west-1"
        config.add_section("profile demo")
        config["profile demo"]["region"] = "eu-west-1"
        backend.save_ini(config, backend.CONFIG_PATH)

        backend.delete_profile("demo-long-term")

        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        config = backend.load_ini(backend.CONFIG_PATH)
        self.assertFalse(credentials.has_section("demo-long-term"))
        self.assertFalse(credentials.has_section("demo"))
        self.assertFalse(config.has_section("profile demo-long-term"))
        self.assertFalse(config.has_section("profile demo"))

    def test_close_session_only_removes_temporary_credentials(self):
        future = backend.expiration_string(
            backend._utcnow() + dt.timedelta(hours=2)
        )
        self._write_credentials(future)
        config = backend._new_ini()
        config.add_section("profile demo")
        config["profile demo"]["region"] = "eu-west-1"
        backend.save_ini(config, backend.CONFIG_PATH)

        self.assertTrue(backend.close_session("demo-long-term"))

        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        config = backend.load_ini(backend.CONFIG_PATH)
        self.assertTrue(credentials.has_section("demo-long-term"))
        self.assertFalse(credentials.has_section("demo"))
        self.assertTrue(config.has_section("profile demo"))
        self.assertFalse(backend.close_session("demo-long-term"))

    def test_sigv4_uses_authorization_header_not_query_secrets(self):
        response = b"""<GetCallerIdentityResponse>
          <GetCallerIdentityResult><Account>123456789012</Account></GetCallerIdentityResult>
        </GetCallerIdentityResponse>"""
        captured = {}

        def fake_open(request, timeout):
            captured["request"] = request
            captured["timeout"] = timeout
            return FakeResponse(response)

        client = backend.SigV4QueryClient(
            "sts",
            "us-east-1",
            "AKIATESTONLY000000",
            "TEST_SECRET_NOT_REAL",
        )
        with mock.patch.object(backend.urllib.request, "urlopen", fake_open):
            root = client.call("GetCallerIdentity")
        self.assertEqual(backend._find_text(root, "Account"), "123456789012")
        request = captured["request"]
        self.assertTrue(request.get_header("Authorization").startswith("AWS4-HMAC-SHA256"))
        self.assertNotIn("TEST_SECRET_NOT_REAL", request.full_url)
        self.assertNotIn("TEST_SECRET_NOT_REAL", request.data.decode())

    def test_concurrent_sign_ins_merge_session_sections(self):
        credentials = backend._new_ini()
        for name in ("alpha-long-term", "beta-long-term"):
            credentials.add_section(name)
            credentials[name].update(
                {
                    "aws_access_key_id": f"TEST_ACCESS_{name}",
                    "aws_secret_access_key": f"TEST_SECRET_{name}",
                }
            )
        backend.save_ini(credentials, backend.CREDENTIALS_PATH)
        barrier = threading.Barrier(2)

        def fake_call(client, action, _parameters=None):
            self.assertEqual(action, "GetSessionToken")
            barrier.wait(timeout=2)
            name = client.access_key_id.removeprefix("TEST_ACCESS_")
            body = f"""
                <GetSessionTokenResponse><GetSessionTokenResult><Credentials>
                <AccessKeyId>TEST_SESSION_{name}</AccessKeyId>
                <SecretAccessKey>TEST_SESSION_SECRET_{name}</SecretAccessKey>
                <SessionToken>TEST_SESSION_TOKEN_{name}</SessionToken>
                <Expiration>2030-01-01T00:00:00Z</Expiration>
                </Credentials></GetSessionTokenResult></GetSessionTokenResponse>
            """
            return backend.ET.fromstring(body)

        errors = []

        def sign_in(profile):
            try:
                backend.create_session(
                    profile,
                    "arn:aws:iam::123456789012:mfa/test.user",
                    "123456",
                    3600,
                )
            except Exception as error:
                errors.append(error)

        with mock.patch.object(backend.SigV4QueryClient, "call", fake_call):
            threads = [
                threading.Thread(target=sign_in, args=(profile,))
                for profile in ("alpha-long-term", "beta-long-term")
            ]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=3)

        self.assertFalse(errors)
        saved = backend.load_ini(backend.CREDENTIALS_PATH)
        self.assertTrue(saved.has_section("alpha"))
        self.assertTrue(saved.has_section("beta"))

    def test_session_name_collision_is_rejected(self):
        credentials = backend._new_ini()
        credentials.add_section("collision")
        credentials["collision"]["aws_access_key_id"] = "UNRELATED_PROFILE"
        backend.save_ini(credentials, backend.CREDENTIALS_PATH)

        with self.assertRaises(backend.AWSMFAError):
            backend.upsert_profile(
                "collision",
                "TEST_ACCESS_KEY",
                "TEST_SECRET_KEY",
                "",
            )

    def test_malformed_settings_fall_back_to_safe_values(self):
        backend.SETTINGS_PATH.parent.mkdir(parents=True)
        backend.SETTINGS_PATH.write_text(
            json.dumps(
                {
                    "session_duration_seconds": {"not": "a number"},
                    "key_expiration_days": -2,
                    "notifications_enabled": "yes",
                    "auto_sign_in_on_expire": None,
                }
            ),
            encoding="utf-8",
        )

        settings = backend.load_settings()
        self.assertEqual(
            settings["session_duration_seconds"],
            backend.DEFAULT_SETTINGS["session_duration_seconds"],
        )
        self.assertEqual(settings["key_expiration_days"], 1)
        self.assertEqual(
            settings["notifications_enabled"],
            backend.DEFAULT_SETTINGS["notifications_enabled"],
        )
        self.assertEqual(
            settings["auto_sign_in_on_expire"],
            backend.DEFAULT_SETTINGS["auto_sign_in_on_expire"],
        )

    def test_incomplete_session_is_not_valid(self):
        future = backend.expiration_string(
            backend._utcnow() + dt.timedelta(hours=2)
        )
        self._write_credentials(future)
        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        del credentials["demo"]["aws_session_token"]
        backend.save_ini(credentials, backend.CREDENTIALS_PATH)

        self.assertFalse(backend.profile_statuses()[0].session_valid)

    def test_failed_metadata_refresh_preserves_cache(self):
        self._write_credentials()
        previous = {
            "demo-long-term": {
                "accountId": "123456789012",
                "userName": "test.user",
            }
        }
        backend.save_json(backend.METADATA_PATH, previous)

        with mock.patch.object(
            backend.SigV4QueryClient,
            "call",
            side_effect=backend.AWSMFAError("offline"),
        ):
            result = backend.refresh_metadata("demo-long-term")

        self.assertEqual(result, previous["demo-long-term"])
        self.assertEqual(backend.load_json(backend.METADATA_PATH, {}), previous)

    def test_invalid_region_is_rejected(self):
        config = backend._new_ini()
        config.add_section("profile demo-long-term")
        config["profile demo-long-term"]["region"] = "https://example.invalid"

        with self.assertRaises(backend.AWSMFAError):
            backend.resolve_region("demo-long-term", config)

    def test_duplicate_profile_requires_explicit_edit(self):
        serial = "arn:aws:iam::123456789012:mfa/test.user"
        backend.upsert_profile(
            "demo", "TEST_ACCESS_1", "TEST_SECRET_1", serial
        )
        with self.assertRaises(backend.AWSMFAError):
            backend.upsert_profile(
                "demo", "TEST_ACCESS_2", "TEST_SECRET_2", serial
            )

        backend.upsert_profile(
            "demo",
            "TEST_ACCESS_2",
            "TEST_SECRET_2",
            serial,
            allow_existing=True,
        )
        credentials = backend.load_ini(backend.CREDENTIALS_PATH)
        self.assertEqual(
            credentials["demo-long-term"]["aws_access_key_id"],
            "TEST_ACCESS_2",
        )


if __name__ == "__main__":
    unittest.main()
