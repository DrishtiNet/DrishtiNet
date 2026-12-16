"""Legacy browser session compatibility checks.

[INPUT]: Synthetic access and refresh tokens and test-local settings.
[OUTPUT]: Checks session claims, expiry, signing keys and unsupported token contexts.
[POS]: Exercises the legacy JWT helper without a database, desktop runtime or network.
[PROTOCOL]: Update this header on change, then check AGENTS.md
"""
import secrets
import unittest
from types import SimpleNamespace
from unittest.mock import patch


class LegacySessionTokensTest(unittest.TestCase):
    def setUp(self):
        from app.core import security

        self.tokens = security
        self.settings = SimpleNamespace(
            jwt_secret=secrets.token_urlsafe(32),
            jwt_access_minutes=15,
            jwt_refresh_days=7,
        )
        self.enterContext(patch.object(security, "get_settings", return_value=self.settings))

    def test_session_claims(self):
        access = self.tokens.decode_token(self.tokens.make_token("user", "org", "analyst", token_version=7))
        refresh = self.tokens.decode_token(self.tokens.make_refresh_token("user", token_version=7))
        for claims, kind in ((access, "access"), (refresh, "refresh")):
            self.assertEqual(claims["sub"], "user")
            self.assertEqual(claims["type"], kind)
            self.assertEqual(claims["token_version"], 7)
            self.assertGreater(claims["exp"], claims["iat"])
        self.assertEqual(access["org_id"], "org")
        self.assertEqual(access["role"], "analyst")
        self.assertNotIn("role", refresh)
        self.assertNotIn("org_id", refresh)

    def test_expired_and_foreign_tokens(self):
        self.assertIsNone(self.tokens.decode_token(self.tokens.make_token("user", "org", "analyst", minutes=-1)))
        self.assertIsNone(self.tokens.decode_token(self.tokens.make_refresh_token("user", days=-1)))
        access = self.tokens.make_token("user", "org", "analyst")
        self.settings.jwt_secret = secrets.token_urlsafe(32)
        self.assertIsNone(self.tokens.decode_token(access))

    def test_session_has_no_external_audience_or_access_token_context(self):
        claims = self.tokens.decode_token(self.tokens.make_token("user", "org", "analyst"))
        for extra in ({"aud": []}, {"aud": "other-service"}, {"at_hash": "external"}):
            with self.subTest(claim=next(iter(extra))):
                token = self.tokens.jwt.encode(claims | extra, self.settings.jwt_secret, algorithm="HS256")
                self.assertIsNone(self.tokens.decode_token(token))
