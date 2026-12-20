# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Serve CLI sign-in against a user pool that requires TOTP MFA."""

from __future__ import annotations

import pytest

from scripts.serve.cognito_auth import MfaError, get_id_token

pytestmark = pytest.mark.unit


class FakeCognito:
    def __init__(self, first: dict, second: dict | None = None) -> None:
        self.first = first
        self.second = second
        self.challenge_calls: list[dict] = []

    def initiate_auth(self, **kwargs):
        assert kwargs["AuthFlow"] == "USER_PASSWORD_AUTH"
        return self.first

    def respond_to_auth_challenge(self, **kwargs):
        self.challenge_calls.append(kwargs)
        return self.second


class Tty:
    def __init__(self, tty: bool) -> None:
        self.tty = tty

    def isatty(self) -> bool:
        return self.tty


TOKENS = {"AuthenticationResult": {"IdToken": "id-token"}}
MFA = {"ChallengeName": "SOFTWARE_TOKEN_MFA", "Session": "sess"}


def test_a_pool_without_a_challenge_returns_the_token(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    assert get_id_token(FakeCognito(TOKENS), "client", "u", "p") == "id-token"


def test_the_otp_argument_answers_the_mfa_challenge(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    cognito = FakeCognito(MFA, TOKENS)
    assert get_id_token(cognito, "client", "u", "p", otp="123456") == "id-token"
    [call] = cognito.challenge_calls
    assert call["ChallengeName"] == "SOFTWARE_TOKEN_MFA"
    assert call["Session"] == "sess"
    assert call["ChallengeResponses"] == {"USERNAME": "u", "SOFTWARE_TOKEN_MFA_CODE": "123456"}


def test_scl_otp_is_used_when_no_argument_is_given(monkeypatch):
    monkeypatch.setenv("SCL_OTP", " 654321 ")
    cognito = FakeCognito(MFA, TOKENS)
    get_id_token(cognito, "client", "u", "p", stdin=Tty(False))
    assert cognito.challenge_calls[0]["ChallengeResponses"]["SOFTWARE_TOKEN_MFA_CODE"] == "654321"


def test_a_terminal_is_prompted_for_the_code(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    cognito = FakeCognito(MFA, TOKENS)
    get_id_token(cognito, "client", "u", "p", prompt=lambda _: "111222\n", stdin=Tty(True))
    assert cognito.challenge_calls[0]["ChallengeResponses"]["SOFTWARE_TOKEN_MFA_CODE"] == "111222"


def test_no_code_and_no_terminal_fails_with_a_clear_message(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    with pytest.raises(MfaError, match="--otp or set SCL_OTP"):
        get_id_token(FakeCognito(MFA, TOKENS), "client", "u", "p", stdin=Tty(False))


def test_a_user_without_an_authenticator_is_told_to_enrol(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    with pytest.raises(MfaError, match="no authenticator app yet"):
        get_id_token(FakeCognito({"ChallengeName": "MFA_SETUP", "Session": "s"}), "client", "u", "p", otp="1")


def test_an_unknown_challenge_is_refused(monkeypatch):
    monkeypatch.delenv("SCL_OTP", raising=False)
    with pytest.raises(MfaError, match="NEW_PASSWORD_REQUIRED"):
        get_id_token(FakeCognito({"ChallengeName": "NEW_PASSWORD_REQUIRED", "Session": "s"}), "client", "u", "p")
