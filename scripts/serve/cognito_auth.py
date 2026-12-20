# Copyright Amazon.com, Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0

"""Cognito USER_PASSWORD_AUTH sign-in for the serve CLI, with TOTP MFA.

The user pool requires an authenticator-app code. The code comes from, in order:
the ``otp`` argument (``--otp``), the ``SCL_OTP`` environment variable, or a
prompt when stdin is a terminal.
"""

import os
import sys


class MfaError(RuntimeError):
    pass


def resolve_otp(otp=None, prompt=input, stdin=None):
    code = (otp or os.environ.get("SCL_OTP", "")).strip()
    if code:
        return code
    stdin = stdin or sys.stdin
    if stdin is not None and stdin.isatty():
        return prompt("Authenticator code: ").strip()
    raise MfaError("An authenticator code is required: pass --otp or set SCL_OTP")


def get_id_token(cognito, client_id, username, password, otp=None, prompt=input, stdin=None):
    auth = cognito.initiate_auth(
        AuthFlow="USER_PASSWORD_AUTH",
        AuthParameters={"USERNAME": username, "PASSWORD": password},
        ClientId=client_id,
    )
    challenge = auth.get("ChallengeName")
    if challenge == "MFA_SETUP":
        raise MfaError(f"{username} has no authenticator app yet: sign in once through the web UI to set one up")
    if challenge == "SOFTWARE_TOKEN_MFA":
        auth = cognito.respond_to_auth_challenge(
            ClientId=client_id,
            ChallengeName="SOFTWARE_TOKEN_MFA",
            Session=auth["Session"],
            ChallengeResponses={
                "USERNAME": username,
                "SOFTWARE_TOKEN_MFA_CODE": resolve_otp(otp, prompt, stdin),
            },
        )
    elif challenge:
        raise MfaError(f"Unsupported Cognito challenge: {challenge}")
    return auth["AuthenticationResult"]["IdToken"]
