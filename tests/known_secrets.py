# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 Marcelo Báez Cerda and Bladerunner Contributors
"""Fake secrets with the shapes that the public rules of gitleaks describe.

The keys are the names of those rules. Each secret is written in two parts so that secret
scanners do not report this file.
"""

_HEX = "0a1b2c" + "3d4e5f" + "6789"
_TEXT = "q7Rz2Kp9Wx4Tn6Vb"
_LONG = _TEXT * 4 + "abcdefghij"

KNOWN_SECRETS = {
    rule: start + rest
    for rule, start, rest in (
        ("anthropic-api-key", "sk-ant-", "api03-" + _TEXT * 5 + "abcdefghijklmAA"),
        ("anthropic-admin-api-key", "sk-ant-", "admin01-" + _TEXT * 5 + "abcdefghijklmAA"),
        ("openai-api-key", "sk-", _TEXT + "Ab12" + "T3Blbk" + "FJ" + _TEXT + "Ab12"),
        ("openai-api-key (project)", "sk-", "proj-" + _LONG + "T3Blbk" + "FJ" + _LONG),
        ("huggingface-access-token", "hf_", "qRzKpWxTnVb" * 3 + "a"),
        ("gitlab-pat", "glpat", "-" + _TEXT + "Ab_2"),
        ("gitlab-deploy-token", "gldt", "-" + _TEXT + "Ab_2"),
        ("gitlab-runner-authentication-token", "glrt", "-" + _TEXT + "Ab_2"),
        ("slack-bot-token", "xoxb", "-1234567890-1234567890-" + _TEXT),
        ("slack-user-token", "xoxp", "-1234567890" * 3 + "-" + _TEXT * 2),
        ("slack-legacy-workspace-token", "xoxa", "-2-" + _TEXT),
        ("slack-legacy-token", "xoxs", "-1234-5678-9012-" + _HEX),
        ("slack-app-token", "xapp", "-1-A0B1C2D3-1234567890-" + _HEX),
        ("stripe-access-token", "sk_", "live_" + _TEXT),
        ("stripe-access-token (restricted)", "rk_", "live_" + _TEXT),
        ("gcp-api-key", "AIza", _TEXT * 2 + "-_a"),
        ("npm-access-token", "npm_", _TEXT * 2 + "Ab12"),
        ("pypi-upload-token", "pypi-", "AgEIcHlwaS5vcmc" + _TEXT * 4),
        ("digitalocean-pat", "dop_", "v1_" + _HEX * 4),
        ("sendgrid-api-token", "SG.", _TEXT + "abcdef." + _TEXT * 2 + "abcdefghijk"),
        ("shopify-access-token", "shpat", "_" + _HEX * 2),
        ("databricks-api-token", "dapi", _HEX * 2),
        ("vault-service-token", "hvs.", _TEXT * 6),
        ("grafana-service-account-token", "glsa", "_" + _TEXT * 2 + "_0a1b2c3d"),
        ("linear-api-key", "lin_", "api_" + _TEXT * 2 + "Ab12Cd34"),
        ("postman-api-token", "PMAK", "-" + _HEX + "0a1b2c3d-" + _HEX * 2 + "0a"),
        ("pulumi-api-token", "pul-", _HEX * 2 + "0a1b2c3d"),
        ("rubygems-api-token", "rubygems", "_" + _HEX * 3),
        ("sentry-user-token", "sntryu", "_" + _HEX * 4),
        ("doppler-api-token", "dp.", "pt." + _TEXT * 2 + "abcdefghijk"),
    )
}
