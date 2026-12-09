"""reCAPTCHA plugin: configuration gate, siteverify v2/v3, widget CSP and login page.

Run from a ZenShop checkout (it needs ZenShop's conftest and database fixtures):
install the plugin as app/plugins/recaptcha, copy this file into ZenShop/tests/ and run pytest.
"""

from typing import Any, Dict, Optional

import httpx
import pytest
from starlette.testclient import TestClient

from app.core.captcha import CaptchaAction, SiteVerifyClient
from app.core.security import encrypt_field, is_sensitive_key
from app.main import app
from app.plugins.recaptcha.plugin import RecaptchaPlugin
from app.plugins.recaptcha.provider import RECAPTCHA_VERIFY_URL, RecaptchaConfig, RecaptchaProvider

client = TestClient(app)


def _siteverify_client(body: Dict[str, Any], seen: Optional[list] = None, status: int = 200) -> SiteVerifyClient:
    def handler(request: httpx.Request) -> httpx.Response:
        if seen is not None:
            seen.append((str(request.url), dict(httpx.QueryParams(request.content.decode()))))
        return httpx.Response(status, json=body)

    return SiteVerifyClient(transport=httpx.MockTransport(handler))


def _configure(db_session, **extra):
    from app.db.models import StoreSettingsORM

    settings_orm = db_session.query(StoreSettingsORM).first()
    merged = dict(settings_orm.extra_settings or {})
    merged.update(extra)
    settings_orm.extra_settings = merged
    db_session.commit()


def test_plugin_stays_inactive_until_configured():
    plugin = RecaptchaPlugin()
    required = {'recaptcha_site_key': 'site', 'recaptcha_secret_key': 'secret'}
    assert plugin.get_captcha_provider({}) is None
    for missing in required:
        assert plugin.get_captcha_provider({k: v for k, v in required.items() if k != missing}) is None
    provider = plugin.get_captcha_provider(required)
    assert provider is not None and provider.protects(CaptchaAction.LOGIN) and provider.protects(CaptchaAction.REGISTER)


def test_secret_settings_are_encrypted_at_rest():
    assert any(is_sensitive_key(f["key"]) for f in RecaptchaPlugin().get_extra_settings_schema())


def test_recaptcha_v2_verifies_with_secret_and_ip():
    seen: list = []
    provider = RecaptchaProvider(
        RecaptchaConfig(site_key="site", secret_key="secret"), _siteverify_client({"success": True}, seen)
    )
    assert provider.verify("tok", "login", "9.9.9.9") is True
    url, form = seen[0]
    assert url == RECAPTCHA_VERIFY_URL
    assert form == {"secret": "secret", "response": "tok", "remoteip": "9.9.9.9"}


@pytest.mark.parametrize("body, expected", [
    ({"success": True, "score": 0.9, "action": "login"}, True),
    ({"success": True, "score": 0.1, "action": "login"}, False),
    ({"success": True, "score": 0.9, "action": "register"}, False),
    ({"success": True, "action": "login"}, False),
    ({"success": False, "score": 0.9, "action": "login"}, False),
])
def test_recaptcha_v3_checks_score_and_action(body, expected):
    provider = RecaptchaProvider(
        RecaptchaConfig(site_key="s", secret_key="k", version="v3", min_score=0.5), _siteverify_client(body)
    )
    assert provider.verify("tok", "login") is expected


def test_siteverify_outage_fails_closed():
    provider = RecaptchaProvider(RecaptchaConfig(site_key="s", secret_key="k"), _siteverify_client({}, status=503))
    assert provider.verify("tok", "login") is False


def test_recaptcha_widget_declares_csp_sources():
    widget = RecaptchaProvider(RecaptchaConfig(site_key="s", secret_key="k")).widget("login")
    assert "https://www.google.com/recaptcha/" in widget.csp_sources["script-src"]
    assert "https://www.google.com/recaptcha/" in widget.csp_sources["frame-src"]
    assert "secret" not in str(widget.context).lower()


def test_recaptcha_page_widens_csp_for_google(db_session):
    _configure(db_session, recaptcha_site_key="public-site-key", recaptcha_secret_key=encrypt_field("hidden-secret"))
    res = client.get("/login")
    assert 'data-captcha-provider="recaptcha"' in res.text and "public-site-key" in res.text
    assert "hidden-secret" not in res.text
    csp = res.headers["content-security-policy"]
    assert "https://www.gstatic.com/recaptcha/" in csp and "frame-src 'self' https://www.google.com/recaptcha/" in csp


def test_secret_setting_is_a_password_field_the_core_encrypts():
    from app.core.security import is_sensitive_key
    from app.plugins.recaptcha.plugin import RecaptchaPlugin

    field = next(item for item in RecaptchaPlugin().get_extra_settings_schema() if item["key"] == "recaptcha_secret_key")
    assert field["type"] == "password" and is_sensitive_key("recaptcha_secret_key")
