"""Google reCAPTCHA provider: configuration, widget descriptor and server-side verification."""

from dataclasses import dataclass, field
from typing import Any, Mapping, Optional

from app.core.captcha import (
    CaptchaProtection,
    CaptchaWidget,
    SiteVerifyClient,
    setting_number,
    setting_text,
)

RECAPTCHA_VERIFY_URL = "https://www.google.com/recaptcha/api/siteverify"
RECAPTCHA_SCRIPT_URL = "https://www.google.com/recaptcha/api.js"
RECAPTCHA_CSP_SOURCES = {
    "script-src": ("https://www.google.com/recaptcha/", "https://www.gstatic.com/recaptcha/"),
    "frame-src": ("https://www.google.com/recaptcha/", "https://recaptcha.google.com/recaptcha/"),
}
SUPPORTED_VERSIONS = ("v2", "v3")


@dataclass(frozen=True)
class RecaptchaConfig:
    site_key: str
    secret_key: str
    version: str = "v2"
    min_score: float = 0.5
    protection: CaptchaProtection = field(default_factory=CaptchaProtection)

    @classmethod
    def from_settings(cls, settings: Mapping[str, Any]) -> Optional["RecaptchaConfig"]:
        """``None`` until both keys are set (an unconfigured plugin never blocks logins)."""
        site_key = setting_text(settings, "recaptcha_site_key")
        secret_key = setting_text(settings, "recaptcha_secret_key")
        if not site_key or not secret_key:
            return None
        version = setting_text(settings, "recaptcha_version", "v2").lower()
        return cls(
            site_key=site_key,
            secret_key=secret_key,
            version=version if version in SUPPORTED_VERSIONS else "v2",
            min_score=min(max(setting_number(settings, "recaptcha_min_score", 0.5), 0.0), 1.0),
            protection=CaptchaProtection.from_settings(settings, "recaptcha"),
        )


class RecaptchaProvider:
    provider_id = "recaptcha"

    def __init__(self, config: RecaptchaConfig, client: Optional[SiteVerifyClient] = None):
        self._config = config
        self._client = client or SiteVerifyClient()

    def protects(self, action: str) -> bool:
        return self._config.protection.covers(action)

    def widget(self, action: str) -> CaptchaWidget:
        return CaptchaWidget(
            provider_id=self.provider_id,
            template="recaptcha/templates/widget.jinja2",
            context={
                "recaptcha_site_key": self._config.site_key,
                "recaptcha_version": self._config.version,
                "recaptcha_script_url": RECAPTCHA_SCRIPT_URL,
            },
            csp_sources=RECAPTCHA_CSP_SOURCES,
        )

    def verify(self, token: str, action: str, remote_ip: Optional[str] = None) -> bool:
        data = {"secret": self._config.secret_key, "response": token}
        if remote_ip:
            data["remoteip"] = remote_ip
        result = self._client.post(RECAPTCHA_VERIFY_URL, data)
        if result.get("success") is not True:
            return False
        from app.core.captcha import is_expected_captcha_hostname
        if not is_expected_captcha_hostname(result.get("hostname")):
            return False
        if self._config.version == "v3":
            # v3 scores every request: reject low scores and tokens minted for another form.
            score = result.get("score")
            if not isinstance(score, (int, float)) or score < self._config.min_score:
                return False
            return result.get("action") == action
        return True
