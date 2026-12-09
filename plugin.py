from typing import Any, Dict, List, Mapping, Optional

from app.core.captcha import ICaptchaProvider
from app.core.i18n import N_
from app.core.plugins import BasePlugin
from app.plugins.recaptcha.provider import RecaptchaConfig, RecaptchaProvider


class RecaptchaPlugin(BasePlugin):
    """Protects login and registration with Google reCAPTCHA (v2 checkbox or v3 invisible score)."""

    id = "recaptcha"
    name = "Google reCAPTCHA"
    version = "1.0.0"
    description = "Protects login and registration forms with Google reCAPTCHA v2 or v3."
    author = "ZenShop Team"

    def get_extra_settings_schema(self) -> List[Dict[str, Any]]:
        return [
            {
                "key": "recaptcha_site_key",
                "label": N_("reCAPTCHA Site Key"),
                "type": "text",
                "default": "",
                "description": N_("Public site key from the Google reCAPTCHA admin console."),
            },
            {
                "key": "recaptcha_secret_key",
                "label": N_("reCAPTCHA Secret Key"),
                "type": "password",
                "default": "",
                "description": N_("Secret key used by the server to verify responses. Stored encrypted."),
            },
            {
                "key": "recaptcha_version",
                "label": N_("reCAPTCHA Version (v2/v3)"),
                "type": "text",
                "default": "v2",
                "description": N_("'v2' shows the \"I'm not a robot\" checkbox, 'v3' runs invisibly and scores each request. Must match the key type."),
            },
            {
                "key": "recaptcha_min_score",
                "label": N_("reCAPTCHA v3 Minimum Score"),
                "type": "number",
                "default": 0.5,
                "description": N_("v3 only: requests scoring below this value (0.0 - 1.0) are rejected."),
            },
            {
                "key": "recaptcha_protect_login",
                "label": N_("Protect Login"),
                "type": "boolean",
                "default": True,
                "description": N_("Require reCAPTCHA on storefront and backoffice login."),
            },
            {
                "key": "recaptcha_protect_register",
                "label": N_("Protect Registration"),
                "type": "boolean",
                "default": True,
                "description": N_("Require reCAPTCHA on customer registration."),
            },
        ]

    def get_captcha_provider(self, settings: Mapping[str, Any]) -> Optional[ICaptchaProvider]:
        config = RecaptchaConfig.from_settings(settings)
        return RecaptchaProvider(config) if config else None
