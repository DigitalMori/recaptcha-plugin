# ZenShop Google reCAPTCHA plugin

Protects the login and registration forms of [ZenShop](https://github.com/DigitalMori/ZenShop) with Google reCAPTCHA: v2 (checkbox) or v3 (invisible score).

## Settings

| Setting | Default | Meaning |
|---|---|---|
| reCAPTCHA Site Key | empty | Public key from the reCAPTCHA admin console. |
| reCAPTCHA Secret Key | empty | Secret used by the server to verify responses. Stored encrypted. |
| reCAPTCHA Version | `v2` | `v2` or `v3`. It must match the type of the keys. |
| reCAPTCHA v3 Minimum Score | 0.5 | v3 only: requests scoring lower (0.0 to 1.0) are rejected. |
| Protect Login | on | Storefront and backoffice login. |
| Protect Registration | on | Customer registration. |

The plugin stays inactive until both keys are set.

## How it works

Each response is verified server-side with `siteverify` and the hostname it returns is checked. With v3 the score must reach the minimum and the token must have been issued for the same form.

## Install

Copy this repository to `app/plugins/recaptcha` of a ZenShop checkout, then enable the plugin from the **Plugins** page and fill in its settings.

## Tests

The tests in `tests/` use ZenShop's fixtures: copy this repository to `app/plugins/recaptcha` of a ZenShop checkout (a copy, not a symlink: the core refuses plugin folders outside `app/plugins`), then run from the ZenShop folder:

```bash
ENVIRONMENT=development python -m pytest -p tests.conftest <path to this repository>/tests
```

## License

GNU Affero General Public License v3.0 (see [LICENSE](LICENSE)), the same as ZenShop.
