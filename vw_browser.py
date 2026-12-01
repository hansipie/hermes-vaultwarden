"""Read browser logins from one Vaultwarden organization collection."""

from __future__ import annotations

import json
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit
from uuid import UUID

from agent.vault_backends.base import LoginBackend
from agent.vault_store import VaultError, VaultItemMeta, normalize_origin, normalize_otp_secret, totp_now
from hermes_constants import get_hermes_home

if __package__:
    from . import vw_source
else:
    import vw_source


def _item_id(value: object) -> str:
    """Accept only canonical IDs so Bitwarden cannot fall back to a name search."""
    if isinstance(value, str):
        try:
            if str(UUID(value)) == value:
                return value
        except ValueError:
            pass
    raise ValueError("Expected a canonical Bitwarden UUID")


def _origins(login: dict) -> tuple[str, ...]:
    """Normalize explicit HTTPS URIs without widening them to subdomains."""
    origins = []
    for entry in login.get("uris") or []:
        if not isinstance(entry, dict) or entry.get("match") == 5:
            continue
        uri = entry.get("uri")
        if not isinstance(uri, str):
            continue
        try:
            parts = urlsplit(uri)
            if parts.scheme == "https" and parts.username is None and parts.password is None:
                origins.append(normalize_origin(uri))
        except (ValueError, VaultError):
            continue
    return tuple(dict.fromkeys(origins))


@dataclass
class _BrowserSession:
    """Private CLI lease and validated item snapshots for one operation."""

    binary: Path
    appdata: Path
    organization: str
    collection: str
    token: str = field(repr=False)
    items: dict[str, dict] = field(default_factory=dict, repr=False)

    def run(self, *args: str) -> str:
        """Run one CLI operation without putting the session on the command line."""
        result = vw_source._run_bw(
            self.binary, *args, "--nointeraction", appdata_dir=self.appdata,
            extra_env={"BW_SESSION": self.token},
        )
        if result.returncode:
            raise RuntimeError("Bitwarden CLI could not read the browser collection")
        return result.stdout

    def includes(self, item: dict) -> bool:
        """Check server-returned ownership and collection membership on every read."""
        return (
            isinstance(item, dict)
            and item.get("type") == 1
            and not item.get("deletedDate")
            and not item.get("viewPassword") is False
            and item.get("organizationId") == self.organization
            and isinstance(item.get("collectionIds"), list)
            and self.collection in item["collectionIds"]
            and isinstance(item.get("login"), dict)
        )

    def get(self, item_id: str) -> dict | None:
        """Return only an exact, in-scope item, reusing its snapshot during fill."""
        if item_id not in self.items:
            item = json.loads(self.run("get", "item", item_id))
            if not self.includes(item) or item.get("id") != item_id:
                return None
            self.items[item_id] = item
        return self.items[item_id]


class VaultwardenLoginBackend(LoginBackend):
    """Opt-in, collection-scoped browser logins for a dedicated CLI account."""

    name = "vaultwarden"
    prefix = "vaultwarden:"
    display_name = "Vaultwarden"

    def __init__(self):
        self._active: ContextVar[_BrowserSession | None] = ContextVar(
            "vaultwarden_browser_session", default=None,
        )

    def _open(self) -> _BrowserSession:
        """Read non-secret profile configuration and start an isolated CLI lease."""
        from hermes_cli.config import read_user_config_raw

        home = get_hermes_home()
        cfg = (read_user_config_raw(home / "config.yaml").get("vault") or {}).get(self.name) or {}
        if cfg.get("enabled") is not True:
            raise RuntimeError("Vaultwarden browser logins are disabled")
        organization = _item_id(cfg.get("organization_id"))
        collection = _item_id(cfg.get("collection_id"))
        server = cfg.get("server_url", "")
        parts = urlsplit(server)
        if (parts.scheme != "https" or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment):
            raise ValueError("Configure an HTTPS Bitwarden server URL without credentials")
        binary = vw_source.find_bw(cfg.get("binary_path"))
        if binary is None:
            raise RuntimeError("Bitwarden CLI is unavailable")
        command = cfg.get("credentials_command")
        if not isinstance(command, str) or not command.strip():
            raise ValueError("Configure a credentials command for the dedicated browser account")

        # A separate CLI login prevents reuse of the operator's or secret source's account.
        appdata = vw_source._profile_bw_appdata(home, "browser-bw-cli")
        names = ("BW_CLIENTID", "BW_CLIENTSECRET", "BW_MASTER_PASSWORD")
        credentials, _ = vw_source.resolve_auto_unlock_credentials(
            names, {}, command, cfg.get("credentials_command_timeout"),
        )
        key_prefix, _, user_id = credentials["BW_CLIENTID"].strip().partition(".")
        if key_prefix != "user":
            raise ValueError("Use the dedicated account's personal Bitwarden API key")
        user_id = _item_id(user_id)
        status = vw_source._bw_status(binary, appdata)
        if status["status"] != "unauthenticated" and status.get("userId") != user_id:
            raise RuntimeError("The browser CLI is signed in to another Bitwarden account")
        token = vw_source.mint_session(
            binary, home_path=home, appdata_dir=appdata,
            server_url=server, credentials_env=credentials,
        )
        if vw_source._bw_status(binary, appdata).get("userId") != user_id:
            raise RuntimeError("The browser CLI did not sign in to the configured account")
        vw_source._sync_bw_vault(binary, token, appdata_dir=appdata)
        return _BrowserSession(binary, appdata, organization, collection, token)

    @contextmanager
    def fill_context(self):
        """Keep the item used by the origin recheck consistent with the filled secret."""
        if self._active.get() is not None:
            yield
            return
        context = self._active.set(self._open())
        try:
            yield
        finally:
            self._active.reset(context)

    def _metadata(self, item: dict) -> VaultItemMeta | None:
        """Expose the item handle and browser matching metadata only."""
        login = item["login"]
        origins = _origins(login)
        password = login.get("password")
        if not origins or not isinstance(password, str) or not password:
            return None
        try:
            handle = self.prefix + _item_id(item.get("id"))
        except ValueError:
            return None
        username = login.get("username")
        username = username if isinstance(username, str) else None
        return VaultItemMeta(
            id=handle, kind="login", origin=origins[0],
            label=str(item.get("name") or origins[0]), created_at=str(item.get("creationDate") or ""),
            identifier_type="username" if username else None, identifier=username or None,
            allowed_origins=origins, has_otp=bool(login.get("totp")),
        )

    def list_items(self) -> list[VaultItemMeta]:
        """List usable HTTPS logins from the configured organization collection."""
        with self.fill_context():
            session = self._active.get()
            items = json.loads(session.run("list", "items", "--organizationid", session.organization))
            if not isinstance(items, list):
                raise RuntimeError("Bitwarden CLI returned an invalid item list")
            return [meta for item in items if session.includes(item) and (meta := self._metadata(item))]

    def _get(self, handle: str) -> dict | None:
        """Resolve a handle only inside the current CLI lease."""
        if not self.owns(handle):
            return None
        try:
            item_id = _item_id(handle[len(self.prefix):])
        except ValueError:
            return None
        return self._active.get().get(item_id)

    def get_meta(self, handle: str) -> VaultItemMeta | None:
        """Return current metadata for the exact credential handle."""
        with self.fill_context():
            item = self._get(handle)
            return self._metadata(item) if item else None

    def resolve_password(self, handle: str) -> str:
        """Return the password to Hermes' origin-checked fill path."""
        with self.fill_context():
            item = self._get(handle)
            if not item or not self._metadata(item):
                raise RuntimeError("The browser login is unavailable")
            return item["login"]["password"]

    def resolve_otp(self, handle: str) -> str | None:
        """Mint a code from the same validated item without emitting its TOTP seed."""
        with self.fill_context():
            item = self._get(handle)
            seed = item["login"].get("totp") if item and self._metadata(item) else None
            if not isinstance(seed, str) or not seed:
                return None
            try:
                return totp_now(normalize_otp_secret(seed))
            except (VaultError, ValueError):
                return None
