"""Test scoping and automatic unlock without a real password manager account."""

from copy import deepcopy
import json
from subprocess import CompletedProcess

import pytest

from vw_browser import VaultwardenLoginBackend, vw_source


ACCOUNT = "00000000-0000-0000-0000-000000000001"
ORG = "00000000-0000-0000-0000-000000000002"
COLLECTION = "00000000-0000-0000-0000-000000000003"
ITEM = "00000000-0000-0000-0000-000000000004"
HANDLE = "vaultwarden:" + ITEM


@pytest.fixture
def cli(tmp_path, monkeypatch):
    """Model the CLI's account identity, list, and get operations."""
    cfg = {
        "enabled": True, "organization_id": ORG, "collection_id": COLLECTION,
        "server_url": "https://vault.example.test", "credentials_command": "credentials",
    }
    item = {
        "id": ITEM, "type": 1, "organizationId": ORG, "collectionIds": [COLLECTION],
        "name": "Career portal", "login": {
            "username": "operator@example.test", "password": "synthetic-password",
            "totp": "JBSWY3DPEHPK3PXP", "uris": [
                {"uri": "https://jobs.example.test:443/login"},
                {"uri": "https://login.example.test"},
                {"uri": "https://ignore.example.test", "match": 5},
                {"uri": "http://insecure.example.test"},
            ],
        },
    }
    data = {"account": ACCOUNT, "items": [item], "item": item, "calls": [], "leases": []}

    def get_credentials(names, env, command, timeout):
        assert env == {} and command == "credentials"
        return {names[0]: f"user.{ACCOUNT}", names[1]: "test-secret", names[2]: "test-master"}, []

    def mint(binary, *, appdata_dir, credentials_env, **kwargs):
        assert appdata_dir == tmp_path / "plugin-data/vaultwarden/browser-bw-cli"
        data["leases"].append(appdata_dir)
        return "test-session"

    def run(binary, *args, appdata_dir, extra_env):
        assert extra_env == {"BW_SESSION": "test-session"}
        assert args[-1] == "--nointeraction"
        data["calls"].append(args[:-1])
        if args[:-1] == ("list", "items", "--organizationid", ORG):
            body = data["items"]
        else:
            assert args[:-1] == ("get", "item", ITEM)
            body = data["item"]
        return CompletedProcess(args, 0, json.dumps(body), "")

    monkeypatch.setattr("vw_browser.get_hermes_home", lambda: tmp_path)
    monkeypatch.setattr("hermes_cli.config.read_user_config_raw", lambda path: {"vault": {"vaultwarden": cfg}})
    monkeypatch.setattr(vw_source, "find_bw", lambda *args: tmp_path / "bw")
    monkeypatch.setattr(vw_source, "resolve_auto_unlock_credentials", get_credentials)
    monkeypatch.setattr(vw_source, "_bw_status", lambda *args: {"status": "locked", "userId": data["account"]})
    monkeypatch.setattr(vw_source, "mint_session", mint)
    monkeypatch.setattr(vw_source, "_sync_bw_vault", lambda *args, **kwargs: True)
    monkeypatch.setattr(vw_source, "_run_bw", run)
    return cfg, data


def test_list_rejects_personal_other_collection_and_hidden_items(cli):
    _, data = cli
    for extra in ({"organizationId": None}, {"collectionIds": []}, {"viewPassword": False}, {"type": 2}):
        data["items"].append({**data["item"], **extra})
    meta, = VaultwardenLoginBackend().list_items()
    assert meta.id == HANDLE
    assert meta.allowed_origins == ("https://jobs.example.test", "https://login.example.test")
    assert meta.has_otp
    assert "synthetic-password" not in repr(meta)
    assert "JBSWY3DPEHPK3PXP" not in repr(meta)


def test_fill_uses_one_validated_snapshot(cli):
    _, data = cli
    backend = VaultwardenLoginBackend()
    with backend.fill_context():
        assert backend.get_meta(HANDLE).origin == "https://jobs.example.test"
        data["item"] = deepcopy(data["item"])
        data["item"]["login"]["password"] = "new-password"
        assert backend.resolve_password(HANDLE) == "synthetic-password"
        assert backend.resolve_otp(HANDLE).isdigit()
    assert data["calls"] == [("get", "item", ITEM)]
    assert len(data["leases"]) == 1
    assert backend.resolve_password(HANDLE) == "new-password"


def test_direct_read_checks_collection_and_rejects_name_lookup(cli):
    _, data = cli
    backend = VaultwardenLoginBackend()
    assert backend.get_meta("vaultwarden:Career portal") is None
    assert data["calls"] == []
    data["item"]["collectionIds"] = []
    assert backend.get_meta(HANDLE) is None
    with pytest.raises(RuntimeError, match="unavailable"):
        backend.resolve_password(HANDLE)


def test_requires_explicit_opt_in(cli):
    cfg, data = cli
    cfg["enabled"] = "true"
    with pytest.raises(RuntimeError, match="disabled"):
        VaultwardenLoginBackend().list_items()
    assert data["leases"] == []


def test_refuses_preexisting_cli_login_for_another_account(cli):
    _, data = cli
    data["account"] = ORG
    with pytest.raises(RuntimeError, match="another Bitwarden account"):
        VaultwardenLoginBackend().list_items()
    assert data["leases"] == []
