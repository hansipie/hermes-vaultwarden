import os
from pathlib import Path
from unittest.mock import Mock

import pytest
import hermes_cli.config as core
import vw_source as vw


@pytest.mark.parametrize('persist,ambient,on_disk,warn', [
    (True, 'stored-token', 'stored-token', False),
    (True, 'other-token', 'stored-token', True),
    (False, 'stored-token', 'stored-token', True),
])
def test_fresh_process_ambient_warning(tmp_path, monkeypatch, persist, ambient, on_disk, warn):
    vw._reset_cache_for_tests(tmp_path)
    monkeypatch.setenv('BW_SESSION', ambient)
    monkeypatch.setattr(core, 'get_hermes_home', lambda: tmp_path)
    monkeypatch.setattr(core, 'ensure_hermes_home', lambda: None)
    monkeypatch.setattr(core, 'require_env_writable', lambda *a: None)
    monkeypatch.setattr(vw, 'get_source_environment', lambda: dict(os.environ))
    monkeypatch.setattr(vw, 'find_bw', lambda *_: Path('/bin/bw'))
    monkeypatch.setattr(vw, 'mint_session', Mock(return_value='new-session'))
    monkeypatch.setattr(vw, 'fetch_vaultwarden_secrets', Mock(return_value=({'A': 'v'}, [])))
    (tmp_path / '.env').write_text(f'BW_SESSION={on_disk}\n')
    cfg = {'auto_unlock': True, 'item_name': 'x', 'persist_session_file': persist}
    result = vw.VaultwardenSource().fetch(cfg, tmp_path)
    assert any('ignoring BW_SESSION' in w for w in result.warnings) is warn
    vw._reset_cache_for_tests(tmp_path)
