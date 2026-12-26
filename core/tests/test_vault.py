import json

import pyrage
import pytest
from pyrage import x25519

from r2core.vault import Vault, VaultError


@pytest.fixture
def paths(tmp_path):
    ident = x25519.Identity.generate()
    idfile = tmp_path / "identity.txt"
    idfile.write_text(str(ident))
    d = tmp_path / "vault"
    d.mkdir()
    return d, idfile


def test_add_generates_names(paths):
    v = Vault(*paths)
    assert v.add("card", "c-one", "chat") == "CARD_1"
    assert v.add("card", "c-two", "chat") == "CARD_2"
    assert v.add("api_key", "k-one", "chat") == "API_KEY_1"
    assert v.add("card", "c-three", "chat", name="MY_CARD") == "MY_CARD"
    assert v.names() == [("CARD_1", "card"), ("CARD_2", "card"), ("API_KEY_1", "api_key"), ("MY_CARD", "card")]


def test_persists_encrypted(paths):
    v = Vault(*paths)
    v.add("password", "hunter2-plain", "chat")
    raw = (paths[0] / "vault.age").read_bytes()
    assert b"hunter2-plain" not in raw
    assert Vault(*paths).get("PASSWORD_1") == "hunter2-plain"


def test_same_value_not_duplicated(paths):
    v = Vault(*paths)
    a = v.add("card", "same-value", "chat")
    assert v.add("card", "same-value", "chat") == a
    assert len(v.names()) == 1


def test_rename_remove(paths):
    v = Vault(*paths)
    v.add("card", "val", "chat")
    v.rename("CARD_1", "VISA")
    assert v.get("VISA") == "val"
    assert v.items() == {"VISA": "val"}
    v.remove("VISA")
    assert v.names() == []


def test_allowlist_stores_hash_only(paths):
    v = Vault(*paths)
    v.allow("not-a-secret-value")
    assert v.allowed("not-a-secret-value")
    assert not v.allowed("other")
    ident = x25519.Identity.from_str(paths[1].read_text().strip())
    plain = pyrage.decrypt((paths[0] / "vault.age").read_bytes(), [ident]).decode()
    assert "not-a-secret-value" not in plain
    assert len(json.loads(plain)["allow"]) == 1


def test_bad_identity_raises_VaultError(paths, tmp_path):
    Vault(*paths).add("card", "val", "chat")
    other = tmp_path / "other.txt"
    other.write_text(str(x25519.Identity.generate()))
    with pytest.raises(VaultError):
        Vault(paths[0], other).names()


def test_file_is_owner_only(paths):
    Vault(*paths).add("card", "val", "chat")
    assert (paths[0] / "vault.age").stat().st_mode & 0o077 == 0


def test_failed_write_keeps_old_vault(paths, monkeypatch):
    v = Vault(*paths)
    v.add("card", "early", "chat")

    def boom(*a):
        raise OSError("replace failed")

    monkeypatch.setattr("os.replace", boom)
    with pytest.raises(OSError):
        v.add("card", "late", "chat")
    monkeypatch.undo()
    assert not (paths[0] / "vault.tmp").exists()
    assert Vault(*paths).items() == {"CARD_1": "early"}
