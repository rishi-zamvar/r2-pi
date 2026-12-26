"""Age-encrypted secret store. One file, rewritten whole on every change."""
import hashlib
import json
import os
import time
from pathlib import Path

import pyrage
from pyrage import x25519


class VaultError(Exception):
    pass


def _hash(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


class Vault:
    def __init__(self, dir: Path, identity: Path):
        self.file = Path(dir) / "vault.age"
        try:
            self._id = x25519.Identity.from_str(Path(identity).read_text().strip())
        except Exception as e:
            raise VaultError("cannot read identity") from e

    def _load(self) -> dict:
        if not self.file.exists():
            return {"entries": {}, "allow": []}
        try:
            return json.loads(pyrage.decrypt(self.file.read_bytes(), [self._id]))
        except Exception as e:  # never include data in the message
            raise VaultError("cannot decrypt vault") from e

    def _save(self, data: dict) -> None:
        blob = pyrage.encrypt(json.dumps(data).encode(), [self._id.to_public()])
        tmp = self.file.with_suffix(".tmp")
        tmp.write_bytes(blob)
        os.replace(tmp, self.file)

    def add(self, type: str, value: str, source: str, name: str | None = None) -> str:
        data = self._load()
        for n, e in data["entries"].items():
            if e["value"] == value:
                return n
        if name is None:
            prefix = type.upper() + "_"
            i = 1
            while prefix + str(i) in data["entries"]:
                i += 1
            name = prefix + str(i)
        data["entries"][name] = {"type": type, "value": value, "source": source, "created": time.time()}
        self._save(data)
        return name

    def get(self, name: str) -> str:
        return self._load()["entries"][name]["value"]

    def names(self) -> list[tuple[str, str]]:
        return [(n, e["type"]) for n, e in self._load()["entries"].items()]

    def items(self) -> dict[str, str]:
        return {n: e["value"] for n, e in self._load()["entries"].items()}

    def rename(self, old: str, new: str) -> None:
        data = self._load()
        data["entries"][new] = data["entries"].pop(old)
        self._save(data)

    def remove(self, name: str) -> None:
        data = self._load()
        del data["entries"][name]
        self._save(data)

    def allow(self, value: str) -> None:
        data = self._load()
        h = _hash(value)
        if h not in data["allow"]:
            data["allow"].append(h)
            self._save(data)

    def allowed(self, value: str) -> bool:
        return _hash(value) in self._load()["allow"]
