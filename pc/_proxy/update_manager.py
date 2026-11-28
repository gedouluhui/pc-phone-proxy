# -*- coding: utf-8 -*-
"""Verify, stage and atomically activate portable/installed updates."""
import dataclasses
import json
import os
import shutil
import sys
import tempfile
import time
import zipfile
from pathlib import Path

from config_transaction import TransactionError, write_lock

APP = Path(__file__).resolve().parent
INSTALL = APP.parent
for candidate in (INSTALL / "app" / "release_tools", INSTALL.parent / "tools"):
    if candidate.is_dir():
        sys.path.insert(0, str(candidate))
        break
sys.path.insert(0, str(APP))

import release_manifest  # noqa: E402
import source_fetch  # noqa: E402


@dataclasses.dataclass(frozen=True)
class StagedUpdate:
    version: int
    directory: Path
    manifest: dict


def _atomic_text(path, text):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(text, encoding="utf-8", newline="\n")
    os.replace(temporary, path)


def _safe_extract(archive, destination):
    destination = Path(destination)
    total = 0
    with zipfile.ZipFile(archive) as bundle:
        for info in bundle.infolist():
            name = info.filename.replace("\\", "/")
            if name.startswith("/") or ".." in Path(name).parts:
                raise ValueError("unsafe update archive path")
            total += info.file_size
            if total > 2 * 1024**3:
                raise ValueError("update archive is too large")
        bundle.extractall(destination)


class UpdateManager:
    def __init__(self, root, current_version):
        self.root = Path(root)
        self.current_version = int(current_version)
        self.current_path = self.root / "CURRENT"
        self.updates = self.root / "updates"
        self.backup_path = None
        self.recover()

    def stage_and_verify(self, manifest_path, signature_path, public_key_path):
        data = Path(manifest_path).read_bytes()
        signature = Path(signature_path).read_bytes()
        public_key = Path(public_key_path).read_bytes()
        document = release_manifest.verify_bytes(
            data, signature, public_key, previous_version=self.current_version - 1)
        version = int(document["version"])
        staging = self.updates / str(version)
        self.updates.mkdir(parents=True, exist_ok=True)
        temporary = Path(tempfile.mkdtemp(prefix=".stage-", dir=str(self.updates)))
        try:
            for record in document["artifacts"]:
                name = record["name"]
                local = Path(manifest_path).parent / name
                target = temporary / name
                if local.is_file():
                    shutil.copy2(local, target)
                else:
                    body = source_fetch.fetch(record["url"], max_bytes=max(1, record["size"]),
                                              timeout=120, allow_private=False)
                    target.write_bytes(body)
                release_manifest.verify_artifact(record, target)
                if target.suffix.lower() == ".zip":
                    _safe_extract(target, temporary / "payload")
            (temporary / "release-manifest.json").write_bytes(data)
            (temporary / "release-manifest.sig").write_bytes(signature)
            if staging.exists():
                shutil.rmtree(staging)
            os.replace(temporary, staging)
            return StagedUpdate(version, staging, document)
        except BaseException:
            shutil.rmtree(temporary, ignore_errors=True)
            raise

    def validate_candidate(self, staged):
        if staged.version <= self.current_version:
            raise ValueError("update version is not newer")
        for record in staged.manifest.get("artifacts", []):
            release_manifest.verify_artifact(record, staged.directory / record["name"])
        payload = staged.directory / "payload"
        if not payload.is_dir():
            payload = staged.directory
        marker = payload / "phoneproxy-selftest.json"
        if not marker.is_file():
            marker = staged.directory / "phoneproxy-selftest.json"
        try:
            result = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return False
        if result.get("ok") is not True:
            return False
        return any(path.is_file() and path.suffix.lower() == ".py"
                   for root in (payload / "_proxy", payload / "app") if root.is_dir()
                   for path in root.rglob("*.py"))

    def _payload_files(self, staged, include_binaries):
        payload = staged.directory / "payload"
        if not payload.is_dir():
            payload = staged.directory
        for relative in ("_proxy", "app", "shared", "runtime"):
            source = payload / relative
            if not source.is_dir():
                continue
            for path in source.rglob("*"):
                if not path.is_file():
                    continue
                if relative == "runtime" and not include_binaries:
                    continue
                if not include_binaries and path.suffix.lower() in (".exe", ".dll", ".pyd"):
                    continue
                yield path.relative_to(payload), path

    def _transactions(self):
        if not self.updates.is_dir():
            return []
        return sorted(self.updates.glob(".rollback-*/transaction.json"),
                      key=lambda path: path.stat().st_mtime, reverse=True)

    def _restore_transaction(self, transaction_path):
        data = json.loads(Path(transaction_path).read_text(encoding="utf-8"))
        for relative in data.get("added", []):
            target = self.root / relative
            if target.is_file():
                target.unlink()
        for relative in data.get("replaced", []):
            saved = Path(transaction_path).parent / relative
            target = self.root / relative
            if saved.is_file():
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, target)
        _atomic_text(self.current_path, data.get("previous_pointer", ""))
        data["state"] = "rolled_back"
        Path(transaction_path).write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        self.current_version = int(data.get("previous_pointer", "").strip() or "0")
        return True

    def recover(self):
        try:
            with write_lock(str(self.root / "update.lock")):
                return self._recover_unlocked()
        except TransactionError:
            return False

    def _recover_unlocked(self):
        for transaction in self._transactions():
            try:
                data = json.loads(transaction.read_text(encoding="utf-8"))
            except (OSError, ValueError, TypeError):
                continue
            if data.get("state") == "applying":
                self._restore_transaction(transaction)
        return True

    def activate(self, staged, *, requires_tun_restart=False):
        try:
            with write_lock(str(self.root / "update.lock")):
                self._recover_unlocked()
                if self.current_path.exists():
                    self.current_version = int(self.current_path.read_text(
                        encoding="utf-8").strip() or "0")
                return self._activate_locked(staged, requires_tun_restart)
        except TransactionError:
            return False

    def _activate_locked(self, staged, requires_tun_restart):
        if requires_tun_restart and (self.root / "TUN_ACTIVE").exists():
            return False
        if not self.validate_candidate(staged):
            return False
        payload = list(self._payload_files(staged, include_binaries=requires_tun_restart))
        if not payload:
            return False
        backup = self.updates / (".rollback-%d-%d" % (self.current_version, int(time.time())))
        backup.mkdir(parents=True, exist_ok=False)
        self.backup_path = backup
        previous_pointer = self.current_path.read_text(encoding="utf-8") if self.current_path.exists() else ""
        added, replaced = [], []
        for relative, _ in payload:
            target = self.root / relative
            if target.exists():
                saved = backup / relative
                saved.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(target, saved)
                replaced.append(relative.as_posix())
            else:
                added.append(relative.as_posix())
        transaction_path = backup / "transaction.json"
        transaction = {"state": "applying", "previous_pointer": previous_pointer,
                       "added": added, "replaced": replaced, "version": staged.version}
        transaction_path.write_text(json.dumps(transaction, indent=2) + "\n", encoding="utf-8")
        try:
            for relative, source in payload:
                target = self.root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
            _atomic_text(self.current_path, "%d\n" % staged.version)
            transaction["state"] = "complete"
            transaction_path.write_text(json.dumps(transaction, indent=2) + "\n", encoding="utf-8")
            self.current_version = staged.version
            return True
        except BaseException:
            self._restore_transaction(transaction_path)
            return False

    def rollback(self):
        try:
            with write_lock(str(self.root / "update.lock")):
                self._recover_unlocked()
                if not self.backup_path or not self.backup_path.is_dir():
                    return False
                transaction = self.backup_path / "transaction.json"
                if not transaction.is_file():
                    return False
                return self._restore_transaction(transaction)
        except TransactionError:
            return False
