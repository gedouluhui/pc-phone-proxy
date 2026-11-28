# -*- coding: utf-8 -*-
"""Verify, stage and atomically activate portable/installed updates."""
import dataclasses
import json
import os
import shutil
import sys
import tempfile
import time
from pathlib import Path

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


class UpdateManager:
    def __init__(self, root, current_version):
        self.root = Path(root)
        self.current_version = int(current_version)
        self.current_path = self.root / "CURRENT"
        self.updates = self.root / "updates"
        self.backup_path = None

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
        marker = staged.directory / "phoneproxy-selftest.json"
        try:
            result = json.loads(marker.read_text(encoding="utf-8"))
        except (OSError, ValueError, TypeError):
            return False
        return result.get("ok") is True

    def _payload_files(self, staged, include_binaries):
        for relative in ("_proxy", "app", "shared", "runtime"):
            source = staged.directory / relative
            if not source.is_dir():
                continue
            for path in source.rglob("*"):
                if not path.is_file():
                    continue
                if relative == "runtime" and not include_binaries:
                    continue
                if not include_binaries and path.suffix.lower() in (".exe", ".dll", ".pyd"):
                    continue
                yield path.relative_to(staged.directory), path

    def activate(self, staged, *, requires_tun_restart=False):
        if requires_tun_restart and (self.root / "TUN_ACTIVE").exists():
            return False
        if not self.validate_candidate(staged):
            return False
        backup = self.updates / (".rollback-%d-%d" % (self.current_version, int(time.time())))
        backup.mkdir(parents=True, exist_ok=False)
        self.backup_path = backup
        previous_pointer = self.current_path.read_text(encoding="utf-8") if self.current_path.exists() else ""
        (backup / "CURRENT").write_text(previous_pointer, encoding="utf-8")
        backed_up = []
        try:
            for relative, source in self._payload_files(staged, include_binaries=requires_tun_restart):
                target = self.root / relative
                if target.exists():
                    saved = backup / relative
                    saved.parent.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(target, saved)
                    backed_up.append((target, saved))
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(source, target)
            _atomic_text(self.current_path, "%d\n" % staged.version)
            self.current_version = staged.version
            return True
        except BaseException:
            for target, saved in reversed(backed_up):
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, target)
            _atomic_text(self.current_path, previous_pointer)
            self.current_version = int(previous_pointer.strip() or "0")
            return False

    def rollback(self):
        if not self.backup_path or not self.backup_path.is_dir():
            return False
        for saved in self.backup_path.rglob("*"):
            if saved.is_file():
                target = self.root / saved.relative_to(self.backup_path)
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(saved, target)
        pointer = self.backup_path / "CURRENT"
        if pointer.exists():
            _atomic_text(self.current_path, pointer.read_text(encoding="utf-8"))
            self.current_version = int(pointer.read_text(encoding="utf-8").strip() or "0")
        return True
