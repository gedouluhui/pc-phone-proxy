# -*- coding: utf-8 -*-
"""Compile and run the RegionGate proof with the local JDK."""
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PHONE = Path(__file__).resolve().parents[1]
SOURCE_DIR = PHONE / "src" / "com" / "luhui" / "phoneproxy"
SOURCES = [SOURCE_DIR / "RegionGate.java"]
POC = PHONE / "tests" / "RegionGatePoc.java"
OUT = PHONE / "verification" / "region-gate-poc.json"
JSON_JAR = PHONE / "tools" / ".cache" / "json-20240303.jar"
EXPECTED_JAR_SHA256 = "3cf6cd6892e32e2b4c1c39e0f52f5248a2f5b37646fdfbb79a66b46b618414ed"

JDK_CANDIDATES = (
    os.environ.get("JAVA_HOME"),
    r"C:\Program Files\Java\jdk-17",
    r"C:\Program Files\Eclipse Adoptium\jdk-17",
    "/usr/lib/jvm/java-17-openjdk-amd64",
    "/Library/JavaVirtualMachines/temurin-17.jdk/Contents/Home",
)


def verify_jar(path, expected_sha256=EXPECTED_JAR_SHA256):
    digest = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    if digest != expected_sha256:
        raise ValueError("org.json jar SHA-256 mismatch: %s" % digest)


def find_jdk():
    for candidate in JDK_CANDIDATES:
        if candidate and Path(candidate, "bin", "javac.exe" if os.name == "nt" else "javac").is_file():
            return Path(candidate)
    found = shutil.which("javac")
    if found:
        return Path(found).resolve().parent.parent
    raise SystemExit("JDK 17 not found; set JAVA_HOME")


def main():
    if not JSON_JAR.is_file():
        raise SystemExit("missing pinned org.json jar: %s" % JSON_JAR)
    verify_jar(JSON_JAR)
    jdk = find_jdk()
    javac = jdk / "bin" / ("javac.exe" if os.name == "nt" else "javac")
    java = jdk / "bin" / ("java.exe" if os.name == "nt" else "java")
    with tempfile.TemporaryDirectory(prefix="region-gate-poc-") as directory:
        classes = Path(directory)
        compile_cmd = [str(javac), "-encoding", "UTF-8", "-nowarn", "-d", str(classes),
                       "-cp", str(JSON_JAR)] + [str(s) for s in SOURCES] + [str(POC)]
        built = subprocess.run(compile_cmd, capture_output=True, text=True, errors="replace")
        if built.returncode != 0:
            sys.stderr.write((built.stdout or "") + (built.stderr or ""))
            raise SystemExit("javac failed")
        run = subprocess.run([str(java), "-cp", str(classes) + os.pathsep + str(JSON_JAR),
                              "com.luhui.phoneproxy.RegionGatePoc"],
                             capture_output=True, text=True, errors="replace")
        sys.stdout.write(run.stdout or "")
        sys.stderr.write(run.stderr or "")
        payload = None
        for line in (run.stdout or "").splitlines():
            if line.strip().startswith("{"):
                payload = json.loads(line)
        if run.returncode != 0 or not payload or payload.get("failed"):
            raise SystemExit("region-gate proof failed")
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps({
            "kind": "region-gate-poc",
            "jdk": jdk.name,
            "sources": [str(s.relative_to(PHONE)).replace("\\", "/") for s in SOURCES],
            "cases": payload["cases"],
            "passed": payload["cases"] - payload["failed"],
            "failed": payload["failed"],
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print("cases=%d passed=%d failed=%d" % (
            payload["cases"], payload["cases"] - payload["failed"], payload["failed"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
