# -*- coding: utf-8 -*-
"""Compile and run the pure-JVM sticky PinPolicy proof (JDK only)."""
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

PHONE = Path(__file__).resolve().parents[1]
SRC = PHONE / "src" / "com" / "luhui" / "phoneproxy" / "PinPolicy.java"
POC = PHONE / "tests" / "PinPolicyPoc.java"
OUT = PHONE / "verification" / "pin-policy-poc.json"

JDK_CANDIDATES = (
    os.environ.get("JAVA_HOME"),
    r"C:\Program Files\Java\jdk-17",
    r"C:\Program Files\Eclipse Adoptium\jdk-17",
    "/usr/lib/jvm/java-17-openjdk-amd64",
)


def find_jdk():
    for candidate in JDK_CANDIDATES:
        if candidate and Path(candidate, "bin", "javac.exe" if os.name == "nt" else "javac").is_file():
            return Path(candidate)
    found = shutil.which("javac")
    if found:
        return Path(found).resolve().parent.parent
    raise SystemExit("JDK 17 not found; set JAVA_HOME")


def main():
    jdk = find_jdk()
    javac = jdk / "bin" / ("javac.exe" if os.name == "nt" else "javac")
    java = jdk / "bin" / ("java.exe" if os.name == "nt" else "java")
    with tempfile.TemporaryDirectory(prefix="pin-policy-poc-") as directory:
        classes = Path(directory)
        built = subprocess.run([str(javac), "-encoding", "UTF-8", "-nowarn",
                                "-d", str(classes), str(SRC), str(POC)],
                               capture_output=True, text=True, errors="replace")
        if built.returncode != 0:
            sys.stderr.write((built.stdout or "") + (built.stderr or ""))
            return 1
        run = subprocess.run([str(java), "-cp", str(classes),
                              "com.luhui.phoneproxy.PinPolicyPoc"],
                             capture_output=True, text=True, errors="replace")
        sys.stdout.write(run.stdout or "")
        sys.stderr.write(run.stderr or "")
        payload = None
        for line in (run.stdout or "").splitlines():
            if line.strip().startswith("{"):
                payload = json.loads(line)
        if run.returncode != 0 or not payload or payload.get("failed"):
            return 1
        OUT.parent.mkdir(parents=True, exist_ok=True)
        OUT.write_text(json.dumps({
            "kind": "pin-policy-poc",
            "cases": payload["cases"],
            "passed": payload["cases"] - payload["failed"],
            "failed": payload["failed"],
        }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
