"""Generate a small synthetic project, scan it, then remove it."""
from pathlib import Path
import tempfile
from devguard.cli import main

def demo() -> None:
    with tempfile.TemporaryDirectory(prefix="devguard-demo-") as directory:
        root = Path(directory)
        (root / ".env").write_text("NEXT_PUBLIC_API_KEY=" + "manufactured-not-a-real-key\n", encoding="utf-8")
        (root / "settings.py").write_text("DEBUG = " + "True\n", encoding="utf-8")
        (root / "Dockerfile").write_text("FROM python:3.12-slim\nRUN echo demo\n", encoding="utf-8")
        main([str(root), "--fail-on", "none"])

if __name__ == "__main__":
    demo()
