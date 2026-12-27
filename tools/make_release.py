"""
Make a zip that runs on Windows without git: the tracked files, the built pages and VERSION.json.

    npm run build
    python tools/make_release.py spectra.zip

The simulators in Malwares/ are left out, because antivirus programs may delete the whole zip.
"""
import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from server.pipeline import evidence  # noqa: E402

FOLDER = "Spectra"


def git(*args: str) -> str:
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout


def main() -> int:
    if len(sys.argv) != 2:
        print(__doc__)
        return 2
    changed = git("status", "--porcelain", "--untracked-files=no").strip()
    if changed:
        print(f"Commit your changes first, or VERSION.json would name the wrong version:\n{changed}")
        return 1
    pages = ROOT / "dist" / "spa"
    if not (pages / "index.html").exists():
        print("Run `npm run build` first.")
        return 1
    tracked = [name for name in git("ls-files", "-z").split("\0") if name and not name.startswith("Malwares/")]
    built = [p.relative_to(ROOT).as_posix() for p in pages.rglob("*") if p.is_file()]
    version = {"commit": git("rev-parse", "HEAD").strip(),
               "files": {name: evidence.sha256_file(str(ROOT / name)) for name in evidence.code_files()}}
    with zipfile.ZipFile(sys.argv[1], "w", zipfile.ZIP_DEFLATED) as out:
        for name in tracked + built:
            out.write(ROOT / name, f"{FOLDER}/{name}")
        out.writestr(f"{FOLDER}/VERSION.json", json.dumps(version, indent=2))
    print(f"{sys.argv[1]}: {len(tracked) + len(built)} files, commit {version['commit'][:7]}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
