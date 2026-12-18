"""Download the MITRE ATT&CK Enterprise STIX bundle used for the retrieval index.

Usage (from the project root):
    python scripts/download_attack.py

Uses only the Python standard library. The URL is pinned to an exact commit of
mitre-attack/attack-stix-data and to the versioned file name, and the download is
checked against its SHA-256, so everyone indexes exactly the same ATT&CK data.
The file is saved as data/mitre/enterprise-attack.json. The version is recorded
in data/raw/SOURCES.md (section "MITRE ATT&CK").

To move to a newer ATT&CK release: change the four constants below, rebuild the
index, and treat it as a new retrieval run (rule 8), never in the middle of one.
"""
import hashlib
import json
import sys
import urllib.request
from pathlib import Path

ATTACK_VERSION = "19.2"
COMMIT = "6cda5ad8462c79e14fbb872f4e09059b18e0cfc4"  # attack-stix-data master on 2026-10-05
URL = (f"https://raw.githubusercontent.com/mitre-attack/attack-stix-data/{COMMIT}"
       f"/enterprise-attack/enterprise-attack-{ATTACK_VERSION}.json")
SHA256 = "dc1639caa5501d720e280cf1cbd8fbe009884a0c9b3e6e9ed9d0c25166c3d8f4"
OUT = Path("data/mitre/enterprise-attack.json")


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def bundle_version(path):
    """The x_mitre_version of the bundle's collection object (e.g. "19.2")."""
    bundle = json.loads(path.read_text(encoding="utf-8"))
    collection = next(o for o in bundle["objects"] if o["type"] == "x-mitre-collection")
    return collection["x_mitre_version"]


def main():
    OUT.parent.mkdir(parents=True, exist_ok=True)
    if OUT.exists() and sha256(OUT) == SHA256:
        print(f"{OUT}: already downloaded (ATT&CK {ATTACK_VERSION})")
        return
    print(f"Downloading ATT&CK Enterprise {ATTACK_VERSION} from {URL}")
    tmp = OUT.with_suffix(".part")
    urllib.request.urlretrieve(URL, tmp)
    if sha256(tmp) != SHA256:
        tmp.unlink()
        sys.exit("CHECKSUM MISMATCH: file not saved")
    version = bundle_version(tmp)  # read before deleting, so the message can show it
    if version != ATTACK_VERSION:
        tmp.unlink()
        sys.exit(f"Bundle says version {version}, expected {ATTACK_VERSION}")
    tmp.replace(OUT)
    print(f"Saved {OUT} (SHA-256 {SHA256})")


if __name__ == "__main__":
    main()
