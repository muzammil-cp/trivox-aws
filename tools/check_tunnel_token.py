"""Run in the hosted app directory. Use --fix to save only the tunnel token."""
import argparse
import base64
import json
import re
from pathlib import Path


def extract(raw):
    encoding = "utf-16" if raw.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
    text = raw.decode(encoding).strip()
    match = re.fullmatch(
        r"(?:(?:TUNNEL_TOKEN|TOKEN)\s*=\s*|(?:cloudflared(?:\.exe)?\s+)?"
        r"(?:service install|tunnel run --token)\s+)?"
        r"""(["']?)([A-Za-z0-9_+/\-]+={0,2})\1""", text
    )
    if not match:
        raise ValueError
    token = match[2]
    data = json.loads(base64.b64decode(token, altchars=b"-_", validate=True).decode("utf-8"))
    if not isinstance(data, dict) or not all(
        isinstance(data.get(key), str) and data[key].strip() for key in ("a", "t", "s")
    ):
        raise ValueError
    return token.encode("ascii")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--fix", action="store_true")
    args = parser.parse_args()
    path = Path("cloudflare_token.txt")
    try:
        raw = path.read_bytes()
        token = extract(raw)
    except OSError:
        raise SystemExit("Cannot read cloudflare_token.txt in the current directory.")
    except ValueError:
        raise SystemExit("Unrecognized format. Copy only the tunnel token from Cloudflare into a UTF-8 file.")
    if raw == token:
        print("Token format looks correct. Cloudflare acceptance was not tested.")
    elif args.fix:
        path.write_bytes(token)
        print("Saved the token alone as UTF-8. Restart the hosted app.")
    else:
        print("Extra formatting detected. Run again with --fix to remove it.")


if __name__ == "__main__":
    main()
