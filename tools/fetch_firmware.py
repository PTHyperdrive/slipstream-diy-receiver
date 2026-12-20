"""Download Corsair's SLIPSTREAM WIRELESS USB Receiver firmware from Corsair's own server and verify it.

The firmware is Corsair's property and is NOT part of this repository. This script fetches the public
package that Corsair's web firmware updater serves, checks it against pinned SHA-512 hashes (and the
hash Corsair publishes in its index), and unpacks it for flashing:

  corsair/fw/index_1b1c_1ba6.json                      Corsair's package index (as downloaded)
  corsair/fw/SLIPSTREAMWIRELESS_DONGLE_5.6.126.zip     the package
  corsair/fw/dongle_5.6.126/Cerebro_Dongle_App_v5.6.126.bin  (+ .json)  application image

  python tools/fetch_firmware.py [--out corsair/fw]
"""
import argparse
import base64
import hashlib
import io
import json
import pathlib
import shutil
import ssl
import subprocess
import sys
import urllib.request
import zipfile

BASE = "https://www.corsair.com/firmware-storage/firmware/public/fw/"
INDEX = "slipstream-wireless-usb-receiver_1b1c_1ba6.json"
PACKAGE = "SLIPSTREAMWIRELESS_DONGLE_5.6.126.zip"
ZIP_SHA512 = "Rd/s3XZEYlodxwSMM/UmJu1hd60eW4euVTnFW+5IydFDtqVxvx2bVMHlyP+4qYQQOhTpQJWnM2sS+3ZpUzubPg=="
IMAGE = "Cerebro_Dongle_App_v5.6.126.bin"
IMAGE_SHA512 = "GENPb5NKN4KLxIE3c536VcJc09q0ZI8lv1Ufe4Rz1yjFTz/WSE4VktQurHvnpXx3A5XdHwJebesTtK7JB+0uZg=="


def get(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0 (fetch_firmware.py)"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.read()
    except (ssl.SSLError, urllib.error.URLError) as e:
        # Some Python builds (e.g. MSYS2) ship without a CA bundle; fall back to the system curl.
        if shutil.which("curl") is None:
            raise
        print(f"  urllib failed ({e}); retrying with curl")
        return subprocess.run(["curl", "-fsSL", "-A", "Mozilla/5.0", url], check=True, capture_output=True).stdout


def sha512_b64(data):
    return base64.b64encode(hashlib.sha512(data).digest()).decode()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="corsair/fw")
    a = ap.parse_args()
    out = pathlib.Path(a.out)
    out.mkdir(parents=True, exist_ok=True)

    print(f"GET {BASE}{INDEX}")
    index_raw = get(BASE + INDEX)
    index = json.loads(index_raw)
    pkg = index["packages"]["slipstream-wireless-dongle"]
    if pkg["source"] != PACKAGE:
        sys.exit(f"Corsair now serves {pkg['source']} (this script pins {PACKAGE}); update the pins after review")
    if pkg["integrity"] != "sha512-" + ZIP_SHA512:
        sys.exit("Corsair's published hash differs from the pinned one; refusing")
    (out / "index_1b1c_1ba6.json").write_bytes(index_raw)

    print(f"GET {BASE}{PACKAGE}")
    zdata = get(BASE + PACKAGE)
    if sha512_b64(zdata) != ZIP_SHA512:
        sys.exit("package SHA-512 mismatch; refusing")
    (out / PACKAGE).write_bytes(zdata)

    dst = out / "dongle_5.6.126"
    dst.mkdir(exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(zdata)) as z:
        for name in z.namelist():
            if "/" in name or "\\" in name or name.startswith("."):
                sys.exit(f"unexpected path in package: {name}")
            (dst / name).write_bytes(z.read(name))
    inner = json.loads((dst / IMAGE.replace(".bin", ".json")).read_text())["firmware"]
    image = (dst / IMAGE).read_bytes()
    if sha512_b64(image) != IMAGE_SHA512 or inner["integrity"] != "sha512-" + IMAGE_SHA512:
        sys.exit("application image SHA-512 mismatch; refusing")
    print(f"image {dst / IMAGE}: {len(image)} bytes, application {inner['provides']['application']}, "
          f"device {inner['device-id']['vid']}:{inner['device-id']['pid']}")
    print("FIRMWARE FETCHED AND VERIFIED")


if __name__ == "__main__":
    main()
