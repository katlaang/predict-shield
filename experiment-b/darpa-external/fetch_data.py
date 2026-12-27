"""Fetch selected public archive members and pinned labels, verifying SHA-256."""
import argparse
import hashlib
import io
import json
import struct
import urllib.request
import zipfile
import zlib
from pathlib import Path

URL = "https://zenodo.org/api/records/18450779/files/DARPA-TC-E3-Parquet.zip/content"
ARCHIVE_SIZE = 17923292432
LABEL_BASE = ("https://raw.githubusercontent.com/lorenzo9uerra/theseus/"
              "7477463476bb01a810d7724d9593bbe1d536d4f9/"
              "ground_truth/reapr-ground-truth/darpa-tc-engagement3/")


def sha(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for b in iter(lambda: f.read(1024 * 1024), b""):
            h.update(b)
    return h.hexdigest()


def read_range(start, end):
    req = urllib.request.Request(URL, headers={"Range": f"bytes={start}-{end}"})
    with urllib.request.urlopen(req, timeout=300) as r:
        if r.status != 206 or r.headers.get("Content-Range") != f"bytes {start}-{end}/{ARCHIVE_SIZE}":
            raise IOError("Server did not honor the requested archive range")
        return r.read()


class Archive(io.RawIOBase):
    def __init__(self):
        self.pos = 0
        self.cache = {}

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.pos

    def seek(self, offset, whence=0):
        self.pos = offset if whence == 0 else self.pos + offset if whence == 1 else ARCHIVE_SIZE + offset
        if self.pos < 0:
            raise ValueError("Negative seek")
        return self.pos

    def read(self, size=-1):
        size = min(ARCHIVE_SIZE-self.pos, size if size >= 0 else ARCHIVE_SIZE-self.pos)
        out = bytearray()
        while size > 0:
            block = self.pos // 1048576
            if block not in self.cache:
                start = block * 1048576
                self.cache[block] = read_range(start, min(ARCHIVE_SIZE-1, start+1048575))
                if len(self.cache) > 8:
                    del self.cache[next(iter(self.cache))]
            offset = self.pos % 1048576
            part = self.cache[block][offset:offset+size]
            if not part:
                raise IOError("Short range response")
            out.extend(part)
            self.pos += len(part)
            size -= len(part)
        return bytes(out)


def extract(archive, info, dest, expected):
    archive.seek(info.header_offset)
    fields = struct.unpack("<IHHHHHIIIHH", archive.read(30))
    if fields[0] != 0x04034B50 or fields[3] != 8 or fields[2] & 8:
        raise ValueError("Unsupported ZIP member format")
    start = info.header_offset + 30 + fields[-2] + fields[-1]
    end = start + info.compress_size - 1
    req = urllib.request.Request(URL, headers={"Range": f"bytes={start}-{end}"})
    temp = dest.with_suffix(".part")
    dec = zlib.decompressobj(-15)
    crc = size = received = 0
    created = False
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            if r.status != 206 or r.headers.get("Content-Range") != f"bytes {start}-{end}/{ARCHIVE_SIZE}":
                raise IOError("Server did not honor the member range")
            with temp.open("xb") as f:
                created = True
                for block in iter(lambda: r.read(1024 * 1024), b""):
                    received += len(block)
                    data = dec.decompress(block)
                    f.write(data)
                    size += len(data)
                    crc = zlib.crc32(data, crc)
                data = dec.flush()
                f.write(data)
                size += len(data)
                crc = zlib.crc32(data, crc)
        if not dec.eof or received != info.compress_size or size != info.file_size or crc != info.CRC:
            raise IOError("ZIP member integrity check failed")
        if sha(temp) != expected:
            raise IOError("SHA-256 mismatch")
        temp.replace(dest)
    finally:
        if created and temp.exists():
            temp.unlink()


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--data", type=Path, required=True)
    p.add_argument("--verify-only", action="store_true")
    args = p.parse_args()
    args.data.mkdir(parents=True, exist_ok=True)
    manifest = json.loads(Path(__file__).with_name("manifest.json").read_text())
    archive = None
    z = None
    try:
        for filename, item in manifest.items():
            dest = args.data / filename
            if dest.exists():
                if sha(dest) != item["sha256"]:
                    raise ValueError(f"Existing file has wrong hash: {dest}")
                continue
            if args.verify_only:
                raise FileNotFoundError(dest)
            if "member" in item:
                if archive is None:
                    archive = Archive()
                    z = zipfile.ZipFile(archive)
                extract(archive, z.getinfo(item["member"]), dest, item["sha256"])
            else:
                with urllib.request.urlopen(LABEL_BASE + item["label_file"], timeout=120) as r:
                    data = r.read()
                if hashlib.sha256(data).hexdigest() != item["sha256"]:
                    raise ValueError("Label SHA-256 mismatch")
                with dest.open("xb") as f:
                    f.write(data)
            print("Verified", filename, flush=True)
    finally:
        if z is not None:
            z.close()


if __name__ == "__main__":
    main()
