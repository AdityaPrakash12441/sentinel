#!/usr/bin/env python3
"""Download and decompress j-klawson/security-gym-v4 (exp_7d_brute_v4.db.zst)."""

from __future__ import annotations

import argparse
import hashlib
import shutil
import subprocess  # noqa: S404
from pathlib import Path

from huggingface_hub import hf_hub_download

REPO_ID = "j-klawson/security-gym-v4"
FILENAME = "exp_7d_brute_v4.db.zst"
DEFAULT_OUT = Path("data/exp_7d_brute_v4.db")


def sha256_file(path: Path) -> str:
    """Compute SHA-256 hex digest streaming in 1 MB chunks."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(1024 * 1024):
            hasher.update(chunk)
    return hasher.hexdigest()


def _decompress_zst(src: Path, dst: Path) -> None:
    dst.parent.mkdir(parents=True, exist_ok=True)
    tmp_dst = dst.with_suffix(dst.suffix + ".part")
    try:
        try:
            import zstandard as zstd  # type: ignore[import-not-found]
        except ImportError:
            zstd = None

        if zstd is not None:
            dctx = zstd.ZstdDecompressor()
            with src.open("rb") as src_f, tmp_dst.open("wb") as dst_f:
                dctx.copy_stream(src_f, dst_f)
        else:
            zstd_bin = shutil.which("zstd")
            if not zstd_bin:
                raise RuntimeError(
                    "Neither Python 'zstandard' package nor 'zstd' CLI binary is available."
                )
            subprocess.run(  # noqa: S603
                [zstd_bin, "-d", "-f", "-q", "-o", str(tmp_dst), str(src)],
                check=True,
            )
        tmp_dst.replace(dst)
    except Exception:
        if tmp_dst.exists():
            tmp_dst.unlink()
        raise


def fetch_dataset(out_path: Path = DEFAULT_OUT, *, force: bool = False) -> Path:
    """Download and decompress exp_7d_brute_v4.db idempotently."""
    if out_path.is_file() and not force:
        size_bytes = out_path.stat().st_size
        digest = sha256_file(out_path)
        print(f"Already present (skipping): {out_path}")
        print(f"  size_bytes: {size_bytes} ({size_bytes / (1024 * 1024):.2f} MiB)")
        print(f"  sha256    : {digest}")
        return out_path

    print(f"Downloading {REPO_ID}/{FILENAME}...")
    compressed_path = Path(
        hf_hub_download(
            repo_id=REPO_ID,
            filename=FILENAME,
            repo_type="dataset",
        )
    )
    print(f"Decompressing {compressed_path} -> {out_path}...")
    _decompress_zst(compressed_path, out_path)

    size_bytes = out_path.stat().st_size
    digest = sha256_file(out_path)
    print(f"Ready: {out_path}")
    print(f"  size_bytes: {size_bytes} ({size_bytes / (1024 * 1024):.2f} MiB)")
    print(f"  sha256    : {digest}")
    return out_path


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Fetch and decompress Security-Gym exp_7d_brute_v4.db."
    )
    parser.add_argument("--out", type=Path, default=DEFAULT_OUT)
    parser.add_argument(
        "--force",
        action="store_true",
        help="Re-download/decompress even if exists.",
    )
    args = parser.parse_args()
    fetch_dataset(args.out, force=args.force)


if __name__ == "__main__":
    main()
