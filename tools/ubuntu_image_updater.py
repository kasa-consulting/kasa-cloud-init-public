#!/usr/bin/env python3
"""Discover and verify a released Ubuntu cloud image."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
from typing import Callable
from urllib.request import Request, urlopen

from image_pin import (
    ImagePin,
    ImagePinError,
    atomic_write,
    load_image_pin,
    render_image_pin as render_generic_image_pin,
    validate_image_pin as validate_generic_image_pin,
)


ROOT = Path(__file__).resolve().parents[1]
IMAGE_FILE = ROOT / "templates" / "ubuntu26" / "image.yaml"
IMAGE_HOST = "cloud-images.ubuntu.com"
BUILD_RE = re.compile(r"\d{8}(?:\.\d+)?")
NAME = "ubuntu-26.04-server-cloudimg-amd64.img"
SHA256_RE = re.compile(r"[0-9a-f]{64}")
IMAGE_FILE_HEADER = """\
# Ubuntu cloud image pin for this release directory.
#
# Managed by tools/ubuntu_image_updater.py. The updater verifies Canonical's
# SHA256 metadata and the downloaded image before changing this immutable pin.\
"""


@dataclass(frozen=True)
class UpdateResult:
    previous: ImagePin
    proposed: ImagePin | None


def build_key(build: str) -> tuple[int, int]:
    if not BUILD_RE.fullmatch(build):
        raise ImagePinError(f"invalid Ubuntu cloud image build: {build!r}")
    date, _, revision = build.partition(".")
    return int(date), int(revision or 0)


def image_url(
    build: str, *, version: str = "26.04", codename: str = "resolute"
) -> str:
    build_key(build)
    name = f"ubuntu-{version}-server-cloudimg-amd64.img"
    return f"https://{IMAGE_HOST}/releases/{codename}/release-{build}/{name}"


def validate_image_pin(document: dict[object, object]) -> ImagePin:
    pin = validate_generic_image_pin(document)
    if pin.os != "ubuntu":
        raise ImagePinError("Ubuntu updater requires os: ubuntu")
    return pin


def render_image_pin(pin: ImagePin) -> str:
    return render_generic_image_pin(pin, header=IMAGE_FILE_HEADER)


class _ReleaseListingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.builds: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if not href or not href.startswith("release-") or not href.endswith("/"):
            return
        build = href.removeprefix("release-").removesuffix("/")
        if BUILD_RE.fullmatch(build):
            self.builds.add(build)


def latest_build(directory_listing: bytes) -> str:
    parser = _ReleaseListingParser()
    try:
        parser.feed(directory_listing.decode("utf-8"))
        parser.close()
    except UnicodeDecodeError as error:
        raise ImagePinError("Ubuntu release listing is not UTF-8") from error
    if not parser.builds:
        raise ImagePinError("Ubuntu release listing has no versioned release builds")
    return max(parser.builds, key=build_key)


def checksum_for_name(checksums: bytes, name: str = NAME) -> str:
    try:
        lines = checksums.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise ImagePinError("SHA256SUMS is not UTF-8") from error
    pattern = re.compile(rf"^({SHA256_RE.pattern})[ \t]+\*?{re.escape(name)}$")
    matches = [match.group(1) for line in lines if (match := pattern.fullmatch(line))]
    if len(matches) != 1:
        raise ImagePinError(f"SHA256SUMS must contain exactly one entry for {name}")
    return matches[0]


def fetch_metadata(url: str) -> bytes:
    request = Request(url, headers={"User-Agent": "kasa-ubuntu-image-updater/1"})
    try:
        with urlopen(request, timeout=60) as response:
            if response.geturl() != url:
                raise ImagePinError("upstream redirected a trusted Ubuntu metadata URL")
            return response.read()
    except ImagePinError:
        raise
    except OSError as error:
        raise ImagePinError(f"failed to fetch {url}: {error}") from error


def download_and_verify(url: str, expected_sha256: str) -> None:
    request = Request(url, headers={"User-Agent": "kasa-ubuntu-image-updater/1"})
    digest = hashlib.sha256()
    try:
        with urlopen(request, timeout=300) as response:
            if response.geturl() != url:
                raise ImagePinError("upstream redirected the immutable Ubuntu image URL")
            while block := response.read(1024 * 1024):
                digest.update(block)
    except ImagePinError:
        raise
    except OSError as error:
        raise ImagePinError(f"failed to download {url}: {error}") from error
    if digest.hexdigest() != expected_sha256:
        raise ImagePinError("downloaded Ubuntu image SHA256 does not match metadata")


def update_image_pin(
    path: Path,
    *,
    fetch: Callable[[str], bytes] = fetch_metadata,
    download: Callable[[str, str], None] = download_and_verify,
    write: bool = True,
) -> UpdateResult:
    current = load_image_pin(path)
    if current.os != "ubuntu":
        raise ImagePinError("Ubuntu updater requires an Ubuntu image pin")
    release_root = f"/releases/{current.codename}"
    listing_url = f"https://{IMAGE_HOST}{release_root}/"
    candidate_build = latest_build(fetch(listing_url))
    if build_key(candidate_build) <= build_key(current.build):
        return UpdateResult(previous=current, proposed=None)

    base = f"https://{IMAGE_HOST}{release_root}/release-{candidate_build}/"
    candidate = ImagePin(
        os="ubuntu",
        version=current.version,
        codename=current.codename,
        build=candidate_build,
        name=current.name,
        url=image_url(
            candidate_build,
            version=current.version,
            codename=current.codename,
        ),
        checksum_algorithm="sha256",
        checksum=checksum_for_name(fetch(base + "SHA256SUMS"), current.name),
    )
    validate_image_pin(candidate.__dict__)
    download(candidate.url, candidate.checksum)
    if write:
        atomic_write(path, render_image_pin(candidate))
    return UpdateResult(previous=current, proposed=candidate)


def _write_github_output(path: Path, result: UpdateResult) -> None:
    lines = [
        f"status={'updated' if result.proposed else 'current'}",
        f"previous_build={result.previous.build}",
    ]
    if result.proposed:
        lines.extend(
            (
                f"build={result.proposed.build}",
                f"url={result.proposed.url}",
                f"sha256={result.proposed.checksum}",
                "verification_source=cloud-images.ubuntu.com versioned HTTPS SHA256SUMS and image download",
            )
        )
    with path.open("a", encoding="utf-8") as output:
        output.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-file", type=Path, default=IMAGE_FILE)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--github-output", type=Path)
    arguments = parser.parse_args()
    try:
        result = update_image_pin(arguments.image_file, write=not arguments.dry_run)
        if arguments.github_output:
            _write_github_output(arguments.github_output, result)
    except ImagePinError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1
    if result.proposed:
        print(f"Verified Ubuntu image update: {result.previous.build} -> {result.proposed.build}")
    else:
        print(f"Ubuntu image pin is current at {result.previous.build}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
