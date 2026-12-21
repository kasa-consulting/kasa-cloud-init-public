#!/usr/bin/env python3
"""Safely discover and update the Debian 13 GenericCloud image pin.

The updater deliberately keeps the mutable discovery endpoint out of the
checked-in pin. It accepts the SHA512SUMS entry published over Debian's official
HTTPS endpoint for the one intended variant, verifies one downloaded qcow2
against that entry, and then renders the complete immutable pin as an atomic
file replacement.
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
from html.parser import HTMLParser
from pathlib import Path
import re
import sys
from typing import Callable
from urllib.parse import urlparse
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
IMAGE_FILE = ROOT / "templates" / "deb13" / "image.yaml"

IMAGE_HOST = "cloud.debian.org"
METADATA_HOST = "cdimage.debian.org"
CLOUD_ROOT = "/images/cloud"
CODENAME = "trixie"
DEBIAN_MAJOR_VERSION = "13"
BUILD_RE = re.compile(r"\d{8}-\d{4}")
SHA512_RE = re.compile(r"[0-9a-f]{128}")
IMAGE_FILE_HEADER = """\
# Debian cloud image pin for this release directory.
#
# Managed by tools/debian_image_updater.py. The updater verifies the HTTPS
# SHA512 metadata and the downloaded image before changing this immutable pin.\
"""


@dataclass(frozen=True)
class UpdateResult:
    previous: ImagePin
    proposed: ImagePin | None


def build_key(build: str) -> tuple[int, int]:
    """Return a safely comparable build identifier, rejecting malformed input."""
    if not BUILD_RE.fullmatch(build):
        raise ImagePinError(f"invalid Debian cloud image build: {build!r}")
    date, sequence = build.split("-", 1)
    return int(date), int(sequence)


def image_url(build: str, name: str) -> str:
    build_key(build)
    return f"https://{IMAGE_HOST}{CLOUD_ROOT}/{CODENAME}/{build}/{name}"


def validate_image_pin(document: dict[object, object]) -> ImagePin:
    """Validate the immutable Debian 13 GenericCloud image-pin contract."""
    pin = validate_generic_image_pin(document)
    if pin.os != "debian":
        raise ImagePinError("Debian updater requires os: debian")
    return pin


def render_image_pin(pin: ImagePin) -> str:
    """Render all immutable coordinates together; never partially update a pin."""
    return render_generic_image_pin(pin, header=IMAGE_FILE_HEADER)


class _DirectoryListingParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.builds: set[str] = set()

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag != "a":
            return
        href = dict(attrs).get("href")
        if href and BUILD_RE.fullmatch(href.removesuffix("/")) and href.endswith("/"):
            self.builds.add(href[:-1])


def latest_build(directory_listing: bytes) -> str:
    """Select the newest versioned stable build directory from Debian's index."""
    parser = _DirectoryListingParser()
    try:
        parser.feed(directory_listing.decode("utf-8"))
        parser.close()
    except UnicodeDecodeError as error:
        raise ImagePinError("Debian cloud directory listing is not UTF-8") from error
    if not parser.builds:
        raise ImagePinError("Debian cloud directory listing has no versioned builds")
    return max(parser.builds, key=build_key)


def checksum_for_name(checksums: bytes, name: str) -> str:
    """Extract exactly one trusted SHA512SUMS entry for the expected filename."""
    try:
        lines = checksums.decode("utf-8").splitlines()
    except UnicodeDecodeError as error:
        raise ImagePinError("SHA512SUMS is not UTF-8") from error
    pattern = re.compile(rf"^({SHA512_RE.pattern})[ \t]+\*?{re.escape(name)}$")
    matches = [match.group(1) for line in lines if (match := pattern.fullmatch(line))]
    if len(matches) != 1:
        raise ImagePinError(f"SHA512SUMS must contain exactly one entry for {name}")
    return matches[0]


def fetch_metadata(url: str) -> bytes:
    """Fetch official HTTPS metadata with no redirect-based trust-boundary escape."""
    request = Request(url, headers={"User-Agent": "kasa-debian-image-updater/1"})
    try:
        with urlopen(request, timeout=60) as response:
            if response.geturl() != url:
                raise ImagePinError("upstream redirected a trusted metadata URL")
            return response.read()
    except ImagePinError:
        raise
    except OSError as error:
        raise ImagePinError(f"failed to fetch {url}: {error}") from error


def download_and_verify(url: str, expected_sha512: str) -> None:
    """Stream one HTTPS mirror download and compare it with independent metadata."""
    request = Request(url, headers={"User-Agent": "kasa-debian-image-updater/1"})
    digest = hashlib.sha512()
    expected_name = Path(urlparse(url).path).name
    try:
        with urlopen(request, timeout=300) as response:
            redirected = urlparse(response.geturl())
            if (
                redirected.scheme != "https"
                or not redirected.hostname
                or redirected.username is not None
                or redirected.password is not None
                or Path(redirected.path).name != expected_name
            ):
                raise ImagePinError(
                    "image redirect must be HTTPS, credential-free, and retain the expected filename"
                )
            while block := response.read(1024 * 1024):
                digest.update(block)
    except ImagePinError:
        raise
    except OSError as error:
        raise ImagePinError(f"failed to download {url}: {error}") from error
    if digest.hexdigest() != expected_sha512:
        raise ImagePinError("downloaded qcow2 SHA512 does not match authenticated metadata")


def update_image_pin(
    path: Path,
    *,
    fetch: Callable[[str], bytes] = fetch_metadata,
    download: Callable[[str, str], None] = download_and_verify,
    write: bool = True,
) -> UpdateResult:
    """Find and verify a newer pin, or return a no-op result without writing."""
    current = load_image_pin(path)
    release_url = f"https://{METADATA_HOST}{CLOUD_ROOT}/{CODENAME}/"
    candidate_build = latest_build(fetch(release_url))
    if build_key(candidate_build) <= build_key(current.build):
        return UpdateResult(previous=current, proposed=None)

    candidate_name = (
        f"debian-{DEBIAN_MAJOR_VERSION}-genericcloud-amd64-{candidate_build}.qcow2"
    )
    candidate_url = image_url(candidate_build, candidate_name)
    metadata_url = f"https://{METADATA_HOST}{CLOUD_ROOT}/{CODENAME}/{candidate_build}/"
    checksums = fetch(metadata_url + "SHA512SUMS")
    candidate = ImagePin(
        os="debian",
        version=DEBIAN_MAJOR_VERSION,
        codename=CODENAME,
        build=candidate_build,
        name=candidate_name,
        url=candidate_url,
        checksum_algorithm="sha512",
        checksum=checksum_for_name(checksums, candidate_name),
    )
    validate_image_pin(candidate.__dict__)
    download(candidate.url, candidate.checksum)
    if write:
        atomic_write(path, render_image_pin(candidate))
    return UpdateResult(previous=current, proposed=candidate)


def _write_github_output(path: Path, result: UpdateResult) -> None:
    lines = [f"status={'updated' if result.proposed else 'current'}", f"previous_build={result.previous.build}"]
    if result.proposed:
        lines.extend(
            (
                f"build={result.proposed.build}",
                f"url={result.proposed.url}",
                f"sha512={result.proposed.checksum}",
                "verification_source=cdimage.debian.org HTTPS SHA512SUMS and qcow2 download",
            )
        )
    with path.open("a", encoding="utf-8") as output:
        output.write("\n".join(lines) + "\n")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image-file", type=Path, default=IMAGE_FILE)
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--github-output", type=Path)
    args = parser.parse_args()
    try:
        result = update_image_pin(args.image_file, write=not args.dry_run)
        if args.github_output:
            _write_github_output(args.github_output, result)
    except ImagePinError as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    if result.proposed:
        print(
            f"Verified Debian image update: {result.previous.build} -> {result.proposed.build}"
        )
    else:
        print(f"Debian image pin is current at {result.previous.build}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
