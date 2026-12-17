#!/usr/bin/env python3
"""Build immutable cloud-init snippets and self-contained Proxmox scripts."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile

from render import (
    APPDATA_MOUNT,
    CONFIG,
    CONFIG_FILE,
    DEFAULT_RELEASE,
    LOCAL_CONFIG,
    PROFILES,
    PRIVATE_SOURCE_MARKER,
    ROOT,
    SSH_ALLOW_USERS,
    Image,
    LxcTemplate,
    Profile,
    docker_features,
    expand_template,
    load_image,
    load_lxc_template,
    load_release,
    lxc_template_name,
    profile_flags,
    render,
    render_lxc,
    resolve_config_path,
    template_name,
)


COMMAND_TEMPLATE = ROOT / "templates" / "proxmox-create.sh.tmpl"
LXC_COMMAND_TEMPLATE = ROOT / "templates" / "proxmox-lxc-create.sh.tmpl"
BUNDLE_MARKER = ".kasa-cloud-init-bundle"

@dataclass(frozen=True)
class VendorArtifact:
    vmid: int
    template_name: str
    filename: str
    digest: str
    content: str


@dataclass(frozen=True)
class LxcArtifact:
    """One profile's container pair: what the host runs, and what the guest runs.

    The guest bootstrap is deliberately usable on its own against an already
    created container, so the two are separate files rather than one script.
    """

    ctid: int
    name: str
    bootstrap_filename: str
    command_filename: str
    bootstrap: str
    command: str


def fail(message: str) -> None:
    raise SystemExit(f"ERROR: {message}")


def run(command: list[str], *, input_text: str | None = None) -> str:
    result = subprocess.run(
        command,
        input=input_text,
        text=True,
        capture_output=True,
        check=False,
    )
    if result.returncode:
        if result.stdout:
            print(result.stdout, file=sys.stderr, end="")
        if result.stderr:
            print(result.stderr, file=sys.stderr, end="")
        fail(f"command failed: {shlex.join(command)}")
    return result.stdout


def sha256(content: str) -> str:
    return hashlib.sha256(content.encode("utf-8")).hexdigest()


def source_provenance() -> dict[str, str]:
    """Describe the working tree this build came from.

    Template names carry no version, so this is the only way a running VM can
    say which build produced it. A dirty tree is recorded rather than rejected;
    iterating locally is normal, shipping from a dirty tree should be visible.
    """
    git = shutil.which("git")
    commit = "unknown"
    dirty = "unknown"
    if git:
        result = subprocess.run(
            [git, "-C", str(ROOT), "rev-parse", "HEAD"],
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode == 0:
            commit = result.stdout.strip()
            status = subprocess.run(
                [git, "-C", str(ROOT), "status", "--porcelain"],
                text=True,
                capture_output=True,
                check=False,
            )
            if status.returncode == 0:
                dirty = "true" if status.stdout.strip() else "false"
    return {
        "SOURCE_COMMIT": commit,
        "SOURCE_TREE_DIRTY": dirty,
        "BUILT_AT": datetime.datetime.now(datetime.timezone.utc)
        .replace(microsecond=0)
        .isoformat(),
    }


def render_command(
    *,
    profile: Profile,
    vendor: VendorArtifact,
    image: Image,
    public_key: str,
    release: str = DEFAULT_RELEASE,
) -> str:
    """Render one VM's Proxmox creation script.

    Goes through expand_template rather than plain substitution so the script can carry
    `#% if ssh_user_ca`: a CA-only template must not pass --sshkeys, and must not assert
    that Proxmox generated authorized keys it was never given. This is the same path
    render_lxc_command already uses.
    """
    replacements = {
        "@@VMID@@": str(vendor.vmid),
        "@@NAME@@": vendor.template_name,
        "@@CPU@@": CONFIG["CPU"],
        "@@CPU_TYPE@@": CONFIG["CPU_TYPE"],
        "@@MEM_MIN@@": CONFIG["MEM_MIN"],
        "@@MEM_MAX@@": CONFIG["MEM_MAX"],
        "@@BRIDGE@@": CONFIG["BRIDGE"],
        "@@VLAN_TAG@@": CONFIG["VLAN_TAG"],
        "@@VM_STORAGE_NAME@@": CONFIG["VM_STORAGE_NAME"],
        "@@SNIPPET_STORAGE_NAME@@": CONFIG["SNIPPET_STORAGE_NAME"],
        "@@ISO_STORAGE_PATH@@": CONFIG["ISO_STORAGE_PATH"],
        "@@ROOT_DISK_SIZE@@": CONFIG["ROOT_DISK_SIZE"],
        "@@APPDATA_DISK_SIZE@@": CONFIG["APPDATA_DISK_SIZE"],
        "@@APPDATA_SERIAL@@": CONFIG["APPDATA_SERIAL"],
        "@@APPDATA_WWN@@": CONFIG["APPDATA_WWN"],
        "@@VENDOR_SNIPPET_NAME@@": vendor.filename,
        "@@VENDOR_SHA256@@": vendor.digest,
        "@@SSH_PUBLIC_KEY@@": public_key,
        "@@IMAGE_NAME@@": image.name,
        "@@IMAGE_CHECKSUM_ALGORITHM@@": image.checksum_algorithm,
        "@@IMAGE_CHECKSUM@@": image.checksum,
        "@@IMAGE_URL@@": image.url,
    }
    quoted = {marker: shlex.quote(value) for marker, value in replacements.items()}
    flags = {
        **profile_flags(profile),
        "keep_kernel_nic_names": load_release(release).keep_kernel_nic_names,
    }
    try:
        return expand_template(COMMAND_TEMPLATE, flags, quoted)
    except ValueError as error:
        fail(f"Proxmox command template: {error}")


def render_lxc_command(
    *,
    profile: Profile,
    ctid: int,
    name: str,
    pin: LxcTemplate,
    bootstrap_filename: str,
    bootstrap_digest: str,
    public_key: str,
) -> str:
    values = {
        "CTID": str(ctid),
        "HOSTNAME": name,
        "PROFILE_NAME": profile.name,
        "LXC_TEMPLATE": pin.template,
        "LXC_TEMPLATE_STORAGE": CONFIG["LXC_TEMPLATE_STORAGE"],
        "LXC_ROOTFS_STORAGE": CONFIG["LXC_ROOTFS_STORAGE"],
        "LXC_ROOT_DISK_SIZE": CONFIG["LXC_ROOT_DISK_SIZE"],
        "LXC_APPDATA_STORAGE": CONFIG["LXC_APPDATA_STORAGE"],
        "LXC_APPDATA_DISK_SIZE": CONFIG["LXC_APPDATA_DISK_SIZE"],
        "APPDATA_MOUNT": APPDATA_MOUNT,
        "LXC_CPU": CONFIG["LXC_CPU"],
        "LXC_MEMORY": CONFIG["LXC_MEMORY"],
        "LXC_SWAP": CONFIG["LXC_SWAP"],
        "BRIDGE": CONFIG["BRIDGE"],
        "LXC_VLAN_TAG": CONFIG["LXC_VLAN_TAG"],
        "LXC_NAMESERVER": CONFIG["LXC_NAMESERVER"],
        "TIMEZONE": CONFIG["TIMEZONE"],
        "SSH_PUBLIC_KEY": public_key,
        "BOOTSTRAP_NAME": bootstrap_filename,
        "BOOTSTRAP_SHA256": bootstrap_digest,
    }
    replacements = {
        f"@@{key}@@": shlex.quote(value) for key, value in values.items()
    }
    return expand_template(
        LXC_COMMAND_TEMPLATE, profile_flags(profile), replacements
    )


def validate_generated_lxc(profile: Profile, artifact: LxcArtifact) -> None:
    """Check the container pair before either file reaches the output directory.

    The separation these assertions defend is the whole point of having four
    profiles: a base container that quietly gained Docker's feature set would
    still work, which is exactly why nothing downstream would notice.
    """
    command = artifact.command
    name = artifact.command_filename
    validate_injected_keys(f"{artifact.name} create script", artifact.command)

    # Read the options the script actually passes to pct. Scanning the whole
    # file would trip over the script's own post-create assertions, which name
    # the very features they exist to reject.
    features = re.findall(r"--features\s+(\S+)", command)
    granted = {token for value in features for token in value.split(",")}

    if not re.search(r"--unprivileged\s+1\b", command):
        fail(f"{name}: container must be created unprivileged")
    if re.search(r"--unprivileged\s+0\b", command):
        fail(f"{name}: container must never be created privileged")

    expected = set(docker_features(profile))
    if expected:
        if granted != expected:
            fail(
                f"{name}: a Docker profile built with LXC_DOCKER_FEATURES="
                f"{CONFIG['LXC_DOCKER_FEATURES']} must grant exactly "
                f"{', '.join(sorted(expected))}, found {sorted(granted) or 'nothing'}"
            )
    elif profile.docker and features:
        fail(
            f"{name}: a Docker profile built with LXC_DOCKER_FEATURES=none must "
            f"pass no --features at all, found {features}"
        )
    elif features:
        fail(
            f"{name}: a base profile must pass no --features at all; Proxmox "
            f"already defaults every one of them to off, found {features}"
        )

    for token in sorted(granted):
        if token.split("=")[0] in ("fuse", "mknod", "mount", "force_rw_sys"):
            fail(f"{name}: must not grant {token}")
    if "unconfined" in command:
        fail(f"{name}: must not weaken the container's AppArmor profile")
    # Look for the capability, not the word: the script explains in prose that
    # it has no replace path, and that sentence must not trip this check.
    if re.search(r"^\s*--replace\)", command, re.MULTILINE):
        fail(f"{name}: must not accept a replace flag that destroys a container")
    if "pct destroy" in command:
        fail(f"{name}: must not destroy a container")
    mount_points = re.findall(r"--mp(\d+)\s", command)
    if mount_points != ["0"]:
        fail(
            f"{name}: must attach exactly one mount point, mp0; "
            f"found {mount_points or 'none'}"
        )

    shellcheck = shutil.which("shellcheck")
    for filename, content in (
        (artifact.bootstrap_filename, artifact.bootstrap),
        (artifact.command_filename, command),
    ):
        try:
            run(["bash", "-n"], input_text=content)
        except SystemExit:
            fail(f"{filename}: generated script is not valid bash")
        if shellcheck:
            run([shellcheck, "--shell", "bash", "-"], input_text=content)


def validate_injected_keys(label: str, script: str) -> None:
    """Validate every injected key the way Proxmox validates it: one line at a time.

    Proxmox's `--sshkeys` runs `ssh-keygen -l` per line and dies with "SSH public key
    validation error" if any line fails. Counting `ssh-ed25519` occurrences does not catch
    a mangled line, and neither does `bash -n` or shellcheck -- a shell assignment holding
    corrupted keys is still valid shell. Only per-line validation catches it, which is why
    this exists rather than a substring check.
    """
    match = re.search(r"^SSH_PUBLIC_KEY='([^']*)'", script, re.MULTILINE | re.DOTALL)
    if match is None:
        # A certificate-only build injects no key and omits the assignment entirely.
        if "--sshkeys" in script or "--ssh-public-keys" in script:
            fail(f"{label}: passes an SSH key argument without defining SSH_PUBLIC_KEY")
        return

    lines = match.group(1).splitlines()
    if not lines:
        fail(f"{label}: SSH_PUBLIC_KEY is empty")
    with tempfile.TemporaryDirectory(prefix="kasa-key-check.") as temp_dir:
        for number, line in enumerate(lines, start=1):
            key_file = Path(temp_dir) / f"key{number}.pub"
            key_file.write_text(line + "\n", encoding="utf-8")
            result = subprocess.run(
                ["ssh-keygen", "-l", "-f", str(key_file)],
                capture_output=True,
                text=True,
                check=False,
            )
            if result.returncode != 0:
                fail(
                    f"{label}: injected key on line {number} is not a valid public key: "
                    f"{line[:60]!r}. Proxmox validates each line separately and would "
                    "refuse this with 'SSH public key validation error'."
                )


def validate_generated_command(
    vendor: VendorArtifact, command: str, release: str = DEFAULT_RELEASE
) -> None:
    appdata_volume = (
        "${VM_STORAGE_NAME}:${APPDATA_DISK_SIZE},"
        "ssd=1,discard=on,iothread=1,backup=1,"
        "serial=${APPDATA_SERIAL},wwn=${APPDATA_WWN}"
    )
    assignments = (
        f"APPDATA_DISK_SIZE={shlex.quote(CONFIG['APPDATA_DISK_SIZE'])}",
        f"APPDATA_SERIAL={shlex.quote(CONFIG['APPDATA_SERIAL'])}",
        f"APPDATA_WWN={shlex.quote(CONFIG['APPDATA_WWN'])}",
    )
    if (
        command.count("--scsi1") != 1
        or appdata_volume not in command
        or any(assignment not in command for assignment in assignments)
    ):
        fail("generated Proxmox command must attach exactly one configured APPDATA disk")
    if "NEEDS_APPDATA" in command or "needs_appdata" in command:
        fail("generated Proxmox command must not make APPDATA optional")
    if "poweroff" in command or "powers off" in command:
        fail("generated Proxmox command must not tell the operator the VM powers off")
    if "the VM remains running afterward" not in command:
        fail("generated Proxmox command must describe first-boot running state")

    # Ubuntu 26.04 clones fail first boot when cloud-init cannot rename the NIC
    # (render.Release.keep_kernel_nic_names), so the import must be the prepared copy.
    nic_fragments = (
        'GRUB_CMDLINE_LINUX="$GRUB_CMDLINE_LINUX net.ifnames=0"',
        "s/$/ net.ifnames=0/",
        'import_path="$work_dir/root.raw"',
        "release_work_image",
    )
    if load_release(release).keep_kernel_nic_names:
        for fragment in nic_fragments:
            if fragment not in command:
                fail(f"generated Proxmox command must boot with net.ifnames=0: {fragment}")
    elif "net.ifnames" in command:
        fail(f"generated Proxmox command for {release} must not change NIC naming")
    if 'qm importdisk "$vmid" "$import_path"' not in command:
        fail("generated Proxmox command must import $import_path")

    for fragment in (
        "sha256) image_checksum_command=sha256sum",
        "sha512) image_checksum_command=sha512sum",
        'require_command "$image_checksum_command"',
        '"$IMAGE_CHECKSUM" "$image_temp" | "$image_checksum_command" --check -',
        '"$IMAGE_CHECKSUM" "$image_path" | "$image_checksum_command" --check -',
    ):
        if fragment not in command:
            fail(f"generated Proxmox command is missing image verification: {fragment}")

    # A cached image must be checked against the pin and replaced when it fails,
    # not trusted by filename. Ubuntu's image name carries no build, so the same
    # path holds a different image after every re-pin.
    if "image_needs_download" not in command:
        fail(
            "generated Proxmox command must verify a cached image against the pin "
            "rather than trusting its filename"
        )
    if "mv --no-clobber" in command:
        fail(
            "generated Proxmox command must replace an image that failed the pin; "
            "--no-clobber would keep the stale build"
        )
    if re.search(r"^\s*eval\b", command, re.MULTILINE):
        fail("generated Proxmox command must not eval a checksum command")

    # The NIC is one line of shell, and getting it wrong is silent: a template on a
    # trunk bridge with no tag comes up with a link and no network, which looks like a
    # cloud-init failure rather than a missing option.
    if command.count("--net0") != 1:
        fail("generated Proxmox command must configure exactly one NIC")
    if f"VLAN_TAG={shlex.quote(CONFIG['VLAN_TAG'])}" not in command:
        fail("generated Proxmox command must carry the configured VLAN_TAG")
    if "tag=${VLAN_TAG}" not in command:
        fail("generated Proxmox command must tag the NIC when a VLAN is configured")

    # One hardware profile for every release, by operator decision on 2026-09-15;
    # AGENTS.md records it and what each part costs. Asserted here rather than in
    # the template alone, because the template is the thing that could change.
    if f"CPU_TYPE={shlex.quote(CONFIG['CPU_TYPE'])}" not in command:
        fail("generated Proxmox command must carry the configured CPU_TYPE")
    if '--cpu "$CPU_TYPE"' not in command:
        fail("generated Proxmox command must set the CPU model from CPU_TYPE")
    if "--cpu host" in command:
        fail(
            "generated Proxmox command must not pin the CPU to the building node's "
            "model; a host-model template will not migrate"
        )

    # q35 provides a PCIe root complex on every release (operator decision
    # 2026-09-27). Reject duplicate or legacy machine flags as well as omissions.
    if command.count("--machine") != 1 or not re.search(r"--machine q35\s", command):
        fail("generated Proxmox command must use exactly one --machine q35")

    # UEFI, and the EFI variable store it needs. A template booted through OVMF
    # without an efidisk0 keeps its boot entries nowhere, so it survives the build
    # and fails on the first clone that reboots.
    if "--bios ovmf" not in command:
        fail("generated Proxmox command must boot the template through OVMF")
    if "seabios" in command:
        fail("generated Proxmox command must not select the legacy BIOS")
    if command.count("--efidisk0") != 1:
        fail("generated Proxmox command must attach exactly one EFI disk")
    if "efitype=4m" not in command:
        fail("generated Proxmox command must use the 4m EFI variable store")

    # Keys not enrolled: an empty variable store, so Secure Boot is off and the
    # kernel stays out of lockdown. Deliberate -- it is what lets a clone load an
    # unsigned out-of-tree module without per-clone efidisk0 surgery -- so the
    # build asserts the empty store rather than merely tolerating it.
    if "pre-enrolled-keys=0" not in command:
        fail("generated Proxmox command must leave the Secure Boot keys unenrolled")
    if "pre-enrolled-keys=1" in command:
        fail("generated Proxmox command must not enrol the Secure Boot keys")

    # The cloud-init seed must not ride the IDE bus. i440fx puts ide2 on the PIIX
    # controller, where the Debian cloud kernel never enumerates the ATAPI CD, so
    # the guest gets no datasource and cloud-init silently does not run.
    if "--scsi2 \"${VM_STORAGE_NAME}:cloudinit\"" not in command:
        fail("generated Proxmox command must attach the cloud-init drive to scsi2")
    if "--ide2" in command:
        fail(
            "generated Proxmox command must not put the cloud-init drive on ide2; "
            "on i440fx the guest never enumerates it and cloud-init does not run"
        )

    validate_injected_keys(f"{vendor.template_name} create script", command)

    cloud_init = shutil.which("cloud-init")
    if cloud_init:
        with tempfile.TemporaryDirectory(prefix="kasa-bundle-check.") as temp_dir:
            vendor_path = Path(temp_dir) / vendor.filename
            vendor_path.write_text(vendor.content, encoding="utf-8")
            run([cloud_init, "schema", "--config-file", str(vendor_path)])
    run(["bash", "-n"], input_text=command)
    shellcheck = shutil.which("shellcheck")
    if shellcheck:
        run([shellcheck, "--shell", "bash", "-"], input_text=command)


def install_artifact(directory: Path, name: str, content: str, mode: int) -> Path:
    destination = directory / name
    encoded = content.encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(prefix=f".{name}.", dir=directory)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as artifact:
            artifact.write(encoded)
            artifact.flush()
            os.fsync(artifact.fileno())
        temporary.chmod(mode)
        os.replace(temporary, destination)
        if not destination.exists() or destination.read_bytes() != encoded:
            fail(f"artifact installation verification failed: {destination}")
    finally:
        temporary.unlink(missing_ok=True)
    return destination


def prepare_output_directory() -> Path:
    """Resolve ARTIFACT_OUTPUT_DIR and take ownership of it.

    The directory holds generated output and nothing else. A marker file
    records that a build owns it, so a mistyped path cannot scatter artifacts
    into a directory that holds real work, and a rebuild starts clean instead
    of leaving scripts behind from an earlier NAME_PREFIX for scp to pick up.
    """
    directory = Path(CONFIG["ARTIFACT_OUTPUT_DIR"]).expanduser()
    if not directory.is_absolute():
        directory = ROOT / directory

    if directory.exists() and not directory.is_dir():
        fail(f"ARTIFACT_OUTPUT_DIR is not a directory: {directory}")
    if not directory.is_dir():
        try:
            directory.mkdir(parents=True)
        except OSError as error:
            fail(f"could not create ARTIFACT_OUTPUT_DIR {directory}: {error}")
    if not os.access(directory, os.W_OK):
        fail(f"ARTIFACT_OUTPUT_DIR is not writable: {directory}")

    marker = directory / BUNDLE_MARKER
    existing = sorted(directory.iterdir())
    if existing and not marker.is_file():
        fail(
            f"ARTIFACT_OUTPUT_DIR is not empty and has no {BUNDLE_MARKER} marker: "
            f"{directory}; point it at a directory dedicated to generated files"
        )
    for entry in existing:
        if entry == marker:
            continue
        if entry.is_dir() and not entry.is_symlink():
            fail(f"unexpected directory in the bundle output: {entry}")
        entry.unlink()

    marker.write_text(
        "Generated by tools/build.py.\n"
        "Every file here is rebuilt from scratch; do not keep anything in it.\n",
        encoding="utf-8",
    )
    return directory


def read_public_keys() -> str:
    """Read every SSH public key to inject, newline-separated, or "" when unconfigured.

    Multiple keys are supported because a fleet has more than one operator and more than
    one control host: tools/keys.pub carries a workstation key and the controller's. Both
    `qm set --sshkeys` and `pct create --ssh-public-keys` read one key per line, and the
    generated scripts already write the value with `printf '%s\\n'`, so nothing on the
    Proxmox side has to know how many there are.

    Empty is legitimate when SSH_USER_CA_PUBLIC_KEY is set -- a CA-only template. render.py
    refuses the both-empty case, so reaching here with no keys and no CA is impossible.
    """
    configured = CONFIG["SSH_PUBLIC_KEY_FILE"]
    if not configured:
        return ""
    key_path = resolve_config_path(configured)
    if not key_path.is_file():
        # Name the resolved path and what it was resolved against. A relative value is
        # resolved against tools/, not the repository root, so `./tools/keys.pub` becomes
        # tools/tools/keys.pub -- and the configured string alone makes that look correct.
        fail(
            f"SSH public key file is missing: {key_path} "
            f"(SSH_PUBLIC_KEY_FILE={configured!r}, resolved against {CONFIG_FILE.parent})"
        )

    keys = [
        line.strip()
        for line in key_path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]
    if not keys:
        fail(f"{key_path} contains no public keys")

    # One call reports every key in the file, so this validates all of them.
    run(["ssh-keygen", "-l", "-f", str(key_path)])

    for key in keys:
        if "-cert-v01@openssh.com " in key:
            fail(
                f"{key_path} contains a signed OpenSSH certificate. A certificate cannot "
                "be an authorized key. To have hosts accept certificates, set "
                "SSH_USER_CA_PUBLIC_KEY to the CA public key instead."
            )
    if len(keys) != len(set(keys)):
        fail(f"{key_path} contains duplicate public keys")
    return "\n".join(keys)


def verify_root_ca() -> None:
    """Parse the configured root CA and refuse one that has already expired.

    render.py has already checked the file is a single certificate with no private key.
    This is the part that needs openssl: a structurally valid but expired anchor would be
    baked into an image that outlives the build, and update-ca-certificates installs it
    without complaint.
    """
    configured = CONFIG["KASA_ROOT_CA_FILE"]
    if not configured:
        return
    ca_path = resolve_config_path(configured)
    run(["openssl", "x509", "-noout", "-in", str(ca_path)])
    result = subprocess.run(
        ["openssl", "x509", "-noout", "-checkend", "0", "-in", str(ca_path)],
        capture_output=True,
        text=True,
        check=False,
    )
    if result.returncode != 0:
        fail(f"{ca_path}: the root CA certificate has expired")


def build_vendor(profile: Profile, release: str, provenance: dict[str, str]) -> str:
    image = load_image(release)
    return render(
        profile,
        release,
        OS=image.os,
        OS_VERSION=image.version,
        OS_CODENAME=image.codename,
        IMAGE_BUILD=image.build,
        **provenance,
    )


def build_lxc_bootstrap(
    profile: Profile, release: str, provenance: dict[str, str], pin: LxcTemplate
) -> str:
    # RENDERED_AT, not BUILT_AT: this bootstraps a container Proxmox already
    # created, and calling that a build would overstate what happened.
    return render_lxc(
        profile,
        release,
        LXC_TEMPLATE=pin.template,
        SOURCE_COMMIT=provenance["SOURCE_COMMIT"],
        SOURCE_TREE_DIRTY=provenance["SOURCE_TREE_DIRTY"],
        RENDERED_AT=provenance["BUILT_AT"],
    )


def lxc_artifacts(
    release: str, provenance: dict[str, str], public_key: str
) -> tuple[LxcArtifact, ...]:
    pin = load_lxc_template(release)
    ctid_start = int(CONFIG["LXC_CTID_START"])
    prefix = CONFIG["NAME_PREFIX"]
    artifacts: list[LxcArtifact] = []
    for profile in PROFILES:
        bootstrap = build_lxc_bootstrap(profile, release, provenance, pin)
        name = lxc_template_name(profile, release, prefix)
        bootstrap_filename = f"{name}-bootstrap.sh"
        artifacts.append(
            LxcArtifact(
                ctid=ctid_start + profile.vmid_offset,
                name=name,
                bootstrap_filename=bootstrap_filename,
                command_filename=f"create-{name}.sh",
                bootstrap=bootstrap,
                command=render_lxc_command(
                    profile=profile,
                    ctid=ctid_start + profile.vmid_offset,
                    name=name,
                    pin=pin,
                    bootstrap_filename=bootstrap_filename,
                    bootstrap_digest=sha256(bootstrap),
                    public_key=public_key,
                ),
            )
        )
    return tuple(artifacts)


def vendor_artifacts(release: str, provenance: dict[str, str]) -> tuple[VendorArtifact, ...]:
    vmid_start = int(CONFIG["VMID_START"]) + load_release(release).vmid_offset
    prefix = CONFIG["NAME_PREFIX"]
    artifacts: list[VendorArtifact] = []
    for profile in PROFILES:
        vendor_data = build_vendor(profile, release, provenance)
        artifact_name = template_name(profile, release, prefix)
        vendor_digest = sha256(vendor_data)
        artifacts.append(
            VendorArtifact(
                vmid=vmid_start + profile.vmid_offset,
                template_name=artifact_name,
                # Full clones retain their cicustom reference. A fresh template
                # must not change the vendor data those existing clients read.
                filename=f"{artifact_name}-{vendor_digest}-vendor.yml",
                digest=vendor_digest,
                content=vendor_data,
            )
        )
    return tuple(artifacts)


def bundle_manifest(release, provenance, public_key, vendors, commands, containers):
    """Describe exact artifacts and reproducible recipes through the owning renderer.

    Recipe hashes render the same payload with fixed provenance values. They do
    not remove text from an artifact or exempt any runtime setting from comparison.
    """
    image = load_image(release)
    release_info = load_release(release)
    configuration = {key: value for key, value in CONFIG.items()
                     if key not in {"VMID_START", "NAME_PREFIX", "ARTIFACT_OUTPUT_DIR"}}
    fixed = {"SOURCE_COMMIT": "0" * 40, "SOURCE_TREE_DIRTY": "false",
             "BUILT_AT": "1970-01-01T00:00:00+00:00"}
    recipes = vendor_artifacts(release, fixed)
    manifest = {
        "version": 1, "release": release, "release_vmid_offset": release_info.vmid_offset,
        "provenance": provenance,
        "configuration_sha256": sha256(json.dumps(configuration, sort_keys=True) + public_key
                                     + (resolve_config_path(CONFIG["KASA_ROOT_CA_FILE"]).read_text()
                                        if CONFIG["KASA_ROOT_CA_FILE"] else "")),
        "cpu": CONFIG["CPU_TYPE"],
        "network": {"bridge": CONFIG["BRIDGE"], "vlan_tag": CONFIG["VLAN_TAG"],
                    "queues": CONFIG["CPU"]},
        "disks_gib": {"root": int(CONFIG["ROOT_DISK_SIZE"]),
                      "appdata": int(CONFIG["APPDATA_DISK_SIZE"])},
        "ssh": {"allow_users": CONFIG["SSH_ALLOW_USERS"],
                "user_ca_sha256": sha256(CONFIG["SSH_USER_CA_PUBLIC_KEY"] + "\n")
                                  if CONFIG["SSH_USER_CA_PUBLIC_KEY"] else ""},
        "image": {"name": image.name, "algorithm": image.checksum_algorithm,
                  "checksum": image.checksum, "url": image.url},
        "os": {"id": release_info.os, "version": release_info.version},
        "storage": CONFIG["SNIPPET_STORAGE_NAME"],
        "vm_storage": CONFIG["VM_STORAGE_NAME"],
        "iso_directory": CONFIG["ISO_STORAGE_PATH"],
        "syslog": {key: CONFIG[key] for key in
                   ("SYSLOG_SERVER", "SYSLOG_PORT", "SYSLOG_TLS_NAME")},
        "recipe_version": 1,
        "templates": [],
    }
    for profile, (name, command, vendor), recipe in zip(PROFILES, commands, recipes):
        stable_command = render_command(profile=profile, vendor=recipe, image=image,
                                        public_key=public_key, release=release)
        manifest["templates"].append({
            "profile": profile.name, "vmid": vendor.vmid, "name": vendor.template_name,
            "remote_syslog": profile.remote_syslog, "docker": profile.docker,
            "vendor": vendor.filename, "vendor_sha256": vendor.digest,
            "script": name, "script_sha256": sha256(command),
            "recipe_sha256": sha256(recipe.content + "\0" + stable_command),
        })
    if containers:
        stable_containers = lxc_artifacts(release, fixed, public_key)
        manifest["lxc"] = {
            "archive": load_lxc_template(release).template,
            "templates": [
                {"profile": profile.name, "bootstrap": container.bootstrap_filename,
                 "bootstrap_sha256": sha256(container.bootstrap),
                 "script": container.command_filename, "script_sha256": sha256(container.command),
                 "recipe_sha256": sha256(stable.bootstrap + "\0" + stable.command)}
                for profile, container, stable in zip(PROFILES, containers, stable_containers)
            ],
        }
    return manifest


def describe(release):
    """Read-only rendering for routine preparation; never writes artifacts."""
    image = load_image(release)
    public_key = read_public_keys()
    verify_root_ca()
    provenance = source_provenance()
    vendors = vendor_artifacts(release, provenance)
    commands = tuple((f"create-{v.template_name}.sh",
                      render_command(profile=p, vendor=v, image=image,
                                     public_key=public_key, release=release), v)
                     for p, v in zip(PROFILES, vendors))
    containers = lxc_artifacts(release, provenance, public_key) if load_release(release).lxc else ()
    return bundle_manifest(release, provenance, public_key, vendors, commands, containers)


def build(release: str) -> None:
    release_info = load_release(release)
    if "KASA_ENV_FILE" not in os.environ and not LOCAL_CONFIG.is_file():
        fail("copy tools/env.example to tools/.env and edit it first")
    if PRIVATE_SOURCE_MARKER.is_file() and not SSH_ALLOW_USERS:
        fail("private source builds require SSH_ALLOW_USERS in tools/.env")
    required = ["bash", "ssh-keygen"]
    if CONFIG["KASA_ROOT_CA_FILE"]:
        required.append("openssl")
    for command in required:
        if not shutil.which(command):
            fail(f"required local command is missing: {command}")

    run([sys.executable, str(ROOT / "tools" / "validate.py"), "--release", release])

    image = load_image(release)
    public_key = read_public_keys()
    verify_root_ca()
    provenance = source_provenance()
    if provenance["SOURCE_TREE_DIRTY"] == "true":
        print(
            "WARNING: building from a dirty working tree; "
            "/etc/kasa-image-release will record SOURCE_TREE_DIRTY=true",
            file=sys.stderr,
        )

    vendors = vendor_artifacts(release, provenance)
    commands = tuple(
        (
            f"create-{vendor.template_name}.sh",
            render_command(
                profile=profile,
                vendor=vendor,
                image=image,
                public_key=public_key,
                release=release,
            ),
            vendor,
        )
        for profile, vendor in zip(PROFILES, vendors)
    )
    for _, command, vendor in commands:
        validate_generated_command(vendor, command, release)

    containers: tuple[LxcArtifact, ...] = ()
    if release_info.lxc:
        containers = lxc_artifacts(release, provenance, public_key)
        for profile, container in zip(PROFILES, containers):
            validate_generated_lxc(profile, container)

    output_directory = prepare_output_directory()

    yaml_mode = stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH
    paths = [
        install_artifact(output_directory, vendor.filename, vendor.content, yaml_mode)
        for vendor in vendors
    ]
    command_mode = (
        stat.S_IRUSR
        | stat.S_IWUSR
        | stat.S_IXUSR
        | stat.S_IRGRP
        | stat.S_IXGRP
        | stat.S_IROTH
        | stat.S_IXOTH
    )
    paths.extend(
        install_artifact(output_directory, name, command, command_mode)
        for name, command, _ in commands
    )
    lxc_paths = [
        install_artifact(
            output_directory,
            container.bootstrap_filename,
            container.bootstrap,
            command_mode,
        )
        for container in containers
    ] + [
        install_artifact(
            output_directory,
            container.command_filename,
            container.command,
            command_mode,
        )
        for container in containers
    ]

    # Machine-readable inputs for the rollout coordinator. This deliberately lists
    # public execution inputs only, never the complete site environment or key values.
    manifest = bundle_manifest(release, provenance, public_key, vendors, commands, containers)
    install_artifact(output_directory, "bundle.json",
                     json.dumps(manifest, sort_keys=True, indent=2) + "\n", yaml_mode)

    print(f"Built template bundle for {release} ({image.name})")
    for path in paths:
        print(path)
    print(
        "Copy every file to the snippets directory of "
        f"{CONFIG['SNIPPET_STORAGE_NAME']} on Proxmox, then run any one of these:"
    )
    for command_name, _, _ in commands:
        print(f"  bash {command_name}")
    print("Add --replace to rebuild over an existing template.")

    if release_info.lxc:
        print(f"\nBuilt LXC bundle for {release} ({load_lxc_template(release).template})")
        for path in lxc_paths:
            print(path)
        print(
            "Copy each create script and its matching bootstrap to a Proxmox node, "
            "keeping the pair in the same directory, then run any one of these:"
        )
        for container in containers:
            print(f"  bash {container.command_filename}   # container {container.ctid}")
        print(
            "Each script creates and starts its container, then prints the pct exec "
            "command that completes it."
        )


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--release",
        default=DEFAULT_RELEASE,
        help=f"OS release directory under templates/ (default: {DEFAULT_RELEASE})",
    )
    parser.add_argument("--describe", action="store_true",
                        help="render a read-only JSON recipe description without building artifacts")
    arguments = parser.parse_args()
    if arguments.describe:
        print(json.dumps(describe(arguments.release), sort_keys=True))
    else:
        build(arguments.release)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
