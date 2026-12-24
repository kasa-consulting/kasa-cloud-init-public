#!/usr/bin/env python3
"""Validate the rendered agent profiles before anything is written or built.

The checks here assert the absence of the wrong thing as much as the presence
of the right one: most of the failure modes this image has are things that
silently come back (a disk spool, a rootful daemon, a persistent journal)
rather than things that go missing.
"""

from __future__ import annotations

import argparse
from pathlib import Path
import posixpath
import re
import shutil
import subprocess
import sys

import yaml

from build import (
    lxc_artifacts,
    render_command,
    validate_generated_command,
    validate_generated_lxc,
    vendor_artifacts,
)
import debian_image_updater
from image_pin import load_image_pin
import ubuntu_image_updater
from render import (
    CONFIG,
    DEFAULT_RELEASE,
    PROFILES,
    RELEASES,
    ROOT,
    SITE,
    TEMPLATES,
    SSH_ALLOW_USERS,
    Profile,
    docker_features,
    load_image,
    load_release,
    lxc_template_name,
    render,
    template_name,
)


STUB_PROVENANCE = {
    "SOURCE_COMMIT": "0" * 40,
    "SOURCE_TREE_DIRTY": "false",
    "BUILT_AT": "1970-01-01T00:00:00+00:00",
}

TEST_SSH_PUBLIC_KEY = (
    "ssh-ed25519 "
    "AAAAC3NzaC1lZDI1NTE5AAAAIB4YrFhM2yPVzO+3kI14mYw3V91sCi1qdtB2bWjBv7E4 "
    "bundle-validation@example.invalid"
)

STRICT_RP_FILTER_KEYS = (
    "net.ipv4.conf.all.rp_filter",
    "net.ipv4.conf.default.rp_filter",
    "net.ipv4.conf.*.rp_filter",
)
HARDENING_SYSCTL_PATH = "/etc/sysctl.d/60-hardening.conf"
VENDOR_SYSCTL_BASELINE = "50-default.conf"

# OpenSSH reads these in name order and takes the first value it sees for most keywords.
HARDENING_SSHD_PATH = "/etc/ssh/sshd_config.d/99-harden.conf"
SSH_USER_CA_KEY_PATH = "/etc/ssh/kasa_user_ca.pub"
SSH_USER_CA_DROPIN_PATH = "/etc/ssh/sshd_config.d/60-kasa-user-ca.conf"

# Where the LXC bootstrap installs the KASA internal root CA. The VM gets the same anchor
# from cloud-init's ca_certs module, which names its own file; a container runs no
# cloud-init, so it uses a KASA-owned name under the same operator-local directory.
LXC_CA_ANCHOR_DIR = "/usr/local/share/ca-certificates"
LXC_ROOT_CA_PATH = f"{LXC_CA_ANCHOR_DIR}/kasa-internal-root.crt"

# The rootless Docker daemon's account. Never admin: admin has passwordless sudo, so a
# container escape to the daemon's uid would be root.
DOCKER_USER = "kasa-docker"
DOCKER_HOME = f"/home/{DOCKER_USER}"
# Root-owned sources for the account's configuration. Root never writes under DOCKER_HOME:
# the account owns that tree, so a path in it can be a link it planted.
DOCKER_DAEMON_JSON_SOURCE = f"/etc/{DOCKER_USER}/daemon.json"
DOCKER_APPDATA_DROP_IN = "/etc/systemd/user/docker.service.d/10-require-appdata.conf"

# Paths that must appear only in the docker profile.
DOCKER_ONLY_PATHS = (
    "/etc/apt/sources.list.d/docker.sources",
    "/etc/systemd/system/user@.service.d/10-delegate.conf",
    "/etc/modules-load.d/60-rootless-docker.conf",
    "/etc/tmpfiles.d/60-appdata-docker.conf",
    DOCKER_DAEMON_JSON_SOURCE,
    DOCKER_APPDATA_DROP_IN,
)

# Debian 13's rsyslog package ships /usr/lib/systemd/journald.conf.d/syslog.conf with
# ForwardToSyslog=yes. It sorts after 60-remote-syslog.conf and wins, so a remote profile
# masks it with a file of the same name in /etc.
JOURNALD_SYSLOG_MASK = "/etc/systemd/journald.conf.d/syslog.conf"
# Remote-syslog profiles delete the journal the guest persisted before it went volatile.
PERSISTED_JOURNAL_REMOVAL = "rm -rf --one-file-system /var/log/journal"

REMOTE_SYSLOG_PATHS = (
    "/etc/systemd/journald.conf.d/60-remote-syslog.conf",
    JOURNALD_SYSLOG_MASK,
    "/etc/rsyslog.d/01-remote.conf",
    "/etc/fail2ban/fail2ban.local",
)

# A tmpfs on /var/log hides every directory a package created at install time,
# which breaks nginx, Apache, Supervisor and friends across reboot. A persistent
# filesystem mounted there is fine and must keep validating, so these match the
# backing store rather than the name of any unit or mountpoint.
VAR_LOG_TMPFS_COMMANDS = (
    re.compile(r"\bmount\b.*-t[ \t]+tmpfs.*/var/log"),
    re.compile(r"\bmount\b.*/var/log.*-t[ \t]+tmpfs"),
    re.compile(r"\bsystemd-mount\b.*--tmpfs.*/var/log"),
)

errors: list[str] = []


def report(profile: str, message: str) -> None:
    errors.append(f"{profile}: {message}")


class UniqueKeyLoader(yaml.SafeLoader):
    """Reject duplicate mapping keys instead of silently keeping the last one."""


def _no_duplicates(loader: UniqueKeyLoader, node: yaml.MappingNode) -> dict:
    seen: set = set()
    for key_node, _ in node.value:
        key = loader.construct_object(key_node, deep=True)
        if key in seen:
            raise yaml.YAMLError(f"duplicate key in cloud-config: {key}")
        seen.add(key)
    return loader.construct_mapping(node, deep=True)


UniqueKeyLoader.add_constructor(
    yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_duplicates
)


def files_by_path(document: dict) -> dict[str, dict]:
    return {entry["path"]: entry for entry in document.get("write_files", [])}


def strip_comments(text: str) -> str:
    return "\n".join(
        line for line in text.splitlines() if not line.strip().startswith("#")
    )


def validate_ssh_source_restriction(profile: Profile, document: dict) -> None:
    """Require the exact additive AllowUsers policy on every profile."""
    name = profile.name
    sshd = files_by_path(document).get(
        HARDENING_SSHD_PATH, {}
    ).get("content", "")
    entries: list[str] = []
    for line in strip_comments(sshd).splitlines():
        fields = line.split()
        if fields and fields[0].lower() == "allowusers":
            # OpenSSH appends every AllowUsers occurrence, so validate the
            # combined effective list rather than only one physical line.
            entries.extend(fields[1:])

    if len(entries) != len(SSH_ALLOW_USERS) or set(entries) != set(SSH_ALLOW_USERS):
        report(
            name,
            "AllowUsers must match the private policy exactly: "
            + (" ".join(SSH_ALLOW_USERS) or "no active entries"),
        )


def validate_ssh_user_ca(profile: Profile, document: dict) -> None:
    """Check SSH user CA trust: both files or neither, and exactly one directive.

    The failure this exists to prevent is a host that looks configured and trusts
    nothing -- a live TrustedUserCAKeys pointing at a file that is absent, empty or
    malformed. sshd -t exits 0 in every one of those cases.

    Paths and content must match kasa-ansible/roles/kasa_ssh_ca, which writes the same
    files on the same hosts. A difference there makes that role rewrite them and reload
    sshd on every host this template builds.
    """
    name = profile.name
    files = files_by_path(document)
    present = [p for p in (SSH_USER_CA_KEY_PATH, SSH_USER_CA_DROPIN_PATH) if p in files]
    ca_key = CONFIG["SSH_USER_CA_PUBLIC_KEY"].strip()
    if not ca_key:
        # Nothing may appear from anywhere but configuration. A hardcoded anchor would
        # reach the public mirror, which publishes this template.
        for path in present:
            report(name, f"{path} is present but SSH_USER_CA_PUBLIC_KEY is not set")
        return
    if len(present) != 2:
        report(
            name,
            "SSH user CA trust is half-installed: the key and the sshd drop-in must "
            f"appear together or not at all, found {present}",
        )
        return

    if files[SSH_USER_CA_KEY_PATH].get("content", "").strip() != ca_key:
        report(name, f"{SSH_USER_CA_KEY_PATH} does not match SSH_USER_CA_PUBLIC_KEY")
    # Exactly one directive: OpenSSH takes the first value it sees and this file sorts
    # before 99-harden.conf, so an AllowUsers here would override the real policy.
    directives = strip_comments(files[SSH_USER_CA_DROPIN_PATH].get("content", "")).split("\n")
    expected = [f"TrustedUserCAKeys {SSH_USER_CA_KEY_PATH}"]
    if [line.strip() for line in directives if line.strip()] != expected:
        report(name, f"{SSH_USER_CA_DROPIN_PATH} must contain exactly {expected}")


def validate_ca_certs(profile: Profile, document: dict) -> None:
    """Check the X.509 trust anchor block.

    remove_defaults is the dangerous one: it drops Debian's CA bundle, which breaks apt
    over HTTPS and every other fetch in the same boot -- and it fails at first boot on a
    clone, not at build time.
    """
    name = profile.name
    anchors = document.get("ca_certs")
    configured = bool(CONFIG["KASA_ROOT_CA_FILE"])

    if anchors is None:
        if configured:
            report(name, "KASA_ROOT_CA_FILE is set but the render has no ca_certs block")
        return
    if not configured:
        report(name, "ca_certs is present but KASA_ROOT_CA_FILE is not set")
        return
    if not isinstance(anchors, dict):
        report(name, "ca_certs must be a mapping")
        return
    if anchors.get("remove_defaults"):
        report(
            name,
            "ca_certs must not set remove_defaults: dropping Debian's CA bundle breaks "
            "apt over HTTPS in the same boot",
        )

    trusted = anchors.get("trusted")
    if not isinstance(trusted, list) or not trusted:
        report(name, "ca_certs.trusted must be a non-empty list")
        return
    for entry in trusted:
        if not isinstance(entry, str):
            report(name, "ca_certs.trusted entries must be PEM strings")
            continue
        if "PRIVATE KEY" in entry:
            report(name, "ca_certs.trusted contains a private key")
        count = entry.count("-----BEGIN CERTIFICATE-----")
        if count != 1:
            report(
                name,
                f"ca_certs.trusted entry must hold exactly one PEM certificate, "
                f"found {count}",
            )


def validate_common(profile: Profile, document: dict) -> None:
    """Check settings the guest would lose silently; the finalizer proves the rest live."""
    name = profile.name

    for key, expected in (("ssh_pwauth", False), ("disable_root", True)):
        if document.get(key) != expected:
            report(name, f"{key} must be {expected!r}, found {document.get(key)!r}")

    if document.get("runcmd") != [["/usr/local/sbin/cloud-init-finalize"]]:
        report(name, "runcmd must invoke only /usr/local/sbin/cloud-init-finalize")
    if "unattended-upgrades" not in document.get("packages", []):
        report(name, "missing required package: unattended-upgrades")

    for entry in document.get("write_files", []):
        if "owner" not in entry or "permissions" not in entry:
            report(name, f"{entry['path']}: owner and permissions must be explicit")
        elif not isinstance(entry["permissions"], str):
            report(
                name,
                f"{entry['path']}: permissions must be quoted so 0644 is not octal-parsed",
            )

    files = files_by_path(document)
    sshd = files.get(HARDENING_SSHD_PATH, {}).get("content", "")
    for directive in (
        "PasswordAuthentication no",
        "PermitRootLogin no",
        "AuthenticationMethods publickey",
        "KbdInteractiveAuthentication no",
        "MaxAuthTries 3",
    ):
        if directive not in sshd:
            report(name, f"sshd hardening is missing: {directive}")

    hardening = files.get(HARDENING_SYSCTL_PATH, {}).get("content", "")
    for setting in (
        "kernel.kptr_restrict = 2",
        "kernel.yama.ptrace_scope = 1",
        "net.ipv4.tcp_syncookies = 1",
        "net.ipv4.conf.*.accept_redirects = 0",
        "net.ipv4.conf.*.send_redirects = 0",
        "net.ipv6.conf.*.accept_redirects = 0",
        *(f"{key} = 1" for key in STRICT_RP_FILTER_KEYS),
    ):
        if setting not in hardening:
            report(name, f"kernel hardening is missing: {setting}")
    # Rootless Docker needs unprivileged user namespaces. A future tightening
    # pass that adds one of these would break the docker profile at boot.
    for forbidden in ("max_user_namespaces", "apparmor_restrict_unprivileged_userns"):
        if forbidden in hardening:
            report(name, f"{forbidden} breaks rootless Docker; do not restrict userns")

    jail = files.get("/etc/fail2ban/jail.local", {}).get("content", "")
    if SITE["FAIL2BAN_IGNORE_IPS"] not in jail:
        report(name, "fail2ban ignoreip does not match FAIL2BAN_IGNORE_IPS")
    if "backend = systemd" not in jail:
        report(name, "fail2ban must read the journal, not a log file")


BOOTSTRAP_HISTORY_PATH = "/usr/local/sbin/cloud-init-bootstrap-history"
BOOTSTRAP_HISTORY_DROP_IN = (
    "/etc/systemd/system/cloud-init-local.service.d/10-kasa-bootstrap-history.conf"
)


def validate_bootstrap_recovery(profile: Profile, document: dict) -> None:
    """boot-success must describe the whole bootstrap, not the boot it was written on.

    tests/test_bootstrap_recovery.py replays the scripts themselves. These are the parts
    no replay can see.
    """
    name = profile.name
    files = files_by_path(document)
    service = files.get(
        "/etc/systemd/system/cloud-init-post-verify.service", {}
    ).get("content", "")
    if "[Install]" in service:
        report(
            name,
            "post-verify must be started only by the finalizer; a boot target would "
            "run it on a boot whose status never saw the bootstrap",
        )
    finalize = strip_comments(
        files.get("/usr/local/sbin/cloud-init-finalize", {}).get("content", "")
    )
    if not -1 < finalize.find("dpkg --audit") < finalize.find("systemctl "):
        report(name, "finalize must run dpkg --audit before it starts any unit")
    drop_in = files.get(BOOTSTRAP_HISTORY_DROP_IN, {}).get("content", "")
    if f"ExecStartPre=-{BOOTSTRAP_HISTORY_PATH} archive" not in drop_in:
        report(name, "each boot's status must be archived before init-local resets it")


def validate_image_release(profile: Profile, document: dict) -> None:
    content = files_by_path(document).get("/etc/kasa-image-release", {}).get("content", "")
    keys = {line.split("=", 1)[0] for line in content.splitlines() if "=" in line}
    expected = {
        "ID",
        "DESCRIPTION",
        "RELEASE",
        "OS",
        "OS_VERSION",
        "OS_CODENAME",
        "IMAGE_BUILD",
        "SOURCE_COMMIT",
        "SOURCE_TREE_DIRTY",
        "BUILT_AT",
    }
    missing = sorted(expected - keys)
    if missing:
        report(profile.name, f"/etc/kasa-image-release is missing keys: {missing}")


def validate_forwarder(name: str, content: str) -> None:
    """Check the rsyslog forwarder a VM and a container share.

    Each of these fails silently: rsyslogd accepts the file and the guest either sends in
    the clear, spools to disk, blocks on a dead collector, or logs nowhere useful.
    """
    body = strip_comments(content)
    if not body.strip():
        report(name, "remote syslog forwarding is not configured")
        return
    for fragment in (
        'template="RSYSLOG_SyslogProtocol23Format"',
        'StreamDriver="gtls"',
        'StreamDriverMode="1"',
        'StreamDriverAuthMode="x509/name"',
        'StreamDriver.CAFile="/etc/ssl/certs/ca-certificates.crt"',
        'StreamDriver.PrioritizeSAN="on"',
        'StreamDriver.CheckExtendedKeyPurpose="on"',
        'queue.timeoutEnqueue="0"',
        f'StreamDriverPermittedPeers="{SITE["SYSLOG_TLS_NAME"]}"',
        f'target="{SITE["SYSLOG_SERVER"]}"',
        f'port="{SITE["SYSLOG_PORT"]}"',
    ):
        if fragment not in body:
            report(name, f"rsyslog forwarder is missing {fragment}")
    # Naming a spool file is what makes a queue disk-assisted.
    for fragment in ("queue.filename", "queue.maxDiskSpace", "workDirectory", "/var/spool/"):
        if fragment in body:
            report(name, f"rsyslog must not spool to disk: found {fragment}")
    if body.split()[-1] != "stop":
        report(name, "rsyslog config must end with stop, or logs land in /var/log")


def validate_volatile_logging(
    name: str, journald: str, mask: str, fail2ban: str, script: str
) -> None:
    """Check the memory-only logging settings a VM and a container share."""
    if "Storage=volatile" not in journald:
        report(name, "journald Storage must be volatile")
    if "ForwardToSyslog=no" not in journald:
        report(name, "journald must not forward to syslog; rsyslog reads the journal")
    if not re.search(r"(?m)^ForwardToSyslog=no$", mask):
        report(name, f"{JOURNALD_SYSLOG_MASK} must mask the packaged ForwardToSyslog=yes")
    # Anchored so a commented-out directive cannot satisfy the check, and
    # case-insensitive because fail2ban itself compares the target in upper case.
    if not re.search(r"(?mi)^\s*logtarget\s*=\s*SYSTEMD-JOURNAL\s*$", fail2ban):
        report(name, "fail2ban must log to the journal, not to a file")
    if not re.search(r"(?m)^\s*dbfile\s*=\s*/run/", fail2ban):
        report(name, "fail2ban ban database must be volatile, under /run")
    # The journal persisted on disk until it became volatile. Removing it only after
    # journald restarts on Storage=volatile keeps journald from recreating it.
    body = strip_comments(script)
    restart = body.find("systemctl restart systemd-journald.service")
    if not -1 < restart < body.find(PERSISTED_JOURNAL_REMOVAL):
        report(
            name,
            "remote logging must remove /var/log/journal after journald restarts "
            "on Storage=volatile",
        )


def validate_var_log_persistence(profile: Profile, document: dict) -> None:
    """Reject a tmpfs-backed /var/log; a persistent filesystem mounted there is fine."""
    name = profile.name
    texts = [entry.get("content", "") for entry in document.get("write_files", [])]
    for text in texts:
        directives = strip_comments(text).replace(" ", "").splitlines()
        if "Where=/var/log" in directives and (
            "Type=tmpfs" in directives or "What=tmpfs" in directives
        ):
            report(name, "a mount unit puts a tmpfs on /var/log")
    for row in document.get("mounts", []):
        if "/var/log" in row and "tmpfs" in row:
            report(name, f"mounts row puts a tmpfs on /var/log: {row}")
    texts += [
        item if isinstance(item, str) else " ".join(map(str, item))
        for item in document.get("bootcmd", []) + document.get("runcmd", [])
    ]
    for text in texts:
        if any(pattern.search(strip_comments(text)) for pattern in VAR_LOG_TMPFS_COMMANDS):
            report(name, "a command mounts a tmpfs on /var/log")


def validate_remote_syslog(profile: Profile, document: dict) -> None:
    """Check remote logging where configured, and that local profiles carry none of it."""
    name = profile.name
    files = files_by_path(document)
    finalize = files.get("/usr/local/sbin/cloud-init-finalize", {}).get("content", "")

    if not profile.remote_syslog:
        for path in REMOTE_SYSLOG_PATHS:
            if path in files:
                report(name, f"local logging profile must not include {path}")
        if PERSISTED_JOURNAL_REMOVAL in finalize:
            report(name, "local logging profile must keep its durable journal")
        return

    journald, mask, forwarder, fail2ban = (
        files.get(path, {}).get("content", "") for path in REMOTE_SYSLOG_PATHS
    )
    validate_forwarder(name, forwarder)
    validate_volatile_logging(name, journald, mask, fail2ban, finalize)


def validate_appdata(profile: Profile, document: dict) -> None:
    """Check the mount and the guards around mkfs; appdata-verify proves the result live."""
    name = profile.name
    expected_mount = [
        f"/dev/disk/by-id/wwn-{CONFIG['APPDATA_WWN']}",
        "/mnt/appdata",
        "ext4",
        "defaults,noatime,x-systemd.growfs,nodev,x-systemd.device-timeout=30s",
        "0",
        "2",
    ]
    if expected_mount not in document.get("mounts", []):
        report(name, "APPDATA must be mounted by WWN at /mnt/appdata with growfs")

    bootcmd = "\n".join(
        entry if isinstance(entry, str) else " ".join(entry)
        for entry in document.get("bootcmd", [])
    )
    for fragment in (
        f"app_link=/dev/disk/by-id/wwn-{CONFIG['APPDATA_WWN']}",
        f'[ "$app_serial" = "{CONFIG["APPDATA_SERIAL"]}" ]',
        'root_source="$(findmnt -n -o SOURCE /)"',
        'root_chain="$(lsblk -s -n -o PATH "$root_source")"',
        'app_children="$(printf \'%s\\n\' "$app_tree" | sed -n \'2,$p\')"',
        'app_pttype="$(blkid -p -s PTTYPE -o value "$app_dev" 2>/dev/null || true)"',
        'wipefs -n --noheadings --output TYPE "$app_dev"',
        'elif [ "$app_fstype" != ext4 ] || [ "$app_label" != APPDATA ]',
    ):
        if fragment not in bootcmd:
            report(name, f"APPDATA initialization is missing safety check: {fragment}")


def validate_docker_rootless(profile: Profile, document: dict) -> None:
    """Check what the finalizer cannot: base profiles stay clean, and root never writes
    where the daemon's account could have planted a link. The finalizer proves the
    account, its ranges, the masked rootful units and the running daemon live."""
    name = profile.name
    files = files_by_path(document)
    finalize = strip_comments(
        files.get("/usr/local/sbin/cloud-init-finalize", {}).get("content", "")
    )

    if not profile.docker:
        for path in DOCKER_ONLY_PATHS:
            if path in files:
                report(name, f"non-docker profile must not carry {path}")
        for package in ("docker-ce", "containerd.io", "uidmap"):
            if package in document.get("packages", []):
                report(name, f"non-docker profile must not install {package}")
        if DOCKER_USER in finalize:
            report(name, f"non-docker profile must not create {DOCKER_USER}")
        return

    # Ubuntu's iptables is iptables-nft, so the legacy x_tables modules would be loaded
    # surface that carries no rules.
    modules = files.get("/etc/modules-load.d/60-rootless-docker.conf", {}).get("content", "")
    if modules.strip() != "nf_tables":
        report(name, "Docker profile must load nf_tables and nothing else on every boot")

    # A new instance id reruns both write-files modules. By then the account owns its
    # home, and root writing a path it controls follows whatever link it planted there.
    for path in files:
        normal = posixpath.normpath(path)
        for owned in (DOCKER_HOME, "/mnt/appdata/docker"):
            if normal == owned or normal.startswith(f"{owned}/"):
                report(name, f"root must never write under {owned}: {path}")
    if re.search(rf"chown\s+(-\S*R|--recursive)\b[^\n]*{re.escape(DOCKER_HOME)}", finalize):
        report(name, f"root must not chown {DOCKER_HOME} recursively")
    for path in (DOCKER_DAEMON_JSON_SOURCE, DOCKER_APPDATA_DROP_IN):
        entry = files.get(path, {})
        if entry.get("owner") != "root:root" or entry.get("permissions") != "0644":
            report(name, f"{path} must be root:root 0644")
    if "ExecStartPre=/usr/bin/test -O /mnt/appdata/docker" not in files.get(
        DOCKER_APPDATA_DROP_IN, {}
    ).get("content", ""):
        report(name, "the user docker unit must refuse to start without APPDATA")

    delegate = files.get(
        "/etc/systemd/system/user@.service.d/10-delegate.conf", {}
    ).get("content", "")
    if "Delegate=cpu cpuset io memory pids" not in delegate:
        report(name, "cgroup v2 delegation is required for --cpus and --memory")

    # A guest still running its daemon as admin must fail before anything breaks it.
    linger = finalize.find("[ ! -e /var/lib/systemd/linger/admin ]")
    for later in (
        "systemd-tmpfiles --create /etc/tmpfiles.d/60-appdata-docker.conf",
        "-e '/^admin:/d'",
    ):
        if not -1 < linger < finalize.find(later):
            report(name, f"admin's linger must be refused before: {later}")

    # A hardcoded uid is correct until it is not, and the failure is silent.
    for match in re.findall(r"/run/user/(\d+)", finalize):
        report(name, f"hardcoded uid {match} in /run/user path; derive it with id -u")


def validate_apparmor(profile: Profile, rendered: str) -> None:
    """Ubuntu's userns restriction stays on; Docker's own RootlessKit profile covers it."""
    body = strip_comments(rendered)
    if re.search(r"apparmor_restrict_unprivileged_userns\s*=\s*0|\bapparmor=0", body):
        report(profile.name, "the guest must not weaken AppArmor")


# --- LXC profile checks ------------------------------------------------------
# The container artifacts are shell, not YAML, so these read rendered text
# rather than a parsed document. Everything else follows the house style:
# comment-stripped, so a commented directive never satisfies a positive check
# and an explanatory comment never trips a negative one, and every profile-only
# feature gets a matching assertion that the other profiles do not carry it.

LXC_APPDATA = "/mnt/appdata"

# VM mechanisms. A container shares the host kernel and never sees a raw
# device, so each of these would describe hardware it cannot reach.
LXC_FORBIDDEN_FRAGMENTS = (
    "qemu-guest-agent",
    "cloud-init",
    "cloud-guest-utils",
    "growpart",
    "resize_rootfs",
    "zram",
    "/dev/disk/by-id",
    "mkfs",
    "wipefs",
    "fstrim.timer",
    "vm.swappiness",
    "APPDATA_WWN",
    "APPDATA_SERIAL",
    "lsblk",
    "blkid",
)

# Settings a container cannot own. Writing them here would either fail or be
# silently ignored; they belong on the Proxmox host and are documented there.
LXC_HOST_OWNED_SYSCTL_PREFIXES = ("kernel.", "fs.", "vm.", "user.")

# For both redirect settings the kernel ORs conf/all with conf/<interface>, so
# `all = 0` on its own leaves an existing eth0 or docker0 at its default of 1.
# The wildcard is what reaches those interfaces. rp_filter needs one as well
# (STRICT_RP_FILTER_KEYS): the kernel takes the higher of all and the interface.
LXC_REQUIRED_WILDCARD_SYSCTLS = (
    "net.ipv4.conf.*.accept_redirects = 0",
    "net.ipv4.conf.*.send_redirects = 0",
    "net.ipv6.conf.*.accept_redirects = 0",
)

LXC_REQUIRED_SSHD_DIRECTIVES = (
    "PasswordAuthentication no",
    "PermitRootLogin no",
    "AuthenticationMethods publickey",
    "KbdInteractiveAuthentication no",
    "PermitUserEnvironment no",
    "AllowAgentForwarding no",
    "X11Forwarding no",
    "PrintLastLog yes",
    "MaxAuthTries 3",
    "LoginGraceTime 30s",
    "MaxSessions 5",
    "MaxStartups 10:30:100",
)

LXC_DOCKER_PACKAGES = frozenset(
    {
        "containerd.io",
        "docker-buildx-plugin",
        "docker-ce",
        "docker-ce-cli",
        "docker-compose-plugin",
    }
)

# The VM installs these only because its Docker is rootless. Carrying them into
# a container that runs a rootful daemon would be cargo, not parity.
LXC_ROOTLESS_ONLY_PACKAGES = frozenset(
    {
        "docker-ce-rootless-extras",
        "uidmap",
        "slirp4netns",
        "dbus-user-session",
    }
)

# Units whose configuration this bootstrap rewrites. `systemctl enable --now`
# starts a stopped unit but is a no-op for a running one, so on a re-run these
# would keep serving the configuration that was just replaced -- and any check
# that follows would exercise the old policy while reporting the new one. The
# bootstrap advertises that re-running is safe, which has to mean it converges,
# not merely that it does not crash.
LXC_RECONFIGURED_UNITS = (
    "containerd.service",
    "docker.service",
    "fail2ban.service",
    "kasa-appdata-guard.service",
    "rsyslog.service",
    "ssh.service",
)

LXC_PROVENANCE_KEYS = (
    "ID",
    "DESCRIPTION",
    "RELEASE",
    "EXPECTED_LXC_TEMPLATE",
    "DOCKER",
    "LOGGING",
    "SOURCE_COMMIT",
    "SOURCE_TREE_DIRTY",
    "RENDERED_AT",
    "BOOTSTRAPPED_AT",
)


def lxc_written_file(bootstrap: str, path: str) -> str:
    """Return the content the bootstrap writes to one path.

    Configuration goes in through `install_file <path> <mode> <<EOF`, so a check
    can look at one file on its own instead of at the whole script, where an
    unrelated line could satisfy it.
    """
    match = re.search(
        rf"^install_file {re.escape(path)} [0-7]{{4}} <<'?(\w+)'?\n(.*?)^\1$",
        bootstrap,
        re.MULTILINE | re.DOTALL,
    )
    return match.group(2) if match else ""


def lxc_installed_packages(bootstrap: str) -> set[str]:
    """Collect the packages the bootstrap installs.

    Compared as whole tokens on purpose: `"docker-ce" in text` cannot tell a
    missing docker-ce from a present docker-ce-cli.
    """
    packages: set[str] = set()
    # Walk backslash continuations explicitly. A greedy [^\n]* would swallow the
    # trailing backslash, match zero continuations, and succeed on line one.
    for match in re.finditer(r"apt-get install(?:[^\n\\]|\\\n)*", bootstrap):
        for token in match.group(0).split():
            if token in ("apt-get", "install", "\\") or token.startswith("-"):
                continue
            packages.add(token)
    return packages


def validate_lxc_ssh(profile: Profile, bootstrap: str) -> None:
    """Require the VM's sshd policy, and require it to land safely."""
    name = profile.name
    sshd = lxc_written_file(bootstrap, "/etc/ssh/sshd_config.d/99-harden.conf")
    if not sshd:
        report(name, "the LXC bootstrap does not write the sshd hardening drop-in")
        return

    stripped = strip_comments(sshd)
    for directive in LXC_REQUIRED_SSHD_DIRECTIVES:
        if directive not in stripped:
            report(name, f"LXC sshd policy is missing: {directive}")

    entries: list[str] = []
    for line in stripped.splitlines():
        fields = line.split()
        if fields and fields[0].lower() == "allowusers":
            entries.extend(fields[1:])
    if len(entries) != len(SSH_ALLOW_USERS) or set(entries) != set(SSH_ALLOW_USERS):
        report(
            name,
            "LXC AllowUsers must match the private policy exactly: "
            + (" ".join(SSH_ALLOW_USERS) or "no active entries"),
        )

    body = strip_comments(bootstrap)

    # A container whose sshd configuration is loaded before admin can use it is
    # a container nobody can log into. Order is the whole control here.
    for earlier, later, message in (
        (
            "install -m 0600 -o admin -g admin",
            "systemctl restart ssh.service",
            "admin's key must be installed before sshd is restarted",
        ),
        (
            "visudo -cf /etc/sudoers.d/90-admin",
            "systemctl restart ssh.service",
            "sudo must be validated before sshd is restarted",
        ),
        (
            "/usr/sbin/sshd -t",
            "systemctl restart ssh.service",
            "sshd -t must run before sshd is restarted",
        ),
    ):
        if not -1 < body.find(earlier) < body.find(later):
            report(name, f"LXC bootstrap ordering: {message}")

    if "systemctl disable --now ssh.socket" not in body:
        report(
            name,
            "the LXC bootstrap must disable ssh.socket before restarting "
            "ssh.service so systemd and sshd do not both own port 22",
        )


def validate_lxc_sysctl(profile: Profile, bootstrap: str) -> None:
    """Require strict rp_filter and only container-owned keys."""
    name = profile.name
    path = "/etc/sysctl.d/60-hardening.conf"
    sysctl = lxc_written_file(bootstrap, path)
    if not sysctl:
        report(name, "the LXC bootstrap does not write the hardening sysctl file")
        return

    # Debian's own 50-default.conf sets rp_filter, so a lower-sorting name would
    # lose to it and the strict value would never take effect.
    if Path(path).name <= VENDOR_SYSCTL_BASELINE:
        report(name, f"LXC {path} must sort after {VENDOR_SYSCTL_BASELINE}")

    stripped = strip_comments(sysctl)
    for key in STRICT_RP_FILTER_KEYS:
        assignments = re.findall(
            rf"^\s*{re.escape(key)}\s*=\s*(\S+)\s*$", stripped, re.MULTILINE
        )
        if assignments != ["1"]:
            report(
                name,
                f"LXC {key} must have exactly one strict assignment of 1, "
                f"found {assignments or 'none'}",
            )

    for line in stripped.splitlines():
        key = line.split("=")[0].strip()
        if key and any(key.startswith(p) for p in LXC_HOST_OWNED_SYSCTL_PREFIXES):
            report(
                name,
                f"LXC sysctl file sets {key}, which the Proxmox host owns; a "
                "container cannot change it and must not appear to",
            )

    for setting in LXC_REQUIRED_WILDCARD_SYSCTLS:
        if setting not in stripped:
            report(
                name,
                f"LXC sysctl file is missing {setting!r}; without the per-interface "
                "wildcard the kernel ORs conf/all with each interface, and an "
                "existing eth0 or docker0 keeps redirects enabled",
            )

    body = strip_comments(bootstrap)
    if "/usr/lib/systemd/systemd-sysctl" not in body:
        report(name, "the LXC bootstrap must apply sysctls with systemd-sysctl")
    # Verifying all/default proves nothing about the interfaces carrying traffic.
    if "/proc/sys/net/ipv4/conf /proc/sys/net/ipv6/conf" not in body:
        report(
            name,
            "the LXC bootstrap must verify redirect settings on every interface, "
            "not only the all and default aggregates",
        )
    # Reading the values back is what turns "we wrote a file" into "the setting
    # is in effect"; a suppressed failure there would hide exactly that gap.
    if 'got=$(/usr/sbin/sysctl -n "$key")' not in body:
        report(name, "the LXC bootstrap must read each sysctl back after applying it")
    if re.search(r"sysctl[^\n]*\|\|\s*true", body):
        report(name, "the LXC bootstrap must not suppress a sysctl failure with || true")


def validate_lxc_packages(profile: Profile, bootstrap: str) -> None:
    """Match the VM's first-boot upgrade, and get the trust order right."""
    name = profile.name
    body = strip_comments(bootstrap)

    # The VM sets package_update and package_upgrade. A hand-pinned container
    # template can be months old, so skipping this would leave a finished
    # bootstrap sitting on stale packages.
    if "apt-get dist-upgrade" not in body:
        report(
            name,
            "the LXC bootstrap must upgrade the base system, matching the VM's "
            "package_upgrade",
        )

    if not profile.docker:
        return

    # ca-certificates must be in place before apt trusts a third-party HTTPS
    # repository, which is also the order Docker's own instructions use.
    certificates = body.find("no-install-recommends ca-certificates")
    docker_source = body.find("install_file /etc/apt/sources.list.d/docker.sources")
    if certificates == -1:
        report(name, "the LXC bootstrap must install ca-certificates explicitly")
    elif docker_source != -1 and certificates > docker_source:
        report(
            name,
            "ca-certificates must be installed before Docker's HTTPS repository "
            "is configured",
        )


def validate_lxc_ca_certs(profile: Profile, bootstrap: str) -> None:
    """Give the container the VM's CA trust, and prove the anchor is live.

    The VM's parity check is validate_ca_certs over the cloud-config's ca_certs block.
    A container has no cloud-init, so the same trust has to be installed by hand -- and
    the failure that motivates this check is silent: a guest with no anchor does not fail
    to boot, it just cannot validate anything the internal PKI issued, and only the first
    service to speak TLS finds out.
    """
    name = profile.name
    configured = bool(CONFIG["KASA_ROOT_CA_FILE"])
    body = strip_comments(bootstrap)

    # Every file the bootstrap writes into the anchor directory, not only the one at
    # LXC_ROOT_CA_PATH. Reading just the expected path collapses two different failures
    # into one report: an anchor that was renamed, or given another extension, has to be
    # reportable as a *wrong* anchor rather than as no anchor at all -- and the wrong
    # extension is the case that fails silently on the guest, because
    # update-ca-certificates reads only *.crt and exits 0 having read nothing.
    written = re.findall(
        rf"^install_file ({re.escape(LXC_CA_ANCHOR_DIR)}/\S+)", body, re.MULTILINE
    )

    if not written:
        if configured:
            report(
                name,
                "KASA_ROOT_CA_FILE is set but the LXC bootstrap installs no root CA; "
                "the container would have none of the VM's PKI trust",
            )
        return
    if not configured:
        report(name, "the LXC bootstrap installs a root CA that configuration did not ask for")

    for path in written:
        if not path.endswith(".crt"):
            report(
                name,
                f"the LXC CA anchor {path} is not a .crt file; "
                "update-ca-certificates will not read it",
            )

    anchor = lxc_written_file(bootstrap, LXC_ROOT_CA_PATH)
    if not anchor:
        report(name, f"the LXC root CA must be installed at {LXC_ROOT_CA_PATH}")
        # Keep every content rule below live against whatever was written instead, so a
        # misnamed anchor is not also an unchecked one.
        anchor = lxc_written_file(bootstrap, written[0])

    # Same structural rules as the VM's ca_certs block, so an anchor one artifact
    # family accepts and the other rejects cannot exist.
    if "PRIVATE KEY" in anchor:
        report(name, "the LXC root CA anchor contains a private key")
    count = anchor.count("-----BEGIN CERTIFICATE-----")
    if count != 1:
        report(
            name,
            f"the LXC root CA anchor must hold exactly one PEM certificate, found {count}",
        )

    if "update-ca-certificates" not in body:
        report(name, "the LXC bootstrap must run update-ca-certificates after writing the anchor")

    # update-ca-certificates exits 0 when it skips a certificate it cannot parse, so
    # writing the file and running the tool proves nothing on its own.
    if "openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt" not in body:
        report(
            name,
            "the LXC bootstrap must verify the root CA against the system bundle; "
            "update-ca-certificates exits 0 on a certificate it skipped",
        )
    if "openssl verify -CApath /etc/ssl/certs" not in body:
        report(
            name,
            "the LXC bootstrap must verify the root CA against the OpenSSL hash "
            "directory as well as the bundle",
        )

    # The container equivalent of ca_certs.remove_defaults. Dropping Debian's bundle
    # breaks apt over HTTPS and every fetch in the rest of the bootstrap.
    #
    # The guard is that the bootstrap names neither path at all, rather than a list of
    # spellings for removing them: a correct bootstrap has no reason to reference either,
    # so any rm, sed, truncation or install_file that reaches them fails this -- including
    # the ones nobody thought to enumerate.
    for path in ("/usr/share/ca-certificates", "/etc/ca-certificates.conf"):
        if path in body:
            report(
                name,
                "the LXC bootstrap must not touch Debian's default CA trust: "
                f"it names {path}",
            )

    # Ordering, for the same reason the VM uses cloud-init's module rather than a
    # runcmd: everything later in the bootstrap must already see the anchor.
    install = body.find(f"install_file {LXC_ROOT_CA_PATH}")
    for later, message in (
        ("apt-get dist-upgrade", "the base-system upgrade"),
        ("install_file /etc/apt/sources.list.d/docker.sources", "Docker's HTTPS repository"),
    ):
        position = body.find(later)
        if position != -1 and install > position:
            report(name, f"the root CA must be trusted before {message}")


def validate_lxc_logging(profile: Profile, bootstrap: str) -> None:
    """Port the VM's logging policy, including what the local profiles omit."""
    name = profile.name
    journald, mask, forwarder, fail2ban = (
        lxc_written_file(bootstrap, path) for path in REMOTE_SYSLOG_PATHS
    )
    body = strip_comments(bootstrap)

    if not profile.remote_syslog:
        if any((journald, mask, forwarder, fail2ban)):
            report(name, "a local-logging LXC profile must not configure remote logging")
        for fragment in ("Storage=volatile", "openssl s_client", "/dev/tcp/", "/var/log/journal"):
            if fragment in body:
                report(name, f"a local-logging LXC profile must not contain {fragment}")
        return

    validate_forwarder(name, forwarder)
    validate_volatile_logging(name, journald, mask, fail2ban, bootstrap)
    # The container is live, not a template being built, so an unreachable
    # collector has to stop the run before the journal goes volatile.
    probe = body.find("openssl s_client")
    if not -1 < probe < body.find("-verify_return_error", probe) < body.find(
        "systemctl restart systemd-journald.service"
    ):
        report(name, "the LXC bootstrap must prove the collector's TLS before going volatile")


def validate_lxc_var_log(profile: Profile, bootstrap: str) -> None:
    """/var/log stays on disk. A tmpfs there loses package log directories."""
    body = strip_comments(bootstrap)
    for pattern in VAR_LOG_TMPFS_COMMANDS:
        if pattern.search(body):
            report(profile.name, "the LXC bootstrap must not put /var/log on a tmpfs")


LXC_MOUNT_COMPAT_UNITS = ("tmp.mount", "run-lock.mount", "dev-mqueue.mount")


def validate_lxc_mount_compat(profile: Profile, bootstrap: str) -> None:
    """Debian's packaged mount units must work in a container without nesting.

    util-linux 2.41 mounts through the new mount API, whose move step the Proxmox
    AppArmor profile for a container without nesting denies, so tmp.mount,
    run-lock.mount and dev-mqueue.mount fail at boot and on every unit that pulls
    /tmp in (measured 2026-12-20 on hv1). The bootstrap selects the classic mount
    API for exactly those units, before it first writes to /tmp, and starts them
    rather than restarting them so a re-run never unmounts a live /tmp. A
    container with nesting mounts them as shipped and carries none of it.
    """
    name = profile.name
    body = strip_comments(bootstrap)
    if "nesting=1" in docker_features(profile):
        if "LIBMOUNT_FORCE_MOUNT2" in body:
            report(
                name,
                "a container with nesting mounts the packaged units as shipped; "
                "the LXC bootstrap must not select the classic mount API there",
            )
        return

    units = " ".join(LXC_MOUNT_COMPAT_UNITS)
    start = f"systemctl start {units}"
    for fragment, message in (
        (f"for unit in {units}; do", "must cover tmp.mount, run-lock.mount and dev-mqueue.mount"),
        (
            '"/etc/systemd/system/$unit.d/90-kasa-mount-compat.conf"',
            "must write the drop-in kasa-ansible roles/kasa_lxc_mount_compat writes",
        ),
        (
            "[Mount]\nEnvironment=LIBMOUNT_FORCE_MOUNT2=always\n",
            "must select the classic mount API in the mount units' [Mount] section",
        ),
        ("systemctl daemon-reload", "must reload systemd before starting the mounts"),
        (start, "must start the mount units"),
        ('systemctl is-active --quiet "$unit"', "must verify the mount units are active"),
    ):
        if fragment not in body:
            report(name, f"the LXC bootstrap {message}")

    for unit in LXC_MOUNT_COMPAT_UNITS:
        for verb in ("restart", "reload-or-restart", "stop", "mask"):
            if re.search(rf"systemctl {verb}\b[^\n]*\b{re.escape(unit)}", body):
                report(
                    name,
                    f"the LXC bootstrap must not {verb} {unit}: a re-run would unmount "
                    "or hide what running services hold, and a masked tmp.mount leaves "
                    "/tmp on the root disk",
                )

    started = body.find(start)
    first_tmp_user = body.find("apt-get update")
    if started != -1 and first_tmp_user != -1 and started > first_tmp_user:
        report(
            name,
            "the LXC bootstrap must start the mount units before it first writes to "
            "/tmp, or the new tmpfs hides what it left there",
        )


LXC_NETWORK_ONLINE_DROPIN = (
    "/etc/systemd/system/networking.service.d/90-kasa-network-online.conf"
)
# Byte-identical with kasa-ansible roles/kasa_lxc_network_online.
LXC_NETWORK_ONLINE_CONTENT = (
    "# Managed by kasa-cloud-init and kasa-ansible roles/kasa_lxc_network_online"
    " (kasa-cloud-init #112).\n"
    "[Unit]\n"
    "Before=network-online.target\n"
)


def validate_lxc_network_online(profile: Profile, bootstrap: str) -> None:
    """network-online.target must wait for ifupdown2's networking.service.

    The Debian 13 container template brings the network up with ifupdown2, whose
    networking.service is not ordered before network-online.target, so a unit
    ordered after the target started before the DHCP lease and could not bind the
    guest's address (nginx on graylog and kasa-manager, kasa-cloud-init #112).
    Every profile, with nesting or without, adds the ordering in a drop-in and
    verifies it. It is ordering only: the bootstrap never restarts networking,
    which would drop the connection it runs over.
    """
    name = profile.name
    written = lxc_written_file(bootstrap, LXC_NETWORK_ONLINE_DROPIN)
    if not written:
        report(name, f"the LXC bootstrap must write {LXC_NETWORK_ONLINE_DROPIN}")
    elif written != LXC_NETWORK_ONLINE_CONTENT:
        report(
            name,
            f"{LXC_NETWORK_ONLINE_DROPIN} must stay byte-identical with kasa-ansible "
            "roles/kasa_lxc_network_online",
        )

    body = strip_comments(bootstrap)
    written_at = body.find(f"install_file {LXC_NETWORK_ONLINE_DROPIN} ")
    if written_at != -1 and body.find("systemctl daemon-reload", written_at) == -1:
        report(name, "the LXC bootstrap must reload systemd after writing the drop-in")
    verbs = "restart|try-restart|reload-or-restart|reload|stop|mask|disable"
    if re.search(rf"systemctl (?:{verbs})\b[^\n]*\bnetworking\b", body) or re.search(
        r"(?m)^\s*if(?:up|down|reload)\b", body
    ):
        report(
            name,
            "the LXC bootstrap must not restart, stop or reconfigure networking: "
            "the fix is ordering only and the bootstrap runs over that network",
        )


def validate_lxc_host_keys(profile: Profile, bootstrap: str) -> None:
    """Every clone of a template must mint its own SSH host keys.

    Debian's sshd-keygen.service runs `ssh-keygen -A`, which creates only the keys that are
    missing, so a template shipping a full set gave every clone the same host identity and
    known_hosts could not tell one guest from another. The bootstrap installs a unit that
    re-keys when the recorded machine-id stops matching this machine's, which is exactly
    once per clone.
    """
    name = profile.name
    body = strip_comments(bootstrap)
    for fragment, message in (
        ("/usr/local/sbin/kasa-ssh-host-keys", "must install the host key script"),
        ("kasa-ssh-host-keys.service", "must install the host key unit"),
        ("Before=ssh.service", "must order host key generation before sshd"),
        ("/etc/ssh/kasa-host-key-identity", "must record the identity the keys belong to"),
        ("ssh-keygen -A", "must generate the replacement host keys"),
        (
            "systemctl enable kasa-ssh-host-keys.service",
            "must enable the host key unit at boot",
        ),
    ):
        if fragment not in body:
            report(name, f"the LXC bootstrap {message}")


def validate_lxc_omissions(profile: Profile, bootstrap: str) -> None:
    """Refuse VM-only mechanisms a container cannot honour."""
    body = strip_comments(bootstrap)
    for fragment in LXC_FORBIDDEN_FRAGMENTS:
        if fragment in body:
            report(
                profile.name,
                f"the LXC bootstrap carries the VM-only mechanism {fragment!r}",
            )


def validate_lxc_fail2ban(profile: Profile, bootstrap: str) -> None:
    """fail2ban that cannot enforce is not a control, so prove a ban lands."""
    name = profile.name
    jail = lxc_written_file(bootstrap, "/etc/fail2ban/jail.local")
    if not jail:
        report(name, "the LXC bootstrap does not configure fail2ban")
        return
    if "banaction = nftables-multiport" not in jail:
        report(name, "LXC fail2ban must ban through nftables")
    if "dummy" in jail:
        report(
            name,
            "LXC fail2ban must not use the dummy action, which detects without "
            "blocking and would be presented as a working control",
        )
    if "backend = systemd" not in jail:
        report(name, "LXC fail2ban must read the journal")
    if f"ignoreip = {SITE['FAIL2BAN_IGNORE_IPS']}" not in jail:
        report(name, "LXC fail2ban ignoreip does not match the configured value")

    body = strip_comments(bootstrap)
    if "fail2ban-client -t" not in body:
        report(name, "the LXC bootstrap must validate the fail2ban configuration")
    if "banip" not in body or "nft list ruleset" not in body:
        report(
            name,
            "the LXC bootstrap must prove a fail2ban ban reaches nftables rather "
            "than only checking that the service started",
        )


def validate_lxc_docker(profile: Profile, bootstrap: str) -> None:
    """Docker belongs to the Docker profiles and nowhere else.

    The bootstrap itself proves the running daemon's data root, logging driver, Compose
    plugin and containerd store."""
    name = profile.name
    body = strip_comments(bootstrap)
    daemon = lxc_written_file(bootstrap, "/etc/docker/daemon.json")
    sources = lxc_written_file(bootstrap, "/etc/apt/sources.list.d/docker.sources")
    packages = lxc_installed_packages(bootstrap)

    if not profile.docker:
        for package in sorted(LXC_DOCKER_PACKAGES & packages):
            report(name, f"a base LXC profile must not install {package}")
        if daemon or sources:
            report(name, "a base LXC profile must not configure Docker")
        for fragment in ("/etc/containerd", f"{LXC_APPDATA}/docker", "keyctl", "nesting"):
            if fragment in body:
                report(name, f"a base LXC profile must not reference {fragment}")
        return

    for package in sorted(LXC_DOCKER_PACKAGES - packages):
        report(name, f"the Docker LXC profile must install {package}")
    for package in sorted(LXC_ROOTLESS_ONLY_PACKAGES & packages):
        report(
            name,
            f"{package} exists only for the VM's rootless Docker; this profile "
            "runs a rootful daemon inside an unprivileged container",
        )
    if "docker.io" in packages:
        report(name, "the Docker LXC profile must not install Debian's docker.io")

    if "docker/{{.Name}}" not in daemon:
        report(name, "Docker journald logging must carry the container name tag")
    if "com.docker.compose.project" not in daemon:
        report(name, "Docker journald logging must carry the compose labels")

    # data-root does not move the containerd image store, and `containerd config dump` only
    # parses the file, so the store must also be seen under APPDATA.
    if f'ls -A -- "$APPDATA_MOUNT/containerd"' not in body:
        report(name, "the Docker LXC profile must confirm containerd populated its APPDATA root")

    for unit in ("containerd.service", "docker.service"):
        drop_in = lxc_written_file(
            bootstrap, f"/etc/systemd/system/{unit}.d/10-kasa-appdata.conf"
        )
        if "ExecStartPre=/usr/local/sbin/kasa-appdata-guard" not in drop_in:
            report(
                name,
                f"{unit} must refuse to start without APPDATA; otherwise Docker "
                "silently falls back to filling the container rootfs",
            )

    if "systemctl mask docker.service docker.socket containerd.service" not in body:
        report(
            name,
            "the Docker LXC profile must mask the daemons across installation so "
            "neither starts against its default rootfs paths",
        )
    if "/var/lib/docker /var/lib/containerd" not in body:
        report(name, "the Docker LXC profile must assert nothing landed on the rootfs")


def validate_lxc_idempotence(profile: Profile, bootstrap: str) -> None:
    """A re-run must converge, not just avoid crashing.

    Every unit whose configuration the bootstrap rewrites has to be restarted
    rather than merely started, and anything masked so it cannot run during
    installation has to actually be stopped first.
    """
    name = profile.name
    body = strip_comments(bootstrap)

    for unit in LXC_RECONFIGURED_UNITS:
        if unit not in body:
            continue
        if f"systemctl enable --now {unit}" in body:
            report(
                name,
                f"{unit}: use enable plus restart, not `enable --now`. Its "
                "configuration is rewritten above, and start does nothing to an "
                "already-running unit, so a re-run would leave the old one live",
            )
        restarted = (
            f"systemctl restart {unit}" in body
            or f"systemctl reload-or-restart {unit}" in body
        )
        if not restarted:
            report(
                name,
                f"{unit}: its configuration is rewritten, so the bootstrap must "
                "restart it for a re-run to take effect",
            )

    # mask blocks starting a unit; it does not stop one that is already running.
    if "systemctl mask " in body and "systemctl stop" not in body:
        report(
            name,
            "the LXC bootstrap masks units without stopping them; masking alone "
            "leaves a running daemon serving the configuration being replaced",
        )

    if not profile.docker:
        return

    # On a re-run Docker's repository is already on disk, so the system upgrade
    # can pull a new docker-ce or containerd.io. If the daemons are still up at
    # that point, dpkg restarts them against configuration this run is about to
    # replace -- outside the window the mask exists to create.
    stopped = body.find("systemctl stop")
    upgraded = body.find("apt-get dist-upgrade")
    if stopped == -1 or upgraded == -1 or stopped > upgraded:
        report(
            name,
            "the Docker daemons must be masked and stopped before the system "
            "upgrade, not only before their configuration is rewritten; on a "
            "re-run the upgrade can restart them behind the mask window",
        )


def validate_lxc_provenance(profile: Profile, bootstrap: str) -> None:
    """Record what the build knows, and do not call any of it an image."""
    name = profile.name
    release_file = lxc_written_file(bootstrap, "/etc/kasa-lxc-release")
    if not release_file:
        report(name, "the LXC bootstrap does not write /etc/kasa-lxc-release")
        return
    keys = [
        line.split("=", 1)[0]
        for line in release_file.splitlines()
        if "=" in line
    ]
    if keys != list(LXC_PROVENANCE_KEYS):
        report(
            name,
            f"/etc/kasa-lxc-release keys must be {list(LXC_PROVENANCE_KEYS)}, "
            f"found {keys}",
        )
    if f"ID=$PROFILE_NAME" not in release_file:
        report(name, "/etc/kasa-lxc-release must record the profile name")
    for forbidden in ("BUILT_AT", "TEMPLATE_VERSION", "IMAGE_BUILD"):
        if forbidden in release_file:
            report(
                name,
                f"/etc/kasa-lxc-release must not record {forbidden}: Proxmox "
                "created this container and the bootstrap configured it, which "
                "is not an image build",
            )


def validate_generated_lxc_bundle(release: str) -> None:
    """Run every generated container pair through build.py's own gate."""
    for profile, container in zip(PROFILES, lxc_artifacts(
        release, dict(STUB_PROVENANCE), TEST_SSH_PUBLIC_KEY
    )):
        try:
            validate_generated_lxc(profile, container)
        except SystemExit as error:
            errors.append(f"{container.name}: {error}")


def validate_no_secrets(
    profile: Profile, rendered: str, *, exempt_ca_key: bool = False
) -> None:
    """Refuse key material in a rendered artifact.

    One exemption, and only one: the SSH user CA public key at
    /etc/ssh/kasa_user_ca.pub. It is a trust anchor rather than a credential -- holding it
    grants nothing, and hosts cannot trust the CA without it -- so it is distributed on
    purpose. Everything else this scans for stays forbidden, including a second copy of
    that same key, because exactly one occurrence is removed rather than all of them.

    Both artifact families carry the anchor -- the cloud-config as a write_files entry,
    the LXC bootstrap as an install_file heredoc -- so both pass exempt_ca_key. An
    operator key or a private key in either is still a failure.
    """
    scanned = rendered
    if exempt_ca_key:
        ca_key = CONFIG["SSH_USER_CA_PUBLIC_KEY"].strip()
        if ca_key:
            # One occurrence, not all of them: a second copy is not a trust anchor and
            # still trips the scan. validate_ssh_user_ca separately pins the anchor to
            # this exact configured value, so exempting the string cannot exempt
            # anything else.
            scanned = scanned.replace(ca_key, "", 1)

    for marker in ("ssh_authorized_keys", "PRIVATE KEY", "ssh-ed25519 AAAA", "ssh-rsa AAAA"):
        if marker in scanned:
            report(profile.name, f"rendered artifact contains key material: {marker}")


def validate_artifact_names(release: str) -> None:
    """Every VM and container artifact has its own name."""
    prefix = CONFIG["NAME_PREFIX"]
    names = [template_name(profile, release, prefix) for profile in PROFILES]
    if load_release(release).lxc:
        names += [lxc_template_name(profile, release, prefix) for profile in PROFILES]
    if len(names) != len(set(names)):
        errors.append(f"artifact names collide: {sorted(names)}")


def validate_image_pin_is_updater_output(release: str) -> None:
    """The committed pin must be exactly what its updater would write.

    The pin's own header says it is updater-managed, so a hand-edited comment
    turns the first automated bump into a diff that looks like an unrelated
    edit. Comparing the file against the updater's rendering catches that here
    rather than in the update pull request.
    """
    updaters = {"debian": debian_image_updater, "ubuntu": ubuntu_image_updater}
    path = TEMPLATES / release / "image.yaml"
    pin = load_image_pin(path)
    rendered = updaters[pin.os].render_image_pin(pin)
    if path.read_text(encoding="utf-8") != rendered:
        errors.append(
            f"{path} is not what tools/{pin.os}_image_updater.py would write; "
            "change the updater's IMAGE_FILE_HEADER instead of the file"
        )


def validate_release_vmid_ranges() -> None:
    """No two releases may claim the same VM ID.

    Each release claims `VMID_START + vmid_offset` plus one per profile, and the
    offsets are packed in four-ID blocks. Proxmox shares one ID space across
    the cluster, and `qm create` on a taken ID fails late, on a node, after an
    image download, so catch it here.
    """
    claimed: dict[int, str] = {}
    for name, release in sorted(RELEASES.items()):
        for profile in PROFILES:
            vmid = int(CONFIG["VMID_START"]) + release.vmid_offset + profile.vmid_offset
            owner = f"{name}/{profile.name}"
            if vmid in claimed:
                errors.append(
                    f"VM ID {vmid} is claimed by both {claimed[vmid]} and {owner}; "
                    "widen a release vmid_offset in render.RELEASES"
                )
            else:
                claimed[vmid] = owner


def validate_generated_bundle(release: str) -> None:
    """Validate every generated Proxmox script through the main validator."""
    image = load_image(release)
    vendors = vendor_artifacts(release, dict(STUB_PROVENANCE))
    for profile, vendor in zip(PROFILES, vendors):
        command = render_command(
            profile=profile,
            vendor=vendor,
            image=image,
            public_key=TEST_SSH_PUBLIC_KEY,
            release=release,
        )
        try:
            validate_generated_command(vendor, command, release)
        except SystemExit as error:
            errors.append(f"{vendor.template_name}: {error}")


def check_embedded_shell(name: str, document: dict, shellcheck: str) -> None:
    """Lint the shell inside write_files and bootcmd.

    These scripts run once, unattended, on a machine nobody is watching. They
    are the least observable code in the repository and get the same treatment
    as the generated Proxmox script.
    """
    scripts: list[tuple[str, str]] = []
    for entry in document.get("write_files", []):
        content = entry.get("content", "")
        if content.startswith("#!/bin/bash"):
            scripts.append((entry["path"], content))
    for index, entry in enumerate(document.get("bootcmd", [])):
        if isinstance(entry, str) and "\n" in entry:
            scripts.append((f"bootcmd[{index}]", "#!/bin/sh\n" + entry))

    if not scripts:
        return

    for path, content in scripts:
        syntax = subprocess.run(
            ["bash", "-n"], input=content, text=True, capture_output=True, check=False
        )
        if syntax.returncode:
            errors.append(f"{name}: {path} is not valid bash")
            print(syntax.stderr, file=sys.stderr, end="")
            continue
        result = subprocess.run(
            [shellcheck, "--shell", "bash", "-"],
            input=content,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            errors.append(f"{name}: shellcheck rejected {path}")
            print(result.stdout + result.stderr, file=sys.stderr, end="")


def run_full_checks(rendered: dict[str, str]) -> None:
    """Checks that need real tools. Skipped tools are reported, not ignored."""
    missing: list[str] = []

    rsyslogd = shutil.which("rsyslogd") or (
        "/usr/sbin/rsyslogd" if Path("/usr/sbin/rsyslogd").exists() else None
    )
    cloud_init = shutil.which("cloud-init")
    yamllint = shutil.which("yamllint")
    shellcheck = shutil.which("shellcheck")

    for tool, path in (
        ("rsyslogd", rsyslogd),
        ("cloud-init", cloud_init),
        ("yamllint", yamllint),
        ("shellcheck", shellcheck),
    ):
        if not path:
            missing.append(tool)

    if missing:
        errors.append(f"--full requires these tools: {sorted(missing)}")
        return

    for name, content in rendered.items():
        document = yaml.load(content, Loader=UniqueKeyLoader)
        check_embedded_shell(name, document, shellcheck)
        config = files_by_path(document).get("/etc/rsyslog.d/01-remote.conf", {}).get(
            "content"
        )
        if config:
            result = subprocess.run(
                [rsyslogd, "-N1", "-f", "/dev/stdin"],
                input=config,
                text=True,
                capture_output=True,
                check=False,
            )
            if result.returncode:
                errors.append(f"{name}: rsyslogd -N1 rejected the forwarder config")
                print(result.stdout + result.stderr, file=sys.stderr, end="")

        with_header = content
        result = subprocess.run(
            [cloud_init, "schema", "--config-file", "/dev/stdin"],
            input=with_header,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            errors.append(f"{name}: cloud-init schema rejected the config")
            print(result.stdout + result.stderr, file=sys.stderr, end="")

        result = subprocess.run(
            [yamllint, "-c", str(ROOT / ".yamllint.yml"), "-"],
            input=content,
            text=True,
            capture_output=True,
            check=False,
        )
        if result.returncode:
            errors.append(f"{name}: yamllint rejected the config")
            print(result.stdout + result.stderr, file=sys.stderr, end="")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--release",
        default=DEFAULT_RELEASE,
        help=f"OS release directory under templates/ (default: {DEFAULT_RELEASE})",
    )
    parser.add_argument(
        "--full",
        action="store_true",
        help="also run rsyslogd, cloud-init and yamllint against the rendered output",
    )
    arguments = parser.parse_args()

    release_info = load_release(arguments.release)
    image = load_image(arguments.release)
    rendered: dict[str, str] = {}

    for profile in PROFILES:
        content = render(
            profile,
            arguments.release,
            OS=image.os,
            OS_VERSION=image.version,
            OS_CODENAME=image.codename,
            IMAGE_BUILD=image.build,
            **STUB_PROVENANCE,
        )
        rendered[profile.name] = content
        try:
            document = yaml.load(content, Loader=UniqueKeyLoader)
        except yaml.YAMLError as error:
            report(profile.name, f"rendered config is not valid YAML: {error}")
            continue
        if not isinstance(document, dict):
            report(profile.name, "rendered config is not a mapping")
            continue

        validate_common(profile, document)
        validate_bootstrap_recovery(profile, document)
        validate_ssh_source_restriction(profile, document)
        validate_image_release(profile, document)
        validate_var_log_persistence(profile, document)
        validate_remote_syslog(profile, document)
        validate_appdata(profile, document)
        validate_docker_rootless(profile, document)
        validate_apparmor(profile, content)
        validate_ssh_user_ca(profile, document)
        validate_ca_certs(profile, document)
        validate_no_secrets(profile, content, exempt_ca_key=True)

    if release_info.lxc:
        containers = lxc_artifacts(
            arguments.release, dict(STUB_PROVENANCE), TEST_SSH_PUBLIC_KEY
        )
        for profile, container in zip(PROFILES, containers):
            bootstrap = container.bootstrap
            validate_lxc_ssh(profile, bootstrap)
            validate_lxc_sysctl(profile, bootstrap)
            validate_lxc_packages(profile, bootstrap)
            validate_lxc_ca_certs(profile, bootstrap)
            validate_lxc_logging(profile, bootstrap)
            validate_lxc_var_log(profile, bootstrap)
            validate_lxc_mount_compat(profile, bootstrap)
            validate_lxc_network_online(profile, bootstrap)
            validate_lxc_host_keys(profile, bootstrap)
            validate_lxc_omissions(profile, bootstrap)
            validate_lxc_fail2ban(profile, bootstrap)
            validate_lxc_docker(profile, bootstrap)
            validate_lxc_idempotence(profile, bootstrap)
            validate_lxc_provenance(profile, bootstrap)
            validate_no_secrets(profile, bootstrap, exempt_ca_key=True)

    validate_artifact_names(arguments.release)
    validate_image_pin_is_updater_output(arguments.release)
    validate_release_vmid_ranges()
    validate_generated_bundle(arguments.release)
    if release_info.lxc:
        validate_generated_lxc_bundle(arguments.release)

    if arguments.full and not errors:
        run_full_checks(rendered)

    if errors:
        for error in errors:
            print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(
        f"Validated {len(PROFILES)} profile(s) for {arguments.release}: "
        + ", ".join(profile.name for profile in PROFILES)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
