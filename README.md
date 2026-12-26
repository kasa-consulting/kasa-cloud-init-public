# KASA agent base images

Hardened Debian 13 and Ubuntu 26.04 LTS VM templates for Proxmox. Debian 13 also
ships LXC bootstraps. They are the base for KASA services and agent hosts. Pick a profile
to get a locked-down machine that logs either to your remote collector or its
local disk and, optionally, runs Docker.

The same four profiles build two things, and you choose per deployment:

- **VM templates**, via cloud-init and `qm create`. Clone one to get a VM.
- **LXC containers**, via a `pct create` script and a guest bootstrap. See
  [LXC containers](#lxc-containers).

Everything below describes the VM templates unless it says otherwise. The
container profiles share the same SSH, logging, fail2ban and `rp_filter` policy,
and differ where a container genuinely differs from a VM.

The images include fail2ban and automatic root-volume growth. Debian uses zram;
Ubuntu deliberately has no swap because its cloud `linux-virtual` kernel
does not provide the zram module. Expand a volume in the Proxmox GUI, reboot the
VM, and the partition grows automatically.

| Template | Rootless Docker | APPDATA disk | Remote syslog |
| --- | --- | --- | --- |
| `kasa-deb13-base-syslog` | No | Yes | Always |
| `kasa-deb13-docker-syslog` | Yes | Yes | Always |
| `kasa-deb13-base` | No | Yes | No; durable local logs |
| `kasa-deb13-docker` | Yes | Yes | No; durable local logs |
| `kasa-ubuntu26-base-syslog` | No | Yes | Always |
| `kasa-ubuntu26-docker-syslog` | Yes | Yes | Always |
| `kasa-ubuntu26-base` | No | Yes | No; durable local logs |
| `kasa-ubuntu26-docker` | Yes | Yes | No; durable local logs |

Things to understand before you use these:

Remote forwarding requires a TLS listener (normally TCP 6514) with a certificate
trusted by the guest's system CA bundle. `SYSLOG_TLS_NAME` is the exact DNS name
in that certificate's SAN, even when `SYSLOG_SERVER` is an IP address. An omitted
or empty name defaults to `SYSLOG_SERVER` only when that address is a DNS name.
Set `KASA_ROOT_CA_FILE` to an external CA certificate when the collector uses
the KASA PKI. The payload includes only public trust anchors; forwarding uses
server authentication without a client certificate. There is no plaintext fallback.
Remote profiles install `rsyslog-gnutls` and `openssl`. A verified TLS handshake
checks the endpoint at bootstrap; receipt must also be confirmed at the collector.

> **Remote-syslog profiles keep system logging in memory.**
> For the templates ending in `-syslog`, the journal is volatile, the rsyslog
> forwarding queue has no disk spool, and fail2ban's ban database lives in
> `/run` — so the collector is the only durable copy of the system log stream.
> `/var/log` is a normal persistent directory on every template. The
> profiles without `-syslog` instead keep normal durable syslog files on their
> VM disks. See [Logging modes](#logging-modes).

> **Rootless Docker depends on unprivileged user namespaces.**
> Debian 13 leaves them open. Ubuntu keeps its AppArmor restriction enabled
> and uses the packaged RootlessKit profile supplied by the supported Docker
> installation. Never set `user.max_user_namespaces=0`, disable AppArmor, or set
> `kernel.apparmor_restrict_unprivileged_userns=0`. Rootless Docker cannot publish
> ports below 1024 on either release.

> The published template has no active `AllowUsers` directive. Public-key-only
> authentication, disabled root login, `MaxAuthTries 3`, and
> `LoginGraceTime 30s` remain enforced. To restrict sources, set
> `SSH_ALLOW_USERS` in `tools/.env` to exact `admin@IP` entries for your
> environment. For example, `admin@10.10.10.100 admin@192.168.1.100`. The
> published default is empty; example addresses are never active authorization.

> `rp_filter` uses Linux strict mode (`1`) on every interface, and the first boot
> fails if any interface has another value. If a VM needs loose mode (`2`), for
> example because it has several NICs, change it after the first boot.

## How to use

### Build Template Files & Install Script

Edit and configure `tools/env.example` with your settings.

Then run from the repository root on any Linux box. You need Python 3 with PyYAML,
Bash, and `ssh-keygen`. Proxmox and root are not required to build.

```bash
cp tools/env.example tools/.env
chmod 0600 tools/.env
$EDITOR tools/.env
```

Set at least `SYSLOG_SERVER`, `SYSLOG_PORT`, `SYSLOG_TLS_NAME`, `FAIL2BAN_IGNORE_IPS`, `BRIDGE`,
`VMID_START`, and `SSH_PUBLIC_KEY_FILE`. `VMID_START` must begin a range of
unused VM IDs — one per profile in `templates/profiles.yaml`. If you configure SSH source
authorization, use exact `admin@IP` entries in `SSH_ALLOW_USERS`.

If `BRIDGE` is a VLAN trunk rather than an access port, set `VLAN_TAG` as well.
An empty tag leaves the NIC untagged, and an untagged interface on a trunk comes
up with a link and no network — which reads from inside the guest as a failed
bootstrap rather than a missing tag. `LXC_VLAN_TAG` is the container counterpart
and is set separately.

```bash
./tools/validate.sh --full --release deb13
./tools/validate.sh --full --release ubuntu26
./tools/build.sh --release deb13
./tools/build.sh --release ubuntu26
```

`build/` will create one `*-vendor.yml` and one `create-*.sh` per profile. Each
vendor filename includes its content SHA256 so refreshed templates do not replace
the snippets referenced by existing full clones. Keep old snippets until no
guest references them. Each script carries the SHA-256 of its own snippet and re-verifies it on Proxmox
before creating anything.

## Installing the Template on Proxmox

Snippets go in the storage named by `SNIPPET_STORAGE_NAME`. Find that directory
and make sure you saved the files we created with the build process there.
Proxmox reads the vendor snippet again whenever it regenerates a clone's
cloud-init drive. In a cluster that uses node-local storage such as `local`,
copy each vendor snippet, unchanged, to every node a clone may start on.

Then on the Proxmox host, from that directory:

```bash
bash create-kasa-deb13-base-syslog.sh
```

or

```bash
bash create-kasa-deb13-docker-syslog.sh
```

For durable local logging, use `create-kasa-deb13-base.sh` or
`create-kasa-deb13-docker.sh` instead.

Ubuntu uses the same names with `ubuntu26` in place of `deb13`.
Debian occupies `VMID_START +0..3` and Ubuntu 26.04 occupies `+8..11`; `+4..7`
is unused. The build fails if the ranges ever overlap.

Every release builds the same virtual hardware.

**UEFI, with Secure Boot keys not enrolled.** The script sets `bios: ovmf` and
attaches a 4 MB EFI variable store as `efidisk0` at `pre-enrolled-keys=0`. The
store is not optional: OVMF keeps its boot entries there, so a template built
without one survives its own build and then fails on the first clone that
reboots.

An empty store means Secure Boot is off. **Do not describe these templates as
Secure Boot hardened.** That is the deliberate part: the kernel is not in
lockdown, so a guest that needs an unsigned out-of-tree module loads it with no
MOK enrollment and no per-clone `efidisk0` surgery. An NVIDIA driver for a
passed-through GPU is the usual case.

To enforce Secure Boot on one clone instead, give that clone its own enrolled
store rather than changing the template:

```bash
qm set VMID --efidisk0 STORAGE:1,efitype=4m,pre-enrolled-keys=1
```

**The cloud-init drive is on `scsi2`, not `ide2`.** On an i440fx machine the
guest never enumerates an ATAPI CD on the PIIX IDE controller, so a seed on
`ide2` is invisible and cloud-init does not run -- while the clone still boots to
a login prompt, unconfigured. Keep it on the SCSI bus.

**`machine: q35`.** Every template provides a PCIe root complex, so clones
can support PCIe passthrough without changing their machine type.

**`cpu: x86-64-v3`.** The AVX2-era baseline: AVX/AVX2, BMI1/BMI2, FMA and MOVBE
over v2, and QEMU builds it on the v2-AES feature set, so AES-NI is included and
disk and TLS work stays in hardware. `CPU_TYPE` in `tools/.env` changes it.

It is a baseline, not a free upgrade: every node a clone may land on has to
present these features, which rules out pre-Haswell Intel and pre-Excavator AMD.
Drop to `x86-64-v2-AES` on a cluster with an older node. `host` is deliberately
not the default either -- a template is cloned onto whichever node has room, and
a host-model guest can only run on a node like the one that built it.

Each script downloads and verifies its pinned OS image, checks the VM ID is free,
and creates the template. A template is never booted itself. Clone it and start the
clone: each clone configures itself on its first boot and keeps running; a failed
bootstrap writes diagnostics to `/home/admin/logs/`.
Keep the snippets available to Proxmox so the cloud-init drive can be
regenerated.

## Rebuilding

**Proxmox will not destroy a template that still has linked clones.** If your
agent VMs are linked clones, remove them or convert them to full clones before
rebuilding. The script reports this case explicitly rather than half-completing.

## How the repository is organised

| Path | Purpose |
| --- | --- |
| `tools/.env` | Your local settings, copied from `tools/env.example`. Gitignored. **Create this first.** |
| `templates/profiles.yaml` | Which profiles get built, and their flags. One manifest drives both VMs and containers. |
| `templates/deb13/` | The cloud-config template, the LXC bootstrap template, the Debian image pin, and the container template pin. |
| `templates/ubuntu26/` | The Ubuntu cloud-config template and immutable Canonical image pin. Ubuntu is VM-only. |
| `templates/proxmox-create.sh.tmpl` | The `qm create` script emitted per VM template. |
| `templates/proxmox-lxc-create.sh.tmpl` | The `pct create` script emitted per container profile. |
| `tools/build.sh` | Build command. The only thing that writes artifacts. |
| `tools/validate.sh` | Validate without building. |
| `build/` | Generated output. Gitignored, rebuilt from scratch every time. |

- `templates/deb13/cloud-config.yml.tmpl` and
  `templates/deb13/lxc-bootstrap.sh.tmpl` are each one maintained file with
  `docker` and `remote_syslog` conditionals, rather than one script per profile.
  `templates/profiles.yaml` enumerates the profiles that get built.
- `templates/deb13/` also holds `image.yaml`, pinning that release's cloud image
  build and SHA512, and `lxc-template.yaml`, pinning its container template.
  The container pin carries no checksum: container templates come from Proxmox's
  signed appliance catalogue, so `pveam` already owns that trust path.
- `templates/ubuntu26/` holds a separate cloud-config and the official Canonical
  amd64 server image pinned by versioned URL and SHA256. The template stays
  separate because Ubuntu's AppArmor, package, sysctl, and systemd behavior differs.

There is deliberately no template versioning. Template names are stable and
a rebuild replaces the existing template (see [Rebuilding](#rebuilding)).
Provenance lives inside the guest instead, in `/etc/kasa-image-release`:

```
ID=docker
DESCRIPTION=Hardened KASA agent host with Docker
RELEASE=deb13
OS=debian
OS_VERSION=13
OS_CODENAME=trixie
IMAGE_BUILD=20260722-2547
SOURCE_COMMIT=1f3c0c1e...
SOURCE_TREE_DIRTY=false
BUILT_AT=2026-08-05T20:14:03+00:00
```

Image pins use one schema with OS identity, immutable build, exact filename,
official HTTPS URL, checksum algorithm, and digest. Debian 13 uses a versioned
GenericCloud qcow2 from `cloud.debian.org` with SHA512. Ubuntu uses Canonical's
versioned Resolute amd64 server `.img` from
`cloud-images.ubuntu.com` with SHA256. The shared Proxmox script selects the
declared checksum command from a fixed allowlist and verifies cached images too.

## What is in the images

### Packages

Every template installs `ca-certificates`, `cloud-guest-utils`, `fail2ban`,
`nftables`, `openssh-server`, `qemu-guest-agent`, `rsyslog`, `sudo`, and
`unattended-upgrades`. Debian also installs `systemd-zram-generator`; Ubuntu
installs `apparmor` explicitly. First boot runs a full update and upgrade before
anything else is configured.

There are no language runtimes, build tools, or agent software. This is a base
image; agent payloads layer on top of a clone.

### Trust anchors

Two optional inputs let a host trust your own certificate authorities from its
first boot, instead of after a configuration run that has to reach the host
first — which is the awkward part, because reaching it is what you were trying
to arrange.

Both are public material. Neither is a credential, and nothing secret belongs in
a cloud-init payload: the vendor-data snippet is shared by every clone of a
template, and the rendered config stays readable on the guest afterwards. Leave
either unset and it renders away completely.

| `tools/.env` key | Effect in the guest |
| --- | --- |
| `SSH_USER_CA_PUBLIC_KEY` | Writes the CA public key to `/etc/ssh/kasa_user_ca.pub` and one `TrustedUserCAKeys` directive to `/etc/ssh/sshd_config.d/60-kasa-user-ca.conf`. The host then accepts short-lived SSH user certificates signed by that CA. |
| `KASA_ROOT_CA_FILE` | Adds one PEM certificate to the system trust store through cloud-init's `ca_certs` module, so the guest can validate certificates issued by your internal PKI. |

`60-` rather than `99-`: OpenSSH takes the first value it sees for most
keywords, and `99-harden.conf` owns `AllowUsers` and `AuthenticationMethods`.
The CA drop-in carries exactly one directive so it cannot shadow them.

**An SSH certificate does not bypass `AllowUsers`.** If you set a source
allowlist, a valid certificate from an address outside it is still refused —
which looks exactly like a broken CA. Check the allowlist first.

First boot requires **at least one** way to authenticate: an injected public key,
a trusted user CA, or both. With neither, the boot fails deliberately rather than
producing a VM nobody can enter. Both is the ordinary case and the safest one,
since the injected key is break-glass for a certificate outage.

Host key verification is a separate problem and a user certificate does not
solve it: these certificates authenticate the operator to the guest, not the
guest to the operator, so the first connection to a new host still has to accept
its host key.

What the container profiles do guarantee is that the host key is *this guest's*.
Debian's `sshd-keygen.service` runs `ssh-keygen -A`, which creates only the keys
that are missing, so a template that shipped a full set gave every clone the same
host identity — the private key naming one guest sitting in every sibling built
from the same template, with `known_hosts` unable to tell them apart. The
bootstrap installs `kasa-ssh-host-keys.service`, which records the machine-id its
keys belong to and re-keys before sshd starts whenever that stops matching. A
clone changes machine-id exactly once, so it re-keys exactly once. Verify a new
guest's fingerprint out of band — `pct exec` for a container, `qm guest exec` for
a VM — rather than accepting what the network offers.

The docker profile adds `docker-ce`, `docker-ce-cli`, `containerd.io`,
`docker-buildx-plugin`, `docker-compose-plugin`, `docker-ce-rootless-extras`
from `download.docker.com` (key pinned to fingerprint
`9DC858229FC7DD38854AE2D88D81803C0EBFCD88`), plus `uidmap`,
`dbus-user-session`, `slirp4netns`, and `iptables`.

Containers install a smaller set, because several of these exist only for a VM
or only for rootless Docker. See
[LXC containers](#lxc-containers).

### Configuration

| Area | What is set | Where |
| --- | --- | --- |
| User | `admin`, key-only, password locked, `NOPASSWD` sudo, in `adm` and `sudo` | `qm create --ciuser --sshkeys`, verified in `cloud-init-finalize` |
| Hostname | From the Proxmox VM name, including after cloning and renaming | Proxmox-generated user-data |
| SSH | Public key only for `admin`; no root; optional exact source restriction from `SSH_ALLOW_USERS` in `tools/.env`; `MaxAuthTries 3`; `LoginGraceTime 30s` | `/etc/ssh/sshd_config.d/99-harden.conf` |
| SSH key exchange | Hybrid post-quantum (`mlkem768x25519-sha256`, `sntrup761x25519-sha512`), then Curve25519. A client that offers only NIST ECDH or finite-field Diffie-Hellman cannot connect. The list is `templates/sshd-kex.conf`; the ownership comment in it, as in the update files below, refers to KASA's own configuration management | `/etc/ssh/sshd_config.d/40-kasa-kex.conf` |
| fail2ban | Aggressive `sshd` jail, escalating 30m bans, nftables actions | `/etc/fail2ban/jail.local` |
| Kernel | Restricted kptr and ptrace, unprivileged BPF off, redirects off, strict `rp_filter = 1`, SYN cookies | `/etc/sysctl.d/60-hardening.conf` |
| Updates | The distribution's unattended-upgrades origins, daily, never a reboot, logged to syslog. Installs stop while `/etc/kasa/unattended-upgrades.hold` exists | `/etc/apt/apt.conf.d/20auto-upgrades`, `/etc/apt/apt.conf.d/60-kasa-unattended-upgrades`, `/etc/apt/apt.conf.d/99-kasa-no-auto-reboot`, `/etc/systemd/system/apt-daily-upgrade.service.d/kasa-hold.conf` |
| Swap | Debian: zram only, `min(ram / 2, 512)` with zstd and `vm.swappiness = 100`; Ubuntu: none | Debian: `/etc/systemd/zram-generator.conf` |
| Disk | Root grows on first boot, `fstrim.timer` enabled | cloud-init `growpart` |
| Remote syslog | Volatile journal forwarded to `SYSLOG_SERVER:SYSLOG_PORT` over authenticated TLS, memory-only queue | `/etc/rsyslog.d/01-remote.conf` |
| Local logging | profiles without `-syslog` use normal disk-backed rsyslog files and persistent fail2ban state | Distribution package defaults |
| `/var/log` | Persistent on every profile; never a tmpfs, so package-created log directories survive a reboot | Distribution package defaults |
| Docker | Rootless as the unprivileged `kasa-docker` account, `data-root` on `/mnt/appdata/docker`, journald log driver | `~kasa-docker/.config/docker/daemon.json` |
| APPDATA | Every VM gets a disk matched by WWN and serial, ext4 labelled `APPDATA`, mounted at `/mnt/appdata` | `bootcmd`, `appdata-verify.service` |
| First boot | Self-checks the bootstrap and remains running; failures write `/home/admin/logs/` | `cloud-init-post-verify.service` |

Each release's `cloud-config.yml.tmpl` owns its public-safe base;
`SSH_ALLOW_USERS` in `tools/.env` owns optional private SSH source entries.

The SSH source policy uses OpenSSH's additive
[`AllowUsers USER@HOST`](https://man.openbsd.org/sshd_config#AllowUsers) matching. `rp_filter`
is set to strict mode (`1`) for `all`, `default` and `*`, as defined by the
[Linux kernel IP sysctl documentation](https://docs.kernel.org/networking/ip-sysctl.html).

### Rootless Docker

The VM profiles run Docker rootless. The profile descriptions in
`templates/profiles.yaml` deliberately say only "with Docker", because the same
description is copied into both a VM's and a container's provenance file and the
two implement Docker differently.

The daemon runs as `kasa-docker` (uid and gid 1100) through a systemd user
service, started at boot by lingering. Container root maps to the daemon's uid,
so an escape lands on that account: it has no login shell, a locked password,
no supplementary groups and no sudo rule, and it alone owns the subordinate
range `100000:65536`. `admin` stays the interactive login with its sudo rule,
but has no subordinate range and does not linger. `acl` is installed so Ansible
can hand modules to `kasa-docker` as an unprivileged `become_user`. The rootful
`docker.service` and `docker.socket` are masked before the packages install, so
the root daemon never runs and `/var/lib/docker` is never created — first boot
fails if it finds one.

Docker packages come from the matching official repository. Debian uses
`download.docker.com/linux/debian` with suite `trixie`; Ubuntu uses
`download.docker.com/linux/ubuntu` with suite `resolute`. Ubuntu installs and
loads the packaged `/etc/apparmor.d/rootlesskit` AppArmor profile while leaving
the system-wide unprivileged-user-namespace
restriction enabled.

Ubuntu also runs rsyslog as the `syslog` account under AppArmor. Remote-logging
profiles grant that daemon only the journal-tree reads and volatile
`/run/rsyslog` cursor access it needs. The exception is local to rsyslog's
profile; AppArmor remains enforced.

Consequences worth knowing:

- **Ports below 1024 cannot be published.** `ip_unprivileged_port_start` stays
  at its hardened default, so `-p 80:80` fails with
  `cannot expose privileged port 80`. Publish a high port and front it with a
  reverse proxy, or lower the sysctl deliberately.
- **On remote-syslog profiles, `journalctl --user` does not work.** With
  `Storage=volatile`, systemd keeps
  no per-user journal files. Container logs still reach the system journal and
  therefore the collector; read them locally with
  `journalctl -t docker/<container>` (`admin` is in `adm`).
- **`admin` is not in a `docker` group**, because there is no root daemon to
  grant access to. Reach the daemon through `kasa-docker`:
  `sudo -u kasa-docker env XDG_RUNTIME_DIR=/run/user/1100 DOCKER_HOST=unix:///run/user/1100/docker.sock docker ps`.
- AppArmor confinement of containers is not available in rootless mode. seccomp
  and cgroup namespaces are.

`docker --cpus` and `--memory` work: `/etc/systemd/system/user@.service.d/10-delegate.conf`
delegates the cgroup controllers that rootless mode otherwise cannot use.

### Logging modes

The profiles without `-syslog` use the distribution's normal logging behavior: rsyslog writes to
disk under `/var/log`, fail2ban keeps its database under `/var/lib/fail2ban`,
and no remote collector is configured or tested. Standard log rotation remains
owned by the OS packages.

The `-syslog` profiles deliberately keep their *system* logging state in memory
and send it to the collector instead.

- `systemd-journald` runs with `Storage=volatile`, so the journal lives in
  `/run/log/journal`.
- The rsyslog forwarding queue has no disk spool, and `01-remote.conf` ends in
  `stop` so the forwarded stream is not also written out by Debian's default
  on-disk rules.
- fail2ban logs to the journal and keeps its ban database in `/run`.

Why memory only logs?

Fewer disk writes, especially if you have many VM's.

What you give up with Memory Only:

- **An unreachable collector loses messages.** The queue holds about 25,000
  messages in RAM, then discards lowest severity first. There is no catch-up.
- **A sustained log storm is rate-limited** to 25,000 messages per 60 seconds.
- **Reboots lose the journal and the syslog stream.** Files an application wrote
  under `/var/log` itself survive.

Because the collector matters, a VM checks the TLS connection to it on its first
boot. **A failed check is only a warning**, in `/var/log/cloud-init-output.log`, and
the VM keeps running without sending its logs. So confirm at the collector that
messages from a new VM arrive. A container is stricter: its bootstrap stops when the
collector cannot be reached.

## LXC containers

Debian 13 builds the same four profiles as Proxmox LXC containers. Ubuntu LXC
is not included. Proxmox appliances exist, but their
distro-specific bootstrap and runtime acceptance remain follow-up work. A container is not a
small VM, so these are not the cloud-config translated into shell: the profile
semantics are shared, and every mechanism that only makes sense for a VM is
replaced or dropped deliberately.

Each profile emits two files:

| File | Runs on | Owns |
| --- | --- | --- |
| `create-kasa-deb13-lxc-<profile>.sh` | the Proxmox node | container ID, template, storage, CPU, memory, swap, network, SSH key, LXC features |
| `kasa-deb13-lxc-<profile>-bootstrap.sh` | inside the container | admin account, sshd, sysctls, fail2ban, logging, Docker |

| Container | Docker | APPDATA mount | Remote syslog | LXC features |
| --- | --- | --- | --- | --- |
| `kasa-deb13-lxc-base-syslog` | No | Yes | Always | none |
| `kasa-deb13-lxc-docker-syslog` | Yes | Yes | Always | `nesting=1` |
| `kasa-deb13-lxc-base` | No | Yes | No; durable local logs | none |
| `kasa-deb13-lxc-docker` | Yes | Yes | No; durable local logs | `nesting=1` |

Every container is unprivileged. The bootstrap reads `/proc/self/uid_map` and
refuses to run if CT root maps to host root, because a privileged container
would only look hardened.

### What the host owns and what the container owns

A container shares the host kernel, so several VM controls move to Proxmox:

| Concern | VM | LXC |
| --- | --- | --- |
| Memory and swap | Debian uses guest zram; Ubuntu has no swap | `pct --memory` / `--swap` on the host |
| Discard / trim | guest `fstrim.timer` | the backing storage's concern |
| `kernel.*`, `fs.*`, `vm.*` sysctls | set in the guest | **host-owned**; read-only in a container |
| APPDATA | raw disk matched by WWN and serial, formatted by the guest | Proxmox-managed `mp0` volume |
| Root filesystem growth | `growpart` + `resize_rootfs` | `pct resize` on the host |
| Guest agent | `qemu-guest-agent` | not applicable |
| Bootstrap delivery | cloud-init | one shell script, run once |

The container's `/etc/sysctl.d/60-hardening.conf` therefore carries only keys it
actually owns — the `net.ipv4.*` and `net.ipv6.*` redirect, `rp_filter`, and
`tcp_syncookies` settings, which are per-network-namespace. `rp_filter` stays at
strict `1`. The bootstrap applies the file and then reads every value back,
failing if one did not take; it never hides a sysctl failure behind `|| true`.

The file sets `conf.all`, `conf.default` **and** `conf.*` for both redirect
settings, and that third one is load-bearing rather than belt-and-braces. The
kernel enables `accept_redirects` for an interface if *either* `conf/all` or
`conf/<interface>` is true (when forwarding is off), and `send_redirects` on the
same or-semantics — so `all = 0` on its own would leave `eth0`, and `docker0`
created earlier by the daemon, still accepting and sending redirects.
`conf/default` covers interfaces created later, including the veth pairs Docker
makes per container. `rp_filter` needs the wildcard too: the kernel takes the
*maximum* of `conf/all` and the interface, and Debian's own
`50-default.conf` sets every interface to `2`, which beats `all = 1`. The bootstrap
verifies every interface, not just the aggregates.

> **`kernel.kptr_restrict`, `kernel.yama.ptrace_scope` and
> `kernel.unprivileged_bpf_disabled` are not set inside the container.** They
> are host-global. Set them on the Proxmox node if you want them; a container
> cannot, and writing them in the guest would look like hardening while
> changing nothing.

### Why Docker gets an extra feature and base does not

Docker profiles are created with `--features nesting=1`, and nothing else. It
exposes `procfs` and `sysfs` so the container can run containers of its own.
Measured with Docker 29 (containerd snapshotter) on Proxmox: without `nesting`,
AppArmor denies the container's overlay mounts and no container can start;
`keyctl` was not needed.

Base profiles pass **no** `--features` argument at all. Proxmox already defaults
every feature to off, so writing `nesting=0` would imply a toggle where there is
none.

A build with `LXC_DOCKER_FEATURES=keyctl,nesting` also grants `keyctl=1`, which
lets the daemon use the kernel keyring from inside a user namespace.

A build with `LXC_DOCKER_FEATURES=none` drops `nesting` too: the Docker profiles'
`pct create` passes no `--features` either. Use it only for a service proved to
run without them; if the daemon then fails, keep its journal as the evidence for
adding a feature back.

Whatever the build grants, the create script refuses a container that carries a
feature the build does not grant.

> **`nesting` is a real widening.** Exposing `procfs` and `sysfs` gives
> processes in the container more of a view of the host than a container without
> it has. That is the cost of running Docker here, and it is why the two base
> profiles do not pay it.

A container without `nesting` still mounts Debian's `/tmp`, `/run/lock` and
`/dev/mqueue` as shipped. util-linux 2.41 mounts through the new mount API, and
the AppArmor profile Proxmox generates without `nesting` denies that API's move
step, so the three units failed at every boot. The bootstrap sets
`LIBMOUNT_FORCE_MOUNT2=always` in a drop-in for each unit, which selects the
classic `mount(2)` call the profile allows, instead of granting a feature.

Every container, with `nesting` or without, also orders its network before
`network-online.target`. The Debian 13 template brings the network up with
ifupdown2, whose `networking.service` does not declare that ordering, so a
service started after `network-online.target` (nginx, for example) could start
before the DHCP lease and fail to bind the container's own address. The
bootstrap adds `Before=network-online.target` in a drop-in; it does not restart
networking.

Nothing enables `fuse`, `mknod`, `mount=`, `force_rw_sys`, privileged mode, or
an AppArmor override. The container keeps its normal AppArmor profile. The
create script re-reads `pct config` after creation and fails if any of those
appear, or if the container is not unprivileged.

### Docker runs as root inside an unprivileged container

The VM profiles use rootless Docker because on a VM, Docker's root *is* real
root. That reason does not carry over. An unprivileged container already maps CT
root to an unprivileged host UID:

```text
host
└── unprivileged Proxmox LXC     <- CT root is an unprivileged host user
    └── Docker daemon            <- rootful inside that namespace
        └── application containers
```

The outer user namespace is the boundary that matters, and it is already there.
Running rootless Docker inside it would nest a second user namespace, requiring
subordinate ID ranges, lingering, `dbus-user-session` and `slirp4netns`, without
improving isolation from the host. So these profiles run a normal rootful
daemon: Compose works, cgroup v2 resource limits work through the subtree
Proxmox delegates, the daemon starts at boot with nobody logged in, and the VM's
rootless-only packages are deliberately absent.

Unlike the VM profiles, a container's Docker **can** publish ports below 1024,
and `admin` is still not in a `docker` group — use `sudo docker`.

> **This is a KASA-supported Docker-in-unprivileged-LXC profile.** Upstream
> Proxmox documentation still recommends running application containers such as
> Docker inside a QEMU VM, even though Proxmox exposes `keyctl` for exactly this
> case. Nothing here claims that nested Docker is Proxmox's recommended
> production architecture. If you want the vendor-recommended shape, use the
> `kasa-deb13-docker-syslog` VM template instead.

### APPDATA and where Docker actually stores things

`/mnt/appdata` is a Proxmox-managed mount point (`mp0`) on all four container
profiles. The container never runs `mkfs`, inspects a WWN or serial, or looks at
`/dev/disk/by-id` — it has no raw device to inspect. It only asserts that the
mount is present, writable, root-owned, and not group- or world-writable, via
`/usr/local/sbin/kasa-appdata-guard`.

Docker's persistent state has two roots, not one:

```text
/etc/docker/daemon.json      "data-root": "/mnt/appdata/docker"
/etc/containerd/config.toml  root = "/mnt/appdata/containerd"
```

> **Setting `data-root` alone is not enough on current Docker.** Since Docker
> Engine 29 the containerd image store is the default on a fresh install, and
> image content and container snapshots live under containerd's own `root`, not
> under `data-root`. A container configured with only `data-root` would still
> fill its root filesystem with every image it pulled.

The bootstrap masks `docker.service`, `docker.socket` and `containerd.service`
across installation so neither daemon ever starts against its default paths,
generates containerd's config from `containerd config default`, and then
verifies the paths Docker and containerd *resolved* — `docker info` and
`containerd config dump` — rather than trusting the files it wrote. It also
asserts that `/var/lib/docker` and `/var/lib/containerd` are empty.

Both daemons carry an `ExecStartPre` guard, so if `/mnt/appdata` is missing
Docker **refuses to start** instead of silently falling back to the container's
root filesystem.

Docker logs to `journald` with the same container-name tag and Compose labels as
the VM profiles, so on a remote-syslog container the application logs travel the
same path as everything else:

```text
container stdout/stderr -> journald -> rsyslog/imjournal -> collector
```

Because the journal is volatile on those profiles, `journalctl` history does not
survive a reboot; the collector is the durable copy.

### First-boot upgrade

Like the VM profiles, the bootstrap runs a full upgrade before configuring
anything, because the container template is pinned by hand and can be months
behind. `ca-certificates` is installed first, ahead of any third-party HTTPS
repository.

### Logging, SSH, and fail2ban

These match the VM policy. The `-syslog` containers run `journald` with
`Storage=volatile` and `RuntimeMaxUse=64M`, forward through `imjournal` with a
memory-only queue that ends in `stop`, and keep fail2ban's database in `/run`.
The other two keep Debian's normal durable local logging. `/var/log` is a
persistent directory on all four.

One difference is deliberate: an **unreachable collector aborts the bootstrap**
before the journal is made volatile. A VM only warns on its first boot.

Proxmox seeds the SSH key you supply into **root's** `authorized_keys`. The
bootstrap then migrates access to `admin`, in this order:

1. Confirm root (or a previous run's `admin`) holds a key that `ssh-keygen`
   accepts. Nothing changes if not.
2. Create `admin`: locked password, `/bin/bash`, `adm` and `sudo`,
   `/home/admin` `0700`, `.ssh` `0700`, `authorized_keys` `0600`, and
   `/home/admin/apps`.
3. Merge root's keys with any `admin` already had, without duplicates, and
   validate the result.
4. Write passwordless sudo and check it with `visudo -cf`.
5. Write the sshd hardening drop-in and test it with `sshd -t`.
6. Only then reload sshd, and read the policy back with `sshd -T`.

Any failure before step 6 leaves root access exactly as it was, so there is no
path to locking yourself out. Afterwards, log in as `admin`.

fail2ban bans through nftables in the container's own network namespace. Rather
than assume that works, the bootstrap installs a real ban, confirms it appears in
`nft list ruleset`, and withdraws it — failing loudly if it could not. A
detect-only configuration is not shipped as if it were enforcement.

### Creating, bootstrapping, and verifying a container

First check the storage names. A container rootfs and mount point need storage
that accepts `rootdir` content, and on a standard install `local` does **not** —
it carries only `iso`, `vztmpl` and `backup`. Run `pvesm status --content
rootdir` on the node and set `LXC_ROOTFS_STORAGE` and `LXC_APPDATA_STORAGE` in
`tools/.env` accordingly; the defaults are `local-lvm`. `LXC_TEMPLATE_STORAGE`
does want `local`, which carries `vztmpl`. The create script verifies all three
before it touches anything, and names the storages that would work if one is
wrong.

Then copy a create script and its matching bootstrap to the node, keeping the
pair in the same directory:

```bash
bash create-kasa-deb13-lxc-docker-syslog.sh
```

`--ctid` and `--hostname` override the built-in values, so one profile can
provision more than one container without editing `tools/.env` and rebuilding:

```bash
bash create-kasa-deb13-lxc-docker-syslog.sh --ctid 9210 --hostname buzz-worker
```

It downloads the pinned Debian 13 container template if needed, creates the
container, checks the resulting `pct config`, starts it, verifies the bootstrap's
checksum, uploads it, and prints the one command that completes the container:

```bash
pct exec 9101 -- /root/kasa-deb13-lxc-docker-syslog-bootstrap.sh
```

`--hwaddr MAC` gives `net0` a fixed MAC instead of a random one. The script
upper-cases it, refuses a malformed, multicast or all-zero address, and reads
`pct config` back to confirm `net0` carries it.

`--no-start` creates the container and runs every post-create check, then stops
before the first boot: it does not start the container or upload the bootstrap
(`pct push` needs a running container). It prints the remaining commands, in
order, so the guest firewall can be written in between. The container is created
with `onboot 0` and the script reads that back, so a node reboot cannot start it
before its guest firewall exists either; set `onboot 1` only once the firewall is
written and the container runs:

```bash
pct start 9101
until [ "$(pct status 9101)" = "status: running" ]; do sleep 1; done
pct set 9101 --onboot 1   # only once its guest firewall exists
pct push 9101 /root/kasa-deb13-lxc-docker-syslog-bootstrap.sh /root/kasa-deb13-lxc-docker-syslog-bootstrap.sh --perms 0755
pct exec 9101 -- /root/kasa-deb13-lxc-docker-syslog-bootstrap.sh
```

There is **no `--replace`**. If the container ID already exists the script stops
and says so; removing a container stays something you do yourself.

The bootstrap is idempotent and can be re-run, and a re-run converges rather
than just completing: every service whose configuration it rewrites is
restarted, so changes actually take effect. On a Docker profile that means a
re-run bounces the daemon and any running application containers. It is also
independently usable against any already-created container that matches the
profile's assumptions
(unprivileged Debian 13, `/mnt/appdata` mounted, an SSH key on root, and
the features its `LXC_DOCKER_FEATURES` grants for a Docker profile,
`nesting=1` by default).

It verifies its own work before exiting non-zero on any problem: services
enabled for reboot, `/var/log` not on tmpfs, admin's key and permissions, and on
Docker profiles the daemon state, Compose plugin, storage driver, resolved
storage paths (`docker info` and `containerd config dump`, not the files it
wrote), logging driver, and that `/var/lib/docker` and `/var/lib/containerd` are
empty.

None of that runs a container. `--docker-smoke-test` additionally starts a
throwaway container and checks runtime, DNS, the APPDATA bind mount, and that a
`--memory` limit is really enforced by reading `memory.max` from inside it,
removing the container and image afterwards. It is **off by default** on purpose:
it pulls and executes an image from a public registry and needs working DNS, and
neither belongs in the critical path of provisioning a container.
`--smoke-image REF` chooses the image, so it can be pinned by digest.

Provenance lands in `/etc/kasa-lxc-release`:

```text
ID=docker
DESCRIPTION=Hardened KASA agent host with Docker
RELEASE=deb13
EXPECTED_LXC_TEMPLATE=debian-13-standard_13.6-1_amd64.tar.zst
DOCKER=yes
LOGGING=remote
SOURCE_COMMIT=<commit this was rendered from>
SOURCE_TREE_DIRTY=false
RENDERED_AT=<when the artifact was built>
BOOTSTRAPPED_AT=<when this container ran it>
```

It records two timestamps because there are two events, and it never claims an
image build: Proxmox created the container, and the bootstrap configured it.

The template field says `EXPECTED_` for the same reason. The bootstrap is usable
against any compatible container, so it cannot know which template the running
one was actually created from — only which one the artifact was built for.

## How was AI used in this repo?

I began working on this project before I started using AI.
Today, I use AI as a research assistant and force multiplier. It helps me explore
concepts, and my agents test sandboxed VMs for compliance and vulnerabilities.
When AI generates code for me, I remain responsible for it and only deploy code
that I understand and have the ability to maintain.

## To do

- Benchmark `pasta` against `slirp4netns` and pin the faster one.
- Confirm `live-restore` behaves under rootless, and re-add it if so.

## License

Copyright 2026 KASA Consulting LLC.

Licensed under the Apache License, Version 2.0. See [LICENSE](LICENSE).
