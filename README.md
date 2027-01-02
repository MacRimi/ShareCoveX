<p align="center"><img src="assets/sharecovex.svg" alt="ShareCoveX" width="1000"></p>

<h1 align="center">ShareCoveX</h1>
<p align="center"><strong>Share existing host folders over SMB, NFS, or both.</strong></p>
<p align="center">
  <a href="https://github.com/MacRimi/ShareCoveX/actions/workflows/tests.yml"><img src="https://github.com/MacRimi/ShareCoveX/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
  <a href="https://github.com/MacRimi/ShareCoveX/pkgs/container/sharecovex"><img src="https://img.shields.io/badge/container-GHCR-315f8c" alt="GHCR image"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-f0a95a" alt="MIT license"></a>
</p>

<p align="center">
  <a href="#quick-start-with-docker">Docker</a> ·
  <a href="docs/docker-compose.md">Compose guide</a> ·
  <a href="#proxmox-oci-container">Proxmox OCI</a> ·
  <a href="#files-and-permissions">Permissions</a> ·
  <a href="#protocol-notes">Protocols</a> ·
  <a href="#upgrades-and-backups">Upgrades</a>
</p>

ShareCoveX is a container-first file-sharing appliance for Linux hosts and Proxmox OCI/LXC. It discovers folders mounted below `/shares`, lets an administrator publish a complete mount or selected non-overlapping subfolders, and generates Samba and NFS configuration without moving the original data.

## At a glance

| | |
| --- | --- |
| **Use existing folders** | Publish bind-mounted host directories without importing or moving their data. |
| **Independent resources** | Give every mount or subfolder its own SMB users, NFS clients, protocol and read/write policy. |
| **Docker and Proxmox** | One image designed for Docker Engine and Proxmox OCI/LXC containers. |
| **Mac friendly** | Bonjour discovery, Samba fruit extensions and dedicated Time Machine destinations. |
| **Permission aware** | Shows real UID, GID, mode and effective write compatibility without silently changing host data. |
| **Self-contained** | No database, cloud account or external control plane. Configuration lives in `/config`. |

## Features

- Independent SMB and NFS settings for every published folder.
- A folder inside a shared one can add the protocol the outer share lacks: a mount shared over SMB with one subfolder also exported over NFS, or the other way round.
- SMB 2.0.2 through 3.1.1, authenticated users, optional read-only guests, client-network restrictions, encryption, browse visibility, and Time Machine profile.
- NFSv3 in ordinary Docker and unprivileged Proxmox OCI/LXC environments.
- NFSv4 through NFS-Ganesha when the runtime can provide real file handles and `CAP_DAC_READ_SEARCH`.
- Multiple panel administrators and Samba users with password rotation and removal.
- Panel sign-in with a session cookie, a limit on failed attempts, and sign-out.
- Bonjour/mDNS discovery with a configurable server name; Time Machine destinations are announced as backup disks.
- Supervised services: SMB, NFS, and discovery are started again if they end, and are stopped in order when the container stops.
- Settings applied without restarting Samba: saving a resource leaves the SMB clients of every other resource connected. The NFS server restarts only when an NFS export changes.
- Server and share pause controls that preserve configuration.
- Per-mount and per-subfolder UID/GID, mode, and effective collaborative-write diagnostics.
- Eight interface languages: English, German, Spanish, French, Italian, Portuguese, Slovak, and Swedish.
- Persistent configuration and Samba account databases in `/config`.

ShareCoveX never creates host mounts, browses arbitrary host paths, deletes shared data, or changes ownership and ACLs automatically.

## Quick start with Docker

On a Linux server with Docker Engine and Docker Compose, create a directory for the installation. The last command generates a private initial password for the `admin` account and saves it in `.env`.

```bash
mkdir -p ~/sharecovex
cd ~/sharecovex
mkdir -p config
(umask 077; set -C; printf 'SHARECOVEX_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env)
```

### Docker Compose example

Copy this into **`compose.yaml`** in the same directory. Replace **`/srv/shares/media`** with the absolute path of an existing folder on your server. To share another folder, add a volume with its own lowercase name under `/shares/`.

```yaml
services:
  sharecovex:
    image: ghcr.io/macrimi/sharecovex:latest
    restart: unless-stopped
    stop_grace_period: 30s
    environment:
      SHARECOVEX_ADMIN_PASSWORD: ${SHARECOVEX_ADMIN_PASSWORD:?Set the initial password in .env}
    ports:
      - "127.0.0.1:8080:8080/tcp"
      - "445:445/tcp"
      - "111:111/tcp"
      - "111:111/udp"
      - "2049:2049/tcp"
      - "20048:20048/tcp"
    volumes:
      - ./config:/config
      - /srv/shares/media:/shares/media
      # - /srv/shares/backups:/shares/backups
```

For SMB and NFSv3, start this file as shown below. If you also need NFSv4, first add the [NFSv4 settings](#nfsv4-profile) or copy the [complete NFSv4 Compose example](docs/docker-compose.md#smb-nfsv3-and-nfsv4).

```bash
docker compose pull
docker compose up -d
```

Open `http://127.0.0.1:8080` on the host and sign in as `admin` with the password in `.env`. To connect from another computer, use an SSH tunnel, a trusted HTTPS reverse proxy, or change `127.0.0.1` in the port mapping to the server’s trusted LAN address. Keep SMB and NFS ports on the trusted network. If port 111 is busy, see [Docker and port 111](#docker-and-port-111).

Create additional panel administrators in **Settings**. Administrator and Samba user passwords must have at least eight characters. A session ends after 30 minutes without activity, after 12 hours, on sign-out, or when that administrator’s password changes. Five failed sign-ins from one address within five minutes block it for one minute, and for longer after repeated failures.

Do not publish duplicate SMB/NFS ports from another service on the same host. Bonjour discovery also requires the container to reach the local multicast network; host networking or an appropriate macvlan/ipvlan network may be preferable when bridge multicast is restricted.

## Proxmox OCI container

ShareCoveX is designed and tested as a Proxmox OCI/LXC application container. Use the published image `ghcr.io/macrimi/sharecovex:latest`, persist `/config`, and attach every host directory as a mount point below `/shares/<id>`.

Recommended OCI layout:

| Container path | Purpose | Required |
| --- | --- | --- |
| `/config` | Settings, administrator hashes and Samba account database | Yes, persistent |
| `/shares/media` | First host directory | At least one share |
| `/shares/<id>` | Additional host directories | Optional, repeatable |

Expose TCP `8080`, `445`, `111`, `2049`, and `20048`, and UDP `111` to the trusted LAN. Give the container a stable address so SMB/NFS clients and allowed CIDR rules do not change unexpectedly.

### Proxmox compatibility

| Capability | Unprivileged OCI/LXC | Privileged OCI/LXC |
| --- | --- | --- |
| Web administration | Yes | Yes |
| SMB 2/3 | Yes | Yes |
| Bonjour discovery | Yes | Yes |
| Time Machine over SMB | Yes | Yes |
| NFSv3 | Yes | Yes |
| NFSv4 with Ganesha | No | Yes, with `CAP_DAC_READ_SEARCH` and usable file handles |

The normal and recommended Proxmox profile is unprivileged with SMB and/or NFSv3. NFSv4 is intentionally hidden there because an unprivileged LXC user namespace cannot provide the real file-handle operations Ganesha requires. Use a privileged OCI container only when NFSv4 is a deliberate requirement and the additional trust is acceptable.

## NFSv4 profile

NFSv4 uses NFS-Ganesha. To enable it on a compatible host, add these two settings **inside `services.sharecovex`** in the same `compose.yaml`, aligned with `ports` and `volumes`. The capability gives Ganesha access to file handles, and the security option disables Docker’s default seccomp filter for this container.

```yaml
    cap_add:
      - DAC_READ_SEARCH
    security_opt:
      - seccomp=unconfined
```

Run `docker compose up -d` to apply the change, then [enable NFSv4 in the panel](#enable-nfsv4-in-the-panel). Keep these settings in your file when updating. If an existing installation uses the separate `compose.nfsv4.yaml` override, continue to include it when running Compose.

The host must allow `CAP_DAC_READ_SEARCH`, `open_by_handle_at`, and usable file handles for the mounted filesystem. When Docker runs inside LXC, the outer container can still block `open_by_handle_at` even with the NFSv4 Compose file. If the panel reports `Operation not permitted` for this check, use NFSv3. Do not make a container privileged only to bypass an unexplained capability error.

### Enable NFSv4 in the panel

The Compose settings give Ganesha the permissions it needs. You still need to select NFSv4 in ShareCoveX.

1. Sign in to ShareCoveX and open **Settings** → **Advanced** → **NFS Protocols**.
2. Check that the panel reports **This environment allows NFSv4 with Ganesha.** If NFSv4 is unavailable, keep NFSv3 enabled and check the [host requirements](#nfsv4-profile).
3. Turn on **NFSv4**. ShareCoveX automatically turns on **NFSv3** and locks its switch so Proxmox and other clients can discover exports with `showmount`.
4. Click **Save protocols** and confirm that the panel shows **NFSv3 + NFSv4**.

To return to NFSv3 alone, turn off **NFSv4** and click **Save protocols**. NFSv3 stays enabled.

The protocol selection applies to all NFS shares. To publish a new folder, open **Resources**, select the folder and enable **Share over NFS**. Enter each allowed client IPv4 address or CIDR network on a separate line in **NFS clients allowed**, then click **Save**.

## Files and permissions

Network authorization does not override Unix filesystem permissions. By default ShareCoveX uses the collaborative identity `1000:1000` for writable SMB/NFS content. Mounted folders must permit that identity to traverse, read, and write.

In an unprivileged LXC, container IDs are mapped to a host range. For a common map starting at `100000`, container UID `1000` is host UID `101000`. Check the real map instead of assuming it:

```bash
cat /proc/self/uid_map
cat /proc/self/gid_map
```

What is created through ShareCoveX takes the permissions of the folder it is created in, over SMB and over NFS: a file in a folder its group writes to is writable by that group, and one in a folder everybody reads is readable by everybody. Nothing ends up less reachable than the place it lives in, and a file edited in place keeps its owner and its permissions. New files belong to the collaborative identity, or to the Samba user that created them when collaborative mode is off.

Prepare ownership or ACLs deliberately on the host. ShareCoveX reports the effective state but never applies `chown`, `chmod`, or `setfacl` to mounted data. An explicit host ACL preserves the existing owner and permissions while granting access to the mapped service identity and, in an unprivileged container, to its root user, which lists the folders in the panel and answers the access checks of NFS clients. With a map starting at `100000`:

```bash
setfacl -R -P -m u:101000:rwX,g:101000:rwX,u:100000:rwX,g:100000:rwX /srv/shares/media
find /srv/shares/media -xdev -type d -exec setfacl -m d:u:101000:rwx,d:g:101000:rwx,d:u:100000:rwx,d:g:100000:rwx {} +
```

To let the current owner of the folder keep full access to what is created through ShareCoveX, add it to the inherited entries as well, for example `d:u:1001:rwx` for an owner with UID 1001. Adapt the path and the IDs to your installation, and verify from real SMB and NFS clients. The Proxmox installation from ProxMenux offers to add this rule when a shared host directory belongs to another user.

## Protocol notes

### SMB

SMB1 is not offered. The server-wide minimum and maximum can be selected in Settings. Each resource controls users, guest read-only access, client networks, encryption, visibility, and authenticated read/write access. Samba credentials are separate from panel administrator accounts.

### NFS

NFS uses AUTH_SYS identities and trusted client IP/CIDR rules, not Samba users. NFSv3 uses UNFS3 over TCP without NLM locking. A compatible client command is:

```bash
mount -t nfs -o vers=3,proto=tcp,mountproto=tcp,nolock SERVER:/shares/media /mnt/media
```

#### Docker and port 111

The default Compose file supports NFSv3 discovery through the Docker host's LAN address. You can use that address as `SERVER` without assigning a separate IP to ShareCoveX. Clients must be able to reach port `111` on TCP and UDP and the NFS ports on TCP.

On the Docker host, use `sudo ss -lntup` to see which services already have ports open. Docker does not reserve port `111` by default. If another service such as the host's `rpcbind` already uses it, Compose cannot publish the same port on that address. Other applications may depend on that service.

- **Keep automatic discovery** by giving ShareCoveX its own LAN address on an IPvlan or macvlan network. Use that address as `SERVER`. A Proxmox OCI container with its own address already has separate ports.
- **Mount directly without discovery** by removing both `111` mappings from Compose and running `docker compose up -d` again. For the standard NFSv3 profile, run the following command on another LAN machine, replacing `SERVER` with the Docker host's LAN address.

```bash
mount -t nfs -o vers=3,proto=tcp,mountproto=tcp,port=2049,mountport=2049,nolock SERVER:/shares/media /mnt/media
```

To verify discovery from a client, run `rpcinfo -p SERVER` and `showmount -e SERVER`. Proxmox VE uses this discovery step to populate its **Export** list. Select **4** as the NFS version in Proxmox to mount the chosen export over NFSv4.0. In the standard NFSv3 profile, both `nfs` and `mountd` register on TCP port `2049`. For the combined NFSv3/v4 profile, Ganesha uses TCP port `20048` for `mountd`, so use `mountport=20048` in the direct NFSv3 command.

#### Allowed clients and source ports

Only the addresses in **NFS clients allowed** reach a resource, over NFSv3 and NFSv4. Clients must also connect from a port below 1024, as Linux does by default. For macOS, add the `resvport` mount option, or enable **Allow NFS clients with unprivileged source ports** in the resource. When NFSv4 refuses a client for either reason, the client may report that the path does not exist.

#### NFS versions and paths

NFSv4 uses Ganesha when the environment passes the runtime capability probe and is served as NFSv4.0. Clients using automatic version negotiation can fall back to 4.0; clients that explicitly require 4.1 or 4.2 (`vers=4.1` or `vers=4.2`) are refused. Neither profile currently provides Kerberos.

Each published NFS resource displays its client path in the panel, for example `/shares/backups` or `/shares/media/movies`. Use the container's IP address or reachable hostname as the NFS server, and this path as the export path. The source path on the Proxmox host is not the export path. If the panel is accessed through a reverse proxy or SSH tunnel, use the container address rather than the panel address. For example: `mount -t nfs -o vers=3 192.168.0.40:/shares/backups /mnt/backups` (the mount point must already exist). For NFSv4.0, use `vers=4.0` when that protocol is enabled.

### Folders inside a shared folder

The resource list shows each mount folded; clicking a mount opens its subfolders, and each of them opens the same way. Each mount shows where it comes from on the server: for a directory on the server's system disk, its full path followed by the disk; for a directory on another disk or volume, the path inside it followed by its name; for a ZFS dataset, the dataset and the folder inside it. A subfolder of a shared folder shows the protocols that reach it, and its settings offer what can still be added: the protocol the outer share does not publish, with its own settings, and more access over Samba.

Over Samba a subfolder can add access that the outer share does not give: read-only guests, other users, or write permission. It becomes a resource with its own name, and what was added is reached through that name; the outer share keeps its own users and permissions over the whole folder. A share that asks for a user can so have one subfolder open to guests, and a share open to guests read-only can have one subfolder where a user writes.

A subfolder never restricts what the outer share gives, because it stays reachable through the outer share with the outer share's rules. To give subfolders narrower users or write policies, leave the mount unshared and publish its subfolders one by one. An NFS export cannot be repeated inside another one. A Time Machine destination keeps its folder to itself: nothing is shared inside it, and it cannot sit inside another share.

### Time Machine

A Time Machine destination must be a dedicated writable SMB-only resource with at least one authenticated Samba user, no guests, and no NFS. ShareCoveX passes the configured maximum size to Samba so macOS can recycle backups: a general size in Settings, and optionally a different one for each destination. This is not a host-filesystem quota; enforce a hard limit in the host dataset or volume as well.

Each enabled destination is announced over Bonjour as a backup disk (`_adisk._tcp`), so it appears in the Time Machine settings of the Macs on the network. The folder must sit on a filesystem that keeps extended attributes; the panel checks this when a destination is enabled and shows a notice on any published folder that lacks them.

The Finder server icon stays the same when a Time Machine destination is enabled. Samba's `fruit:model` describes the entire server; backup eligibility is advertised separately for each configured destination.

## Operation

The services are watched every few seconds whether or not the panel is open. One that ends is started again, at most once every 30 seconds, and the reason is shown on its card in the panel.

Stopping the container ends discovery, NFS, and SMB in that order and waits up to 20 seconds for them, so Samba closes its clients and databases before the container exits. The Compose examples set `stop_grace_period: 30s` to leave room for it.

`GET /healthz` answers without a session: `200` while the services are being watched, `503` once the container is stopping. The image declares it as its `HEALTHCHECK`.

Bonjour is announced on the interface that carries the default route.

## Upgrades and backups

**If you previously used NFSv4 only, review your access rules before upgrading.** On startup, ShareCoveX enables both NFSv3 and NFSv4 for existing Ganesha exports. Allowed clients can mount shares over either version with the same permissions.

Back up `/config`. It contains settings, administrator hashes, and Samba's credential database. Shared folders remain separate and need their own backup policy. Recreating or upgrading the application container must retain `/config` and remount every `/shares/<id>` source at the same target.

From the directory containing your saved `compose.yaml` and `.env`, download the new image and recreate the service.

```bash
docker compose pull
docker compose up -d
```

Before changing major versions, back up `/config` and verify that all original mount targets remain present. Never restore `/config` as a substitute for backing up the shared files themselves.

## Security

- Never expose the HTTP panel directly to the Internet. The panel speaks plain HTTP; put it behind an HTTPS reverse proxy that sets `X-Forwarded-Proto: https` so the session cookie is marked `Secure`.
- Restrict SMB/NFS ports at the host firewall to trusted networks.
- Use explicit NFS client networks and understand that AUTH_SYS trusts client-provided IDs.
- Prefer authenticated SMB over guest access for private data.
- Review [`SECURITY.md`](SECURITY.md) before deployment.

## Development

The runtime uses Python's standard library; frontend tests require Node.js.

```bash
python3 -m unittest discover -s tests
node --check web/app.js
node --check web/i18n.js
node tests/test_web.js
```

Build the image with:

```bash
docker build -t sharecovex:dev .
```

Published builds are produced by [GitHub Actions](.github/workflows/container.yml) for `linux/amd64` and `linux/arm64`. Every main-branch build receives `latest` and a commit-derived tag; version tags such as `v0.1.0` also create matching immutable image tags.

## Validation

The current image has been exercised with real SMB read/write round trips from Plex, qBittorrent, Jellyfin, Navidrome, aMule and macOS clients. NFSv3 has been validated with authorized and rejected networks and bidirectional SMB/NFS edits. NFSv4 has been validated through Ganesha in a privileged Proxmox OCI container, including remounting after restart.

See [`CONTRIBUTING.md`](CONTRIBUTING.md) for contribution guidelines.

## Current limitations

- Perform real client and restore tests for your own environment before using important data.
- Time Machine behavior depends on macOS and the backing filesystem; a successful connection is not proof of a restorable backup.
- NFSv4 is unavailable in ordinary unprivileged LXC containers that cannot expose file handles.
- NFS has no Kerberos support, and the NFSv3 profile has no NLM locking.
- ShareCoveX diagnoses host filesystem access but intentionally does not repair it.

## License

MIT. See [`LICENSE`](LICENSE). Third-party software in the image retains its own licenses; the UNFS3 and rpcbind licenses are copied into the image at `/usr/share/doc/sharecovex/`.
