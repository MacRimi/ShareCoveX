# Install ShareCoveX with Docker Compose

Choose the example for the protocols you plan to share. Each one uses the published image from GitHub Container Registry and runs from a single `compose.yaml` on your Linux server.

## Prepare the installation folder

```bash
mkdir -p ~/sharecovex
cd ~/sharecovex
mkdir -p config
(umask 077; set -C; printf 'SHARECOVEX_ADMIN_PASSWORD=%s\n' "$(openssl rand -hex 32)" > .env)
```

The last command saves a generated password for the first sign-in as `admin`. If you already have this installation, keep its existing `.env` and `config` directory.

## Choose a Compose file

Copy one complete example below into `compose.yaml` next to `.env`. In `volumes`, replace `/srv/shares/media` with the absolute path of the existing folder to share. For each additional folder, add one volume with a unique lowercase target such as `/shares/backups`. Leave `./config:/config` in place to keep accounts and settings across updates.

### SMB and NFSv3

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

### SMB, NFSv3 and NFSv4

Use this variant if you need NFSv4 and the host and shared filesystem support it. Ganesha uses `DAC_READ_SEARCH` to open files by handle. This variant also disables Docker’s default seccomp filter for the container. An outer unprivileged LXC can still prevent NFSv4 from working. [NFSv4 host requirements](../README.md#nfsv4-profile)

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
    cap_add:
      - DAC_READ_SEARCH
    security_opt:
      - seccomp=unconfined
```

## Start and sign in

```bash
docker compose pull
docker compose up -d
docker compose ps
```

Open `http://127.0.0.1:8080` on the server and sign in as `admin` with the password in `.env`. To connect from another computer on your trusted LAN, change only `127.0.0.1` in the panel’s port mapping to the server’s LAN IP, rerun `docker compose up -d`, and open that address on port 8080. You can also keep the default binding and use an SSH tunnel or HTTPS reverse proxy.

The panel lists the mounted folder under its container name. Select it to configure SMB users or allowed NFS clients. If Docker reports a port conflict on startup, check which host service already uses the port. [Docker and port 111](../README.md#docker-and-port-111)

### Enable NFSv4 in the panel

The Compose settings give Ganesha the permissions it needs. You still need to select NFSv4 in ShareCoveX.

1. Sign in to ShareCoveX and open **Settings** → **Advanced** → **NFS Protocols**.
2. Check that the panel reports **This environment allows NFSv4 with Ganesha.** If NFSv4 is unavailable, keep NFSv3 enabled and check the [host requirements](../README.md#nfsv4-profile).
3. Turn on **NFSv4**. ShareCoveX automatically turns on **NFSv3** and locks its switch so Proxmox and other clients can discover exports with `showmount`.
4. Click **Save protocols** and confirm that the panel shows **NFSv3 + NFSv4**.

To return to NFSv3 alone, turn off **NFSv4** and click **Save protocols**. NFSv3 stays enabled.

The protocol selection applies to all NFS shares. To publish a new folder, open **Resources**, select the folder and enable **Share over NFS**. Enter each allowed client IPv4 address or CIDR network on a separate line in **NFS clients allowed**, then click **Save**.

## Update

**If you previously used NFSv4 only, review your access rules before upgrading.** On startup, ShareCoveX enables both NFSv3 and NFSv4 for existing Ganesha exports. Allowed clients can mount shares over either version with the same permissions.

Back up `./config`, then run `docker compose pull` and `docker compose up -d` from the same directory. Keeping the same Compose file preserves the selected protocols and mount paths. [Upgrades and backups](../README.md#upgrades-and-backups)
