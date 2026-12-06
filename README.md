# ARES SOAR

Adaptive Response & Evidence-driven Security: an independent, local-lab SOAR portfolio project.
Plan and scope: [project.md](project.md).

## Prerequisites (WSL2 Ubuntu 24.04)
- Docker Engine with compose v2 (the distro's own engine, not Docker Desktop).
- `sudo apt install -y build-essential pkg-config libatomic1`
- Rust via rustup; Node LTS via nvm.

## Run locally
```sh
cp .env.example .env        # fill passwords and the CHANGE_ME parts of the URLs
docker compose -f deployment/docker-compose.yml up -d
```
Postgres: `127.0.0.1:15432` (databases `ares`, `ares_test`). Redis: `127.0.0.1:16379`.
The init script creates roles only on the first start of an empty volume.

Do not run `docker compose ... down -v` unless you mean to delete all ARES data.
