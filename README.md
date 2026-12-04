# ppc — proxy pool collection

One static binary runs every pool role: three account pools (FoxyVPN,
URnetwork, Windscribe), the VPNGate hub with its speed daemon, provider
generator and register API, and the web shell that puts them on one page.

This is the Go implementation. It replaces the Python roles in
[anton1615/proxy-pool-collection](https://github.com/anton1615/proxy-pool-collection),
which is deprecated; those roles were the
[foxyvpn-pool](https://github.com/anton1615/foxyvpn-pool),
[urn-pool](https://github.com/anton1615/urn-pool) and
[windscribe-pool](https://github.com/anton1615/windscribe-pool) projects.

> Unofficial community software. Not affiliated with or endorsed by Mozilla,
> URnetwork, Windscribe, or VPNGate. Only use it with accounts and networks you
> are entitled to.

## Roles

Every role is the same binary. State files and HTTP API shapes follow the
Python roles, so a host keeps its `db.sqlite`, `register.json` and
`hub.sqlite` when it moves to this binary.

| Command | Role | Listens | Inputs |
|---|---|---|---|
| `ppc foxy` | FoxyVPN pool: HTTP API, one SOCKS front per uid, one supervised backend per instance | 8080 | `--pool pool.txt` (FxA session tokens), `--auth-dir`, `--db db.sqlite`; `--go-backend` runs the built-in `ppc foxy-backend` worker, otherwise `--foxyvpn <binary>` |
| `ppc urn` | URnetwork pool: HTTP API, SOCKS fronts, `urnproxy` backends, rotate by uid | 8090 | `pool.txt` (seedphrases), `db.sqlite`, `URNPROXY=<binary>`; `--bind-host`, `--ui-token` |
| `ppc ws` | Windscribe pool: account quota, one OpenVPN slot per client, dashboard | 8094 | `--base <state dir>` holding `serverlist.json` and `state.json`; `--ui-token` |
| `ppc urn-hub` | One URnetwork provider round: pages the public list into `hub.sqlite`, writes `hub-open.json` | – | `--dir` |
| `ppc urn-speed` | URnetwork speed daemon: liveness, exit risk, sampled speed, written to `hub.sqlite` | – | `--dir`, `--urnproxy`, `--workers`, `--port-base` |
| `ppc vpngate-hub` | One VPNGate round: official node lists, liveness probe, quality, publish to Cloudflare KV | – | state under `/var/lib/vpngate-hub`; `--once`, `--no-probe`, `--no-publish`, `--dry-run` |
| `ppc vpngate-speed` | VPNGate speed daemon: measures nodes and rewrites their quality | – | state under `/var/lib/vpngate-hub` |
| `ppc register` | shared-mihomo register API: `/register`, `/rotate`, `/node`, `/status` | 8095 | `--state register.json`, `--api` (mihomo controller), `--advertise` |
| `ppc gen-provider` | mihomo provider `providers/hub-nodes.yaml` from the hub output, then a hot reload | – | `ovpn-template.json`, `SHARED_MIHOMO_API`, `SHARED_MIHOMO_NODES`, `SHARED_MIHOMO_OVPN_TEMPLATE` |
| `ppc webui` | Web shell: static page plus one fixed reverse proxy per pool | 8787 | `--config webui/config.json`, `--root` (holds `webui/` and `shared-mihomo/webui/`) |

Utilities: `ppc rotate-urn` calls a pool's `/rotate`; `ppc foxy-probe` checks one
session token; `ppc parity` compares two running surfaces;
`ppc mock-upstream [port]` and `ppc mock-foxy-backend` are test doubles;
`ppc version`.

Each command prints its flags with `-h`.

## Build

Needs Go 1.24+. The result is one binary with no C dependencies.

```bash
git clone https://github.com/anton1615/proxy-pool-collection-go.git
cd proxy-pool-collection-go
CGO_ENABLED=0 go build -trimpath -o dist/ppc ./cmd/ppc
go test ./...
```

## Run the web shell

```bash
cp webui/config.example.json webui/config.json   # each pool's upstream and listen address
./dist/ppc webui        # or: PPC_CONFIG=/path/to/config.json ./dist/ppc webui
```

Open `http://127.0.0.1:8787/`. The shell is an unauthenticated reverse proxy:
its trust boundary is the network it binds. Keep `listen` on loopback, or put
it behind your own auth; `host_allowlist` in the config limits accepted Host
headers.

## Running the roles

Each role is a long-running process started the way your host starts services.
The hub roles run one round per invocation, so a loop with a sleep paces them:

```sh
while :; do /usr/local/bin/ppc vpngate-hub --once; sleep 1800; done
while :; do /usr/local/bin/ppc urn-hub --dir /srv/urn; sleep 1800; done
```

The pools and the speed daemons run without a loop. `ppc foxy` and `ppc urn`
start one backend process per client uid and restart a backend that exits.

`ppc foxy` runs the Python `foxyvpn` client per instance unless it is started
with `--go-backend`, which runs this binary's own `foxy-backend` worker: no
venv, and about 7 MB of private memory per instance instead of about 35 MB.

A pool parks a backend that saw no client for a while (`--idle-ttl`: 20 min
for `urn` and `ws`, 1 h for `foxy`; `0` disables) and restarts it on the next
connection. Each pool can be switched off in the one config file the pools
share, named by `PPC_POOLS_CONFIG` (default `/etc/ppc/pools.json`). A missing
file or key leaves the pool on; a malformed file stops the role:

```json
{"lazy_start": {"foxy": true, "urn": true, "ws": false}}
```

The file is read at start, so a change applies on the role's next restart.

## Layout

```
cmd/ppc/                  the multi-call binary
internal/                 one package per role, plus shared helpers (front, supervise, store, …)
webui/                    shell page, Rayobyte page, config example
shared-mihomo/webui/      VPNGate dashboard page, served by ppc webui
```

## License

MIT. VPNGate is an academic project from the University of Tsukuba; node lists
come from its public API.
