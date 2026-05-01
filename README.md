# miner_relay_protocol

A modular, V2Ray/Xray-inspired relay proxy in Python — designed for **learning**
protocol architecture: framing, AEAD, transports, multiplexing, padding/timing.

> Educational project. Use it to study how layered proxy protocols are built.
> Do **not** use it to evade lawful network policy.

## Layout

```
server.py / client.py        # entrypoints
config/{server,client}.json  # example configs
src/relay/
  core/        orchestrators, config, logger, bridge
  inbound/     SOCKS5, naive TCP
  outbound/    direct (server), relay (client)
  transport/   TCP, TLS, WebSocket
  protocol/    framing, handshake, mux
  obfuscation/ AEAD (ChaCha20-Poly1305), padding+timing
  utils/       reconnect backoff
```

## Install

Python 3.11+ is required.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Quick start (TCP transport, mux on)

Terminal 1 — relay server:

```bash
python server.py config/server.json
```

Terminal 2 — relay client (exposes a SOCKS5 proxy on 127.0.0.1:1080):

```bash
python client.py config/client.json
```

Terminal 3 — try it through curl:

```bash
curl -x socks5h://127.0.0.1:1080 https://example.com/
```

## Switching transport

In **both** configs change `transport.type`:

* `"tcp"` — plain TCP (default).
* `"tcp"` with `transport.tls.enabled = true` — TLS-wrapped TCP. Server needs
  `cert_file` and `key_file`. Generate a self-signed pair for local testing:
  ```bash
  mkdir -p certs
  openssl req -x509 -newkey rsa:2048 -nodes -days 365 \
    -subj "/CN=localhost" -keyout certs/server.key -out certs/server.crt
  ```
  On the client set `transport.tls.insecure_skip_verify = true` for self-signed.
* `"websocket"` — WebSocket. Set `transport.websocket.path` on both sides.
  Combine with TLS to get `wss://`.

## Authentication

`config/server.json` -> `protocol.auth_uuids` is the allow-list. Each client
config carries one of those UUIDs in `protocol.auth_uuid`. Generate a new one:

```bash
python -c "import uuid; print(uuid.uuid4())"
```

## Pre-shared key

Both sides must share `protocol.psk_hex` (32 bytes hex = 64 chars). Generate:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

The PSK is **not** the AEAD key directly — a per-session 32-byte key is derived
via HKDF from `(psk, random_salt)` at handshake time.

## Mux / padding / timing

* `protocol.mux.enabled` — multiplex many SOCKS streams over one transport conn.
* `protocol.padding.max_pad_bytes` — random per-frame padding cap (0 disables).
* `protocol.timing.max_jitter_ms` — random pre-send delay cap (0 disables).

## DPI awareness (educational notes)

DPI inspects:
- plaintext signatures and ASCII protocol markers,
- TLS ClientHello fingerprints (e.g. JA3),
- packet-size histograms and inter-arrival timing,
- endpoint reputation / SNI.

The layers in this project map to those vectors:
- **AEAD framing** removes plaintext content fingerprints.
- **TLS / WebSocket transports** make the channel look like ordinary
  HTTPS/WS traffic to passive observers.
- **Random padding** disrupts size histograms and constant-frame patterns.
- **Timing jitter** disrupts inter-arrival statistics.
- **Mux** collapses many short flows into one long-lived session.

These mitigations are **partial**, not magic. The point is to understand the
trade-offs in protocol design, not to claim untraceability.

## Wire format (cheat sheet)

```
Outer (per frame on transport):
  [ outer_len  : 2B BE ]
  [ nonce      : 12B   ]
  [ ciphertext : ...   ]   (AEAD-sealed inner frame, +16B tag)

Inner (after AEAD-decrypt):
  [ type       : 1B    ]   0x01 HANDSHAKE, 0x02 ACK,
                           0x10 DATA, 0x20 NEW_STREAM,
                           0x21 STREAM_DATA, 0x22 END_STREAM,
                           0xF0 NOOP
  [ real_len   : 2B BE ]
  [ payload    : real_len bytes ]
  [ padding    : 0..max_pad bytes ]
```

Handshake (before any inner frames):
```
client -> server : [ salt : 16B ]
client -> server : T_HANDSHAKE { ver(1) | uuid(16) | atyp+host+port }
server -> client : T_HANDSHAKE_ACK { status(1) | msg_len(1) | msg }
```
