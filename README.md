# shiro injector

<p align="center"><b>wireguard, amneziawg and masque for the whole device, jailbroken ios 5 to 10, one deb</b></p>

The app manages profiles, the root daemon owns the tunnel, routes, DNS and the
account keys. The app talks to it through a local Unix socket and only receives
profile summaries, never private keys or account tokens.

## devices

- armv7: ios 5 and later, up to 10
- arm64: ios 7 and later, up to 10
- iphone and ipad, one binary with both slices
- iphone is portrait; ipad rotates
- rootful jailbreak only. No rootless support.

## protocols

- WireGuard and AmneziaWG over UDP. The endpoint is dialed directly or through
  a public NAT64 prefix; the profile can list several server ports.
- MASQUE CONNECT-IP over HTTP/2 inside TLS 1.2 or newer, TCP 443. This is the
  WARP HTTP/2 path; HTTP/3 is not implemented.
- Cloudflare WARP registration for a WireGuard device or a MASQUE device. MASQUE
  enrollment creates an ECDSA P-256 key, patches the device, and pins the exact
  server key returned by Cloudflare.
- one utun carries IPv4 and IPv6. The endpoint is pinned to the physical link,
  the two half defaults send the rest through the utun, and local, link-local
  and multicast networks stay off the tunnel.
- resolver through the temporary configd service on ios 5-9 and a supplemental
  resolver on ios 10.

## profiles

- add WARP (MASQUE), add WARP (WireGuard)
- import a WireGuard or AmneziaWG `.conf` from the clipboard or Documents
- import a profile `.json` in the format below from the clipboard or Documents
- choose the profile, edit its name, MTU and exit route, remove it, or select it
- `AllowedIPs` is read and checked, but the tunnel routes all IPv4 and IPv6
  traffic. Split routing by prefix, domain or app is not implemented.
- a `.conf` must have one `[Interface]` and one `[Peer]`. Multiple peers are
  refused, not silently reduced to the first one.

The fields used from a `.conf`:

- `[Interface]`: `PrivateKey`, `Address`, `DNS`, `MTU`, `Jc`, `Jmin`, `Jmax`,
  `S1`, `S2`, `H1`, `H2`, `H4`, `I1` to `I5`
- `[Peer]`: `PublicKey`, `PresharedKey`, `Endpoint`, `AllowedIPs`,
  `PersistentKeepalive`

`H3` is accepted so a full amneziawg configuration imports, but cookie replies
are not implemented.

A native profile `.json` has `type` (`wireguard`, `amneziawg` or `masque`),
`name`, `endpoint`, `ports`, `ipv4`, `ipv6`, `dns` and `mtu`. A WireGuard
profile also has `private_key`, `peer_public_key`, optional `preshared_key`,
optional `reserved` (six hex characters) and optional `amnezia` with the
obfuscation fields. A MASQUE profile has a `masque` object with `private_key`,
`peer_public_key`, `server_name`, `authority` and `path`.

## exit routes

The built-in public NAT64 translators are selected by name in the profile
editor. A custom `/96` prefix is also accepted. The WARP server is dialed
through the selected translator, so the server sees the country of the
translator. This needs working IPv6 on the device.

The public prefix list is a community list and changes. A translator that is
down fails the connection; the app does not silently fall back to the direct
route.

## security

- the daemon is root, the socket is `root:mobile` mode 0660 and only uid 0 and
  501 are accepted
- profile keys, account tokens and WARP identities live in
  `/var/root/Library/ShiroInjector/profiles.json`, mode 0600, and never cross
  the socket
- WARP registration uses TLS 1.2 or newer with a bundled root set, hostname
  checks and no switch to disable verification. The API hosts are
  `api.devices.cloudflare.com` and `api.cloudflareclient.com`.
- the MASQUE data connection authenticates the server by the exact public key
  enrolled for the device, not by a public CA. The certificate must also be
  inside its validity dates. The certificate hostname is not used as the trust
  decision; the enrolled key is.
- the WireGuard handshake is Noise IKpsk2 with Curve25519, ChaCha20-Poly1305 and
  BLAKE2s. Cookie replies are not implemented; a standard peer does not need
  them.
- the log contains no keys, tokens or packet contents.

## app

- profile list, current state, traffic counters and uptime
- add WARP, import from the clipboard and from `Documents`
- profile detail with endpoint, addresses, resolver, MTU, exit route and WARP
  account
- auto connect at startup and automatic reconnect, up to five attempts with
  backoff
- the daemon log with refresh, copy and clear
- license and notices

## install

```bash
scp -O ShiroInjector-*.deb root@<device-ip>:/var/mobile/
ssh root@<device-ip> dpkg -i /var/mobile/ShiroInjector-*.deb
```

The package installs the app, daemon, command-line tool, kick helper, launchd
job and trust roots. The installer starts the daemon; launchd starts it after a
reboot too.

`shiroinjectorctl` exposes the same control socket from a terminal:

```text
status
profiles
connect | disconnect | retry
select <profile-id>
remove <profile-id>
import <file>
register <masque|wireguard> [name]
logs
clear-logs
ping
```

remove: `dpkg -r com.shiro.injector`. Profiles, account keys and logs are kept.

## paths

- app: `/Applications/ShiroInjector.app`
- daemon: `/usr/bin/shiroinjectord`
- control tool: `/usr/bin/shiroinjectorctl`
- kick helper: `/usr/bin/shiroinjectorkick`
- launchd job: `/Library/LaunchDaemons/com.shiro.injector.daemon.plist`
- profiles: `/var/root/Library/ShiroInjector/profiles.json`
- route journal: `/var/root/Library/ShiroInjector/routes`
- socket: `/var/run/shiro-injector/control.sock`
- daemon log: `/var/log/shiro-injector.log`
- launch log: `/var/log/shiro-injector-launch.log`
- trust roots: `/usr/share/shiro-injector/roots.pem`
- app documents: its own `Documents` folder; visible with file sharing

## build

The package needs an ios toolchain with armv7 and arm64, an SDK that carries
both slices, static OpenSSL 3.5 or newer for each slice, Python 3, `rsvg-convert`
for the images, `dpkg-deb` and `ldid`.

```bash
export SI_TC=/path/to/ios/toolchain/bin
export SI_SDK_V7=/path/to/iphoneos.sdk
export SI_SDK_V64=/path/to/iphoneos.sdk
export SI_OSSL_V7=/path/to/openssl/armv7
export SI_OSSL_V64=/path/to/openssl/arm64
make test
meow build release
```

`meow.toml` builds the app, daemon, control tool and kick helper for armv7 and
arm64, combines each with `lipo`, stages the app bundle, signs the binaries and
writes `build/ShiroInjector-v<version>.deb`. `make assets` renders the icons, controls and launch images from `meow.toml`.

`SI_LDID`, `SI_PYTHON` and `SI_PACKAGE_OUTPUT` override the signer, Python and
output path. `make test` runs the host tests under `tests/`; `make sanitize`
does the same with ASan and UBSan.

The host tests cover the crypto vectors, WireGuard handshake and data path,
AmneziaWG configuration checks, X.509 pin helpers, profile parsing and
roundtrip, the profile store, NAT64 synthesis, HPACK and the HTTP/2 client and
the WARP registration flow and a local TLS/HTTP2 CONNECT-IP exchange. They do
not replace a device run of the app, the utun, the routing socket, a real WARP
account or the Cloudflare MASQUE endpoint.

License: [gnu gpl v3](LICENSE). Parts of the tunnel core come from shiro; see
[NOTICE](NOTICE) and [third-party notices](THIRD_PARTY_NOTICES.md). The public
NAT64 prefixes are unaffiliated third-party services, and Cloudflare WARP is a
service of Cloudflare.

built with meow by sqmrak, https://github.com/sqmrak/meow
