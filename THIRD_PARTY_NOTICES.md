# third-party notices

## OpenSSL

The daemon links OpenSSL 3.5 statically for the TLS client, X.509 and the
WireGuard primitives. OpenSSL is licensed under the Apache License 2.0. The
full text is in [LICENSES/OpenSSL.txt](LICENSES/OpenSSL.txt).

## shiro

The WireGuard, WARP, JSON, TLS, routing and utun support modules came from the
shiro project by sqmrak. They are licensed under the GNU General Public License
version 3. The injector specific profile, store, MASQUE, NAT64, session, app and
test code is new. See [NOTICE](NOTICE) and [LICENSE](LICENSE).

## RFC 7541

The HPACK static table and the Huffman code and length tables in
`core/masque/shiro_hpack_tables.h` were generated from RFC 7541, appendix A and
appendix B. The IETF Trust license applies to the RFC text and tables.

## trust roots

`resources/roots.pem` is the Mozilla CA store subset used by shiro for the WARP
registration hosts. The certificates are public data.

The public NAT64 prefixes in `core/nat64/shiro_nat64.c` come from community
lists. The project is not affiliated with the operators of those translators.
