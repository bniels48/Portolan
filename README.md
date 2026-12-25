# Portolan

A native network and port scanner for x86-64 Macs (macOS 14 or later).

## Build

    ./scripts/build-app.sh        # creates dist/Portolan.app; needs only the Command Line Tools
    swift run SelfTest            # runs the checks, all on 127.0.0.1

By default the app is signed for local use, so other Macs show a Gatekeeper warning. To sign and notarize it:

    SIGN_ID="Developer ID Application: Name (TEAMID)" NOTARY_PROFILE=profile ./scripts/build-app.sh

## Notes

- **Local Network access:** macOS asks on the first scan. Click Allow, then quit and reopen Portolan. A rebuilt app may ask again.
- **Targets:** `192.168.1.0/24`, `10.0.0.1-50`, `10.0.0.1-10.0.1.20`, hostnames, or a comma-separated mix. IPv4 only, up to 65,536 addresses.
- **Port checks** are full TCP connections, so no root is needed. Raw printer ports are never sent data, because printers would print it.
- **UDP** covers DNS, NTP, NetBIOS, SSDP and mDNS on local devices only.
- **Device type and system** are guesses from names, vendors, open ports and ping TTL.
- **Data** stays in `~/Library/Application Support/Portolan` (last 50 scans and the vendor list).

## Command line

    dist/Portolan.app/Contents/Helpers/portolan-cli 192.168.1.0/24 -p quick

Only scan networks you own or have permission to test.

## License

[MIT](LICENSE)
