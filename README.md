# NetMap

Local network visualizer. A Python server (stdlib only) runs the scan and a browser UI draws the network as an interactive map: Internet → router → every device, grouped and colored by device type.

## Run

- Double-click `NetMap.bat`, or run `python netmap.py`. It opens http://127.0.0.1:8765/.
- `NetMap (Admin).bat` runs it elevated. With nmap installed, that adds OS detection and MAC/vendor data.
- Options: `--port 9000`, `--no-browser`.

## Scan profiles

| Profile  | nmap                                       | Built-in fallback          |
|----------|--------------------------------------------|----------------------------|
| Quick    | `-sn` ping sweep                           | ping + ARP + reverse DNS   |
| Standard | top 100 ports, service versions (+OS if admin) | + 25 common TCP ports  |
| Deep     | top 1000 ports, versions, OS, NetBIOS/SMB/HTTP scripts | same as Standard |

If nmap isn't installed, the built-in scanner is used automatically. Install nmap for real vendor names, service versions and OS guesses:

    winget install Insecure.Nmap

### Vendor database

winget ships nmap 7.80, whose MAC-vendor list is from 2019. **Update vendors** in the header downloads the current `nmap-mac-prefixes` from nmap's GitHub into `data/`. It's a plain text file that the app parses, never runs. The app re-applies vendors and device types to saved scans when they're opened.

## Features

- Auto-detects your subnet and gateway.
- Guesses each device's type (router, PC, phone, TV/Chromecast, printer, camera, NAS, smart-home, console) from vendor, hostname and open ports.
- Every scan is saved to `scans/`. New devices pulse green, and devices gone since the last scan are listed.
- Filter by text or category, click a device for details, open its web UI from the detail panel, export JSON.
- Map controls: scroll to zoom, drag to pan, drag a node to pin it, double-click to unpin, `F` to fit.

The server binds to 127.0.0.1 only and rejects non-localhost Host headers.
