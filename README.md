# ArpScout

ArpScout is an authorized IPv4 ARP host discovery and passive observation tool.

## Usage

```bash
python -m arpscout list
python -m arpscout scan -i eth0 -t 192.168.1.0/24 --scope scope.example.txt --rate 500 --retry 1 -o result.json
python -m arpscout sniff -i eth0 --scope scope.example.txt --duration 300 -o result.json
python -m arpscout diff old.json new.json
```

Every active scan and passive sniff requires a scope file and writes a JSONL audit record.
Only use ArpScout on networks where you have written authorization.

## Linux permissions

Use a raw AF_PACKET socket. Prefer granting `CAP_NET_RAW` to ArpScout rather than running it as root.

```bash
sudo setcap cap_net_raw+ep "$(readlink -f .venv/bin/python)"
```

Do not grant CAP_NET_RAW to the system Python interpreter.

## Windows

Windows scanning uses `SendARP` through `iphlpapi.dll`; no Npcap driver is required.
Passive listening is not supported on Windows.

## Dependencies

- psutil: BSD-3-Clause
- Python standard library
