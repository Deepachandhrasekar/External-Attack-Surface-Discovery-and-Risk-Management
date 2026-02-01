import nmap

def scan_ports(target):
    nm = nmap.PortScanner()
    nm.scan(target, "1-1024", arguments="-T4")

    open_ports = []
    services = {}

    if target in nm.all_hosts():
        if "tcp" in nm[target]:
            for port, data in nm[target]["tcp"].items():
                if data["state"] == "open":
                    open_ports.append(port)
                    services[port] = data.get("name", "unknown")

    return open_ports, services
