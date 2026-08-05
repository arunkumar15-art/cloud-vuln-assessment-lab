"""
Nmap XML output parser.

Uses defusedxml to guard against XXE and billion-laughs style XML
attacks when parsing scan output (defense in depth, even though the
XML originates from our own trusted nmap invocation).
"""

from defusedxml import ElementTree as ET


def parse_nmap_xml(xml_path: str) -> dict:
    """Parse an Nmap XML report into a structured dict:

    {
        "hosts": [
            {
                "address": "10.0.1.5",
                "status": "up",
                "os": {"name": "Linux 5.X", "accuracy": 95} | None,
                "ports": [
                    {
                        "port": 22, "protocol": "tcp", "state": "open",
                        "service": "ssh", "product": "OpenSSH", "version": "8.9",
                        "extra_info": "Ubuntu",
                        "scripts": [
                            {"id": "vulners", "output": "..."},
                        ],
                    },
                    ...
                ],
            }
        ],
        "scan_info": {"args": "...", "start": "...", "elapsed": "..."},
    }
    """
    tree = ET.parse(xml_path)
    root = tree.getroot()

    scan_info = {
        "args": root.attrib.get("args", ""),
        "start": root.attrib.get("startstr", ""),
        "elapsed": None,
    }

    runstats = root.find("runstats/finished")
    if runstats is not None:
        scan_info["elapsed"] = runstats.attrib.get("elapsed")

    hosts = []
    for host_el in root.findall("host"):
        status_el = host_el.find("status")
        status = status_el.attrib.get("state") if status_el is not None else "unknown"

        address_el = host_el.find("address")
        address = address_el.attrib.get("addr") if address_el is not None else "unknown"

        os_info = None
        os_el = host_el.find("os/osmatch")
        if os_el is not None:
            os_info = {
                "name": os_el.attrib.get("name"),
                "accuracy": int(os_el.attrib.get("accuracy", 0)),
            }

        ports = []
        ports_container = host_el.find("ports")
        if ports_container is not None:
            for port_el in ports_container.findall("port"):
                port_num = int(port_el.attrib.get("portid"))
                protocol = port_el.attrib.get("protocol")

                state_el = port_el.find("state")
                state = state_el.attrib.get("state") if state_el is not None else "unknown"

                service_el = port_el.find("service")
                service = product = version = extra_info = None
                if service_el is not None:
                    service = service_el.attrib.get("name")
                    product = service_el.attrib.get("product")
                    version = service_el.attrib.get("version")
                    extra_info = service_el.attrib.get("extrainfo")

                scripts = []
                for script_el in port_el.findall("script"):
                    scripts.append({
                        "id": script_el.attrib.get("id"),
                        "output": script_el.attrib.get("output", "").strip(),
                    })

                ports.append({
                    "port": port_num,
                    "protocol": protocol,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                    "extra_info": extra_info,
                    "scripts": scripts,
                })

        # Host-level (pre-scripting engine) scripts, e.g. some http-enum results
        hostscript_container = host_el.find("hostscript")
        host_scripts = []
        if hostscript_container is not None:
            for script_el in hostscript_container.findall("script"):
                host_scripts.append({
                    "id": script_el.attrib.get("id"),
                    "output": script_el.attrib.get("output", "").strip(),
                })

        hosts.append({
            "address": address,
            "status": status,
            "os": os_info,
            "ports": ports,
            "host_scripts": host_scripts,
        })

    return {"hosts": hosts, "scan_info": scan_info}
