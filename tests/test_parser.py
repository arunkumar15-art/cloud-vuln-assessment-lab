"""
Tests for Nmap XML parsing.
"""

import os
from backend.parser import parse_nmap_xml

SAMPLE_XML = os.path.join(os.path.dirname(__file__), "sample_data", "sample_basic.xml")


def test_parse_returns_hosts():
    result = parse_nmap_xml(SAMPLE_XML)
    assert len(result["hosts"]) == 1
    host = result["hosts"][0]
    assert host["address"] == "10.0.1.25"
    assert host["status"] == "up"


def test_parse_os_detection():
    result = parse_nmap_xml(SAMPLE_XML)
    host = result["hosts"][0]
    assert host["os"]["name"] == "Linux 5.X"
    assert host["os"]["accuracy"] == 95


def test_parse_ports_and_services():
    result = parse_nmap_xml(SAMPLE_XML)
    ports = result["hosts"][0]["ports"]
    assert len(ports) == 4

    ssh_port = next(p for p in ports if p["port"] == 22)
    assert ssh_port["service"] == "ssh"
    assert ssh_port["product"] == "OpenSSH"
    assert ssh_port["state"] == "open"

    mysql_port = next(p for p in ports if p["port"] == 3306)
    assert mysql_port["state"] == "closed"


def test_parse_script_output():
    result = parse_nmap_xml(SAMPLE_XML)
    ports = result["hosts"][0]["ports"]
    redis_port = next(p for p in ports if p["port"] == 6379)
    assert len(redis_port["scripts"]) == 1
    assert redis_port["scripts"][0]["id"] == "vulners"
    assert "VULNERABLE" in redis_port["scripts"][0]["output"]


def test_parse_scan_info():
    result = parse_nmap_xml(SAMPLE_XML)
    assert "args" in result["scan_info"]
    assert result["scan_info"]["elapsed"] == "30.00"
