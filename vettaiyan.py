#!/usr/bin/env python3
"""
==============================================================================
 VETTAIYAN | OT Asset Intelligence Engine
 Open Source Edition
==============================================================================
 A lightweight, agentless network discovery tool designed for Industrial 
 Control Systems (ICS). Merges ICMP, EtherNet/IP (CIP), SNMP, and NBNS 
 protocols to extract hardware, catalog, and lifecycle data across routed 
 OT networks.
==============================================================================
"""

import argparse
import subprocess
import csv
import ipaddress
import platform
import socket
import sys
import os
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed

try:
    from colorama import init, Fore, Style
    init(autoreset=True)
except ImportError:
    print("[!] 'colorama' not installed. Run: pip install colorama")
    sys.exit(1)

try:
    from pycomm3 import CIPDriver
except ImportError:
    print("[!] 'pycomm3' not installed. Run: pip install pycomm3")
    sys.exit(1)

try:
    from pysnmp.hlapi import *
    SNMP_AVAILABLE = True
except ImportError:
    SNMP_AVAILABLE = False
    print("[!] 'pysnmp' not installed. SNMP Layer 3 MAC routing disabled.")

# ODVA Standard Device Types
DEVICE_TYPES = {
    0x00: "Generic Device", 0x02: "AC Drive", 0x03: "Motor Overload",
    0x04: "Limit Switch", 0x07: "General Purpose Discrete I/O",
    0x0C: "Communications Adapter", 0x0E: "Programmable Logic Controller",
    0x10: "Position Controller", 0x16: "Motor Starter", 0x18: "DC Drive",
    0x1B: "Pneumatic Valve", 0x2B: "Human-Machine Interface",
}

def print_banner():
    banner = f"""
{Fore.CYAN}{Style.BRIGHT}██    ██ ███████ ████████ ████████  █████  ██ ██    ██  █████  ███    ██ 
██    ██ ██         ██       ██    ██   ██ ██  ██  ██  ██   ██ ████   ██ 
██    ██ █████      ██       ██    ███████ ██   ████   ███████ ██ ██  ██ 
 ██  ██  ██         ██       ██    ██   ██ ██    ██    ██   ██ ██  ██ ██ 
  ████   ███████    ██       ██    ██   ██ ██    ██    ██   ██ ██   ████ {Style.RESET_ALL}
{Fore.YELLOW}========================================================================
                      OT ASSET HUNTER PROTOCOL
========================================================================{Style.RESET_ALL}
    """
    print(banner)

def build_snmp_arp_cache(router_ip, community):
    print(f"[*] Querying Core Switch ({router_ip}) ARP Table via SNMP...")
    arp_cache = {}
    if not SNMP_AVAILABLE: return arp_cache

    try:
        iterator = nextCmd(
            SnmpEngine(), CommunityData(community, mpModel=0),
            UdpTransportTarget((router_ip, 161), timeout=2, retries=1),
            ContextData(), ObjectType(ObjectIdentity('1.3.6.1.2.1.4.22.1.2')),
            lexicographicMode=False
        )
        for errorIndication, errorStatus, errorIndex, varBinds in iterator:
            if not errorIndication and not errorStatus:
                for varBind in varBinds:
                    oid = str(varBind[0])
                    ip_addr = '.'.join(oid.split('.')[-4:])
                    mac_hex = varBind[1].prettyPrint().replace('0x', '')
                    if len(mac_hex) == 12:
                        mac = ':'.join(mac_hex[i:i+2] for i in range(0, 12, 2)).upper()
                        arp_cache[ip_addr] = mac
    except Exception as e:
        print(f"{Fore.RED}[!] SNMP Query Failed: {e}{Style.RESET_ALL}")
    
    print(f"[*] SNMP Mapping Complete. Cached {len(arp_cache)} hardware addresses.")
    return arp_cache

def ping_host(ip, timeout_ms):
    param = '-n' if platform.system().lower()=='windows' else '-c'
    command = ['ping', param, '1', '-w', str(timeout_ms), str(ip)]
    result = subprocess.run(
        command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, 
        creationflags=subprocess.CREATE_NO_WINDOW if platform.system().lower()=='windows' else 0
    )
    return str(ip), result.returncode == 0

def check_port_44818(ip):
    try:
        with socket.create_connection((ip, 44818), timeout=0.5): return True
    except OSError: return False

def parse_product_info(product_name):
    catalog, family, lifecycle, risk = "", "Unknown", "Unknown", 0
    if not product_name: return catalog, family, lifecycle, risk

    if "PowerFlex" in product_name:
        parts = product_name.split()
        if len(parts) >= 2: catalog, family = f"{parts[0]} {parts[1]}", "PowerFlex Series"
    elif "PanelView" in product_name:
        catalog, family = product_name, "PanelView"
    else:
        parts = product_name.split()
        catalog = parts[0] if parts else ""
        
    # Baseline Risk Matrix
    if catalog.startswith("1756-L8"): family, lifecycle, risk = "ControlLogix 5580", "Active", 0
    elif catalog.startswith("1756-L7"): family, lifecycle, risk = "ControlLogix 5570", "Active Mature", 1
    elif catalog.startswith("1756-L6"): family, lifecycle, risk = "ControlLogix 5560", "Discontinued", 5
    elif catalog.startswith("5069-"): family, lifecycle, risk = "CompactLogix 5380", "Active", 0
    elif catalog.startswith("1769-L3"):
        if "5370" in product_name or "5370" in catalog: family, lifecycle, risk = "CompactLogix 5370", "Active Mature", 1
        else: family, lifecycle, risk = "CompactLogix Legacy", "Discontinued", 5
    elif catalog.startswith("1756-EN2"): family, lifecycle, risk = "ControlLogix Comms", "Active Mature", 1
    elif catalog.startswith("1756-EN3") or catalog.startswith("1756-EN4"): family, lifecycle, risk = "ControlLogix Comms", "Active", 0
    elif catalog.startswith("1734-"): family, lifecycle, risk = "POINT I/O", "Active", 0
    elif "PowerFlex 525" in catalog: family, lifecycle, risk = "PowerFlex 520 Series", "Active", 0
    elif "PowerFlex 755" in catalog: family, lifecycle, risk = "PowerFlex 750 Series", "Active", 0
    elif "PowerFlex 4" in catalog: family, lifecycle, risk = "PowerFlex 4 Series", "Discontinued", 5
    
    return catalog, family, lifecycle, risk

def extract_mac_address(ip):
    try:
        driver = CIPDriver(ip)
        response = driver.generic_message(
            service=b'\x0E', class_code=b'\xF5', instance=1, attribute=b'\x03', connected=False
        )
        if response and response.value:
            return ':'.join(f'{b:02X}' for b in response.value)
    except Exception: pass
    return "UNKNOWN"

def interrogate_device(ip, snmp_arp_cache):
    device_data = {
        "Timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "IP_Address": ip, "DeviceName": "Unknown", "MAC_Address": "UNKNOWN",
        "CIP_SerialNumber": "", "DeviceType": "Generic IT / Non-CIP",
        "Vendor": "Unknown", "ProductName": "Unknown", "CatalogNumber": "",
        "ProductFamily": "", "Revision": "", "LifecycleStatus": "Unknown", "RiskScore": 0
    }

    if ip in snmp_arp_cache: device_data["MAC_Address"] = snmp_arp_cache[ip]

    try: device_data["DeviceName"] = socket.gethostbyaddr(ip)[0]
    except socket.herror: pass

    try:
        if check_port_44818(ip):
            identity = CIPDriver.list_identity(ip)
            if identity:
                if isinstance(identity, list) and len(identity) > 0: identity = identity[0]
                if isinstance(identity, dict):
                    vendor_id = identity.get("vendor_id", 0)
                    device_data["Vendor"] = identity.get("vendor", f"Vendor ID: {vendor_id}")
                    device_data["DeviceType"] = DEVICE_TYPES.get(identity.get("device_type", 0), "Unknown")
                    device_data["ProductName"] = identity.get("product_name", "Unknown")
                    
                    serial = identity.get("serial_number")
                    if serial is not None:
                        try: device_data["CIP_SerialNumber"] = f"{int(serial):08X}"
                        except ValueError: device_data["CIP_SerialNumber"] = str(serial)
                    
                    rev = identity.get("revision", {})
                    if isinstance(rev, dict): device_data["Revision"] = f"{rev.get('major','0')}.{rev.get('minor','0')}"
                    elif isinstance(rev, str): device_data["Revision"] = rev

                    cat, fam, life, risk = parse_product_info(device_data["ProductName"])
                    device_data["CatalogNumber"], device_data["ProductFamily"] = cat, fam
                    device_data["LifecycleStatus"], device_data["RiskScore"] = life, risk
                    
                    cip_mac = extract_mac_address(ip)
                    if cip_mac != "UNKNOWN": device_data["MAC_Address"] = cip_mac
    except Exception as e:
        device_data["Status"] = f"Error: {type(e).__name__}"

    return device_data

def get_targets(target_arg, file_arg):
    target_ips = set()
    if target_arg:
        try:
            for ip in ipaddress.ip_network(target_arg, strict=False).hosts(): target_ips.add(str(ip))
        except ValueError:
            print(f"[!] Invalid target format: {target_arg}")
            sys.exit(1)

    if file_arg and os.path.exists(file_arg):
        with open(file_arg, 'r') as f:
            for line in f:
                line = line.strip()
                if line and not line.startswith('#'):
                    try:
                        for ip in ipaddress.ip_network(line, strict=False).hosts(): target_ips.add(str(ip))
                    except ValueError: pass

    if not target_ips:
        print("[!] No valid targets specified. Use -t or -f.")
        sys.exit(1)
    return list(target_ips)

def main():
    parser = argparse.ArgumentParser(description="Vettaiyan: OT Asset Hunter")
    parser.add_argument('-t', '--target', help="Single IP or CIDR Subnet (e.g., 10.0.0.0/24)")
    parser.add_argument('-f', '--file', help="Text file containing list of subnets/IPs")
    parser.add_argument('-o', '--output', help="Custom output CSV filename")
    parser.add_argument('--snmp-router', help="IP of Core Switch for Layer 3 MAC routing")
    parser.add_argument('--snmp-comm', default="public", help="SNMP Community String")
    parser.add_argument('--threads', type=int, default=50, help="Concurrent threads")
    parser.add_argument('--timeout', type=int, default=1000, help="Ping timeout in ms")
    args = parser.parse_args()

    print_banner()
    
    target_ips = get_targets(args.target, args.file)
    print(f"[*] Total targets loaded: {len(target_ips)}")

    snmp_arp_cache = {}
    if args.snmp_router:
        snmp_arp_cache = build_snmp_arp_cache(args.snmp_router, args.snmp_comm)

    print(f"[*] Initiating ICMP echo sweep (Threads: {args.threads})...")
    alive_hosts = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(ping_host, ip, args.timeout): ip for ip in target_ips}
        for future in as_completed(futures):
            ip, is_alive = future.result()
            if is_alive: alive_hosts.append(ip)

    print(f"[*] Sweep Complete. {len(alive_hosts)} devices online.")
    print("[*] Initiating Deep CIP Interrogation...")

    inventory = []
    with ThreadPoolExecutor(max_workers=args.threads) as executor:
        futures = {executor.submit(interrogate_device, ip, snmp_arp_cache): ip for ip in alive_hosts}
        for future in as_completed(futures):
            result = future.result()
            inventory.append(result)
            
            if result['DeviceType'] != "Generic IT / Non-CIP":
                print(f"    {Fore.GREEN}[+] {result['IP_Address']:<15} | {result['DeviceName'][:15]:<15} | {result['CatalogNumber'][:20]:<20} | MAC: {result['MAC_Address']}{Style.RESET_ALL}")
            else:
                print(f"    {Fore.YELLOW}[-] {result['IP_Address']:<15} | {result['DeviceName'][:15]:<15} | {result['Vendor'][:20]:<20} | MAC: {result['MAC_Address']}{Style.RESET_ALL}")

    output_file = args.output if args.output else f"vettaiyan_inventory_{datetime.now().strftime('%Y%m%d_%H%M')}.csv"
    print(f"\n[*] Writing intelligence to {output_file}...")
    
    headers = [
        "Timestamp", "IP_Address", "DeviceName", "MAC_Address", "CIP_SerialNumber", 
        "DeviceType", "Vendor", "ProductName", "CatalogNumber", 
        "ProductFamily", "Revision", "LifecycleStatus", "RiskScore"
    ]
    with open(output_file, mode='w', newline='') as file:
        writer = csv.DictWriter(file, fieldnames=headers, extrasaction='ignore')
        writer.writeheader()
        writer.writerows(inventory)

    print(f"[*] Vettaiyan protocol complete. Output saved.")

if __name__ == "__main__":
    main()