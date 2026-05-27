# Vettaiyan
OT Asset Intelligence Engine
# Vettaiyan - OT Asset Intelligence Engine

Vettaiyan is a lightweight, agentless network discovery tool designed specifically for Industrial Control Systems (ICS). It merges ICMP, EtherNet/IP (CIP), SNMP, and NBNS protocols to extract hardware catalogs, firmware revisions, physical MAC addresses, and lifecycle risk data across routed plant-floor networks.

## Prerequisites

- **Python 3.10+** (Ensure Python is added to your Windows PATH)
- Network access to the target OT subnets (TCP/UDP 44818 for CIP, UDP 161 for SNMP, ICMP for ping sweeps)

## Baby Steps: Installation

1. Clone or download this repository to your machine.
2. Open Command Prompt or PowerShell and navigate to the folder where you saved the script.
3. Install the required dependencies:
   ```cmd
   pip install pycomm3 colorama pysnmp

##Scenario A: The Local Plant PLC Laptop
You are an engineer plugged directly into a single machine cell or line switch (e.g., VLAN ABC). You are on the same subnet as the devices.
Because you are on the same subnet, there are no Layer 3 routing barriers. You do not need SNMP core switch routing to get MAC addresses. ##

Command:
DOS
   python vettaiyan.py -t 192.168.1.0/24

Scenario B: The Plant-Wide Laptop
You are plugged into a management port, DMZ, or a jump-host that has routing rules allowing you to see multiple VLANs across the plant floor.

Create a text file named plant_subnets.txt containing all your target VLANs (one per line):
Plaintext

192.168.10.0/24
10.10.10.0/24
192.168.100.0/26

Command:
DOS
python vettaiyan.py -f plant_subnets.txt

Scenario C: The DMZ VM (Layer 3 Bypass)
You are running Vettaiyan from a centralized server (e.g., in the DMZ) scanning down into the OT. Standard broadcast traffic cannot cross the router, meaning thin clients and generic IT gear will return "Unknown" MAC addresses.

To solve this, point Vettaiyan at your Layer 3 Core Switch or Firewall. Vettaiyan will SNMP walk the switch's ARP table to pull the physical MAC addresses of IT gear on the other side of the router.

Command:
python vettaiyan.py -f plant_subnets.txt --snmp-router 192.168.1.1 --snmp-comm public
(Replace 192.168.1.1 with your core switch IP and public with your IT department's read-only community string).

Output
Vettaiyan will generate a highly structured CSV file (vettaiyan_inventory_YYYYMMDD_HHMM.csv) in the same directory, ready for import into Power BI, AssetCentre, or standard Excel lifecycle tracking.
