import re
import argparse
from datetime import datetime


parser = argparse.ArgumentParser(description="ASA to SRX Translator")
parser.add_argument("-i", "--input", required=True)
parser.add_argument("-f", action="store_true")
args = parser.parse_args()


with open(args.input, "r") as f:
    asa_config = f.read()

def parse_hostname(input):
          return re.findall(r"hostname\s+(\w+-\w+\d+)", asa_config)

def parse_interfaces(input):
          return re.findall(r"interface\s+(GigabitEthernet\d+\/\d+)\n\s+\w+\s+(outside|inside)\n.*\n\s+ip\s+address\s+(\d+\.\d+\.\d+\.\d+).(\d+\.\d+\.\d+\.\d+)", asa_config)

def parse_objects(input):
          return re.findall(r"object\s+network\s+(\w+-\w+)\n\s+host\s+(\d+\.\d+\.\d+\.\d+)", asa_config )



object_groups = re.findall(r"object-group\s+network\s+(\w+-\w+)", asa_config)
ips = re.findall(r"\s+network-object\s+host\s+(\d+\.\d+\.\d+\.\d+)", asa_config)

         
        
def parse_static_routes(input):        
        return re.findall(r"route.*(outside|inside)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)\s+(\d+\.\d+\.\d+\.\d+)", asa_config)


def parse_acls(input):
        return re.findall( r"access-list\s+(\w+-\w+).*(permit|deny).+(any)\s+host\s+(\d+\.\d+\.\d+\.\d+)(?:.+\s(\d+))?", asa_config )


def mask_to_prefix(mask):
    parts = mask.split(".")
    prefix = 0
    for p in parts:
        prefix += bin(int(p)).count("1")
    return prefix


hostname = parse_hostname(asa_config)
interfaces = parse_interfaces(asa_config)
objects = parse_objects(asa_config)
static_routes = parse_static_routes(asa_config)
acls = parse_acls(asa_config)
srx = []


if hostname:
    srx.append(f"set system hostname {hostname}")


for name, zone, ip ,mask in interfaces:
    prefix = mask_to_prefix(mask)
    if (zone == "outside") :
        status = "UnTrust"
    else :
        status = "Trust"
    new_name = name.replace("GigabitEthernet", "ge-0/0/")
    srx.append(f"set interfaces {new_name} unit 0 family inet address {ip}/{prefix} ")
    srx.append(f"set security zones security-zone {status} interfaces {new_name}")



for obj, ip in objects:
    srx.append(f"set security address-book global address {obj} {ip}/32")




for name in object_groups:
    for  ip in ips :
        srx.append(f"set security address-book global address-set {name} {ip}/32 ")




for name , action, src, dst, port in acls:
    if port == "80":
        app = "junos-http"
    elif port == "443":
        app = "junos-https"
    elif port == "22":
        app = "junos-ssh"
    elif port == "25":
        app = "junos-SMTP"
    elif port == "587":
        app = "junos-SMTP Submission"
    elif port == "53":
        app = "junos-DNS"
    elif port == "123":
        app = "junos-NTP"
    elif port == "":
        app = "junos-ICMP"
    else:
        app = f"tcp {port}"

    srx.append(
        f"set security policies from-zone untrust to-zone trust policy  {name} match source address {src} destination address {dst} application {app} then {action}"
    )
    


for status, dst, mask, gateway in static_routes:
    prefix = mask_to_prefix(mask)
    srx.append(f"set routing-options static route {dst}/{prefix} next-hop {gateway}")
    


output = "\n".join(srx)




if args.f:
    time = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = (f"srx_output_{time}.txt")
    with open(filename , "w") as srx_output:
        srx_output.write(output)
else:
    print(output)
