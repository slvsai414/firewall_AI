# import scapy.all as scapy
# from scapy.all import IP, TCP,UDP,ICMP,send 
# #print(scapy.ifaces)

# # unauthorised = IP(dst="127.0.0.1", proto=101)  # 99 is an uncommon protocol
# # for i in range(10):
# #     send(unauthorised)

# # malware = IP(dst = "127.0.0.1", ttl=8)
# # for i in range(10):
# #     send(malware)

# for i in range(10000):
#     packet = IP(dst = "127.0.0.1")
#     send(packet, verbose = False)  # verbose=0 suppresses output


# # from scapy.all import *

# # def generate_training_data():
# #     print("Generating training data packets...")
# #     # Generate 100 packets of various types
# #     for i in range(100):
# #         if i % 3 == 0:
# #             # TCP traffic
# #             send(IP(dst="127.0.0.1")/TCP(dport=80), verbose=0)
# #         elif i % 3 == 1:
# #             # UDP traffic
# #             send(IP(dst="127.0.0.1")/UDP(dport=53), verbose=0)
# #         else:
# #             # ICMP (ping)
# #             send(IP(dst="127.0.0.1")/ICMP(), verbose=0)
        
# #         if i % 10 == 0:
# #             print(f"Generated {i} packets...")
        
# #         time.sleep(0.05)
    
# #     print("Finished generating training data.")

# # generate_training_data()



# from scapy.all import IFACES
# print(IFACES)

from scapy.all import get_if_list, get_if_hwaddr

for iface in get_if_list():
    try:
        mac = get_if_hwaddr(iface)
        print(iface, mac)
    except:
        pass