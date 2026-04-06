# CHANGELOG

## Implemented functionality

* IPv4 TCP SYN scanning
* IPv6 TCP SYN scanning
* IPv4 UDP scanning
* IPv6 UDP scanning
* Port state detection:
  * **open** (SYN/ACK for TCP, UDP response)
  * **closed** (RST for TCP, ICMP port unreachable for UDP)
  * **filtered** (no response or blocked by firewall)
* Raw socket packet construction:
  * manual creation of IP, TCP, and UDP headers
  * checksum calculation for IPv4 and IPv6
* Packet capture using **libpcap**
  * filtering relevant responses
  * parsing incoming packets (IP, TCP, UDP, ICMP, ICMPv6)
* Timeout-based response handling
  * configurable waiting period per probe
  * repeated polling using `pcap_next_ex`
* Support for both IPv4 and IPv6:
  * separate handling of header structures
  * interface binding and address resolution
* Modular design:
  * separate functions for IPv4 and IPv6 scanning
  * reusable logic for TCP and UDP scans

---

## Known limitations
* **Filtered state ambiguity**
  * ports may be marked as *filtered* due to:
    * firewall rules
    * packet loss
    * rate limiting

* Requires **root privileges**
  * raw sockets and packet capture are not available for unprivileged users

* **UDP scanning reliability**
  * open UDP ports sometimes marked as closed, if timeout is not high enough
  * results may be slower and less accurate

* **Performance limitations**
  * scanning is not parallelized
  * large port ranges may take significant time

* **IPv6 limitations**
  * depends on correct interface configuration
  * possible issues with checksum calculation or packet routing


* No advanced features implemented:
  * no service/version detection
  * no OS fingerprinting
  * no adaptive timing or retransmission strategies
