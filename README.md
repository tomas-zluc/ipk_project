# IPK Project 1 - L4 scanner

- by Tomáš Žluč (xzlucto00)

### Assignment
The goal was to create a L4 scanner. On a provided hostname, the program should scan provided ports for TCP and UDP protocols and determine, whether the port is open, closed or filtered (only with TCP).


### Building and running program
Makefile includes for cases:
`make NixDevShellName` prints out the name of nix dev shell - `c`
`make test` executes automated tests. More about these in the section TESTS
`make` compiles the entire project into root directory as `ipk-L4-scanner`
`make clean` then removes the program build from root directory

The program itself is then executed as `./ipk-L4-scan -i INTERFACE [-u PORTS] [-t PORTS] HOST [-w TIMEOUT] [-h | --help]` 
where:
    `-i Interface` is a single valid interface to scan through. In case no argument is provided after the flag, program writes out all available interfaces on stdout and terminates
    `-t` and `-u`  specify port ranges to scan for TCP and UDP respectively.
    `-w` specifies a timeout value in ms, for scanning ports. If no value is provided, default timeout is 1000ms
    `HOST` - either a hostname or a valid IPv4/IPv6 address of scanned device


### Implementation
The project is implemented in C, using raw sockets and ***libpcap*** library.

### Program flow
##### 1) Argument parsing
Program first checks each provided argument, makes sure every mandatory argument was provided, validates them and checks any edgecases.

##### 2) DNS and interface resolution
Ip address of provided hostname is resolved using `getaddrinfo()`. Every IPv4/IPv6 address returned is stored. After host ip addresses are resolved, Interface Ip addresses are also resolved using `getifaddrs()`. This also supports IPv4 and IPv6 addresses.

##### 3) Port parsing
Provided ports for both TCP and UDP are parsed from strings of comma separated numbers/number ranges into dynamically allocated arrays.

##### 4) TCP scanning
For each host ip address, appropriate function is called (`scan_tcp_ports_ipv4()` or `scan_tcp_ports_ipv6()`), depending on whether the IP is IPv4 or IPv6 respectively. Both functions use the same logic, they only vary in IPv4/IPv6 specific things, such as socket configuration, checksum calculation and so on.

Since the assignment states, we cannot complete the full 3 way handshake, but only send a SYN packet, using `connect()` was not possible. The simplest way to send a SYN packet, was to create a raw socket, populate TCP and IP headers manually and send it using `sendto()` for each port. Catching response packet manually would be unnecesarelly complicated, so the `libpcap` library was used. After the packet was caught program evaluates ports as either **open**, if SYN+ACK was received, **CLOSED** if RST was received or **FILTERED** if no response was received within a timeout.

##### 5) UDP scanning
Similarly to TCP scanning, for each host IP, approperiate function is called (`scan_tcp_ports_ipv4()` or `scan_tcp_ports_ipv6()`),  depending on whether the IP is an IPv4 or IPv6. Both functions use the same logic, they only vary in IPv4/IPv6 specific things, such as socket configuration, checksum calculation and so on.

Unlike TCP, UDP is a connectionless protocol, so no handshake is performed. Therefore, there is no need to construct custom headers using raw sockets. Instead, standard UDP sockets are used and empty datagrams are sent to the target ports using `sendto()`.

To determine the state of a port, the program relies on ICMP responses captured using the `libpcap` library. If an ICMP message indicating "port unreachable" is received, the port is classified as **closed**. If no response is received within the specified timeout, the port is considered **open**.

##### 6) Output
If any error is encounterd within any part of the program, approperiate error message is printed to stderr and program is exited with code 1.

If the `-h/--help` flag was used, program prints help on stdout and exits with code 0. If `-i` was used without any provided parameter, program prints all available interfaces on stdout and exits with code 0.

For every port scanned, program outputs `IP PORT PROTOCOL STATE`, where:
`IP` - hostname ip
`PORT` - scanned port
`PROTOCOL` - protocol scanned - `TCP/UDP/
`STATE` - state of port `OPEN/CLOSED/FILTERED

After all ports are scanned, program frees all the currently used resources and exits with code 0

### Testing
Testing is done through automated bash tests. 

`make test` starts `tests/test.sh`, which runs individual tests specified in `tests/tests.sh`. Tests are written both for assuring the program works correct, when correct arguments are provided, but also that it catches errors correctly. Each test writes to stdout what exactly it tests, the received output, expected output and then wether the test failed or not. 

Finally the results are printed - how many tests were passed, how many failed and the success rate of testing.


### Limitations

**Dependence on network environment**  
  Results may vary depending on firewall rules, NAT, or host configuration. Some systems may drop packets silently or block ICMP responses, leading to ports being incorrectly classified as filtered or open.

**Root privileges required**  
  The program requires elevated privileges (root) to create raw sockets and use libpcap. Without sufficient permissions, the scanner will not function correctly.

 **Root privileges required**  
  The program requires elevated privileges (root) to create raw sockets and use libpcap. Without sufficient permissions, the scanner will not function correctly.

These limitations are inherent to to the scanning techniques themselves, not only to the current implementation. Although some could be optimised, some can´t be entirely mitigated.


### Referances
Sources available in moodle
Rolf Winter - Network programming [online]. Youtube 2020-04-05. Available from:https://www.youtube.com/watch?v=CRloCn1polg&list=PLyBB91yRniTlwQ42vTlaLhDcMJB5UC4tz
tcpdump.org Libpcap File Format [online]. Available from: https://www.tcpdump.org/pcap.html

### Ai usage
The project was developed with AI assistance, used for following tasks:
- Help with debugging and solving problems with implementation
- Checking if every part of assignment is adhered to
- Checking the exact naming of files and exact output for stdout
- Solving problems with testing environment
- Providing testing idea for `test.sh`
- Proof reading of documentation

Ai was NOT used to:
- Overal architecture decision
- Generate any part of the final code (any generated code was refactored or rewriten, NOT copy pasted)
- Writing documentation
- Writing automated tests (skeleton of `tests.sh` was generated, but modified)