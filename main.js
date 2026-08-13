import './style.css'

/* ============================================================
   Network Protocol Hunt — main.js
   Pure JS: protocol data, explorer, comparison, OSI, handshake,
   packet analyzer, stats, topology, quiz, charts, extras.
   ============================================================ */

/* ---------- Utility ---------- */
const $ = (s, r = document) => r.querySelector(s)
const $$ = (s, r = document) => [...r.querySelectorAll(s)]
const el = (t, c, h) => { const e = document.createElement(t); if (c) e.className = c; if (h != null) e.innerHTML = h; return e }
const rand = (a, b) => Math.floor(Math.random() * (b - a + 1)) + a
const pick = arr => arr[Math.floor(Math.random() * arr.length)]
const pad = n => String(n).padStart(2, '0')

/* ---------- Notifications ---------- */
function notify(msg, type = 'info', ms = 3200) {
  const panel = $('#notif-panel')
  const n = el('div', `notif ${type}`, msg)
  panel.appendChild(n)
  setTimeout(() => { n.style.opacity = '0'; setTimeout(() => n.remove(), 300) }, ms)
}

/* ---------- Protocol Database ---------- */
const PROTOCOLS = [
  {
    name: 'HTTP', full: 'HyperText Transfer Protocol', layer: 'Application', tcpLayer: 'Application',
    port: 80, secure: false, type: 'Request/Response (Web)',
    desc: 'HTTP is the foundation of data communication on the World Wide Web, defining how messages are formatted and transmitted between clients (browsers) and servers.',
    uses: ['Browsing websites', 'REST APIs', 'Downloading web pages', 'Form submissions'],
    pros: ['Simple and human-readable', 'Stateless and fast', 'Wide compatibility', 'No encryption overhead'],
    cons: ['No encryption — data sent in plaintext', 'No data integrity verification', 'Vulnerable to eavesdropping'],
    risks: ['Man-in-the-Middle (MITM) attacks', 'Packet sniffing', 'Session hijacking', 'Injection attacks'],
    prevention: ['Use HTTPS instead', 'Use HSTS headers', 'Validate all input', 'Use secure cookies'],
    packet: `GET /index.html HTTP/1.1
Host: www.example.com
User-Agent: Mozilla/5.0
Accept: text/html
Connection: keep-alive`,
    facts: 'HTTP/1.1 was defined in 1997 and remained the standard for over 20 years until HTTP/2 in 2015 and HTTP/3 over QUIC.'
  },
  {
    name: 'HTTPS', full: 'HyperText Transfer Protocol Secure', layer: 'Application', tcpLayer: 'Application',
    port: 443, secure: true, type: 'Request/Response (Encrypted Web)',
    desc: 'HTTPS is HTTP layered over TLS/SSL, encrypting all communication between client and server to provide confidentiality, integrity, and authentication.',
    uses: ['Secure web browsing', 'Online banking', 'E-commerce transactions', 'Secure API calls'],
    pros: ['End-to-end encryption', 'Server authentication via certificates', 'Data integrity', 'Trusted by browsers'],
    cons: ['Slight performance overhead from encryption', 'Requires certificate management', 'More complex to debug'],
    risks: ['Certificate spoofing', 'Downgrade attacks', 'TLS vulnerabilities (e.g. Heartbleed)', 'Phishing on look-alike domains'],
    prevention: ['Use TLS 1.2 or 1.3 only', 'Enable HSTS', 'Use strong cipher suites', 'Renew certificates regularly'],
    packet: `GET /account HTTP/1.1
Host: secure.example.com
[encrypted TLS application data]
Cipher: TLS_AES_256_GCM_SHA384`,
    facts: 'HTTPS uses port 443 and was standardized with SSL in 1995. Modern TLS 1.3 completes a handshake in just 1 round trip.'
  },
  {
    name: 'FTP', full: 'File Transfer Protocol', layer: 'Application', tcpLayer: 'Application',
    port: 21, secure: false, type: 'File Transfer',
    desc: 'FTP is used to transfer files between a client and server on a network, using separate control and data connections.',
    uses: ['Uploading website files', 'Sharing large files', 'Backup transfers', 'Legacy file exchange'],
    pros: ['Efficient for large files', 'Supports resuming transfers', 'Widely supported', 'Simple commands'],
    cons: ['Credentials sent in plaintext', 'Uses multiple ports (complex for firewalls)', 'No built-in encryption'],
    risks: ['Credential sniffing', 'Anonymous access abuse', 'FTP bounce attacks', 'Clear-text data interception'],
    prevention: ['Use SFTP or FTPS', 'Disable anonymous login', 'Restrict by IP', 'Use strong passwords'],
    packet: `USER anonymous
PASS guest@
PWD
RETR report.pdf
226 Transfer complete`,
    facts: 'FTP was defined in RFC 959 (1985). It uses port 21 for control and port 20 (or passive ports) for data.'
  },
  {
    name: 'SSH', full: 'Secure Shell', layer: 'Application', tcpLayer: 'Application',
    port: 22, secure: true, type: 'Secure Remote Access',
    desc: 'SSH provides a secure, encrypted channel for remote login and command execution over an insecure network.',
    uses: ['Remote server administration', 'Secure file copy (SCP/SFTP)', 'Tunneling and port forwarding', 'Automated deployments'],
    pros: ['Strong encryption', 'Public key authentication', 'Tunneling support', 'Replaces insecure Telnet'],
    cons: ['Requires configuration', 'Key management burden', 'Can be brute-forced if misconfigured'],
    risks: ['Brute force attacks', 'Weak key compromise', 'Misconfigured permissions', 'Rogue SSH servers'],
    prevention: ['Use key-based auth', 'Disable root login', 'Change default port', 'Use fail2ban', 'Keep software updated'],
    packet: `SSH-2.0-OpenSSH_8.9
Key exchange: curve25519-sha256
Cipher: chacha20-poly1305@openssh.com
Authentication: publickey`,
    facts: 'SSH was created by Tatu Ylönen in 1995 after a password-sniffing attack on his university network.'
  },
  {
    name: 'DNS', full: 'Domain Name System', layer: 'Application', tcpLayer: 'Application',
    port: 53, secure: false, type: 'Name Resolution',
    desc: 'DNS translates human-readable domain names into IP addresses, acting as the phonebook of the Internet.',
    uses: ['Resolving website names', 'Email routing (MX records)', 'Load balancing', 'Service discovery'],
    pros: ['Distributed and scalable', 'Caches results for speed', 'Hierarchical design', 'Essential for the web'],
    cons: ['Originally no encryption (DoT/DoH fix this)', 'Susceptible to spoofing', 'Cache poisoning risk'],
    risks: ['DNS spoofing / cache poisoning', 'DNS hijacking', 'DDoS amplification', 'Tunneling for data exfiltration'],
    prevention: ['Use DNSSEC', 'Enable DoH/DoT', 'Patch DNS software', 'Restrict recursive queries', 'Monitor logs'],
    packet: `Standard query 0x1a2b A www.example.com
Response: www.example.com 3600 IN A 93.184.216.34`,
    facts: 'The entire DNS system is a distributed hierarchy. The 13 logical root name servers are labeled A through M.'
  },
  {
    name: 'DHCP', full: 'Dynamic Host Configuration Protocol', layer: 'Application', tcpLayer: 'Application',
    port: 67, secure: false, type: 'Network Configuration',
    desc: 'DHCP automatically assigns IP addresses and network configuration parameters to devices on a network.',
    uses: ['Assigning IPs in offices', 'Home Wi-Fi setup', 'Enterprise network management', 'IoT provisioning'],
    pros: ['Eliminates manual IP config', 'Centralized management', 'Prevents IP conflicts', 'Scales to large networks'],
    cons: ['No built-in authentication (DHCPv6 has some)', 'Rogue server risk', 'Broadcasts on join', 'Lease renewal overhead'],
    risks: ['Rogue DHCP servers', 'IP exhaustion attacks', 'DHCP spoofing', 'Man-in-the-middle via gateway spoofing'],
    prevention: ['Enable DHCP snooping on switches', 'Use port security', 'Segment networks with VLANs', 'Monitor leases'],
    packet: `DHCP DISCOVER (from 0.0.0.0:68 -> 255.255.255.255:67)
DHCP OFFER  192.168.1.50
DHCP REQUEST
DHCP ACK    lease 24h`,
    facts: 'DHCP uses a 4-step process: Discover, Offer, Request, Acknowledge (DORA). Servers listen on port 67, clients on 68.'
  },
  {
    name: 'TCP', full: 'Transmission Control Protocol', layer: 'Transport', tcpLayer: 'Transport',
    port: 'Various', secure: false, type: 'Connection-oriented Transport',
    desc: 'TCP provides reliable, ordered, error-checked delivery of a stream of bytes between applications running on hosts communicating via IP.',
    uses: ['Web (HTTP/HTTPS)', 'Email (SMTP/POP3/IMAP)', 'File transfer (FTP)', 'Secure shell (SSH)'],
    pros: ['Reliable delivery', 'Ordered packets', 'Flow & congestion control', 'Error recovery'],
    cons: ['Higher overhead than UDP', 'Slower due to acknowledgments', 'Head-of-line blocking', 'Not ideal for real-time'],
    risks: ['SYN flood DoS', 'Session hijacking', 'TCP reset injection', 'OS fingerprinting'],
    prevention: ['Enable SYN cookies', 'Use firewalls', 'Filter RST packets', 'Keep systems patched'],
    packet: `Source Port: 52314  Dest Port: 443
Seq=1 Ack=1 Window=64240
Flags: ACK  Data: 1460 bytes`,
    facts: 'TCP was defined in RFC 793 (1981). Its three-way handshake (SYN, SYN-ACK, ACK) establishes every connection.'
  },
  {
    name: 'UDP', full: 'User Datagram Protocol', layer: 'Transport', tcpLayer: 'Transport',
    port: 'Various', secure: false, type: 'Connectionless Transport',
    desc: 'UDP is a lightweight, connectionless protocol that sends datagrams without guarantees of delivery, order, or error checking.',
    uses: ['Video/audio streaming', 'Online gaming', 'DNS queries', 'VoIP', 'DHCP'],
    pros: ['Low latency', 'Minimal overhead', 'No connection setup', 'Great for real-time', 'Multicast support'],
    cons: ['No delivery guarantee', 'No ordering', 'No congestion control (by default)', 'Application must handle reliability'],
    risks: ['Amplification attacks (DNS/SNMP)', 'UDP flood DoS', 'Spoofing (no handshake)', 'Unreliable for critical data'],
    prevention: ['Rate limit UDP', 'Filter unexpected UDP', 'Use QUIC for reliability', 'Monitor for floods'],
    packet: `Source Port: 53  Dest Port: 52314
Length: 128  Checksum: 0x4f2a
Data: 120 bytes (no ACK)`,
    facts: 'UDP is defined in RFC 768 (1980). QUIC (used by HTTP/3) builds reliability on top of UDP for speed.'
  },
  {
    name: 'ICMP', full: 'Internet Control Message Protocol', layer: 'Internet', tcpLayer: 'Internet',
    port: 'N/A', secure: false, type: 'Diagnostics & Control',
    desc: 'ICMP is used by network devices to send error messages and operational information, supporting utilities like ping and traceroute.',
    uses: ['Ping (reachability)', 'Traceroute', 'Path MTU discovery', 'Network error reporting'],
    pros: ['Lightweight', 'Essential for diagnostics', 'No port needed', 'Works at network layer'],
    cons: ['No encryption', 'Can be abused for attacks', 'Not for data transfer', 'Filtered by some firewalls'],
    risks: ['Smurf attacks', 'ICMP tunneling', 'Ping of death', 'Reconnaissance via ping sweeps'],
    prevention: ['Block ICMP at border', 'Disable broadcast ICMP', 'Rate limit', 'Use modern OS (patched)'],
    packet: `Type: 8 (Echo Request)  Code: 0
Identifier: 1  Seq: 1
Data: 32 bytes`,
    facts: 'ICMP is defined in RFC 792. The "ping" utility uses ICMP Echo Request/Reply to test reachability.'
  },
  {
    name: 'SMTP', full: 'Simple Mail Transfer Protocol', layer: 'Application', tcpLayer: 'Application',
    port: 25, secure: false, type: 'Email Sending',
    desc: 'SMTP is the standard protocol for sending email between mail servers across the Internet.',
    uses: ['Sending outgoing email', 'Mail server to server transfer', 'Notification systems', 'Application email'],
    pros: ['Universal email standard', 'Simple text commands', 'Reliable over TCP', 'Extensible with ESMTP'],
    cons: ['Originally no encryption', 'No built-in authentication (SMTP AUTH added later)', 'Prone to spam abuse'],
    risks: ['Email spoofing', 'Open relay abuse', 'Spam relays', 'Phishing campaigns'],
    prevention: ['Use SMTPS (port 465) or STARTTLS', 'Enable SPF/DKIM/DMARC', 'Disable open relays', 'Use SMTP AUTH'],
    packet: `EHLO mail.example.com
MAIL FROM:<sender@example.com>
RCPT TO:<user@example.com>
DATA
Subject: Hello
250 OK`,
    facts: 'SMTP was defined in RFC 821 (1982). Port 25 is for server-to-server; 587 for submission; 465 for SMTPS.'
  },
  {
    name: 'POP3', full: 'Post Office Protocol v3', layer: 'Application', tcpLayer: 'Application',
    port: 110, secure: false, type: 'Email Retrieval',
    desc: 'POP3 allows an email client to download messages from a mail server, typically removing them from the server afterward.',
    uses: ['Downloading email to a single client', 'Offline mail reading', 'Simple mailbox access'],
    pros: ['Simple', 'Good for slow connections', 'Reduces server storage', 'Easy to implement'],
    cons: ['Downloads to one device', 'No server-side folder sync', 'Originally no encryption', 'Not ideal for multi-device'],
    risks: ['Credential sniffing', 'No encryption by default (POP3S on 995 fixes this)', 'Single-device limitation'],
    prevention: ['Use POP3S (TLS, port 995)', 'Use strong passwords', 'Prefer IMAP for multi-device', 'Secure the server'],
    packet: `USER alice
PASS ********
LIST
RETR 1
DELE 1
QUIT`,
    facts: 'POP3 is defined in RFC 1939. It downloads mail and by default deletes it from the server — unlike IMAP which syncs.'
  },
  {
    name: 'IMAP', full: 'Internet Message Access Protocol', layer: 'Application', tcpLayer: 'Application',
    port: 143, secure: false, type: 'Email Retrieval (Synced)',
    desc: 'IMAP allows an email client to access and manipulate email messages stored on a mail server as if they were local, keeping them in sync across devices.',
    uses: ['Multi-device email access', 'Webmail', 'Server-side folders', 'Shared mailboxes'],
    pros: ['Syncs across devices', 'Server-side search', 'Folder management', 'Partial fetch support'],
    cons: ['More complex than POP3', 'Requires server storage', 'Originally no encryption', 'Needs constant connection'],
    risks: ['Credential sniffing (use IMAPS)', 'Account takeover', 'Mailbox flooding'],
    prevention: ['Use IMAPS (TLS, port 993)', 'Enable 2FA', 'Strong passwords', 'Monitor login attempts'],
    packet: `A1 LOGIN alice ********
A2 SELECT INBOX
A3 FETCH 1 BODY[]
A4 LOGOUT`,
    facts: 'IMAP is defined in RFC 3501. Unlike POP3, messages stay on the server so multiple devices see the same mailbox.'
  },
  {
    name: 'Telnet', full: 'Teletype Network', layer: 'Application', tcpLayer: 'Application',
    port: 23, secure: false, type: 'Remote Terminal (Legacy)',
    desc: 'Telnet provides a bidirectional interactive text-oriented communication facility using a virtual terminal connection — one of the oldest Internet protocols.',
    uses: ['Legacy remote administration', 'Configuring network devices', 'Testing services manually', 'MUD games (historical)'],
    pros: ['Simple', 'Lightweight', 'Universal on old devices', 'Good for quick testing'],
    cons: ['No encryption at all', 'Credentials in plaintext', 'No authentication security', 'Deprecated for real use'],
    risks: ['Total plaintext exposure', 'Credential theft', 'Session hijacking', 'Unauthorized access'],
    prevention: ['Use SSH instead', 'Disable Telnet everywhere', 'Block port 23', 'Never use over the internet'],
    packet: `Telnet (IAC) negotiation
Login: admin
Password: ******** (plaintext!)
> enable`,
    facts: 'Telnet was defined in RFC 854 (1983). It sends everything — including passwords — in clear text. Always use SSH instead.'
  },
  {
    name: 'ARP', full: 'Address Resolution Protocol', layer: 'Network Access', tcpLayer: 'Internet (Link)',
    port: 'N/A', secure: false, type: 'Link-layer Address Mapping',
    desc: 'ARP maps IP addresses to MAC (hardware) addresses on a local network so frames can be delivered to the correct physical device.',
    uses: ['LAN communication', 'IP-to-MAC resolution', 'Switching', 'Local device discovery'],
    pros: ['Essential for LAN operation', 'Simple and fast', 'Caches entries', 'Auto-configured'],
    cons: ['No authentication', 'Local network only', 'Cache can be poisoned', 'Broadcast traffic'],
    risks: ['ARP spoofing / poisoning', 'Man-in-the-middle on LAN', 'Session hijacking', 'Denial of service via MAC conflict'],
    prevention: ['Use Dynamic ARP Inspection', 'Static ARP for critical hosts', 'Network segmentation', 'Monitor ARP tables'],
    packet: `Who has 192.168.1.50? Tell 192.168.1.1
192.168.1.50 is at 00:1a:2b:3c:4d:5e`,
    facts: 'ARP is defined in RFC 826 (1982). It operates only within a local network segment and has no security built in.'
  }
]

/* ---------- OSI Model ---------- */
const OSI_LAYERS = [
  { n: 7, name: 'Application', color: '#2dd4bf', functions: ['Provides network services to user applications', 'Interface between user and network'], devices: ['Web browsers', 'Email clients', 'HTTP servers'], protocols: ['HTTP', 'HTTPS', 'FTP', 'SMTP', 'DNS', 'SSH'], example: 'A browser requests a web page using HTTP.' },
  { n: 6, name: 'Presentation', color: '#34d399', functions: ['Data formatting & translation', 'Encryption & decryption', 'Compression'], devices: ['Gateways', 'SSL/TLS engines'], protocols: ['TLS/SSL', 'JPEG', 'ASCII', 'MPEG'], example: 'TLS encrypts data before it is sent over HTTPS.' },
  { n: 5, name: 'Session', color: '#38bdf8', functions: ['Establishes, maintains, terminates sessions', 'Synchronization points'], devices: ['Session managers', 'API gateways'], protocols: ['NetBIOS', 'RPC', 'PPTP'], example: 'A login session stays open while you browse a site.' },
  { n: 4, name: 'Transport', color: '#818cf8', functions: ['Reliable end-to-end delivery', 'Flow & error control', 'Segmentation'], devices: ['Firewalls', 'Load balancers'], protocols: ['TCP', 'UDP'], example: 'TCP splits a file into numbered segments for reliable delivery.' },
  { n: 3, name: 'Network', color: '#a78bfa', functions: ['Logical addressing (IP)', 'Routing between networks', 'Packet forwarding'], devices: ['Routers', 'Layer-3 switches'], protocols: ['IP', 'ICMP', 'IPSec', 'OSPF'], example: 'A router forwards a packet from 192.168.1.0 to 10.0.0.0.' },
  { n: 2, name: 'Data Link', color: '#f472b6', functions: ['Framing', 'Physical addressing (MAC)', 'Error detection'], devices: ['Switches', 'Bridges', 'NICs'], protocols: ['Ethernet', 'ARP', 'PPP', 'VLAN'], example: 'A switch forwards a frame using the destination MAC address.' },
  { n: 1, name: 'Physical', color: '#fb923c', functions: ['Transmits raw bits over media', 'Electrical/optical signaling'], devices: ['Cables', 'Hubs', 'Repeaters', 'NICs'], protocols: ['Ethernet PHY', 'Wi-Fi PHY', 'USB'], example: 'Ethernet cables carry electrical signals representing 1s and 0s.' }
]

/* ---------- Comparison Data ---------- */
const COMPARISONS = [
  {
    key: 'HTTP vs HTTPS', a: 'HTTP', b: 'HTTPS',
    rows: [
      { f: 'Full Form', a: 'HyperText Transfer Protocol', b: 'HyperText Transfer Protocol Secure' },
      { f: 'Port', a: '80', b: '443' },
      { f: 'Encryption', a: 'None — plaintext', b: 'TLS/SSL encryption', aBad: true, bGood: true },
      { f: 'Security', a: 'Insecure', b: 'Secure', aBad: true, bGood: true },
      { f: 'Speed', a: 'Faster (no overhead)', b: 'Slightly slower (encryption)' },
      { f: 'Certificate', a: 'Not required', b: 'SSL/TLS certificate required', bGood: true },
      { f: 'Use Case', a: 'Testing, internal sites', b: 'All public websites', bGood: true }
    ]
  },
  {
    key: 'TCP vs UDP', a: 'TCP', b: 'UDP',
    rows: [
      { f: 'Connection', a: 'Connection-oriented (handshake)', b: 'Connectionless', aGood: true },
      { f: 'Reliability', a: 'Reliable — guarantees delivery', b: 'No delivery guarantee', aGood: true, bBad: true },
      { f: 'Ordering', a: 'Ordered packets', b: 'No ordering', aGood: true, bBad: true },
      { f: 'Speed', a: 'Slower (overhead)', b: 'Faster (low overhead)', bGood: true },
      { f: 'Header Size', a: '20+ bytes', b: '8 bytes' },
      { f: 'Use Case', a: 'Web, email, file transfer', b: 'Streaming, gaming, VoIP' },
      { f: 'Error Recovery', a: 'Retransmits lost data', b: 'No retransmission', aGood: true, bBad: true }
    ]
  },
  {
    key: 'FTP vs SFTP', a: 'FTP', b: 'SFTP',
    rows: [
      { f: 'Full Form', a: 'File Transfer Protocol', b: 'SSH File Transfer Protocol' },
      { f: 'Port', a: '21', b: '22' },
      { f: 'Encryption', a: 'None', b: 'SSH encryption', aBad: true, bGood: true },
      { f: 'Security', a: 'Insecure', b: 'Secure', aBad: true, bGood: true },
      { f: 'Channels', a: 'Separate control & data', b: 'Single channel' },
      { f: 'Authentication', a: 'Plain password', b: 'Password or SSH keys', bGood: true },
      { f: 'Use Case', a: 'Legacy file transfer', b: 'Secure file transfer', bGood: true }
    ]
  },
  {
    key: 'POP3 vs IMAP', a: 'POP3', b: 'IMAP',
    rows: [
      { f: 'Full Form', a: 'Post Office Protocol v3', b: 'Internet Message Access Protocol' },
      { f: 'Port', a: '110 (995 secure)', b: '143 (993 secure)' },
      { f: 'Storage', a: 'Downloads & deletes from server', b: 'Keeps mail on server', aBad: true, bGood: true },
      { f: 'Multi-device', a: 'Poor — single device', b: 'Excellent — synced', aBad: true, bGood: true },
      { f: 'Folders', a: 'No server folders', b: 'Server-side folders', bGood: true },
      { f: 'Offline Use', a: 'Good', b: 'Needs connection' },
      { f: 'Use Case', a: 'Single-device mail', b: 'Multi-device mail', bGood: true }
    ]
  },
  {
    key: 'IPv4 vs IPv6', a: 'IPv4', b: 'IPv6',
    rows: [
      { f: 'Address Length', a: '32-bit', b: '128-bit', bGood: true },
      { f: 'Address Space', a: '~4.3 billion', b: '~340 undecillion', bGood: true },
      { f: 'Format', a: '192.168.1.1', b: '2001:db8::1' },
      { f: 'Header', a: 'Variable (20-60 bytes)', b: 'Fixed 40 bytes' },
      { f: 'Security', a: 'IPSec optional', b: 'IPSec built-in', bGood: true },
      { f: 'NAT', a: 'Commonly required', b: 'Not needed (huge space)', bGood: true },
      { f: 'Adoption', a: 'Dominant', b: 'Growing rapidly' }
    ]
  }
]

/* ---------- Quiz Data ---------- */
const QUIZ = [
  { q: 'Which protocol operates at port 443?', opts: ['HTTP', 'HTTPS', 'FTP', 'SSH'], a: 1 },
  { q: 'How many layers are in the OSI model?', opts: ['5', '6', '7', '8'], a: 2 },
  { q: 'Which protocol is connectionless?', opts: ['TCP', 'FTP', 'UDP', 'SSH'], a: 2 },
  { q: 'What does DNS resolve?', opts: ['IP to MAC', 'Domain to IP', 'Port to service', 'MAC to IP'], a: 1 },
  { q: 'Which port does SSH use?', opts: ['21', '22', '23', '25'], a: 1 },
  { q: 'Which protocol is used to send email?', opts: ['POP3', 'IMAP', 'SMTP', 'HTTP'], a: 2 },
  { q: 'What is the TCP three-way handshake sequence?', opts: ['SYN, ACK, FIN', 'SYN, SYN-ACK, ACK', 'ACK, SYN, SYN', 'FIN, SYN, ACK'], a: 1 },
  { q: 'Which device operates at OSI Layer 3 (Network)?', opts: ['Switch', 'Hub', 'Router', 'Repeater'], a: 2 },
  { q: 'Which protocol maps IP to MAC addresses?', opts: ['DNS', 'DHCP', 'ARP', 'ICMP'], a: 2 },
  { q: 'Which is a secure alternative to Telnet?', opts: ['FTP', 'SSH', 'HTTP', 'POP3'], a: 1 }
]

/* ---------- Wireshark Content ---------- */
const WIRESHARK = {
  what: 'Wireshark is the world\'s most widely used network protocol analyzer. It lets you capture network traffic in real time and inspect packets at a granular level, making it indispensable for troubleshooting, security analysis, and learning how protocols actually behave on the wire.',
  why: [
    'Troubleshoot network performance and connectivity issues',
    'Detect suspicious or malicious traffic (intrusions, exfiltration)',
    'Learn how protocols really work by inspecting real packets',
    'Verify that encryption and security controls are functioning',
    'Analyze application behavior and optimize performance'
  ],
  filters: [
    { f: 'ip.addr == 192.168.1.10', d: 'Traffic to/from a specific IP' },
    { f: 'tcp.port == 443', d: 'All HTTPS (TLS) traffic' },
    { f: 'http.request.method == "GET"', d: 'Only HTTP GET requests' },
    { f: 'dns', d: 'All DNS queries and responses' },
    { f: 'tcp.flags.syn == 1', d: 'TCP SYN packets (connection starts)' },
    { f: 'arp', d: 'All ARP requests and replies' },
    { f: 'tcp.port == 22', d: 'SSH traffic' },
    { f: 'http.response.code == 404', d: 'HTTP 404 Not Found responses' }
  ],
  structure: 'A typical packet in Wireshark shows: Frame metadata, then Layer 2 (Ethernet) with source/destination MAC, Layer 3 (IP) with source/destination IP, Layer 4 (TCP/UDP) with ports and sequence numbers, and finally the application-layer payload. You can expand each layer to inspect individual fields.',
  example: 'A captured HTTP request shows: Ethernet II → Internet Protocol (src 192.168.1.5, dst 93.184.216.34) → Transmission Control Protocol (src port 52314, dst port 80, seq 1, ack 1) → Hypertext Transfer Protocol (GET /index.html HTTP/1.1, Host: www.example.com).',
  tips: [
    'Start with display filters to narrow down noise — capture everything, filter later.',
    'Use "Follow TCP Stream" to reconstruct a full conversation between two hosts.',
    'Colorize packets to spot HTTP, DNS, and errors at a glance.',
    'Capture on the correct interface — pick the one with active traffic.',
    'Save captures as .pcap files for later analysis or sharing.',
    'Never capture on networks without permission — it may be illegal.',
    'Use TLS decryption (with keys) to inspect HTTPS content when authorized.'
  ]
}

/* ---------- Packet generator ---------- */
const PKT_PROTOCOLS = ['TCP', 'UDP', 'HTTP', 'HTTPS', 'DNS', 'FTP', 'SSH', 'DHCP', 'ICMP', 'SMTP', 'ARP']
const PORT_MAP = { TCP: 'various', UDP: 'various', HTTP: 80, HTTPS: 443, DNS: 53, FTP: 21, SSH: 22, DHCP: 67, ICMP: 'N/A', SMTP: 25, ARP: 'N/A' }
const IP_POOL = ['192.168.1.10', '192.168.1.1', '10.0.0.5', '8.8.8.8', '172.16.0.1', '93.184.216.34', '142.250.190.46', '13.107.42.14']

function randIP() { return `${rand(1, 254)}.${rand(0, 254)}.${rand(0, 254)}.${rand(1, 254)}` }
function randMAC() { return Array.from({ length: 6 }, () => pad(rand(0, 255).toString(16)).toUpperCase()).join(':') }

function genPacket() {
  const proto = pick(PKT_PROTOCOLS)
  const src = pick(IP_POOL)
  let dst = pick(IP_POOL)
  while (dst === src) dst = pick(IP_POOL)
  const size = rand(54, 1500)
  const r = Math.random()
  const status = r > 0.88 ? 'Blocked' : r > 0.72 ? 'Warning' : 'OK'
  const port = PORT_MAP[proto] === 'various' ? pick([80, 443, 22, 53, 21, 25, 8080, 3389]) : PORT_MAP[proto]
  const now = new Date()
  return { time: `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}.${pad(now.getMilliseconds())}`, src, dst, proto, port, size, status }
}

/* ============================================================
   App state
   ============================================================ */
let scanTimer = null
let packets = []
let stats = { total: 0, tcp: 0, udp: 0, http: 0, dns: 0, connections: rand(20, 80), health: 95 }
let currentCompare = 0
let quizAnswered = []

/* ============================================================
   Init
   ============================================================ */
function init() {
  buildNav()
  buildStats()
  buildProtocols()
  buildCompare()
  buildOSI()
  buildWireshark()
  buildQuiz()
  buildTopology()
  startClock()
  startStatsLoop()
  bindControls()
  drawCharts()
  hideLoader()
  notify('Welcome to Network Protocol Hunt', 'ok')
  setTimeout(() => notify('Tip: click any protocol to inspect it', 'info'), 1200)
}

function hideLoader() {
  setTimeout(() => {
    const l = $('#loader')
    if (l) { l.classList.add('hide'); setTimeout(() => l.remove(), 600) }
  }, 900)
}

/* ============================================================
   Navigation
   ============================================================ */
const VIEW_TITLES = {
  dashboard: 'Dashboard', protocols: 'Protocol Explorer', compare: 'Comparisons', osi: 'OSI Model',
  handshake: 'TCP Handshake', analyzer: 'Packet Analyzer', topology: 'Topology', wireshark: 'Wireshark 101',
  quiz: 'Quiz', charts: 'Charts'
}

function buildNav() {
  $$('.nav-item').forEach(btn => {
    btn.addEventListener('click', () => switchView(btn.dataset.view))
  })
  $$('[data-go]').forEach(b => b.addEventListener('click', () => switchView(b.dataset.go)))
}

function switchView(view) {
  $$('.nav-item').forEach(n => n.classList.toggle('active', n.dataset.view === view))
  $$('.view').forEach(v => v.classList.toggle('active', v.id === `view-${view}`))
  $('#topbar-title').textContent = VIEW_TITLES[view] || view
  if (view === 'charts') drawCharts()
  if (view === 'handshake') resetHandshake()
  closeSidebar()
  window.scrollTo({ top: 0, behavior: 'smooth' })
}

/* ============================================================
   Clock
   ============================================================ */
function startClock() {
  const tick = () => {
    const d = new Date()
    const t = `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`
    $('#clock').textContent = t
  }
  tick()
  setInterval(tick, 1000)
}

/* ============================================================
   Dashboard stats
   ============================================================ */
function buildStats() {
  const items = [
    { id: 'total', label: 'Total Packets', ico: '◉', max: 9999 },
    { id: 'tcp', label: 'TCP Packets', ico: '⇌', max: 9999 },
    { id: 'udp', label: 'UDP Packets', ico: '⇄', max: 9999 },
    { id: 'http', label: 'HTTP Requests', ico: '⬗', max: 9999 },
    { id: 'dns', label: 'DNS Queries', ico: '◎', max: 9999 },
    { id: 'connections', label: 'Active Connections', ico: '⇉', max: 200 }
  ]
  const grid = $('#stat-grid')
  grid.innerHTML = ''
  items.forEach(it => {
    const c = el('div', 'stat-card')
    c.innerHTML = `<div class="stat-ico">${it.ico}</div><div class="stat-label">${it.label}</div><div class="stat-value" id="stat-${it.id}">0</div><div class="stat-bar"><span id="bar-${it.id}"></span></div>`
    grid.appendChild(c)
  })
  updateStatsUI()
}

function updateStatsUI() {
  const fields = { total: stats.total, tcp: stats.tcp, udp: stats.udp, http: stats.http, dns: stats.dns, connections: stats.connections }
  const maxes = { total: 9999, tcp: 9999, udp: 9999, http: 9999, dns: 9999, connections: 200 }
  Object.entries(fields).forEach(([k, v]) => {
    const node = $(`#stat-${k}`)
    const bar = $(`#bar-${k}`)
    if (node) node.textContent = v.toLocaleString()
    if (bar) bar.style.width = Math.min(100, (v / maxes[k]) * 100) + '%'
  })
  // health ring
  const ring = $('#health-ring-fg')
  const val = $('#health-val')
  const lbl = $('#health-label')
  if (ring) {
    const pct = Math.max(0, Math.min(100, stats.health))
    const offset = 327 - (327 * pct) / 100
    ring.style.strokeDashoffset = offset
    ring.style.stroke = pct > 70 ? 'var(--ok)' : pct > 40 ? 'var(--warn)' : 'var(--danger)'
    val.textContent = pct + '%'
    lbl.textContent = pct > 70 ? 'Healthy' : pct > 40 ? 'Degraded' : 'Critical'
  }
}

function startStatsLoop() {
  setInterval(() => {
    // simulate growth
    stats.tcp += rand(2, 12)
    stats.udp += rand(1, 8)
    stats.http += rand(1, 6)
    stats.dns += rand(0, 4)
    stats.total = stats.tcp + stats.udp + stats.http + stats.dns + rand(50, 120)
    stats.connections = Math.max(5, Math.min(200, stats.connections + rand(-6, 6)))
    stats.health = Math.max(30, Math.min(99, stats.health + rand(-4, 4)))
    updateStatsUI()
  }, 3000)
}

/* ============================================================
   Protocol Explorer
   ============================================================ */
function buildProtocols() {
  renderProtocols(PROTOCOLS)
  bindProtoFilters()
}

function renderProtocols(list) {
  const grid = $('#proto-grid')
  grid.innerHTML = ''
  if (!list.length) { grid.innerHTML = '<p class="muted">No protocols match your filters.</p>'; return }
  list.forEach(p => {
    const c = el('div', 'proto-card')
    c.innerHTML = `
      <div class="pc-name">${p.name}</div>
      <div class="pc-full">${p.full}</div>
      <div class="pc-tags">
        <span class="tag ${p.secure ? 'secure' : 'insecure'}">${p.secure ? '🔒 Secure' : '🔓 Insecure'}</span>
        <span class="tag layer">${p.layer}</span>
        <span class="tag port">:${p.port}</span>
      </div>`
    c.addEventListener('click', () => showProtoDetail(p))
    grid.appendChild(c)
  })
}

function bindProtoFilters() {
  const search = $('#proto-search')
  const sugg = $('#proto-suggestions')
  const sec = $('#proto-filter-secure')
  const lay = $('#proto-filter-layer')

  const apply = () => {
    const q = search.value.trim().toLowerCase()
    const s = sec.value
    const l = lay.value
    const filtered = PROTOCOLS.filter(p => {
      const mq = !q || p.name.toLowerCase().includes(q) || p.full.toLowerCase().includes(q)
      const ms = s === 'all' || (s === 'secure' && p.secure) || (s === 'insecure' && !p.secure)
      const ml = l === 'all' || p.layer === l
      return mq && ms && ml
    })
    renderProtocols(filtered)
  }

  search.addEventListener('input', () => {
    apply()
    const q = search.value.trim().toLowerCase()
    if (!q) { sugg.classList.remove('show'); sugg.innerHTML = ''; return }
    const matches = PROTOCOLS.filter(p => p.name.toLowerCase().includes(q) || p.full.toLowerCase().includes(q)).slice(0, 6)
    sugg.innerHTML = ''
    matches.forEach(m => {
      const s = el('div', 'suggestion', `${m.name} — ${m.full}`)
      s.addEventListener('click', () => { search.value = m.name; sugg.classList.remove('show'); apply(); showProtoDetail(m) })
      sugg.appendChild(s)
    })
    sugg.classList.toggle('show', matches.length > 0)
  })
  search.addEventListener('blur', () => setTimeout(() => sugg.classList.remove('show'), 150))
  sec.addEventListener('change', apply)
  lay.addEventListener('change', apply)

  $('#close-detail').addEventListener('click', () => $('#proto-detail').classList.add('hidden'))
}

function showProtoDetail(p) {
  const body = $('#proto-detail-body')
  const secTag = p.secure ? '🔒 Secure' : '🔓 Insecure'
  body.innerHTML = `
    <div class="detail-head">
      <h2>${p.name}</h2>
      <span class="tag ${p.secure ? 'secure' : 'insecure'}">${secTag}</span>
      <span class="tag layer">${p.layer} (OSI)</span>
      <span class="tag port">Port: ${p.port}</span>
      <button class="btn ghost" id="copy-detail">Copy Details</button>
    </div>
    <div class="detail-grid">
      <div class="detail-field"><div class="df-label">Full Form</div><div class="df-value">${p.full}</div></div>
      <div class="detail-field"><div class="df-label">OSI Layer</div><div class="df-value">${p.layer}</div></div>
      <div class="detail-field"><div class="df-label">TCP/IP Layer</div><div class="df-value">${p.tcpLayer}</div></div>
      <div class="detail-field"><div class="df-label">Default Port</div><div class="df-value">${p.port}</div></div>
      <div class="detail-field"><div class="df-label">Secure</div><div class="df-value" style="color:${p.secure ? 'var(--secure)' : 'var(--insecure)'}">${p.secure ? 'Yes' : 'No'}</div></div>
      <div class="detail-field"><div class="df-label">Protocol Type</div><div class="df-value">${p.type}</div></div>
    </div>
    <div class="detail-section"><h4>Description</h4><p class="muted">${p.desc}</p></div>
    <div class="detail-section"><h4>Real-world Uses</h4><ul>${p.uses.map(u => `<li>${u}</li>`).join('')}</ul></div>
    <div class="detail-section"><h4>Advantages</h4><ul>${p.pros.map(u => `<li>${u}</li>`).join('')}</ul></div>
    <div class="detail-section"><h4>Disadvantages</h4><ul>${p.cons.map(u => `<li>${u}</li>`).join('')}</ul></div>
    <div class="detail-section"><h4>⚠ Security Risks</h4><ul>${p.risks.map(u => `<li>${u}</li>`).join('')}</ul></div>
    <div class="detail-section"><h4>🛡 Prevention Methods</h4><ul>${p.prevention.map(u => `<li>${u}</li>`).join('')}</ul></div>
    <div class="detail-section"><h4>Example Packet</h4><div class="packet-block">${escapeHtml(p.packet)}</div></div>
    <div class="detail-section"><h4>💡 Interesting Fact</h4><div class="fact-box">${p.facts}</div></div>
  `
  $('#proto-detail').classList.remove('hidden')
  $('#copy-detail').addEventListener('click', () => {
    const text = `${p.name} (${p.full})\nLayer: ${p.layer} | Port: ${p.port} | Secure: ${p.secure ? 'Yes' : 'No'}\n\n${p.desc}\n\nUses: ${p.uses.join(', ')}\nPros: ${p.pros.join(', ')}\nCons: ${p.cons.join(', ')}\nRisks: ${p.risks.join(', ')}\nPrevention: ${p.prevention.join(', ')}\n\nExample Packet:\n${p.packet}\n\nFact: ${p.facts}`
    navigator.clipboard.writeText(text).then(() => notify('Protocol details copied', 'ok')).catch(() => notify('Copy failed', 'bad'))
  })
  $('#proto-detail').scrollIntoView({ behavior: 'smooth', block: 'start' })
}

function escapeHtml(s) { return s.replace(/[&<>]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;' }[c])) }

/* ============================================================
   Comparison
   ============================================================ */
function buildCompare() {
  const tabs = $('#compare-tabs')
  tabs.innerHTML = ''
  COMPARISONS.forEach((c, i) => {
    const t = el('button', 'compare-tab' + (i === 0 ? ' active' : ''), c.key)
    t.addEventListener('click', () => { currentCompare = i; $$('.compare-tab').forEach((x, j) => x.classList.toggle('active', j === i)); renderCompare(c) })
    tabs.appendChild(t)
  })
  renderCompare(COMPARISONS[0])
}

function renderCompare(c) {
  const wrap = $('#compare-table')
  let rows = c.rows.map(r => {
    let ac = '', bc = ''
    if (r.aGood) ac = 'cmp-good'
    if (r.aBad) ac = 'cmp-bad'
    if (r.bGood) bc = 'cmp-good'
    if (r.bBad) bc = 'cmp-bad'
    if (!ac && !bc) { ac = 'cmp-neutral'; bc = 'cmp-neutral' }
    return `<tr><td class="feature">${r.f}</td><td class="${ac}">${r.a}</td><td class="${bc}">${r.b}</td></tr>`
  }).join('')
  wrap.innerHTML = `<table class="cmp"><thead><tr><th>Feature</th><th>${c.a}</th><th>${c.b}</th></tr></thead><tbody>${rows}</tbody></table>`
}

/* ============================================================
   OSI Model
   ============================================================ */
function buildOSI() {
  const stack = $('#osi-stack')
  stack.innerHTML = ''
  OSI_LAYERS.forEach(l => {
    const layer = el('div', 'osi-layer')
    layer.innerHTML = `<div class="osi-num" style="background:${l.color}">${l.n}</div><div class="osi-info"><div class="osi-name">Layer ${l.n}: ${l.name}</div><div class="osi-proto">${l.protocols.join(' · ')}</div></div>`
    layer.addEventListener('click', () => {
      $$('.osi-layer').forEach(x => x.classList.remove('active'))
      layer.classList.add('active')
      showOSIDetail(l)
    })
    stack.appendChild(layer)
  })
}

function showOSIDetail(l) {
  const body = $('#osi-detail-body')
  body.innerHTML = `
    <h3>Layer ${l.n}: ${l.name}</h3>
    <div class="detail-grid">
      <div class="detail-field"><div class="df-label">Functions</div><div class="df-value">${l.functions.join(', ')}</div></div>
      <div class="detail-field"><div class="df-label">Devices Used</div><div class="df-value">${l.devices.join(', ')}</div></div>
      <div class="detail-field"><div class="df-label">Related Protocols</div><div class="df-value">${l.protocols.join(', ')}</div></div>
    </div>
    <div class="detail-section"><h4>Example</h4><p class="muted">${l.example}</p></div>
  `
  $('#osi-detail').classList.remove('hidden')
}

/* ============================================================
   TCP Handshake animation
   ============================================================ */
function resetHandshake() {
  const track = $('#hs-track')
  track.innerHTML = ''
  const steps = $('#hs-steps')
  steps.innerHTML = ''
  const stepData = [
    { label: 'SYN', desc: '<b>Client → Server:</b> SYN — "I want to connect, my sequence number is X."', rev: false },
    { label: 'SYN-ACK', desc: '<b>Server → Client:</b> SYN-ACK — "Acknowledged. My sequence is Y, I acknowledge X."', rev: true },
    { label: 'ACK', desc: '<b>Client → Server:</b> ACK — "Acknowledged. Connection established."', rev: false }
  ]
  stepData.forEach((s, i) => {
    const pkt = el('div', 'hs-pkt' + (s.rev ? ' rev' : ''), s.label)
    pkt.style.left = s.rev ? 'calc(100% - 60px)' : '0'
    track.appendChild(pkt)
    const st = el('div', 'hs-step', s.desc)
    st.dataset.i = i
    steps.appendChild(st)
  })
}

function playHandshake() {
  resetHandshake()
  const pkts = $$('.hs-pkt')
  const steps = $$('.hs-step')
  let i = 0
  const next = () => {
    if (i >= pkts.length) return
    steps[i].classList.add('active')
    const p = pkts[i]
    const rev = p.classList.contains('rev')
    p.style.left = rev ? '0' : 'calc(100% - 60px)'
    i++
    setTimeout(next, 1400)
  }
  setTimeout(next, 400)
}

/* ============================================================
   Packet Analyzer
   ============================================================ */
function bindAnalyzer() {
  $('#scan-start').addEventListener('click', startScan)
  $('#scan-stop').addEventListener('click', stopScan)
  $('#scan-clear').addEventListener('click', clearPackets)
  $('#scan-copy').addEventListener('click', copyLastPacket)
  $('#scan-export').addEventListener('click', exportPackets)
  $('#pkt-search').addEventListener('input', renderPackets)
  $('#pkt-filter-proto').addEventListener('change', renderPackets)
}

function startScan() {
  if (scanTimer) return
  $('#scan-start').disabled = true
  $('#scan-stop').disabled = false
  const ind = $('#scan-indicator')
  ind.classList.add('live')
  ind.innerHTML = '<span class="dot"></span> Scanning…'
  notify('Packet scan started', 'ok')
  scanTimer = setInterval(() => {
    const p = genPacket()
    packets.unshift(p)
    if (packets.length > 200) packets.pop()
    // update stats
    stats.total++
    if (p.proto === 'TCP') stats.tcp++
    if (p.proto === 'UDP') stats.udp++
    if (p.proto === 'HTTP' || p.proto === 'HTTPS') stats.http++
    if (p.proto === 'DNS') stats.dns++
    renderPackets(true)
  }, rand(400, 900))
}

function stopScan() {
  if (!scanTimer) return
  clearInterval(scanTimer)
  scanTimer = null
  $('#scan-start').disabled = false
  $('#scan-stop').disabled = true
  const ind = $('#scan-indicator')
  ind.classList.remove('live')
  ind.innerHTML = '<span class="dot"></span> Stopped'
  notify('Packet scan stopped', 'warn')
}

function clearPackets() {
  packets = []
  renderPackets()
  notify('Packet list cleared', 'info')
}

function copyLastPacket() {
  if (!packets.length) { notify('No packets to copy', 'warn'); return }
  const p = packets[0]
  const text = `${p.time} | ${p.src} -> ${p.dst} | ${p.proto} | :${p.port} | ${p.size}B | ${p.status}`
  navigator.clipboard.writeText(text).then(() => notify('Last packet copied', 'ok')).catch(() => notify('Copy failed', 'bad'))
}

function exportPackets() {
  if (!packets.length) { notify('No packets to export', 'warn'); return }
  const header = 'Time,Source IP,Destination IP,Protocol,Port,Size,Status\n'
  const rows = packets.map(p => `${p.time},${p.src},${p.dst},${p.proto},${p.port},${p.size},${p.status}`).join('\n')
  const csv = header + rows
  const blob = new Blob([csv], { type: 'text/csv' })
  const url = URL.createObjectURL(blob)
  const a = el('a')
  a.href = url
  a.download = 'packets.csv'
  a.click()
  URL.revokeObjectURL(url)
  notify('Packets exported as CSV', 'ok')
}

function renderPackets(animate = false) {
  const body = $('#pkt-body')
  const q = $('#pkt-search').value.trim().toLowerCase()
  const f = $('#pkt-filter-proto').value
  const filtered = packets.filter(p => {
    const mq = !q || p.src.toLowerCase().includes(q) || p.dst.toLowerCase().includes(q) || p.proto.toLowerCase().includes(q)
    const mf = f === 'all' || p.proto === f
    return mq && mf
  })
  body.innerHTML = ''
  filtered.slice(0, 100).forEach((p, idx) => {
    const sc = p.status === 'OK' ? 'st-ok' : p.status === 'Warning' ? 'st-warn' : 'st-bad'
    const tr = el('tr', animate && idx === 0 ? 'new-row' : '')
    tr.innerHTML = `<td>${p.time}</td><td>${p.src}</td><td>${p.dst}</td><td class="pkt-proto">${p.proto}</td><td>${p.port}</td><td>${p.size}B</td><td class="${sc}">${p.status}</td>`
    body.appendChild(tr)
  })
  $('#pkt-foot').textContent = `${filtered.length} packets shown (${packets.length} captured)`
}

/* ============================================================
   Topology
   ============================================================ */
function buildTopology() {
  const svg = $('#topo-svg')
  const nodes = [
    { id: 'internet', x: 400, y: 40, w: 120, h: 44, label: 'Internet', color: '#38bdf8' },
    { id: 'router', x: 400, y: 120, w: 120, h: 44, label: 'Router', color: '#2dd4bf' },
    { id: 'firewall', x: 400, y: 200, w: 120, h: 44, label: 'Firewall', color: '#f87171' },
    { id: 'switch', x: 400, y: 280, w: 120, h: 44, label: 'Switch', color: '#a78bfa' },
    { id: 'server', x: 180, y: 380, w: 120, h: 44, label: 'Server', color: '#34d399' },
    { id: 'pc1', x: 340, y: 380, w: 120, h: 44, label: 'PC 1', color: '#fbbf24' },
    { id: 'pc2', x: 500, y: 380, w: 120, h: 44, label: 'PC 2', color: '#fbbf24' },
    { id: 'pc3', x: 620, y: 380, w: 120, h: 44, label: 'PC 3', color: '#fbbf24' }
  ]
  const links = [
    ['internet', 'router'], ['router', 'firewall'], ['firewall', 'switch'],
    ['switch', 'server'], ['switch', 'pc1'], ['switch', 'pc2'], ['switch', 'pc3']
  ]
  const byId = id => nodes.find(n => n.id === id)

  let html = ''
  // links
  links.forEach(([a, b]) => {
    const A = byId(a), B = byId(b)
    html += `<line class="topo-link" x1="${A.x + A.w / 2}" y1="${A.y + A.h}" x2="${B.x + B.w / 2}" y2="${B.y}" />`
  })
  // nodes
  nodes.forEach(n => {
    html += `<g class="topo-node" data-id="${n.id}">
      <rect class="topo-rect" x="${n.x}" y="${n.y}" width="${n.w}" height="${n.h}" style="stroke:${n.color}" />
      <text x="${n.x + n.w / 2}" y="${n.y + n.h / 2 + 4}" class="topo-label" style="fill:${n.color};font-weight:600">${n.label}</text>
    </g>`
  })
  svg.innerHTML = html

  // legend
  const legend = $('#topo-legend')
  legend.innerHTML = ''
  const uniq = [...new Map(nodes.map(n => [n.label, n.color])).entries()]
  uniq.forEach(([label, color]) => {
    const s = el('span')
    s.innerHTML = `<i style="background:${color}"></i>${label}`
    legend.appendChild(s)
  })

  // animated packets along links
  const ns = 'http://www.w3.org/2000/svg'
  let pktId = 0
  setInterval(() => {
    if (!document.contains(svg)) return
    const [a, b] = pick(links)
    const A = byId(a), B = byId(b)
    const x1 = A.x + A.w / 2, y1 = A.y + A.h / 2
    const x2 = B.x + B.w / 2, y2 = B.y + B.h / 2
    const circle = document.createElementNS(ns, 'circle')
    circle.setAttribute('r', '4')
    circle.setAttribute('class', 'topo-pkt')
    circle.setAttribute('cx', x1)
    circle.setAttribute('cy', y1)
    svg.appendChild(circle)
    const dur = 1500
    const start = performance.now()
    const anim = (t) => {
      const k = Math.min(1, (t - start) / dur)
      circle.setAttribute('cx', x1 + (x2 - x1) * k)
      circle.setAttribute('cy', y1 + (y2 - y1) * k)
      circle.setAttribute('opacity', 1 - k * 0.6)
      if (k < 1) requestAnimationFrame(anim)
      else circle.remove()
    }
    requestAnimationFrame(anim)
  }, 350)
}

/* ============================================================
   Wireshark section
   ============================================================ */
function buildWireshark() {
  const body = $('#wireshark-body')
  body.innerHTML = `
    <div class="ws-block"><h3>What is Wireshark?</h3><p class="muted">${WIRESHARK.what}</p></div>
    <div class="ws-block"><h3>Why Packet Capture Is Useful</h3><ul>${WIRESHARK.why.map(w => `<li>${w}</li>`).join('')}</ul></div>
    <div class="ws-block"><h3>Common Wireshark Filters</h3><div class="ws-filters">${WIRESHARK.filters.map(f => `<div class="ws-filter"><b>${f.f}</b><br><span class="muted">${f.d}</span></div>`).join('')}</div></div>
    <div class="ws-block"><h3>Packet Structure</h3><p class="muted">${WIRESHARK.structure}</p></div>
    <div class="ws-block"><h3>Example Analysis</h3><div class="packet-block">${escapeHtml(WIRESHARK.example)}</div></div>
    <div class="ws-block"><h3>Beginner Tips</h3><ul class="ws-tips">${WIRESHARK.tips.map(t => `<li>${t}</li>`).join('')}</ul></div>
  `
}

/* ============================================================
   Quiz
   ============================================================ */
function buildQuiz() {
  const body = $('#quiz-body')
  body.innerHTML = `<button class="btn primary" id="quiz-start">Start Quiz</button><div id="quiz-area"></div>`
  $('#quiz-start').addEventListener('click', renderQuiz)
}

function renderQuiz() {
  quizAnswered = []
  const area = $('#quiz-area')
  area.innerHTML = ''
  QUIZ.forEach((item, i) => {
    const q = el('div', 'quiz-q')
    q.innerHTML = `<h4>${i + 1}. ${item.q}</h4>`
    item.opts.forEach((opt, j) => {
      const b = el('button', 'quiz-opt', opt)
      b.addEventListener('click', () => answerQ(q, b, item, j))
      q.appendChild(b)
    })
    area.appendChild(q)
  })
  const score = el('div', 'quiz-score', '')
  score.id = 'quiz-score'
  area.appendChild(score)
  $('#quiz-start').textContent = 'Restart Quiz'
}

function answerQ(q, btn, item, j) {
  if (q.dataset.answered) return
  q.dataset.answered = '1'
  const opts = $$('.quiz-opt', q)
  opts.forEach((o, k) => {
    o.disabled = true
    if (k === item.a) o.classList.add('correct')
    if (k === j && j !== item.a) o.classList.add('wrong')
  })
  quizAnswered.push(j === item.a ? 1 : 0)
  updateQuizScore()
}

function updateQuizScore() {
  const score = $('#quiz-score')
  if (!score) return
  const correct = quizAnswered.filter(Boolean).length
  const total = QUIZ.length
  if (quizAnswered.length < total) {
    score.className = 'quiz-score'
    score.textContent = `Answered ${quizAnswered.length}/${total} — ${correct} correct so far`
    return
  }
  const pct = Math.round((correct / total) * 100)
  score.className = 'quiz-score ' + (pct >= 70 ? 'good' : pct >= 40 ? 'mid' : 'bad')
  score.textContent = `Final Score: ${correct}/${total} (${pct}%) — ${pct >= 70 ? 'Excellent!' : pct >= 40 ? 'Keep practicing' : 'Review the protocols'}`
  notify(`Quiz complete: ${correct}/${total}`, pct >= 70 ? 'ok' : 'warn')
}

/* ============================================================
   Charts (pure canvas)
   ============================================================ */
function drawCharts() {
  drawBar()
  drawPie()
  drawLine()
}

function chartBase(canvas, h) {
  const ctx = canvas.getContext('2d')
  const dpr = window.devicePixelRatio || 1
  const w = canvas.clientWidth || canvas.width
  const hh = h || canvas.clientHeight || canvas.height
  canvas.width = w * dpr
  canvas.height = hh * dpr
  ctx.scale(dpr, dpr)
  return { ctx, w, h: hh }
}

function themeColors() {
  const dark = !document.body.classList.contains('light')
  return {
    text: dark ? '#8aa3c4' : '#475569',
    grid: dark ? 'rgba(80,170,255,0.1)' : 'rgba(30,64,110,0.1)',
    accent: '#2dd4bf', accent2: '#38bdf8'
  }
}

function drawBar() {
  const canvas = $('#chart-bar')
  if (!canvas) return
  const { ctx, w, h } = chartBase(canvas, 300)
  const c = themeColors()
  ctx.clearRect(0, 0, w, h)
  const data = [
    { label: 'HTTP', v: 28, color: '#38bdf8' },
    { label: 'HTTPS', v: 42, color: '#34d399' },
    { label: 'DNS', v: 18, color: '#fbbf24' },
    { label: 'TCP', v: 55, color: '#2dd4bf' },
    { label: 'UDP', v: 30, color: '#a78bfa' },
    { label: 'SSH', v: 12, color: '#f472b6' },
    { label: 'FTP', v: 8, color: '#fb923c' }
  ]
  const pad = 40, bw = (w - pad * 2) / data.length
  const max = Math.max(...data.map(d => d.v)) * 1.15
  // grid
  ctx.strokeStyle = c.grid; ctx.fillStyle = c.text; ctx.font = '11px sans-serif'
  for (let i = 0; i <= 4; i++) {
    const y = pad + ((h - pad * 2) / 4) * i
    ctx.beginPath(); ctx.moveTo(pad, y); ctx.lineTo(w - pad, y); ctx.stroke()
    ctx.fillText(Math.round(max - (max / 4) * i), 6, y + 3)
  }
  // bars
  data.forEach((d, i) => {
    const bh = ((h - pad * 2) * d.v) / max
    const x = pad + i * bw + bw * 0.2
    const y = h - pad - bh
    const grd = ctx.createLinearGradient(0, y, 0, h - pad)
    grd.addColorStop(0, d.color); grd.addColorStop(1, 'rgba(45,212,191,0.2)')
    ctx.fillStyle = grd
    ctx.fillRect(x, y, bw * 0.6, bh)
    ctx.fillStyle = c.text
    ctx.fillText(d.label, x + 2, h - pad + 16)
    ctx.fillText(d.v, x + 2, y - 5)
  })
}

function drawPie() {
  const canvas = $('#chart-pie')
  if (!canvas) return
  const { ctx, w, h } = chartBase(canvas, 300)
  const c = themeColors()
  ctx.clearRect(0, 0, w, h)
  const data = [
    { label: 'TCP', v: 45, color: '#2dd4bf' },
    { label: 'UDP', v: 25, color: '#38bdf8' },
    { label: 'HTTP', v: 15, color: '#fbbf24' },
    { label: 'DNS', v: 10, color: '#a78bfa' },
    { label: 'Other', v: 5, color: '#f472b6' }
  ]
  const total = data.reduce((s, d) => s + d.v, 0)
  const cx = w / 2, cy = h / 2, r = Math.min(w, h) / 2 - 30
  let start = -Math.PI / 2
  data.forEach(d => {
    const ang = (d.v / total) * Math.PI * 2
    ctx.beginPath()
    ctx.moveTo(cx, cy)
    ctx.arc(cx, cy, r, start, start + ang)
    ctx.closePath()
    ctx.fillStyle = d.color
    ctx.fill()
    start += ang
  })
  // donut hole
  ctx.beginPath(); ctx.arc(cx, cy, r * 0.55, 0, Math.PI * 2); ctx.fillStyle = getBg(); ctx.fill()
  ctx.fillStyle = c.text; ctx.font = 'bold 13px sans-serif'; ctx.textAlign = 'center'
  ctx.fillText('Traffic', cx, cy - 4); ctx.fillText('Mix', cx, cy + 12)
  ctx.textAlign = 'left'
  // legend
  let ly = 20
  data.forEach(d => {
    ctx.fillStyle = d.color; ctx.fillRect(w - 110, ly, 12, 12)
    ctx.fillStyle = c.text; ctx.fillText(`${d.label} (${d.v}%)`, w - 92, ly + 10)
    ly += 20
  })
}

function getBg() { return document.body.classList.contains('light') ? '#f8fafc' : '#0a1322' }

function drawLine() {
  const canvas = $('#chart-line')
  if (!canvas) return
  const { ctx, w, h } = chartBase(canvas, 300)
  const c = themeColors()
  ctx.clearRect(0, 0, w, h)
  const hours = 24
  const data = Array.from({ length: hours }, (_, i) => {
    const base = 40 + Math.sin(i / 3) * 25
    return Math.max(5, Math.round(base + rand(-10, 10)))
  })
  const pad = 40
  const max = Math.max(...data) * 1.15
  // grid
  ctx.strokeStyle = c.grid; ctx.fillStyle = c.text; ctx.font = '11px sans-serif'
  for (let i = 0; i <= 4; i++) {
    const y = pad + ((h - pad * 2) / 4) * i
    ctx.beginPath(); ctx.moveTo(pad, y); ctx.lineTo(w - pad, y); ctx.stroke()
    ctx.fillText(Math.round(max - (max / 4) * i), 6, y + 3)
  }
  // x labels
  for (let i = 0; i < hours; i += 4) {
    const x = pad + ((w - pad * 2) / (hours - 1)) * i
    ctx.fillText(i + 'h', x - 6, h - pad + 16)
  }
  // area + line
  const px = i => pad + ((w - pad * 2) / (hours - 1)) * i
  const py = v => h - pad - ((h - pad * 2) * v) / max
  ctx.beginPath()
  ctx.moveTo(px(0), py(data[0]))
  data.forEach((v, i) => ctx.lineTo(px(i), py(v)))
  // area
  ctx.lineTo(px(hours - 1), h - pad)
  ctx.lineTo(px(0), h - pad)
  ctx.closePath()
  const grd = ctx.createLinearGradient(0, 0, 0, h)
  grd.addColorStop(0, 'rgba(45,212,191,0.4)')
  grd.addColorStop(1, 'rgba(45,212,191,0)')
  ctx.fillStyle = grd; ctx.fill()
  // line
  ctx.beginPath()
  ctx.moveTo(px(0), py(data[0]))
  data.forEach((v, i) => ctx.lineTo(px(i), py(v)))
  ctx.strokeStyle = c.accent; ctx.lineWidth = 2; ctx.stroke()
  // points
  ctx.fillStyle = c.accent2
  data.forEach((v, i) => { ctx.beginPath(); ctx.arc(px(i), py(v), 2.5, 0, Math.PI * 2); ctx.fill() })
}

/* ============================================================
   Tools
   ============================================================ */
function bindTools() {
  $('#tool-ip').addEventListener('click', () => {
    const ip = randIP()
    $('#tool-output').textContent = `IP: ${ip}`
    navigator.clipboard.writeText(ip).then(() => notify(`IP generated: ${ip}`, 'info')).catch(() => {})
  })
  $('#tool-mac').addEventListener('click', () => {
    const mac = randMAC()
    $('#tool-output').textContent = `MAC: ${mac}`
    navigator.clipboard.writeText(mac).then(() => notify(`MAC generated: ${mac}`, 'info')).catch(() => {})
  })
  $('#tool-copy').addEventListener('click', () => {
    const list = PROTOCOLS.map(p => `${p.name} (${p.full}) — Port ${p.port} — ${p.secure ? 'Secure' : 'Insecure'}`).join('\n')
    navigator.clipboard.writeText(list).then(() => notify('Protocol list copied to clipboard', 'ok')).catch(() => notify('Copy failed', 'bad'))
  })
}

/* ============================================================
   Theme toggle
   ============================================================ */
function bindTheme() {
  $('#theme-toggle').addEventListener('click', () => {
    document.body.classList.toggle('light')
    const light = document.body.classList.contains('light')
    $('#theme-icon').textContent = light ? '☀️' : '🌙'
    drawCharts()
    notify(`Switched to ${light ? 'light' : 'dark'} mode`, 'info')
  })
}

/* ============================================================
   Mobile sidebar
   ============================================================ */
function bindSidebar() {
  $('#menu-btn').addEventListener('click', () => {
    $('#sidebar').classList.add('open')
    $('#overlay').classList.add('show')
  })
  $('#overlay').addEventListener('click', closeSidebar)
}
function closeSidebar() {
  $('#sidebar').classList.remove('open')
  $('#overlay').classList.remove('show')
}

/* ============================================================
   Animated background (matrix-ish)
   ============================================================ */
function startBgCanvas() {
  const canvas = $('#bg-canvas')
  if (!canvas) return
  const ctx = canvas.getContext('2d')
  let w, h, cols, drops
  const chars = '01ABCDEF<>{}[]/\\#$*+:=TCPUDPHTTPDNSARP'
  const fs = 14
  function resize() {
    w = canvas.width = window.innerWidth
    h = canvas.height = window.innerHeight
    cols = Math.floor(w / fs)
    drops = Array(cols).fill(1)
  }
  resize()
  window.addEventListener('resize', resize)
  function draw() {
    ctx.fillStyle = document.body.classList.contains('light') ? 'rgba(238,242,247,0.08)' : 'rgba(6,11,20,0.09)'
    ctx.fillRect(0, 0, w, h)
    ctx.fillStyle = document.body.classList.contains('light') ? 'rgba(30,64,110,0.25)' : 'rgba(45,212,191,0.35)'
    ctx.font = fs + 'px monospace'
    for (let i = 0; i < drops.length; i++) {
      const ch = chars[Math.floor(Math.random() * chars.length)]
      ctx.fillText(ch, i * fs, drops[i] * fs)
      if (drops[i] * fs > h && Math.random() > 0.975) drops[i] = 0
      drops[i]++
    }
    requestAnimationFrame(draw)
  }
  draw()
}

/* ============================================================
   Bind all controls
   ============================================================ */
function bindControls() {
  bindAnalyzer()
  bindTools()
  bindTheme()
  bindSidebar()
  $('#hs-play').addEventListener('click', playHandshake)
  $('#hs-reset').addEventListener('click', resetHandshake)
  startBgCanvas()
}

/* ---------- Boot ---------- */
document.addEventListener('DOMContentLoaded', init)
