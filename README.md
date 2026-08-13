# Network Protocol Hunt 🛡️

An interactive cybersecurity dashboard that teaches beginners about network protocols while simulating packet analysis similar to Wireshark. Built with **pure HTML, CSS, and JavaScript** — no frameworks, no backend, no database. Works fully offline.

![Dark cybersecurity theme](https://img.shields.io/badge/theme-cybersecurity-0a1322?style=flat-square)
![No frameworks](https://img.shields.io/badge/frameworks-none-2dd4bf?style=flat-square)
![Offline ready](https://img.shields.io/badge/offline-ready-34d399?style=flat-square)

---

## Project Overview

**Network Protocol Hunt** is a browser-based cybersecurity monitoring dashboard designed to look and feel like a real network security tool. It helps beginners learn how network protocols work, understand the OSI model, visualize the TCP handshake, run a simulated packet capture, and test their knowledge with an interactive quiz — all in a single, polished interface.

The project is suitable for a GitHub portfolio and demonstrates modern frontend design, animations, and data visualization using only vanilla web technologies.

---

## Features

### 1. Home Dashboard
- Dark cybersecurity theme with animated matrix-style background
- Glassmorphism cards and panels
- Sidebar navigation with smooth view transitions
- Live digital clock
- Network status indicator (pulsing dot)
- Live network health ring
- Auto-updating protocol statistics

### 2. Network Protocol Explorer
Detailed, filterable cards for **14 protocols**. Click any protocol to reveal:
- Full form, OSI & TCP/IP layer, default port
- Secure / insecure badge
- Protocol type and description
- Real-world uses, advantages, disadvantages
- Security risks and prevention methods
- Example packet capture
- Interesting facts

### 3. Protocol Comparison
Interactive color-coded comparison tables:
- HTTP vs HTTPS
- TCP vs UDP
- FTP vs SFTP
- POP3 vs IMAP
- IPv4 vs IPv6

Differences are highlighted with green (advantage), red (disadvantage), and neutral colors.

### 4. OSI Model Visualizer
Interactive 7-layer OSI stack. Click any layer to see:
- Layer name and number
- Functions
- Devices used
- Related protocols
- A real-world example

### 5. TCP Three-Way Handshake Animation
Animated packet flow showing:
- Client → SYN
- Server → SYN-ACK
- Client → ACK

With step-by-step explanations and a written description of how the handshake works.

### 6. Packet Analyzer Simulation
A Wireshark-like packet capture table with columns:
- Time, Source IP, Destination IP, Protocol, Port, Packet Size, Status

Controls:
- **Start Scan** — generates random packets continuously
- **Stop Scan** — halts capture
- **Clear** — empties the table
- **Copy Packet** — copies the latest packet to clipboard
- **Export Packets** — downloads all captured packets as a CSV file

### 7. Search & Filter
- Search protocols by name or full form with live suggestions
- Filter protocols by secure/insecure and by OSI layer
- Search captured packets by IP address or protocol
- Filter captured packets by protocol

### 8. Protocol Statistics
Live, auto-updating stat cards:
- Total Packets, TCP Packets, UDP Packets, HTTP Requests, DNS Queries
- Active Connections
- Network Health (animated ring)

### 9. Network Topology
Animated SVG topology showing:
- Internet → Router → Firewall → Switch → Server & Client PCs

Packets continuously animate along the links between devices.

### 10. Wireshark Learning Section
Beginner-friendly guide covering:
- What Wireshark is
- Why packet capture is useful
- Common display filters
- Packet structure
- Example analysis
- Beginner tips

### 11. Cybersecurity Tips
Every protocol detail card includes:
- Common attacks
- Best security practices
- Recommended secure alternatives

### 12. Interactive Quiz
10 multiple-choice questions about networking and protocols. Instant feedback with correct/wrong highlighting and a final score with a performance message.

### 13. Dashboard Charts
Built with **pure canvas JavaScript** (no chart libraries):
- Protocol Usage — bar chart
- Traffic Distribution — donut/pie chart
- Hourly Network Activity — line/area chart

### 14. Extra Features
- Notification panel (toast messages)
- Dark / Light mode toggle
- Loading animation on startup
- Search suggestions
- Copy protocol details to clipboard
- Random IP generator
- Random MAC address generator
- Fully responsive mobile design
- Smooth transitions and hover animations
- Works offline (no external dependencies)

---

## Technologies Used

| Technology | Purpose |
|------------|---------|
| HTML5 | Semantic structure and layout |
| CSS3 | Styling, glassmorphism, animations, responsive design |
| JavaScript (ES Modules) | All interactivity, data, charts, animations |
| Canvas API | Animated background and custom charts |
| SVG | Network topology and packet animations |
| Vite | Dev server and build tool (optional) |

**No frameworks. No backend. No database. No external chart libraries.**

---

## Folder Structure

```
Network-Protocol-Hunt/
│
├── index.html          # Main HTML structure (all 14 sections)
├── style.css           # Dark cyber theme, glassmorphism, responsive styles
├── main.js             # All JavaScript logic, protocol data, charts, animations
├── README.md           # This file
└── assets/
    ├── images/         # Screenshots and images
    └── icons/          # Custom icons (optional)
```

---

## Supported Protocols

| Protocol | Full Form | Port | Layer | Secure |
|----------|-----------|------|-------|--------|
| HTTP | HyperText Transfer Protocol | 80 | Application | No |
| HTTPS | HyperText Transfer Protocol Secure | 443 | Application | Yes |
| FTP | File Transfer Protocol | 21 | Application | No |
| SSH | Secure Shell | 22 | Application | Yes |
| DNS | Domain Name System | 53 | Application | No |
| DHCP | Dynamic Host Configuration Protocol | 67 | Application | No |
| TCP | Transmission Control Protocol | Various | Transport | — |
| UDP | User Datagram Protocol | Various | Transport | — |
| ICMP | Internet Control Message Protocol | N/A | Internet | — |
| SMTP | Simple Mail Transfer Protocol | 25 | Application | No |
| POP3 | Post Office Protocol v3 | 110 | Application | No |
| IMAP | Internet Message Access Protocol | 143 | Application | No |
| Telnet | Teletype Network | 23 | Application | No |
| ARP | Address Resolution Protocol | N/A | Network Access | — |

---

## OSI Model Overview

| Layer | Name | Example Protocols | Example Devices |
|-------|------|-------------------|-----------------|
| 7 | Application | HTTP, HTTPS, FTP, SMTP, DNS | Browsers, email clients |
| 6 | Presentation | TLS/SSL, JPEG, ASCII | Gateways |
| 5 | Session | NetBIOS, RPC | Session managers |
| 4 | Transport | TCP, UDP | Firewalls, load balancers |
| 3 | Network | IP, ICMP, IPSec | Routers |
| 2 | Data Link | Ethernet, ARP, PPP | Switches, bridges |
| 1 | Physical | Ethernet PHY, Wi-Fi PHY | Cables, hubs |

---

## Wireshark Simulation

The **Packet Analyzer** section simulates a Wireshark-style capture:

- Click **Start Scan** to begin generating random network packets in real time.
- Each packet includes a timestamp, source/destination IP, protocol, port, size, and a status (OK / Warning / Blocked).
- Use the search box to filter by IP address or protocol.
- Use the protocol dropdown to filter by a specific protocol.
- Click **Copy Packet** to copy the latest packet, or **Export Packets** to download all captured packets as a CSV file.
- Click **Stop Scan** to halt capture, or **Clear** to reset the table.

The Wireshark 101 section also explains common display filters and packet structure for beginners learning real packet analysis.

---

## Screenshots Section

> Add your screenshots here. Recommended captures:
>
> 1. Dashboard with animated background and stat cards
> 2. Protocol Explorer with detail panel open
> 3. OSI Model Visualizer with a layer selected
> 4. TCP Handshake animation in progress
> 5. Packet Analyzer mid-scan
> 6. Network Topology with animated packets
> 7. Dashboard Charts (bar, pie, line)
> 8. Interactive Quiz with answers revealed

Place image files in `assets/images/` and reference them here:

```
![Dashboard](assets/images/dashboard.png)
![Protocols](assets/images/protocols.png)
```

---

## Future Improvements

- Add more protocols (SNMP, NTP, LDAP, SIP, RTP)
- Real packet capture using the browser's experimental WebRTC/Pcap APIs
- Save quiz scores and settings in localStorage
- Export charts as images
- Add a "deep packet inspection" mini-game
- Multi-language support
- Dark theme color customization
- Packet replay and timeline scrubbing
- Simulated intrusion detection alerts

---

## Learning Outcomes

After exploring this dashboard, a beginner will understand:

- What network protocols are and how they differ
- The OSI and TCP/IP layer models
- How the TCP three-way handshake establishes connections
- The difference between secure and insecure protocols
- How packet capture tools like Wireshark work
- Common network attacks and how to prevent them
- How to read and filter captured network traffic
- How to visualize network data with custom charts

---

## Author Information

**Your Name**
- GitHub: [your-username](https://github.com/your-username)
- Project: Network Protocol Hunt

> Replace with your details before publishing.

---

## License

This project is open source and available under the MIT License.
