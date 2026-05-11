# 🔐 SSH Traffic Analysis + Shodan Intelligence
### CEH Journey — Week 3 | Assessment 3

![Status](https://img.shields.io/badge/Status-Complete-brightgreen?style=flat-square)
![Tools](https://img.shields.io/badge/Tools-Wireshark_|_Cisco_IOS_|_Shodan_|_Amass-blue?style=flat-square)
![Level](https://img.shields.io/badge/Level-Intermediate-yellow?style=flat-square)
![Python](https://img.shields.io/badge/Python-3.8+-blue?style=flat-square)

> ⚠️ All work performed in a controlled lab environment. Shodan searches used publicly available data only. No unauthorized access was attempted.

---

## 📌 What This Project Covers

Three things in one assessment:

```
PART 1 → Configure Cisco router as SSH server
          Capture + analyze SSH traffic in Wireshark
          
PART 2 → OSINT reconnaissance on Xiaomi
          Subdomain enumeration, tech stack, CDN, WAF
          
PART 3 → Shodan deep searches
          Find exposed webcams, printers, databases,
          IoT devices, and vulnerable servers globally
```

---

## 🗺️ Lab Topology

```
┌─────────────────────────────────────────────────────┐
│                  VMNet1 (150.1.7.0/24)              │
│                                                     │
│  ┌─────────────┐              ┌──────────────────┐  │
│  │  Kali Linux │◄────SSH─────►│  Cisco Router R1 │  │
│  │ 150.1.7.101 │              │   150.1.7.103    │  │
│  └─────────────┘              └──────────────────┘  │
│         │                                           │
│    [Wireshark]                                      │
│    Capturing SSH traffic on eth0                    │
└─────────────────────────────────────────────────────┘
```

---

## 🛠️ Tools Used

| Tool | Purpose | Install |
|------|---------|---------|
| **Cisco IOS** | Router SSH server config | — (EVE-NG lab) |
| **Kali Linux** | SSH client machine | — |
| **Wireshark** | SSH traffic capture | `sudo apt install wireshark` |
| **Amass** | Xiaomi subdomain enumeration | `sudo apt install amass` |
| **theHarvester** | OSINT data collection | `sudo apt install theharvester` |
| **Shodan** | Exposed device discovery | `pip install shodan` |

---

## PART 1 — SSH Configuration & Traffic Analysis

### Cisco Router Configuration

```cisco
! Step 1 — Set hostname and domain name
Router> enable
Router# configure terminal
R1(config)# hostname R1
R1(config)# ip domain-name ccie.com

! Step 2 — Generate RSA keys (2048-bit)
R1(config)# crypto key generate rsa exportable modulus 2048
! Output: Generating 2048 bit RSA keys...
! [OK] elapsed time was 2 seconds

! Step 3 — Enable SSH version 2 only
R1(config)# ip ssh version 2
! Log: %SSH-5-ENABLED: SSH 2.0 has been enabled

! Step 4 — Create local admin user
R1(config)# username admin privilege 15 password 0 corvit

! Step 5 — Configure VTY lines to use SSH only
R1(config)# line vty 0 4
R1(config-line)# transport input ssh
R1(config-line)# login local
R1(config-line)# exit
```

### Connecting from Kali Linux

```bash
# Enable legacy algorithms for older Cisco IOS compatibility
sudo nano /etc/ssh/ssh_config
# Add this line:
# KexAlgorithms +diffie-hellman-group1-sha1

# Connect to Cisco router via SSH
ssh admin@150.1.7.103
# Password: corvit
```

### Wireshark — What SSH Traffic Reveals

```
CAPTURE FILTER: tcp port 22

PACKET BREAKDOWN:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Packet 1-3   → TCP Three-Way Handshake
               SYN → SYN-ACK → ACK

Packet 4     → SSH Banner Exchange
               Client: SSH-2.0-OpenSSH_9.2p1 Debian
               Server: SSH-2.0-Cisco-1.25

Packet 5-15  → Key Exchange (Kex Init)
               Algorithm : curve25519-sha256
               Cipher    : aes256-ctr
               MAC       : hmac-sha2-256

Packet 16+   → Encrypted Session
               All data from here is ENCRYPTED ✓

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
KEY INSIGHT:
Even though the session is encrypted,
Wireshark reveals:
→ Server software version
→ Cipher negotiation
→ Authentication success/failure
→ Session timing patterns
Encryption hides the CONTENT.
It does NOT hide the BEHAVIOR.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

### Security Observations

| Finding | Risk | Fix |
|---------|------|-----|
| SSH version visible in banner | Low | Suppress with `ip ssh version 2` |
| Key exchange algorithm visible | Low | Use only curve25519 |
| Old cipher negotiation attempted | Medium | Disable legacy ciphers |
| Timing patterns observable | Medium | Implement rate limiting |

---

## PART 2 — OSINT on Xiaomi

### Findings Summary

| Field | Information |
|-------|------------|
| **Company** | Xiaomi Corporation |
| **Products** | Mobiles, Computers, IoT, Electric Vehicles |
| **Website** | www.mi.com |
| **IP Address** | 96.16.53.139 |
| **Hosting** | Netherlands |
| **Domain Age** | ~27 years |
| **Technologies** | WordPress, PHP, JavaScript |
| **Load Balancer** | Akamai |
| **CDN** | Akamai + Cloudflare |
| **Subdomains** | 2,045 discovered |

### Subdomain Enumeration Commands

```bash
# Tool 1 — Amass
amass enum -d mi.com -o xiaomi_subs.txt

# Tool 2 — theHarvester
theHarvester -d mi.com -b google,bing,linkedin -l 200

# Results: 2,045 subdomains discovered
```

### Intelligence Mind Map
```
                        XIAOMI
                          │
        ┌─────────────────┼──────────────────┐
        │                 │                  │
   Products           Technologies        Website
   ────────           ────────────        ───────
   • Mobiles          • WordPress         • www.mi.com
   • Computers        • PHP               • IP: 96.16.53.139
   • IoT devices      • JavaScript        • Netherlands
   • EV cars                              • Age: 27 years
                          │
                    Infrastructure
                    ──────────────
                    CDN: Akamai + Cloudflare
                    LB : Akamai
                    Subdomains: 2,045
```

---

## PART 3 — Shodan Intelligence Searches

### Search Queries & Results

| Shodan Query | Results | What It Finds |
|-------------|---------|---------------|
| `apache port:8080 city:Tokyo` | 56,963 | Apache servers in Tokyo |
| `product:"nginx" country:CA` | 2,310,417 | Nginx in Canada |
| `product:"Microsoft-IIS" country:IN` | 177,724 | IIS servers India |
| `geo:51.5074,-0.1278` | 29,552,359 | Devices near London |
| `port:445 state:CA os:"Windows"` | 42,585 | SMB open California |
| `port:21 country:KR os:"Linux"` | 9 | FTP servers South Korea |
| `product:"PostgreSQL" version:"12.5" country:FR` | 81 | PostgreSQL France |
| `ssl.cert.expired:true org:"Jazz Telecom"` | 7 | Expired certs |
| `title:"Yawcam"` | 275 | Exposed webcams |
| `title:"webcamXP"` | 86 | Exposed webcams |
| `product:"IP Webcam"` | 722 | Android IP webcams |
| `title:"DVR Login"` | 2,197 | Security DVRs |
| `product:"HP Printer"` | 17,099 | Exposed HP printers |
| `product:"Xerox"` | 704 | Exposed Xerox devices |
| `port:7000 "AirPlay"` | 33,372 | Apple AirPlay devices |
| `port:8008 "Chromecast"` | 22,111 | Smart TVs |
| `title:"OctoPrint"` | 1,929 | 3D printer controllers |
| `port:21 "Anonymous login allowed"` | 7 | FTP anonymous login |

### The Scary Reality
```
What Shodan found — all publicly accessible:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
• Thousands of webcams with zero authentication
• Millions of servers with known software versions
• Hundreds of printers directly on the internet
• Databases with no password protection
• Smart home devices exposed globally
• Industrial systems publicly accessible

Every device on the internet is indexed
by Shodan within minutes of going online.
Security through obscurity does not work.
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
```

---

## 🚀 Shodan Searcher Script — Usage Guide

### Installation

```bash
# Clone the repo
git clone https://github.com/Mianowaisraza/03-ssh-traffic-analysis
cd 03-ssh-traffic-analysis

# Install Shodan library
pip install shodan

# Get free API key at: https://account.shodan.io
# Then initialize:
shodan init YOUR_API_KEY
```

### Basic Usage

```bash
# Run a custom query
python3 shodan_searcher.py --query "apache port:8080 city:Tokyo"

# Use a built-in preset
python3 shodan_searcher.py --preset webcams
python3 shodan_searcher.py --preset printers
python3 shodan_searcher.py --preset iot
python3 shodan_searcher.py --preset databases
python3 shodan_searcher.py --preset servers
python3 shodan_searcher.py --preset vulnerable
python3 shodan_searcher.py --preset pakistan

# See all available presets
python3 shodan_searcher.py --list-presets

# Save results to file
python3 shodan_searcher.py --preset webcams --output results.txt

# Run ALL presets at once
python3 shodan_searcher.py --preset all --output full_report.txt
```

### No API Key? Use Manual Mode

```bash
# Shows all queries to run manually on shodan.io
python3 shodan_searcher.py --preset webcams --manual
python3 shodan_searcher.py --preset all --manual
```

> ⚠️ Manual mode requires no API key.
> It prints all queries so you can run them
> directly on https://shodan.io

### Available Presets

| Preset | Description | Queries |
|--------|-------------|---------|
| `webcams` | Exposed webcams and DVRs | 5 queries |
| `printers` | Internet-exposed printers | 5 queries |
| `iot` | Smart home and IoT devices | 5 queries |
| `databases` | Exposed databases | 5 queries |
| `servers` | Web servers by type/location | 5 queries |
| `vulnerable` | Potentially vulnerable systems | 5 queries |
| `pakistan` | Pakistani internet security overview | 5 queries |
| `all` | Run every preset | 35 queries |

### Troubleshooting

```bash
# Shodan not installed
pip install shodan

# API key issues
shodan init YOUR_API_KEY
export SHODAN_API_KEY=your_key_here

# Some queries need paid plan
# Free plan: 1 credit per search, 100 credits/month
# Get free key: https://account.shodan.io
```

---

## 💡 What I Learned

- SSH encryption hides content but NOT metadata — version, cipher, timing visible in Wireshark
- 2,045 subdomains on one domain means 2,045 potential entry points
- Shodan indexes every internet-connected device within minutes of it going online
- Thousands of webcams, printers and IoT devices have zero authentication in 2025
- Understanding attacker tools (Shodan) makes you a better defender

---

## 🔗 Connect

**Muhammad Owais Raza**
- GitHub: [Mianowaisraza](https://github.com/Mianowaisraza)
- LinkedIn: [muhammad-owais-raza](https://www.linkedin.com/in/muhammad-owais-raza-8693753a7)

---

*⚠️ All testing performed in controlled lab environments.
Shodan searches use only publicly available indexed data.*
