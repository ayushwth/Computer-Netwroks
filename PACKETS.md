# Test Packets Reference

## Packet Definitions

**a.txt** - Normal (Benign HTTP Request)
```
GET /index.html HTTP/1.1
```
Expected Classification: NORMAL

---

**b.txt** - R2L (Remote to Local - SQL Injection)
```
SELECT * FROM users WHERE id=1
```
Expected Classification: R2L
Attack Type: SQL Injection

---

**c.txt** - Probe (Reconnaissance - Port Scan)
```
NMAP -sS 192.168.1.0/24
```
Expected Classification: PROBE
Attack Type: Network Scan / Reconnaissance

---

**d.txt** - DoS (Denial of Service)
```
SYN flood 192.168.1.5:80
```
Expected Classification: DOS
Attack Type: SYN Flood Attack

---

**e.txt** - R2L (Remote to Local - Telnet)
```
telnet admin password123
```
Expected Classification: R2L
Attack Type: Weak Authentication / Remote Access

---

**f.txt** - U2R (User to Root - Privilege Escalation)
```
sudo privilege escalation exploit
```
Expected Classification: U2R
Attack Type: Local Privilege Escalation

---

## How to Use

### Analyze all 6 packets:
```bash
.\run_packets.ps1
```

### Analyze with table format:
```bash
.\run_packets.ps1 --table
```

### Export to CSV and JSON:
```bash
.\run_packets.ps1 --all
```

### Analyze individually:
```bash
python analyze.py "GET /index.html HTTP/1.1"
python analyze.py "SELECT * FROM users WHERE id=1" --table
python analyze.py "NMAP -sS 192.168.1.0/24" --csv
```

### Read from files:
```bash
Get-Content a.txt | % { python analyze.py $_ }
```

---

## Attack Type Legend

| Code | Attack Type | Description |
|------|-------------|-------------|
| **Normal** | Benign Traffic | Legitimate network activity (HTTP, DNS, SSH) |
| **DoS** | Denial of Service | Attacks to disrupt service (floods, overwhelming requests) |
| **Probe** | Reconnaissance | Network scanning and mapping (NMAP, port scans) |
| **R2L** | Remote to Local | Unauthorized remote access (SQL injection, weak auth) |
| **U2R** | User to Root | Local privilege escalation attacks |

