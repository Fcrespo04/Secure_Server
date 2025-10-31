# Secure Server Project 

A practical **Linux server hardening** project designed for academic evaluation and real‑world lab usage.  
It demonstrates how to expose a Linux web server to the Internet **securely** by combining a **deny‑by‑default firewall (iptables)**, **SSH hardening + Fail2Ban**, **sshttp multiplexing** (sharing TCP/443 between HTTPS and SSH), **DNS over TLS**, and a **WordPress** stack behind **Nginx** with **HTTP/2** and optional **HTTP/3 (QUIC)**.

> **Report language**  
> The full academic report is included and is written in **Portuguese**.  
> This README provides an English overview and usage guide for the GitHub audience.

---

## Features

- **Firewall (iptables)**
  - **Deny‑by‑default** policies for INPUT/OUTPUT/FORWARD
  - Stateful rules, logging (rate‑limited), and **flood protection** (ICMP/UDP/TCP)
  - Explicit **IN** allowances: SSH (TCP/22 and via sshttp on TCP/443), HTTPS (TCP/443), HTTP/3 (UDP/443, optional), ICMP (rate‑limited)
  - Explicit **OUT** allowances: DNS(53/udp,tcp), **DoT(853/tcp)**, SSH, Git(9418/tcp or 443/tcp), Docker pulls (443/tcp), whois(43/tcp), HTTP/HTTPS

- **SSH Hardening**
  - Keys only (**Ed25519**), `PasswordAuthentication no`, `PermitRootLogin no`, `MaxAuthTries` limited
  - **Fail2Ban** jail for `sshd` to mitigate brute‑force attacks

- **sshttp Multiplexing**
  - Shares **TCP/443** between **HTTPS and SSH**, useful where only 443 is open externally
  - Optional mapping for **TCP/80** (HTTP)

- **DNS over TLS (DoT)**
  - Encrypted outbound DNS via `systemd-resolved`

- **Web Stack**
  - **Nginx** with HTTP/2 (and optional HTTP/3/QUIC)
  - **PHP** + **MySQL/MariaDB**
  - **WordPress** behind TLS with **Let’s Encrypt** (ECDSA certificates)

---


## Prerequisites

- Ubuntu Server (or another Debian‑based distro)
- `sudo` privileges
- Public DNS name (optional, recommended for HTTPS)

---

## Quick Start (Lab/Demo)

> **Important**: Replace placeholders and review all rules before running in your environment.

1) **Apply the firewall**
```bash
sudo bash ./firewall/firewall.sh
```

2) **Enable services (examples)**
```bash
# If you use the provided systemd units
sudo systemctl enable --now sshttpd-443.service
sudo systemctl enable --now sshttpd-80.service

# Ensure nginx, php-fpm, and mysql/mariadb are installed and running if deploying WordPress
```

3) **Basic validation**
```bash
# Check inbound ports
nmap -Pn -p 22,80,443 <SERVER_IP>

# HTTPS + HTTP/2
curl -I --http2 https://<YOUR_DOMAIN>

# (Optional) HTTP/3 / QUIC — requires nginx built with QUIC and UDP/443 open
nmap -sU -p443 <SERVER_IP>
# curl --http3 -I https://<YOUR_DOMAIN>   # if supported by curl/nginx
```

4) **Outbound (egress) checks**
```bash
dig @1.1.1.1 example.com +short   # DNS
# DoT (basic connectivity)
nc -zv 1.1.1.1 853
whois example.com | head
git ls-remote https://github.com/kelseyhightower/helloworld
```

---

## Configuration Notes

- **SSH**: use **Ed25519** keys; disable passwords; keep **TCP/22** and enable SSH over **TCP/443** via `sshttp` if needed.
- **Fail2Ban**: enable the `sshd` jail; optional WordPress jail (via Snort or access‑log filters), adjust `bantime`, `findtime`, `maxretry`.
- **Firewall**: verify the interface name (e.g., `ens33`, `eth0`) and adapt variables accordingly; keep logs rate‑limited.
- **TLS**: obtain **ECDSA** certificates with Let’s Encrypt (`certbot`) and configure auto‑renew (systemd timer/cron).
- **HTTP/3**: only open **UDP/443** if Nginx is built/configured with QUIC and you intend to serve HTTP/3.

---

## Testing & Validation

- **Inbound**: port scanning (`nmap`), protocol checks (HTTP/2, HTTP/3), SSH over 22/443.
- **Flood limits**: controlled tests with `hping3` to verify ICMP/UDP/TCP thresholds.
- **Outbound**: DNS/DoT, whois, Git, Docker pulls, HTTP/HTTPS.

