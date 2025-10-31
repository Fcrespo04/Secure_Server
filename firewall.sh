#!/bin/bash

#iptables init
IPT=/sbin/iptables

#default policies def
echo "Omission politics - DENY all"

$IPT -P INPUT DROP
$IPT -P OUTPUT DROP
$IPT -P FORWARD DROP


echo "Delete all the existing rules"
$IPT -F
$IPT -t mangle -F

#delete user defined chains
$IPT -X
$IPT -t mangle -X

#other vars
LOG_LEVEL=4
DEV=ens33
PORTS1="2022 8443"
PORT2=8080

#packet vars
ICMP_PER_SEC=5
UDP_PER_SEC=10
TCP_PER_SEC_AND_UDP_TOL=50
TCP_TOL=100

#ports variables
HTTP_PORT=80
HTTPS_HTTP3_PORT=443
SSH_PORT=22
DNS_PORT=53
DNS_OVER_TLS_PORT=853
GIT_PORT=9418
DOCKER_PORT=2376
DYN=1024:65535
WHOIS_PORT=43



#---------------------------------------------------------------------------------------------------------------#
# RULES
#---------------------------------------------------------------------------------------------------------------#


#---------------------------------------------------------------------------------------------------------------#
# DENY LOGS
#---------------------------------------------------------------------------------------------------------------#

# RULE 1 - DENY LOG INPUT
echo "Deny log input invalid packets"
$IPT -A INPUT -m state --state INVALID -j LOG --log-prefix "INVALID IN " --log-level 4 --log-ip-options --log-tcp-options --log-tcp-sequence
$IPT -A INPUT -m state --state INVALID -j DROP

# RULE 2 - DENY LOG OUTPUT
echo "Deny and log output invalid packets"
$IPT -A OUTPUT -m state --state INVALID -j LOG --log-prefix "INVALID OUT " --log-level 4 --log-ip-options --log-tcp-options --log-tcp-sequence
$IPT -A OUTPUT -m state --state INVALID -j DROP

# RULE 3 - Allow loopback interface
echo "Allow loopback interface"
$IPT -A INPUT -i lo -j ACCEPT
$IPT -A OUTPUT -o lo -j ACCEPT


#---------------------------------------------------------------------------------------------------------------#
# DEFAULT STATEFUL RULES
#---------------------------------------------------------------------------------------------------------------#

# RULE 4 - Default statefull rules
echo "Default statefull rules"
$IPT -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
$IPT -A OUTPUT -m state --state ESTABLISHED,RELATED -j ACCEPT


#---------------------------------------------------------------------------------------------------------------#
# ICMP Packets Management
#---------------------------------------------------------------------------------------------------------------#

# RULE 8 - ICMP packets management
echo "ICMP packets that must be allowed to guarantee proper network functionality"
$IPT -A INPUT -p icmp --icmp-type destination-unreachable -j ACCEPT
$IPT -A INPUT -p icmp --icmp-type time-exceeded -j ACCEPT
$IPT -A INPUT -p icmp --icmp-type parameter-problem -j ACCEPT
$IPT -A OUTPUT -p icmp --icmp-type destination-unreachable -j ACCEPT
$IPT -A OUTPUT -p icmp --icmp-type time-exceeded -j ACCEPT
$IPT -A OUTPUT -p icmp --icmp-type parameter-problem -j ACCEPT


#---------------------------------------------------------------------------------------------------------------#
# STATELESS RULES
#---------------------------------------------------------------------------------------------------------------#

# RULE 5 - Prevent ICMP flood
echo "Prevent ICMP flood"
$IPT -N icmp_flood
$IPT -A icmp_flood -m limit --limit $ICMP_PER_SEC/second -j RETURN
$IPT -A icmp_flood -j DROP
$IPT -A INPUT -p icmp -j icmp_flood

# RULE 6 - Prevent UDP flood
echo "Prevent UDP flood"
$IPT -N udp_flood
$IPT -A udp_flood -m limit --limit $UDP_PER_SEC/second --limit-burst $TCP_PER_SEC_AND_UDP_TOL -j RETURN
$IPT -A udp_flood -j DROP
$IPT -A INPUT -p udp -j udp_flood

# RULE 7 - Prevent TCP flood
echo "Prevent TCP flood"
$IPT -N tcp_flood
$IPT -A tcp_flood -p tcp --dport $SSH_PORT -j RETURN
$IPT -A tcp_flood -m limit --limit $TCP_PER_SEC_AND_UDP_TOL/second --limit-burst $TCP_TOL -j RETURN
$IPT -A tcp_flood -j DROP
$IPT -A INPUT -p tcp --syn -j tcp_flood

echo ""


#---------------------------------------------------------------------------------------------------------------#
# STATEFULL RULES
#---------------------------------------------------------------------------------------------------------------#

#---------------------------------------------------------------------------------------------------------------#
# SERVER RULES
#---------------------------------------------------------------------------------------------------------------#

echo "------------------SERVER SIDE-----------------------"

#RULE 9 - HTTP
echo "Allow HTTP as a server"
$IPT -A INPUT -p tcp --sport $DYN --dport $HTTP_PORT -m state --state NEW -j LOG --log-prefix "VALID IN " --log-level $LOG_LEVEL --log-ip-options --log-tcp-options --log-tcp-sequence
$IPT -A INPUT -p tcp --sport $DYN --dport $HTTP_PORT -m state --state NEW -j ACCEPT
$IPT -A OUTPUT -p tcp --sport $HTTP_PORT --dport $DYN -m state --state ESTABLISHED -j ACCEPT

# RULE 10 - HTTP3
echo "Allow HTTP3 as a server"
$IPT -A INPUT -p udp --dport $HTTPS_HTTP3_PORT -m state --state NEW -j LOG --log-prefix "HTTP3 IN " --log-level $LOG_LEVEL
$IPT -A INPUT -p udp --dport $HTTPS_HTTP3_PORT -m state --state NEW -j ACCEPT
$IPT -A OUTPUT -p udp --sport $HTTPS_HTTP3_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 11 - SSH
echo "Deny SSH as a server"
$IPT -A INPUT -p tcp --sport $DYN --dport $SSH_PORT -m state --state NEW -j LOG --log-prefix "SSH DENY IN " --log-level $LOG_LEVEL --log-ip-options --log-tcp-options --log-tcp-sequence
$IPT -A INPUT -p tcp --sport $DYN --dport $SSH_PORT -m state --state NEW -j DROP
$IPT -A OUTPUT -p tcp --sport $SSH_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 12 - Ping
echo "Allow ping as a server"
$IPT -A INPUT -p icmp --icmp-type echo-request -m state --state NEW -j ACCEPT
$IPT -A OUTPUT -p icmp --icmp-type echo-reply -m state --state ESTABLISHED,RELATED -j ACCEPT

# RULE 13 - HTTPS
echo "Allow HTTPS as a server"
$IPT -A INPUT -p tcp --sport $DYN --dport $HTTPS_HTTP3_PORT -m state --state NEW -j LOG --log-prefix "VALID IN " --log-level $LOG_LEVEL --log-ip-options --log-tcp-options --log-tcp-sequence
$IPT -A INPUT -p tcp --sport $DYN --dport $HTTPS_HTTP3_PORT -m state --state NEW -j ACCEPT
$IPT -A OUTPUT -p tcp --sport $HTTPS_HTTP3_PORT --dport $DYN -m state --state ESTABLISHED -j ACCEPT

# RULE 14 - DNS REJECT
echo "Deny DNS as a server"
$IPT -A INPUT -p udp --dport $DNS_PORT -m state --state NEW -j REJECT --reject-with icmp-port-unreachable
$IPT -A INPUT -p tcp --dport $DNS_PORT -m state --state NEW -j REJECT --reject-with tcp-reset


#---------------------------------------------------------------------------------------------------------------#
# CLIENT RULES
#---------------------------------------------------------------------------------------------------------------#

echo ""
echo "------------------CLIENT SIDE-----------------------"

# RULE 15 - DNS
echo "Allow DNS as a client"
$IPT -A OUTPUT -p udp --dport $DNS_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p udp --sport $DNS_PORT -m state --state ESTABLISHED -j ACCEPT
$IPT -A OUTPUT -p tcp --dport $DNS_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $DNS_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 16 - DNS OVER TLS
echo "Allow DNS over TLS as a client"
$IPT -A OUTPUT -p tcp --dport $DNS_OVER_TLS_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $DNS_OVER_TLS_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 17 - PING
echo "Allow ping as a client"
$IPT -A OUTPUT -p icmp --icmp-type echo-request -m state --state NEW,ESTABLISHED -j ACCEPT
$IPT -A INPUT  -p icmp --icmp-type echo-reply   -m state --state ESTABLISHED -j ACCEPT

# RULE 18 - SSH and GIT
echo "Allow SSH and Git as a client"
$IPT -A OUTPUT -p tcp --dport $SSH_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $SSH_PORT   -m state --state ESTABLISHED -j ACCEPT

# RULE 19 - DOCKER
echo "Allow Docker as a client"
$IPT -A OUTPUT -p tcp --dport $DOCKER_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $DOCKER_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 20 - WHOIS
echo "Allow whois as a client"
$IPT -A OUTPUT -p tcp --dport $WHOIS_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $WHOIS_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 21 - HTTP
echo "Allow HTTP and Git as a client"
$IPT -A OUTPUT -p tcp --dport $HTTP_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $HTTP_PORT -m state --state ESTABLISHED -j ACCEPT

# RULE 22 - HTTPS
echo "Allow HTTPS and Git as a client"
$IPT -A OUTPUT -p tcp --dport $HTTPS_HTTP3_PORT -m state --state NEW -j ACCEPT
$IPT -A INPUT  -p tcp --sport $HTTPS_HTTP3_PORT -m state --state ESTABLISHED -j ACCEPT


#---------------------------------------------------------------------------------------------------------------#

# RULE 23 - MULTIPLEXER LOCAL PORT
echo "Allow multiplexer local port"
#modprobe nf_conntrack_ipv4 || true
modprobe nf_conntrack || true
modprobe xt_conntrack || true

$IPT -t mangle -N DIVERT || true
$IPT -t mangle -N DIVERT_HTTP || true

echo "Using network device $DEV"
echo "Using network device $DEV for HTTP Rules"

for p in $PORTS1; do
        echo "Setting up port $p ..."

        # block direct access from outside
	$IPT -A INPUT -i $DEV -p tcp --dport $p -j DROP

	# and divert anything back to sshttpd that comes from the muxed services
	# so sshttpd can see it
	$IPT -t mangle -A OUTPUT -p tcp -o $DEV --sport $p -j DIVERT
	$IPT -t mangle -A OUTPUT -p tcp -o $DEV --sport $p -j DIVERT_HTTP

done

echo "Setting up port $PORT2 ..."

# block direct access from outside
$IPT -A INPUT -i $DEV -p tcp --dport $PORT2 -j DROP

# and divert anything back to sshttpd that comes from the muxed services
# so sshttpd can see it
$IPT -t mangle -A OUTPUT -p tcp -o $DEV --sport $PORT2 -j DIVERT
$IPT -t mangle -A OUTPUT -p tcp -o $DEV --sport $PORT2 -j DIVERT_HTTP

$IPT -t mangle -A PREROUTING -p tcp -m socket -j DIVERT

$IPT -t mangle -A DIVERT -j MARK --set-mark 1
$IPT -t mangle -A DIVERT -j ACCEPT

ip rule add fwmark 1 lookup 123 || true
ip route add local 0.0.0.0/0 dev lo table 123

$IPT -t mangle -A PREROUTING -p tcp -m socket -j DIVERT_HTTP

$IPT -t mangle -A DIVERT_HTTP -j MARK --set-mark 2
$IPT -t mangle -A DIVERT_HTTP -j ACCEPT

ip rule add fwmark 2 lookup 124 || true
ip route add local 0.0.0.0/0 dev lo table 124

echo "END"

