"""
Protocol Analyzer Module
Identifies and extracts information from network packets
"""

from scapy.all import IP, TCP, UDP, ICMP, ARP, DNS, Raw
from scapy.layers.inet import IPField
import struct


class ProtocolAnalyzer:
    """Analyzes network packets and extracts protocol information"""
    
    # Common well-known ports
    WELL_KNOWN_PORTS = {
        20: 'FTP-DATA',
        21: 'FTP',
        22: 'SSH',
        23: 'TELNET',
        25: 'SMTP',
        53: 'DNS',
        80: 'HTTP',
        110: 'POP3',
        143: 'IMAP',
        443: 'HTTPS',
        445: 'SMB',
        3306: 'MySQL',
        3389: 'RDP',
        5432: 'PostgreSQL',
        8080: 'HTTP-ALT',
        8443: 'HTTPS-ALT'
    }
    
    # Suspicious ports
    SUSPICIOUS_PORTS = {
        23: 'TELNET',
        4444: 'METASPLOIT',
        5555: 'ANDROID-ADB',
        6667: 'IRC',
        31337: 'BACKORIFICE'
    }
    
    def analyze(self, packet):
        """Analyze a packet and return its information"""
        result = {
            'src_ip': 'N/A',
            'dst_ip': 'N/A',
            'src_port': 'N/A',
            'dst_port': 'N/A',
            'protocol': 'UNKNOWN',
            'length': len(packet),
            'info': ''
        }
        
        # Check for IP layer
        if IP in packet:
            ip_layer = packet[IP]
            result['src_ip'] = ip_layer.src
            result['dst_ip'] = ip_layer.dst
            result['length'] = ip_layer.len
            
            # Analyze TCP
            if TCP in packet:
                tcp_layer = packet[TCP]
                result['protocol'] = 'TCP'
                result['src_port'] = tcp_layer.sport
                result['dst_port'] = tcp_layer.dport
                
                # Check for application protocols
                app_proto = self._detect_application_protocol(tcp_layer, packet)
                if app_proto:
                    result['protocol'] = app_proto
                    
                result['info'] = f"Seq={tcp_layer.seq} Ack={tcp_layer.ack} Flags={tcp_layer.flags}"
            
            # Analyze UDP
            elif UDP in packet:
                udp_layer = packet[UDP]
                result['protocol'] = 'UDP'
                result['src_port'] = udp_layer.sport
                result['dst_port'] = udp_layer.dport
                
                # Check for DNS
                if DNS in packet:
                    result['protocol'] = 'DNS'
                    dns_layer = packet[DNS]
                    if dns_layer.qr == 0:
                        result['info'] = f"Query: {dns_layer.qd.qname.decode('utf-8', errors='ignore')}"
                    else:
                        result['info'] = "Response"
                
                result['info'] = f"Len={udp_layer.len}"
            
            # Analyze ICMP
            elif ICMP in packet:
                icmp_layer = packet[ICMP]
                result['protocol'] = 'ICMP'
                result['info'] = f"Type={icmp_layer.type} Code={icmp_layer.code}"
        
        # Check for ARP
        elif ARP in packet:
            arp_layer = packet[ARP]
            result['protocol'] = 'ARP'
            result['src_ip'] = arp_layer.psrc
            result['dst_ip'] = arp_layer.pdst
            result['info'] = f"Op={arp_layer.op}"
        
        # Raw data check
        if Raw in packet:
            raw_data = packet[Raw].load
            # Check for HTTP
            if b'HTTP' in raw_data[:20]:
                result['protocol'] = 'HTTP'
                try:
                    result['info'] = raw_data[:50].decode('utf-8', errors='ignore').strip()
                except:
                    result['info'] = 'HTTP Data'
        
        return result
    
    def _detect_application_protocol(self, tcp_layer, packet):
        """Detect application layer protocol from TCP packet"""
        sport = tcp_layer.sport
        dport = tcp_layer.dport
        
        # Check well-known ports
        if dport in self.WELL_KNOWN_PORTS:
            return self.WELL_KNOWN_PORTS[dport]
        if sport in self.WELL_KNOWN_PORTS:
            return self.WELL_KNOWN_PORTS[sport]
        
        # Check for HTTP in payload
        if Raw in packet:
            payload = bytes(packet[Raw].load[:20])
            if b'GET ' in payload or b'POST ' in payload or b'PUT ' in payload or b'DELETE ' in payload:
                return 'HTTP'
            if b'HTTP/' in payload:
                return 'HTTP'
        
        return None
    
    def get_protocol_name(self, port):
        """Get protocol name from port number"""
        return self.WELL_KNOWN_PORTS.get(port, 'Unknown')

