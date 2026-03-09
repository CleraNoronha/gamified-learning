"""
Threat Detector Module
Detects suspicious and malicious network traffic patterns
"""

import time
from collections import defaultdict
from datetime import datetime


class ThreatDetector:
    """Detects suspicious network traffic patterns"""
    
    # Known suspicious ports
    SUSPICIOUS_PORTS = {
        23: 'Telnet (Unencrypted)',
        4444: 'Metasploit Default',
        5555: 'Android ADB',
        6667: 'IRC (Potential Botnet)',
        31337: 'Back Orifice',
        12345: 'NetBus',
        27374: 'SubSeven',
        123: 'NTP Amplification',
        1900: 'UPnP/SSDP Amplification',
        53: 'DNS Tunneling'
    }
    
    # Thresholds
    PORT_SCAN_THRESHOLD = 10  # Different ports in time window
    PACKET_BURST_THRESHOLD = 50  # Packets per second
    LARGE_PACKET_SIZE = 1500  # Bytes
    
    def __init__(self):
        self.alerts = []
        self.max_alerts = 100
        
        # Detection state
        self.port_scan_tracker = defaultdict(set)  # src_ip -> set of ports
        self.packet_rate_tracker = defaultdict(list)  # src_ip -> list of timestamps
        
    def analyze_packet(self, packet_info):
        """Analyze a packet for suspicious activity"""
        alerts = []
        
        # Check 1: Suspicious Port Detection
        port_alerts = self._check_suspicious_ports(packet_info)
        alerts.extend(port_alerts)
        
        # Check 2: Port Scan Detection
        port_scan_alerts = self._check_port_scan(packet_info)
        alerts.extend(port_scan_alerts)
        
        # Check 3: Packet Burst Detection
        burst_alerts = self._check_packet_burst(packet_info)
        alerts.extend(burst_alerts)
        
        # Check 4: Large Packet Detection
        if packet_info.get('length', 0) > self.LARGE_PACKET_SIZE:
            alerts.append({
                'type': 'Large Packet',
                'severity': 'warning',
                'source': packet_info.get('src_ip', 'Unknown'),
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': f"Unusually large packet: {packet_info.get('length')} bytes",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
        
        # Check 5: Invalid/Zero Length
        if packet_info.get('length', 0) == 0:
            alerts.append({
                'type': 'Zero Length Packet',
                'severity': 'warning',
                'source': packet_info.get('src_ip', 'Unknown'),
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': "Zero length packet detected",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
        
        # Check 6: Same Src/Dst (Potential spoofing)
        if packet_info.get('src_ip') == packet_info.get('dst_ip'):
            alerts.append({
                'type': 'Loopback/Spoofed',
                'severity': 'info',
                'source': packet_info.get('src_ip', 'Unknown'),
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': "Source equals destination",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
        
        # Add alerts
        for alert in alerts:
            self._add_alert(alert)
            
        return alerts
    
    def _check_suspicious_ports(self, packet_info):
        """Check for known suspicious ports"""
        alerts = []
        src_port = packet_info.get('src_port', 0)
        dst_port = packet_info.get('dst_port', 0)
        
        if isinstance(src_port, int) and src_port in self.SUSPICIOUS_PORTS:
            alerts.append({
                'type': 'Suspicious Port',
                'severity': 'high',
                'source': packet_info.get('src_ip', 'Unknown'),
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': f"Suspicious source port: {src_port} ({self.SUSPICIOUS_PORTS[src_port]})",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
            
        if isinstance(dst_port, int) and dst_port in self.SUSPICIOUS_PORTS:
            alerts.append({
                'type': 'Suspicious Port',
                'severity': 'high',
                'source': packet_info.get('src_ip', 'Unknown'),
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': f"Suspicious destination port: {dst_port} ({self.SUSPICIOUS_PORTS[dst_port]})",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
            
        return alerts
    
    def _check_port_scan(self, packet_info):
        """Detect potential port scanning activity"""
        alerts = []
        src_ip = packet_info.get('src_ip', 'Unknown')
        dst_port = packet_info.get('dst_port', 0)
        
        if not isinstance(dst_port, int) or dst_port == 'N/A':
            return alerts
            
        current_time = time.time()
        
        # Track ports accessed by this source
        self.port_scan_tracker[src_ip].add(dst_port)
        
        # Check if threshold exceeded
        if len(self.port_scan_tracker[src_ip]) > self.PORT_SCAN_THRESHOLD:
            alerts.append({
                'type': 'Port Scan Detected',
                'severity': 'critical',
                'source': src_ip,
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': f"Possible port scan: {len(self.port_scan_tracker[src_ip])} different ports accessed",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
            # Reset tracker after alert
            self.port_scan_tracker[src_ip].clear()
            
        return alerts
    
    def _check_packet_burst(self, packet_info):
        """Detect high-frequency packet bursts"""
        alerts = []
        src_ip = packet_info.get('src_ip', 'Unknown')
        current_time = time.time()
        
        # Track packet timestamps
        self.packet_rate_tracker[src_ip].append(current_time)
        
        # Keep only last 2 seconds of packets
        self.packet_rate_tracker[src_ip] = [
            t for t in self.packet_rate_tracker[src_ip]
            if current_time - t < 2
        ]
        
        # Check if burst threshold exceeded
        if len(self.packet_rate_tracker[src_ip]) > self.PACKET_BURST_THRESHOLD:
            alerts.append({
                'type': 'Packet Burst',
                'severity': 'high',
                'source': src_ip,
                'destination': packet_info.get('dst_ip', 'Unknown'),
                'message': f"High packet rate: {len(self.packet_rate_tracker[src_ip])} packets/sec",
                'timestamp': packet_info.get('timestamp', datetime.now().isoformat())
            })
            
        return alerts
    
    def _add_alert(self, alert):
        """Add an alert to the list"""
        self.alerts.append(alert)
        if len(self.alerts) > self.max_alerts:
            self.alerts.pop(0)
    
    def get_alerts(self, limit=50):
        """Get recent alerts"""
        return self.alerts[-limit:]
    
    def clear_alerts(self):
        """Clear all alerts"""
        self.alerts = []
        self.port_scan_tracker.clear()
        self.packet_rate_tracker.clear()
    
    def get_alert_count(self):
        """Get total alert count"""
        return len(self.alerts)

