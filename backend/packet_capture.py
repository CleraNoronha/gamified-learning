"""
Network Packet Capture Module
Uses Scapy to capture network packets from all interfaces
"""

import threading
import time
from datetime import datetime
from collections import defaultdict
from scapy.all import sniff
from scapy.config import conf
from protocol_analyzer import ProtocolAnalyzer


class PacketCapture:
    """Handles real-time packet capture using Scapy"""
    
    def __init__(self):
        self.capture_active = False
        self.packets = []
        self.packet_thread = None
        self.protocol_analyzer = ProtocolAnalyzer()
        self.max_packets = 1000  # Keep last 1000 packets
        
        # Statistics
        self.stats = {
            'total_packets': 0,
            'bytes_captured': 0,
            'protocols': defaultdict(int),
            'top_talkers': defaultdict(int),
            'start_time': None,
            'end_time': None
        }
        
        # Suspicious activity tracking
        self.connection_attempts = defaultdict(list)  # For port scan detection
        self.packet_timestamps = defaultdict(list)  # For burst detection
        
    def start_capture(self, filter_proto=None, packet_count=None):
        """Start capturing packets"""
        if self.capture_active:
            return {'status': 'already_running'}
        
        self.capture_active = True
        self.packets = []
        self.stats = {
            'total_packets': 0,
            'bytes_captured': 0,
            'protocols': defaultdict(int),
            'top_talkers': defaultdict(int),
            'start_time': datetime.now().isoformat(),
            'end_time': None
        }
        
        # Start capture in a separate thread
        self.packet_thread = threading.Thread(
            target=self._capture_packets,
            args=(filter_proto, packet_count),
            daemon=True
        )
        self.packet_thread.start()
        
        return {'status': 'started'}
    
    def stop_capture(self):
        """Stop capturing packets"""
        if not self.capture_active:
            return {'status': 'not_running'}
        
        self.capture_active = False
        self.stats['end_time'] = datetime.now().isoformat()
        
        return {'status': 'stopped', 'packets_captured': self.stats['total_packets']}
    
    def _capture_packets(self, filter_proto=None, packet_count=None):
        """Internal method to capture packets"""
        bpf_filter = filter_proto if filter_proto else None
        
        try:
            sniff(
                prn=self._process_packet,
                filter=bpf_filter,
                store=False,
                count=packet_count,
                stop_filter=lambda x: not self.capture_active
            )
        except Exception as e:
            print(f"Capture error: {e}")
            self.capture_active = False
    
    def _process_packet(self, packet):
        """Process each captured packet"""
        if not self.capture_active:
            return
            
        # Analyze packet
        packet_info = self.protocol_analyzer.analyze(packet)
        
        # Add timestamp
        packet_info['timestamp'] = datetime.now().isoformat()
        
        # Store packet
        if len(self.packets) >= self.max_packets:
            self.packets.pop(0)
        self.packets.append(packet_info)
        
        # Update statistics
        self.stats['total_packets'] += 1
        self.stats['bytes_captured'] += packet_info.get('length', 0)
        self.stats['protocols'][packet_info['protocol']] += 1
        self.stats['top_talkers'][packet_info['src_ip']] += 1
        
        return packet_info
    
    def get_packets(self, limit=100):
        """Get recent packets"""
        return self.packets[-limit:]
    
    def get_stats(self):
        """Get current statistics"""
        stats = dict(self.stats)
        stats['protocols'] = dict(stats['protocols'])
        stats['top_talkers'] = dict(sorted(
            stats['top_talkers'].items(),
            key=lambda x: x[1],
            reverse=True
        )[:10])
        stats['capture_active'] = self.capture_active
        return stats
    
    def is_active(self):
        """Check if capture is active"""
        return self.capture_active

