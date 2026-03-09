"""
Network Traffic Analyzer - Flask Backend
Real-time packet capture and analysis API with WebSocket support
"""

import os
import threading
import time
from flask import Flask, jsonify, request, send_from_directory
from flask_socketio import SocketIO, emit
from packet_capture import PacketCapture
from threat_detector import ThreatDetector

# Initialize Flask and SocketIO
app = Flask(__name__, static_folder='../frontend')
app.config['SECRET_KEY'] = 'netflow-analyzer-secret-key'
socketio = SocketIO(app, cors_allowed_origins="*")

# Initialize modules
packet_capture = PacketCapture()
threat_detector = ThreatDetector()

# Background thread for real-time updates
update_thread = None
update_thread_running = False


def background_update():
    """Background thread to emit real-time updates to clients"""
    global update_thread_running
    
    while update_thread_running:
        try:
            if packet_capture.is_active():
                # Get latest packets
                packets = packet_capture.get_packets(limit=50)
                
                # Get statistics
                stats = packet_capture.get_stats()
                
                # Get alerts
                alerts = threat_detector.get_alerts(limit=20)
                
                # Emit to all connected clients
                socketio.emit('packet_update', {
                    'packets': packets,
                    'stats': stats,
                    'alerts': alerts
                })
            
            time.sleep(0.5)  # Update every 500ms
        except Exception as e:
            print(f"Background update error: {e}")
            time.sleep(1)


@app.route('/')
def index():
    """Serve the main dashboard"""
    return send_from_directory('../frontend', 'index.html')


@app.route('/api/status')
def status():
    """Get current capture status"""
    return jsonify({
        'active': packet_capture.is_active(),
        'stats': packet_capture.get_stats()
    })


@app.route('/api/start_capture', methods=['POST'])
def start_capture():
    """Start packet capture"""
    data = request.get_json() or {}
    filter_proto = data.get('filter', None)
    packet_count = data.get('count', None)
    
    result = packet_capture.start_capture(filter_proto, packet_count)
    return jsonify(result)


@app.route('/api/stop_capture', methods=['POST'])
def stop_capture():
    """Stop packet capture"""
    result = packet_capture.stop_capture()
    return jsonify(result)


@app.route('/api/packets', methods=['GET'])
def get_packets():
    """Get captured packets"""
    limit = int(request.args.get('limit', 100))
    packets = packet_capture.get_packets(limit)
    return jsonify(packets)


@app.route('/api/stats', methods=['GET'])
def get_stats():
    """Get traffic statistics"""
    return jsonify(packet_capture.get_stats())


@app.route('/api/alerts', methods=['GET'])
def get_alerts():
    """Get suspicious traffic alerts"""
    limit = int(request.args.get('limit', 50))
    return jsonify(threat_detector.get_alerts(limit))


@app.route('/api/clear_alerts', methods=['POST'])
def clear_alerts():
    """Clear all alerts"""
    threat_detector.clear_alerts()
    return jsonify({'status': 'cleared'})


# Socket.IO events
@socketio.on('connect')
def handle_connect():
    """Handle client connection"""
    print(f"Client connected")
    emit('connected', {'status': 'connected'})


@socketio.on('disconnect')
def handle_disconnect():
    """Handle client disconnection"""
    print(f"Client disconnected")


@socketio.on('request_update')
def handle_update_request():
    """Handle explicit update request from client"""
    packets = packet_capture.get_packets(limit=50)
    stats = packet_capture.get_stats()
    alerts = threat_detector.get_alerts(limit=20)
    
    emit('packet_update', {
        'packets': packets,
        'stats': stats,
        'alerts': alerts
    })


# Start background thread
def start_background_thread():
    """Start the background update thread"""
    global update_thread, update_thread_running
    update_thread_running = True
    update_thread = threading.Thread(target=background_update, daemon=True)
    update_thread.start()


# Process each packet through threat detector (called by packet_capture)
def process_threat_analysis(packet_info):
    """Process packet through threat detector"""
    return threat_detector.analyze_packet(packet_info)


# Override packet_capture's process method to include threat detection
original_process = packet_capture._process_packet


def enhanced_process_packet(self, packet):
    """Enhanced packet processing with threat detection"""
    packet_info = original_process(packet)
    if packet_info:
        process_threat_analysis(packet_info)
    return packet_info


packet_capture._process_packet = enhanced_process_packet.__get__(
    packet_capture, 
    PacketCapture
)


if __name__ == '__main__':
    print("=" * 50)
    print("  Network Traffic Analyzer")
    print("  Starting server...")
    print("  Open http://localhost:5000 in your browser")
    print("  NOTE: Run as Administrator for packet capture")
    print("=" * 50)
    
    start_background_thread()
    socketio.run(app, host='0.0.0.0', port=5000, debug=True)

