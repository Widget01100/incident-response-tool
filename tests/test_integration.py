#!/usr/bin/env python3
"""
Integration test for Incident Response Tool
"""
import sys
import os
sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from incident_response.log_monitor import LogMonitor
from incident_response.incident_detector import IncidentDetector
from datetime import datetime

def test_integration():
    """Test integration between log monitor and incident detector"""
    print("🔗 Testing Integration: Log Monitor + Incident Detector")
    print("=" * 50)
    
    # Create instances
    monitor = LogMonitor()
    detector = IncidentDetector()
    
    # Test log lines that should trigger incidents
    test_logs = [
        "Jan  1 12:00:00 server sshd[1001]: Failed password for user admin from 192.168.1.100",
        "Jan  1 12:00:05 server sshd[1002]: Failed password for user admin from 192.168.1.100", 
        "Jan  1 12:00:10 server sshd[1003]: Failed password for user admin from 192.168.1.100",
        "Jan  1 12:00:15 server sshd[1004]: Failed password for user admin from 192.168.1.100",
        "Jan  1 12:00:20 server sshd[1005]: Failed password for user admin from 192.168.1.100",
        "Jan  1 12:01:00 server antivirus: malware 'Trojan.Generic' detected",
    ]
    
    print("📝 Processing test logs...")
    for i, log_line in enumerate(test_logs):
        # Use log monitor to analyze the line
        incidents = monitor.analyze_log_line(log_line, f"test_integration_{i}.log")
        
        # Send each incident to the detector
        for incident in incidents:
            detected = detector.add_incident(incident)
            
            # Print any detected incidents
            for d_incident in detected:
                print(f"🚨 INTEGRATION DETECTION: {d_incident['type']}")
                print(f"   Severity: {d_incident['severity']}")
                print(f"   Description: {d_incident['description']}")
                print()
    
    # Print final statistics
    monitor_stats = monitor.get_statistics()
    detector_stats = detector.get_incident_statistics()
    
    print("📊 Integration Test Results:")
    print(f"   Log Monitor - Total events: {monitor_stats['total_events']}")
    print(f"   Incident Detector - Raw incidents: {detector_stats['total_raw_incidents']}")
    print(f"   Incident Detector - Detected incidents: {detector_stats['total_detected_incidents']}")
    
    print("✅ Integration test completed successfully!")

if __name__ == "__main__":
    test_integration()