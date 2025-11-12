#!/usr/bin/env python3
"""
Integrated Monitoring System.

Coordinates all components: log monitoring, incident detection, response, and notifications.
"""

import os
import sys
import time
import threading
from datetime import datetime

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from incident_response.log_monitor import LogMonitor
from incident_response.incident_detector import IncidentDetector
from incident_response.response_engine import ResponseEngine
from incident_response.notifications import NotificationSystem


class IntegratedMonitoringSystem:
    """Complete monitoring system coordinating all security components."""

    def __init__(self, log_directory="./sample_logs"):
        """
        Initialize the integrated monitoring system.

        Args:
            log_directory (str): Directory to monitor for log files.
        """
        print("🚀 Initializing Integrated Monitoring System...\n")

        self.log_monitor = LogMonitor(log_directory)
        self.incident_detector = IncidentDetector()
        self.response_engine = ResponseEngine()
        self.notification_system = NotificationSystem()

        self.running = False
        self.monitoring_thread = None
        self.start_time = datetime.now()

        print("✅ System Ready")
        print("   Components: Log Monitor ✅ | Detector ✅ | Response ✅ | Notifications ✅\n")

    def start_monitoring(self):
        """Start the complete monitoring system."""
        if self.running:
            print("⚠️  Monitoring already running")
            return

        self.running = True
        self.start_time = datetime.now()

        self.log_monitor.start_monitoring()

        self.monitoring_thread = threading.Thread(
            target=self._processing_loop,
            daemon=True
        )
        self.monitoring_thread.start()

        print("🎯 Monitoring Active")
        print("   🔍 Log monitoring")
        print("   🚨 Incident detection")
        print("   ⚡ Automated response")
        print("   🔔 Notifications\n")

    def stop_monitoring(self):
        """Stop the monitoring system."""
        if not self.running:
            print("⚠️  Monitoring not running")
            return

        self.running = False
        self.log_monitor.stop_monitoring()

        if self.monitoring_thread:
            self.monitoring_thread.join(timeout=5)

        print("🛑 Monitoring Stopped\n")

    def _processing_loop(self):
        """Main processing loop for incident handling."""
        while self.running:
            try:
                # Process new security events
                if self.log_monitor.security_events:
                    events = self.log_monitor.security_events.copy()
                    self.log_monitor.security_events.clear()

                    for event in events:
                        # Detect incidents from event
                        incidents = self.incident_detector.add_incident(event)

                        # Handle each detected incident
                        for incident in incidents:
                            self._handle_incident(incident)

                time.sleep(2)

            except Exception as e:
                print(f"❌ Processing error: {e}")
                time.sleep(5)

    def _handle_incident(self, incident):
        """Handle a detected incident through the complete pipeline."""
        print(f"\n🎯 INCIDENT DETECTED")
        print(f"   Type: {incident.get('type')}")
        print(f"   Severity: {incident.get('severity').upper()}")
        print(f"   Source IPs: {', '.join(incident.get('source_ips', ['N/A']))}")

        try:
            # Execute response actions
            response_actions = self.response_engine.execute_response_plan(incident)

            # Send notifications
            if response_actions:
                self.notification_system.send_incident_notification(
                    incident, response_actions
                )
                print(f"   ✅ Responses: {len(response_actions)} actions")

        except Exception as e:
            print(f"❌ Incident handling error: {e}")

    def get_system_status(self):
        """Get comprehensive system status."""
        try:
            uptime = datetime.now() - self.start_time

            return {
                'timestamp': datetime.now().isoformat(),
                'running': self.running,
                'uptime_seconds': uptime.total_seconds(),
                'log_monitor': self.log_monitor.get_statistics(),
                'incident_detector': self.incident_detector.get_statistics(),
                'response_engine': self.response_engine.get_statistics(),
                'notifications': self.notification_system.get_notification_stats(hours=24)
            }

        except Exception as e:
            print(f"❌ Status error: {e}")
            return {
                'timestamp': datetime.now().isoformat(),
                'running': self.running,
                'error': str(e)
            }

    def print_status_report(self):
        """Print comprehensive status report."""
        status = self.get_system_status()

        print("\n" + "="*60)
        print("📊 SYSTEM STATUS REPORT")
        print("="*60)
        print(f"Status: {'RUNNING' if status['running'] else 'STOPPED'}")
        print(f"Uptime: {status.get('uptime_seconds', 0):.0f} seconds")

        if 'error' in status:
            print(f"Error: {status['error']}")
            print("="*60 + "\n")
            return

        # Log Monitor Stats
        log_stats = status['log_monitor']
        print(f"\n🔍 LOG MONITOR:")
        print(f"   Events: {log_stats.get('total_events', 0)}")
        print(f"   Sources: {len(log_stats.get('active_sources', []))}")

        # Incident Detector Stats
        detect_stats = status['incident_detector']
        print(f"\n🚨 INCIDENT DETECTOR:")
        print(f"   Raw: {detect_stats.get('total_raw_incidents', 0)}")
        print(f"   Detected: {detect_stats.get('total_detected_incidents', 0)}")

        # Response Engine Stats
        response_stats = status['response_engine']
        print(f"\n⚡ RESPONSE ENGINE:")
        print(f"   Total: {response_stats.get('total_responses', 0)}")
        print(f"   Successful: {response_stats.get('successful_actions', 0)}")

        # Notification Stats
        notif_stats = status['notifications']
        print(f"\n🔔 NOTIFICATIONS:")
        print(f"   Total: {notif_stats.get('total_notifications', 0)}")
        print(f"   Success Rate: {notif_stats.get('success_rate', 0):.1f}%")

        print("="*60 + "\n")
