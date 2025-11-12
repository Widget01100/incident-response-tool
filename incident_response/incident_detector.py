#!/usr/bin/env python3
"""
Incident Detection Engine.

Analyzes security events and detects incidents based on configurable rules.
"""

import json
import re
import os
from datetime import datetime, timedelta
from collections import defaultdict, deque


class IncidentDetector:
    """Detects security incidents from log events using rule-based patterns."""

    def __init__(self, rules_file="config/detection_rules.json"):
        """
        Initialize the incident detector.

        Args:
            rules_file (str): Path to detection rules JSON file.
        """
        self.incidents = []
        self.detected_incidents = []
        self.incident_id_counter = 1
        self.rules = self._load_detection_rules(rules_file)
        self.recent_events = deque(maxlen=1000)

        print("🚨 Incident Detector initialized")

    def _load_detection_rules(self, rules_file):
        """Load incident detection rules from JSON configuration file."""
        default_rules = {
            "brute_force_attack": {
                "description": "Multiple failed login attempts from same IP",
                "conditions": {
                    "message_pattern": "Failed password",
                    "time_window_minutes": 5,
                    "threshold_count": 3
                },
                "severity": "high",
                "response_actions": ["block_ip", "alert_admin"]
            },
            "suspicious_command": {
                "description": "Execution of dangerous system commands",
                "conditions": {
                    "message_pattern": ["rm -rf", "chmod 777", "passwd"],
                    "case_sensitive": False
                },
                "severity": "medium",
                "response_actions": ["alert_admin"]
            },
            "port_scan": {
                "description": "Multiple port connection attempts",
                "conditions": {
                    "message_pattern": "PORT SCAN",
                    "threshold_count": 1
                },
                "severity": "medium",
                "response_actions": ["block_ip"]
            }
        }

        try:
            if os.path.exists(rules_file):
                with open(rules_file, 'r') as f:
                    custom_rules = json.load(f)
                    print(f"   📁 Loaded rules from {rules_file}")
                    return custom_rules
        except Exception as e:
            print(f"   ⚠️  Using default rules: {e}")

        return default_rules

    def add_incident(self, event):
        """
        Process a security event and detect incidents.

        Args:
            event (dict): Security event to analyze.

        Returns:
            list: List of detected incidents.
        """
        if not event:
            return []

        self.recent_events.append(event)

        # Create raw incident record
        raw_incident = {
            'id': f"RAW-{self.incident_id_counter}",
            'timestamp': event.get('timestamp', datetime.now().isoformat()),
            'type': 'raw_event',
            'severity': event.get('level', 'low').lower(),
            'source': event.get('source', 'unknown'),
            'message': event.get('message', '')
        }
        self.incident_id_counter += 1
        self.incidents.append(raw_incident)

        return self._detect_patterns()

    def _detect_patterns(self):
        """Detect incident patterns in recent events."""
        detected = []

        for rule_name, rule in self.rules.items():
            if self._check_rule_conditions(rule):
                incident = self._create_incident(
                    rule_name, rule,
                    self.recent_events[-1] if self.recent_events else {}
                )
                detected.append(incident)
                self.detected_incidents.append(incident)

        return detected

    def _check_rule_conditions(self, rule):
        """Check if rule conditions are met by recent events."""
        conditions = rule.get('conditions', {})
        message_pattern = conditions.get('message_pattern')

        if not message_pattern:
            return False

        # Find matching events
        matching_events = []
        patterns = message_pattern if isinstance(message_pattern, list) else [message_pattern]

        for event in self.recent_events:
            message = event.get('message', '').lower()
            for pattern in patterns:
                if pattern.lower() in message:
                    matching_events.append(event)
                    break

        if not matching_events:
            return False

        # Check threshold
        threshold = conditions.get('threshold_count', 1)
        if len(matching_events) < threshold:
            return False

        # Check time window
        time_window = conditions.get('time_window_minutes')
        if time_window:
            cutoff_time = datetime.now() - timedelta(minutes=time_window)
            recent_count = sum(
                1 for evt in matching_events
                if datetime.fromisoformat(evt['timestamp']) > cutoff_time
            )
            return recent_count >= threshold

        return True

    def _create_incident(self, incident_type, rule, event):
        """Create a structured incident from event and rule."""
        incident = {
            'id': f"INC-{self.incident_id_counter}",
            'timestamp': datetime.now().isoformat(),
            'type': incident_type,
            'severity': rule.get('severity', 'medium'),
            'description': rule.get('description', f"Detected {incident_type}"),
            'source': event.get('source', 'unknown'),
            'source_ips': self._extract_ips(event.get('message', '')),
            'affected_users': self._extract_users(event.get('message', '')),
            'response_actions': rule.get('response_actions', [])
        }
        self.incident_id_counter += 1
        return incident

    @staticmethod
    def _extract_ips(message):
        """Extract IP addresses from message text."""
        pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
        return re.findall(pattern, message)

    @staticmethod
    def _extract_users(message):
        """Extract usernames from message text."""
        pattern = r'user[=\s](\w+)|for\s+(\w+)\s+from'
        matches = re.findall(pattern, message.lower())
        return [m for match in matches for m in match if m]

    def get_statistics(self):
        """
        Get incident detection statistics.

        Returns:
            dict: Statistics dictionary.
        """
        return {
            'total_raw_incidents': len(self.incidents),
            'total_detected_incidents': len(self.detected_incidents),
            'detected_incidents_by_type': self._count_by_type(),
            'active_events': len(self.recent_events)
        }

    def _count_by_type(self):
        """Count detected incidents by type."""
        type_count = defaultdict(int)
        for incident in self.detected_incidents:
            type_count[incident['type']] += 1
        return dict(type_count)

    def get_recent_incidents(self, count=10):
        """Get the most recent detected incidents."""
        return self.detected_incidents[-count:] if self.detected_incidents else []

    def get_related_incidents(self, incident_id):
        """Get incidents related to a specific incident by IP or user."""
        target = None
        for incident in self.detected_incidents:
            if incident['id'] == incident_id:
                target = incident
                break

        if not target:
            return []

        related = []
        for incident in self.detected_incidents:
            if incident['id'] != incident_id:
                common_ips = set(incident.get('source_ips', [])) & set(target.get('source_ips', []))
                common_users = set(incident.get('affected_users', [])) & set(target.get('affected_users', []))

                if common_ips or common_users:
                    related.append(incident)

        return related

# Test function
def test_incident_detector():
    """Test the incident detector"""
    detector = IncidentDetector()
    
    # Test events that should trigger incidents
    test_events = [
        {
            'timestamp': '2024-01-15 14:30:00',
            'source': 'ssh',
            'level': 'WARNING',
            'message': 'Failed password for root from 192.168.1.100 port 22',
            'raw_message': 'Failed password for root from 192.168.1.100 port 22'
        },
        {
            'timestamp': '2024-01-15 14:30:01', 
            'source': 'ssh',
            'level': 'WARNING',
            'message': 'Failed password for root from 192.168.1.100 port 22',
            'raw_message': 'Failed password for root from 192.168.1.100 port 22'
        },
        {
            'timestamp': '2024-01-15 14:30:02',
            'source': 'ssh',
            'level': 'WARNING', 
            'message': 'Failed password for root from 192.168.1.100 port 22',
            'raw_message': 'Failed password for root from 192.168.1.100 port 22'
        },
        {
            'timestamp': '2024-01-15 14:35:00',
            'source': 'system',
            'level': 'HIGH',
            'message': 'User admin executed command: rm -rf /important_folder',
            'raw_message': 'User admin executed command: rm -rf /important_folder'
        }
    ]
    
    print("?? Testing incident detection...")
    all_incidents = []
    for event in test_events:
        incidents = detector.add_incident(event)
        all_incidents.extend(incidents)
    
    print(f"? Detected {len(all_incidents)} incidents")
    
    stats = detector.get_statistics()
    print(f"?? Statistics: {stats}")
    
    return detector

if __name__ == "__main__":
    test_incident_detector()
