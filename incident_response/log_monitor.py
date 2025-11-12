#!/usr/bin/env python3
"""
Enhanced Log Monitoring System for Incident Response Tool.

Monitors log files for security events and detects suspicious patterns.
"""

import os
import time
import re
from datetime import datetime, timedelta
from collections import defaultdict, deque
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler


class LogMonitor:
    """Monitors log files for security events and analyzes patterns."""

    def __init__(self, log_directory="./sample_logs"):
        """
        Initialize the log monitoring system.

        Args:
            log_directory (str): Directory path to monitor for log files.
        """
        self.log_directory = log_directory
        self.observer = Observer()
        self.security_events = []
        self.incident_correlator = IncidentCorrelator()
        self.patterns = self._load_security_patterns()

        # Statistics tracking
        self.stats = {
            'total_events': 0,
            'events_by_severity': defaultdict(int),
            'events_by_category': defaultdict(int),
            'active_sources': set(),
            'start_time': datetime.now()
        }

        # Create log directory if it doesn't exist
        os.makedirs(self.log_directory, exist_ok=True)
        print("✅ Log Monitor initialized")
        print(f"   📁 Monitoring: {os.path.abspath(self.log_directory)}")

    def _load_security_patterns(self):
        """Load regex patterns for security event detection."""
        return {
            'failed_login': [
                (r'Failed password for (\w+) from ([0-9.]+)', 'high'),
                (r'Invalid user (\w+) from ([0-9.]+)', 'high'),
                (r'Authentication failure.*?user=(\w+)', 'medium'),
            ],
            'brute_force': [
                (r'Too many authentication failures', 'critical'),
                (r'Connection closed by ([0-9.]+) \[preauth\]', 'high'),
                (r'Possible break-in attempt', 'critical'),
            ],
            'suspicious_activity': [
                (r'Permission denied', 'medium'),
                (r'Unauthorized access', 'high'),
                (r'Security violation', 'high'),
            ],
            'port_scan': [
                (r'Port scan from ([0-9.]+)', 'high'),
                (r'Connection reset', 'medium'),
            ],
            'malware': [
                (r'malware.*?detected', 'critical'),
                (r'virus.*?found', 'critical'),
                (r'trojan', 'critical'),
            ],
            'web_attack': [
                (r'SQL injection', 'high'),
                (r'XSS.*?attempt', 'high'),
                (r'Path traversal', 'high'),
            ]
        }

    def analyze_log_line(self, log_line, file_path):
        """
        Analyze a single log line for security patterns.

        Args:
            log_line (str): The log line to analyze.
            file_path (str): Path to the log file.

        Returns:
            list: List of detected incidents.
        """
        incidents = []

        for category, pattern_list in self.patterns.items():
            for pattern, severity in pattern_list:
                match = re.search(pattern, log_line, re.IGNORECASE)
                if match:
                    extracted_data = self._extract_incident_data(match, category)

                    incident = {
                        'id': f"evt_{datetime.now().strftime('%Y%m%d_%H%M%S_%f')}",
                        'timestamp': datetime.now().isoformat(),
                        'category': category,
                        'severity': severity,
                        'log_line': log_line.strip(),
                        'file_path': os.path.basename(file_path),
                        'source_ip': extracted_data.get('source_ip'),
                        'username': extracted_data.get('username'),
                        'details': extracted_data.get('details', {}),
                        'confidence': self._calculate_confidence(category, log_line)
                    }
                    incidents.append(incident)
                    self._update_statistics(incident)
                    break

        return incidents

    def _extract_incident_data(self, match, category):
        """Extract structured data from regex match groups."""
        data = {'details': {}}
        groups = match.groups()

        if category == 'failed_login' and len(groups) >= 2:
            data['username'] = groups[0]
            data['source_ip'] = groups[1]
        elif category == 'brute_force' and groups:
            data['source_ip'] = groups[0] if groups[0] else 'unknown'
        elif category == 'port_scan' and groups:
            data['source_ip'] = groups[0]

        return data

    def _calculate_confidence(self, category, log_line):
        """
        Calculate confidence score for incident detection (0.0 to 1.0).

        Args:
            category (str): Incident category.
            log_line (str): The log line being analyzed.

        Returns:
            float: Confidence score between 0.0 and 1.0.
        """
        base_scores = {
            'failed_login': 0.7,
            'brute_force': 0.9,
            'suspicious_activity': 0.6,
            'port_scan': 0.8,
            'malware': 0.95,
            'web_attack': 0.85
        }

        confidence = base_scores.get(category, 0.5)

        # Boost confidence for critical keywords
        confidence_boosters = ['critical', 'blocked', 'detected', 'malicious']
        if any(booster in log_line.lower() for booster in confidence_boosters):
            confidence = min(confidence + 0.2, 1.0)

        return round(confidence, 2)

    def _update_statistics(self, incident):
        """Update monitoring statistics."""
        self.stats['total_events'] += 1
        self.stats['events_by_severity'][incident['severity']] += 1
        self.stats['events_by_category'][incident['category']] += 1
        self.stats['active_sources'].add(incident['file_path'])

    def get_statistics(self):
        """
        Get current monitoring statistics.

        Returns:
            dict: Statistics dictionary.
        """
        uptime = datetime.now() - self.stats['start_time']
        return {
            'total_events': self.stats['total_events'],
            'events_by_severity': dict(self.stats['events_by_severity']),
            'events_by_category': dict(self.stats['events_by_category']),
            'active_sources': list(self.stats['active_sources']),
            'uptime_seconds': uptime.total_seconds()
        }

    def correlate_incidents(self):
        """Get correlated incident groups."""
        return self.incident_correlator.correlate(self.security_events)

    def start_monitoring(self):
        """Start monitoring the log directory."""
        try:
            event_handler = LogFileHandler(self)
            self.observer.schedule(event_handler, self.log_directory, recursive=True)
            self.observer.start()
            print("🔍 Log monitoring started")
        except Exception as e:
            print(f"❌ Error starting monitoring: {e}")

    def stop_monitoring(self):
        """Stop monitoring the log directory."""
        try:
            self.observer.stop()
            self.observer.join(timeout=5)
            print("🛑 Log monitoring stopped")
        except Exception as e:
            print(f"❌ Error stopping monitoring: {e}")


class IncidentCorrelator:
    """Correlates related security incidents by IP, user, and time."""

    def __init__(self, correlation_window_minutes=30):
        """
        Initialize the incident correlator.

        Args:
            correlation_window_minutes (int): Time window for correlation.
        """
        self.correlation_window = timedelta(minutes=correlation_window_minutes)

    def correlate(self, incidents):
        """
        Correlate incidents by source IP and timestamp.

        Args:
            incidents (list): List of incidents to correlate.

        Returns:
            list: List of correlated incident groups.
        """
        if not incidents:
            return []

        correlated_groups = []
        recent_incidents = self._get_recent_incidents(incidents)

        # Group by source IP
        ip_groups = defaultdict(list)
        for incident in recent_incidents:
            if incident.get('source_ip'):
                ip_groups[incident['source_ip']].append(incident)

        # Create correlation groups with multiple incidents
        for source_ip, ip_incidents in ip_groups.items():
            if len(ip_incidents) >= 2:
                group = {
                    'type': 'ip_correlation',
                    'source_ip': source_ip,
                    'incidents': ip_incidents,
                    'severity': self._calculate_group_severity(ip_incidents),
                    'count': len(ip_incidents),
                    'first_seen': min(i['timestamp'] for i in ip_incidents),
                    'last_seen': max(i['timestamp'] for i in ip_incidents)
                }
                correlated_groups.append(group)

        return correlated_groups

    def _get_recent_incidents(self, incidents):
        """Get incidents within the correlation time window."""
        cutoff_time = datetime.now() - self.correlation_window
        return [
            inc for inc in incidents
            if datetime.fromisoformat(inc['timestamp']) > cutoff_time
        ]

    def _calculate_group_severity(self, incidents):
        """Calculate overall severity for a group of incidents."""
        severity_weights = {'critical': 4, 'high': 3, 'medium': 2, 'low': 1}
        return max(
            (inc['severity'] for inc in incidents),
            key=lambda s: severity_weights.get(s, 0)
        )


class LogFileHandler(FileSystemEventHandler):
    """Handles file system events for log file monitoring."""

    def __init__(self, log_monitor):
        """
        Initialize the log file handler.

        Args:
            log_monitor (LogMonitor): The parent log monitor instance.
        """
        self.log_monitor = log_monitor

    def on_modified(self, event):
        """Called when a log file is modified."""
        if not event.is_directory and event.src_path.endswith('.log'):
            self._process_file(event.src_path)

    def on_created(self, event):
        """Called when a new log file is created."""
        if not event.is_directory and event.src_path.endswith('.log'):
            print(f"📄 New log file: {os.path.basename(event.src_path)}")
            self._process_file(event.src_path)

    def _process_file(self, file_path):
        """Process a log file for new security events."""
        try:
            with open(file_path, 'r', encoding='utf-8', errors='ignore') as f:
                lines = f.readlines()
                if lines:
                    # Process last 5 lines to avoid duplication
                    for line in lines[-5:]:
                        if line.strip():
                            incidents = self.log_monitor.analyze_log_line(
                                line, file_path
                            )
                            self.log_monitor.security_events.extend(incidents)

                            for incident in incidents:
                                self._display_incident(incident)

                    # Check for correlated incidents
                    correlated = self.log_monitor.correlate_incidents()
                    if correlated:
                        self._display_correlated_incidents(correlated)

        except Exception as e:
            print(f"❌ Error processing {os.path.basename(file_path)}: {e}")

    def _display_incident(self, incident):
        """Display a detected incident."""
        severity_icons = {
            'critical': '🔴',
            'high': '🟠',
            'medium': '🟡',
            'low': '🔵'
        }

        icon = severity_icons.get(incident['severity'], '⚪')
        ip_info = f" from {incident['source_ip']}" if incident.get('source_ip') else ""
        user_info = f" user {incident['username']}" if incident.get('username') else ""

        print(f"{icon} {incident['severity'].upper()}: {incident['category'].replace('_', ' ').title()}")
        print(f"   Source: {incident['file_path']}{ip_info}{user_info}")
        print(f"   Log: {incident['log_line'][:70]}...")
        print()

    def _display_correlated_incidents(self, correlated_groups):
        """Display correlated incident groups."""
        for group in correlated_groups:
            print(f"🔗 CORRELATED: {group['type'].replace('_', ' ').title()}")
            print(f"   IP: {group['source_ip']} | Count: {group['count']} | Severity: {group['severity'].upper()}")
            print()