#!/usr/bin/env python3
"""
Notification System.

Sends alerts and notifications for detected security incidents.
"""

import json
import os
from datetime import datetime, timedelta
from collections import defaultdict


class NotificationSystem:
    """Manages incident notifications via email and webhooks."""

    def __init__(self, config_file="config/notification_config.json"):
        """
        Initialize the notification system.

        Args:
            config_file (str): Path to notification configuration file.
        """
        self.config = self._load_config(config_file)
        self.notification_log = []

        print("🔔 Notification System initialized")

    def _load_config(self, config_file):
        """Load notification configuration."""
        default_config = {
            "email": {
                "enabled": False,
                "smtp_server": "smtp.gmail.com",
                "smtp_port": 587,
                "from_address": "alerts@company.com",
                "to_addresses": ["admin@company.com"],
                "use_tls": True
            },
            "webhook": {
                "enabled": False,
                "slack_webhook_url": "",
                "teams_webhook_url": "",
                "custom_webhooks": []
            },
            "alert_rules": {
                "critical": {"email": True, "webhook": True},
                "high": {"email": True, "webhook": True},
                "medium": {"email": True, "webhook": False},
                "low": {"email": False, "webhook": False}
            }
        }

        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    custom_config = json.load(f)
                    self._merge_configs(default_config, custom_config)
                    print(f"   📁 Loaded config from {config_file}")
        except Exception as e:
            print(f"   ⚠️  Using default config: {e}")

        return default_config

    @staticmethod
    def _merge_configs(default, custom):
        """Recursively merge configuration dictionaries."""
        for key, value in custom.items():
            if isinstance(value, dict) and key in default:
                NotificationSystem._merge_configs(default[key], value)
            else:
                default[key] = value

    def send_incident_notification(self, incident, response_actions=None):
        """
        Send notifications for an incident.

        Args:
            incident (dict): The detected incident.
            response_actions (list): List of executed response actions.

        Returns:
            list: List of notification channels used.
        """
        severity = incident.get('severity', 'medium')
        alert_rules = self.config['alert_rules'].get(severity, {})
        channels_used = []

        # Email notification
        if alert_rules.get('email', False) and self.config['email']['enabled']:
            try:
                self._send_email_notification(incident, response_actions)
                channels_used.append('email')
            except Exception as e:
                print(f"   ❌ Email failed: {e}")

        # Webhook notifications
        if alert_rules.get('webhook', False) and self.config['webhook']['enabled']:
            if self.config['webhook'].get('slack_webhook_url'):
                try:
                    self._send_slack_notification(incident)
                    channels_used.append('slack')
                except Exception as e:
                    print(f"   ❌ Slack failed: {e}")

            if self.config['webhook'].get('teams_webhook_url'):
                try:
                    self._send_teams_notification(incident)
                    channels_used.append('teams')
                except Exception as e:
                    print(f"   ❌ Teams failed: {e}")

        self._log_notification(incident, channels_used)
        return channels_used

    def _send_email_notification(self, incident, response_actions):
        """Send email notification (simulated)."""
        recipients = ', '.join(self.config['email']['to_addresses'])
        print(f"   📧 Email notification → {recipients}")
        print(f"       Incident: {incident.get('type')}")

    def _send_slack_notification(self, incident):
        """Send Slack notification (simulated)."""
        print(f"   💬 Slack notification → {incident.get('type')}")

    def _send_teams_notification(self, incident):
        """Send Teams notification (simulated)."""
        print(f"   💼 Teams notification → {incident.get('type')}")

    def _log_notification(self, incident, channels):
        """Log notification activity."""
        log_entry = {
            'timestamp': datetime.now().isoformat(),
            'incident_id': incident.get('id'),
            'incident_type': incident.get('type'),
            'severity': incident.get('severity'),
            'channels': channels,
            'success': len(channels) > 0
        }
        self.notification_log.append(log_entry)

    def get_notification_stats(self, hours=24):
        """Get notification statistics."""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        recent = [
            log for log in self.notification_log
            if datetime.fromisoformat(log['timestamp']) > cutoff_time
        ]

        channels_count = defaultdict(int)
        severity_count = defaultdict(int)
        successful = sum(1 for log in recent if log['success'])

        for log in recent:
            for channel in log['channels']:
                channels_count[channel] += 1
            severity_count[log['severity']] += 1

        return {
            'total_notifications': len(recent),
            'notifications_by_channel': dict(channels_count),
            'notifications_by_severity': dict(severity_count),
            'success_rate': (successful / len(recent) * 100) if recent else 0
        }