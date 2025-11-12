#!/usr/bin/env python3
"""
Automated Response Engine.

Executes automated remediation actions in response to detected incidents.
"""

import json
import os
import platform
import subprocess
from datetime import datetime, timedelta
from collections import defaultdict


class ResponseEngine:
    """Executes automated response actions to security incidents."""

    def __init__(self, config_file="config/monitoring_config.json"):
        """
        Initialize the response engine.

        Args:
            config_file (str): Path to monitoring configuration file.
        """
        self.action_log = []
        self.system_type = platform.system().lower()
        self.config = self._load_config(config_file)

        print("⚡ Response Engine initialized")
        print(f"   System: {self.system_type}")

    def _load_config(self, config_file):
        """Load response configuration from file."""
        default_config = {
            "response_actions": {
                "block_ip": True,
                "alert_admin": True,
                "lock_account": True,
                "isolate_system": False,
                "kill_process": True
            },
            "action_parameters": {
                "block_ip_duration": 3600,
                "admin_email": "admin@yourcompany.com"
            }
        }

        try:
            if os.path.exists(config_file):
                with open(config_file, 'r') as f:
                    custom_config = json.load(f)
                    if "response_actions" in custom_config:
                        default_config["response_actions"].update(
                            custom_config["response_actions"]
                        )
                    print("   📁 Loaded custom configuration")
        except Exception as e:
            print(f"   ⚠️  Using default config: {e}")

        return default_config

    def execute_response_plan(self, incident):
        """
        Execute appropriate response actions for an incident.

        Args:
            incident (dict): The detected incident.

        Returns:
            list: List of executed actions.
        """
        incident_type = incident.get('type', '')
        severity = incident.get('severity', 'medium')

        # Define response strategies by incident type
        strategies = {
            'brute_force_attack': ['block_ip', 'alert_admin', 'lock_account'],
            'suspicious_command': ['alert_admin'],
            'port_scan': ['block_ip', 'alert_admin'],
            'unauthorized_access': ['alert_admin'],
            'malware_detection': ['isolate_system', 'alert_admin'],
            'web_attack': ['block_ip', 'alert_admin']
        }

        actions = strategies.get(incident_type, ['alert_admin'])
        executed_actions = []

        for action in actions:
            if self.config['response_actions'].get(action, False):
                result = self._execute_action(action, incident)
                executed_actions.append(result)

        return executed_actions

    def _execute_action(self, action, incident):
        """Execute a specific response action."""
        action_result = {
            'action': action,
            'incident_id': incident.get('id'),
            'timestamp': datetime.now().isoformat(),
            'result': 'pending'
        }

        try:
            if action == 'block_ip':
                action_result = self._block_ip_address(incident, action_result)
            elif action == 'alert_admin':
                action_result = self._alert_administrator(incident, action_result)
            elif action == 'lock_account':
                action_result = self._lock_user_account(incident, action_result)
            elif action == 'kill_process':
                action_result = self._kill_malicious_process(incident, action_result)
            elif action == 'isolate_system':
                action_result = self._isolate_system(incident, action_result)
        except Exception as e:
            action_result['result'] = f'error: {str(e)}'

        self.action_log.append(action_result)
        return action_result

    def _block_ip_address(self, incident, action_result):
        """Block source IP address (simulated)."""
        source_ips = incident.get('source_ips', [])

        if source_ips:
            for ip in source_ips:
                print(f"   🚫 Blocking IP: {ip}")
            action_result['result'] = f'blocked_{len(source_ips)}_ips'
            action_result['details'] = {'blocked_ips': source_ips}
        else:
            action_result['result'] = 'no_ips_to_block'

        return action_result

    def _alert_administrator(self, incident, action_result):
        """Send alert to administrator (simulated)."""
        print(f"   🔔 Alerting admin: {incident.get('type')}")
        action_result['result'] = 'admin_alerted'
        action_result['details'] = {'alert_sent': True}
        return action_result

    def _lock_user_account(self, incident, action_result):
        """Lock user account (simulated)."""
        users = incident.get('affected_users', [])

        if users:
            for user in users:
                print(f"   🔒 Locking account: {user}")
            action_result['result'] = f'locked_{len(users)}_accounts'
            action_result['details'] = {'locked_users': users}
        else:
            action_result['result'] = 'no_users_to_lock'

        return action_result

    def _kill_malicious_process(self, incident, action_result):
        """Kill malicious processes (simulated)."""
        print(f"   ⚔️  Terminating processes for {incident.get('type')}")
        action_result['result'] = 'processes_terminated'
        return action_result

    def _isolate_system(self, incident, action_result):
        """Isolate system from network (simulated)."""
        print(f"   🔌 Isolating system")
        action_result['result'] = 'system_isolated'
        return action_result

    def get_statistics(self):
        """Get response engine statistics."""
        actions_by_type = defaultdict(int)
        successful = 0

        for action in self.action_log:
            actions_by_type[action['action']] += 1
            if 'error' not in action['result'] and action['result'] != 'pending':
                successful += 1

        return {
            'total_responses': len(self.action_log),
            'successful_actions': successful,
            'actions_by_type': dict(actions_by_type)
        }

    def get_action_log(self, hours=24):
        """Get action log for specified time period."""
        cutoff_time = datetime.now() - timedelta(hours=hours)
        return [
            action for action in self.action_log
            if datetime.fromisoformat(action['timestamp']) > cutoff_time
        ]

    def clear_action_log(self):
        """
        Clear the action log
        """
        self.action_log.clear()
        print("? Action log cleared")

# Test function
def test_response_engine():
    """Test the response engine"""
    engine = ResponseEngine()
    
    test_incident = {
        'id': 'TEST-001',
        'type': 'brute_force_attack',
        'severity': 'high',
        'source_ips': ['192.168.1.100', '192.168.1.101'],
        'affected_users': ['attacker_user']
    }
    
    print("?? Testing response engine...")
    responses = engine.execute_response_plan(test_incident)
    
    print(f"? Executed {len(responses)} response actions")
    
    stats = engine.get_statistics()
    print(f"?? Response statistics: {stats}")
    
    return engine

if __name__ == "__main__":
    test_response_engine()
