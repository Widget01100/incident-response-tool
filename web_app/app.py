#!/usr/bin/env python3
"""
Flask Web Application for Incident Response Dashboard.

Provides REST API and web interface for the monitoring system.
"""

from flask import Flask, render_template, jsonify, request
import sys
import os
from datetime import datetime

sys.path.append(os.path.join(os.path.dirname(__file__), '..'))

from incident_response.monitoring_system import IntegratedMonitoringSystem

app = Flask(__name__)
monitoring_system = None


@app.route('/')
def index():
    """Main dashboard page."""
    return render_template('index.html')


@app.route('/api/status')
def api_status():
    """Get system status endpoint."""
    global monitoring_system

    if monitoring_system is None:
        return jsonify({
            'running': False,
            'message': 'System not initialized'
        })

    try:
        status = monitoring_system.get_system_status()
        return jsonify(status)
    except Exception as e:
        return jsonify({
            'running': False,
            'error': str(e)
        }), 500


@app.route('/api/incidents/recent')
def api_recent_incidents():
    """Get recent incidents endpoint."""
    global monitoring_system

    if monitoring_system is None:
        return jsonify({'incidents': []})

    try:
        incidents = monitoring_system.incident_detector.get_recent_incidents(10)
        return jsonify({'incidents': incidents})
    except Exception as e:
        return jsonify({'incidents': [], 'error': str(e)}), 500


@app.route('/api/incidents/patterns')
def api_incident_patterns():
    """Get incident patterns endpoint."""
    global monitoring_system

    if monitoring_system is None:
        return jsonify({'patterns': {}})

    try:
        stats = monitoring_system.incident_detector.get_statistics()
        patterns = stats.get('detected_incidents_by_type', {})
        return jsonify({'patterns': patterns})
    except Exception as e:
        return jsonify({'patterns': {}, 'error': str(e)}), 500


@app.route('/api/start', methods=['POST'])
def api_start_monitoring():
    """Start monitoring endpoint."""
    global monitoring_system

    try:
        if monitoring_system is None:
            monitoring_system = IntegratedMonitoringSystem()

        monitoring_system.start_monitoring()
        return jsonify({
            'success': True,
            'message': 'Monitoring started'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error: {str(e)}'
        }), 500


@app.route('/api/stop', methods=['POST'])
def api_stop_monitoring():
    """Stop monitoring endpoint."""
    global monitoring_system

    if monitoring_system is None:
        return jsonify({
            'success': False,
            'message': 'Monitoring not running'
        })

    try:
        monitoring_system.stop_monitoring()
        return jsonify({
            'success': True,
            'message': 'Monitoring stopped'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error: {str(e)}'
        }), 500


@app.route('/api/test-incident', methods=['POST'])
def api_test_incident():
    """Create test incident endpoint."""
    global monitoring_system

    if monitoring_system is None:
        return jsonify({
            'success': False,
            'message': 'System not initialized'
        })

    try:
        test_event = {
            'timestamp': datetime.now().isoformat(),
            'source': 'ssh',
            'level': 'WARNING',
            'message': 'Failed password for root from 192.168.1.200 port 22'
        }

        # Process multiple events to trigger brute force detection
        for i in range(3):
            incidents = monitoring_system.incident_detector.add_incident(test_event)

            for incident in incidents:
                monitoring_system.response_engine.execute_response_plan(incident)
                monitoring_system.notification_system.send_incident_notification(incident)

        return jsonify({
            'success': True,
            'message': 'Test incident created'
        })
    except Exception as e:
        return jsonify({
            'success': False,
            'message': f'Error: {str(e)}'
        }), 500


@app.route('/api/health')
def api_health():
    """Health check endpoint."""
    global monitoring_system

    return jsonify({
        'status': 'healthy',
        'monitoring_available': True,
        'monitoring_initialized': monitoring_system is not None,
        'timestamp': datetime.now().isoformat()
    })


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors."""
    return jsonify({'error': 'Not found'}), 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors."""
    return jsonify({'error': 'Server error'}), 500


if __name__ == '__main__':
    try:
        monitoring_system = IntegratedMonitoringSystem()
        print("✅ System initialized")
    except Exception as e:
        print(f"❌ Initialization error: {e}")
        monitoring_system = None

    app.run(debug=True, host='0.0.0.0', port=5000)
