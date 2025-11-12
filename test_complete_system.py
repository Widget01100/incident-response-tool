#!/usr/bin/env python3
"""
Test script for the complete Incident Response Tool system
"""
import os
import sys
import time

# Add the current directory to Python path
sys.path.append(os.path.dirname(__file__))

from incident_response.monitoring_system import IntegratedMonitoringSystem

def test_complete_system():
    """Test the complete integrated system"""
    print("🧪 COMPLETE SYSTEM TEST - Incident Response Tool")
    print("=" * 60)
    
    # Create system instance
    system = IntegratedMonitoringSystem()
    
    # Show initial status
    system.print_status_report()
    
    # Start monitoring
    print("\n🚀 Starting monitoring system...")
    system.start_monitoring()
    
    # Let it run for 20 seconds
    print("\n⏰ System will run for 20 seconds...")
    print("💡 Add log entries to sample_logs/ folder to test detection")
    print("   For example, add lines like:")
    print("   - 'Failed password for user admin from 192.168.1.100'")
    print("   - 'malware detected in system'")
    print("   - 'Port scan from 203.0.113.5'")
    
    try:
        for i in range(20):
            time.sleep(1)
            if i == 10:  # Print mid-test status
                print("\n📊 Mid-test status:")
                system.print_status_report()
    except KeyboardInterrupt:
        print("\n🛑 Test interrupted by user")
    finally:
        # Stop monitoring
        system.stop_monitoring()
        
        # Final status report
        print("\n📋 FINAL TEST RESULTS:")
        system.print_status_report()
        
        print("\n✅ Complete system test finished!")

if __name__ == "__main__":
    test_complete_system()