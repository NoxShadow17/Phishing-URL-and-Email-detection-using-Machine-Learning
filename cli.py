"""
Interactive CLI tool for phishing detection.
Provides command-line interface for testing URLs and emails.
"""

import sys
from detect import PhishingDetector, SimplePhishingChecker
import os


def print_header():
    """Print application header."""
    print("\n" + "="*70)
    print("🔒 PHISHING DETECTION SYSTEM - CLI TOOL")
    print("="*70 + "\n")


def print_menu():
    """Print main menu."""
    print("\n" + "-"*70)
    print("MAIN MENU")
    print("-"*70)
    print("1. Check URL for phishing")
    print("2. Check email for phishing")
    print("3. System status")
    print("4. Exit")
    print("-"*70)


def check_url_interactive():
    """Interactive URL checking."""
    print("\n" + "="*70)
    print("URL PHISHING CHECK")
    print("="*70)
    
    url = input("\nEnter URL (or 'back' to return): ").strip()
    if url.lower() == 'back':
        return
    
    if not url:
        print("❌ URL cannot be empty")
        return
    
    # Rule-based check
    print("\n🔍 Running analysis...")
    result = SimplePhishingChecker.check_url(url)
    
    print("\n" + "-"*70)
    print("RESULTS - RULE-BASED ANALYSIS")
    print("-"*70)
    print(f"URL: {url}")
    print(f"Status: {'⚠️  SUSPICIOUS' if result['is_suspicious'] else '✅ LIKELY LEGITIMATE'}")
    
    if result['red_flags']:
        print("\nRed Flags Detected:")
        for i, flag in enumerate(result['red_flags'], 1):
            print(f"  {i}. {flag}")
    else:
        print("\nNo red flags detected.")
    
    risk_pct = result['risk_score'] * 100
    print(f"\nRisk Score: {risk_pct:.1f}%")
    print(f"Risk Level: {get_risk_label(risk_pct)}")
    
    # Visualize risk
    bar_length = 40
    filled = int(bar_length * result['risk_score'])
    bar = '█' * filled + '░' * (bar_length - filled)
    print(f"[{bar}]")
    
    print("-"*70)


def check_email_interactive():
    """Interactive email checking."""
    print("\n" + "="*70)
    print("EMAIL PHISHING CHECK")
    print("="*70)
    
    subject = input("\nEnter email subject (or 'back' to return): ").strip()
    if subject.lower() == 'back':
        return
    
    body = input("Enter email body: ").strip()
    
    if not subject and not body:
        print("❌ Email cannot be empty")
        return
    
    # Rule-based check
    print("\n🔍 Running analysis...")
    result = SimplePhishingChecker.check_email(subject, body)
    
    print("\n" + "-"*70)
    print("RESULTS - RULE-BASED ANALYSIS")
    print("-"*70)
    print(f"Subject: {subject[:50]}{'...' if len(subject) > 50 else ''}")
    print(f"Body (preview): {body[:50]}{'...' if len(body) > 50 else ''}")
    print(f"Status: {'⚠️  SUSPICIOUS' if result['is_suspicious'] else '✅ LIKELY LEGITIMATE'}")
    
    if result['red_flags']:
        print("\nRed Flags Detected:")
        for i, flag in enumerate(result['red_flags'], 1):
            print(f"  {i}. {flag}")
    else:
        print("\nNo red flags detected.")
    
    risk_pct = result['risk_score'] * 100
    print(f"\nRisk Score: {risk_pct:.1f}%")
    print(f"Risk Level: {get_risk_label(risk_pct)}")
    
    # Visualize risk
    bar_length = 40
    filled = int(bar_length * result['risk_score'])
    bar = '█' * filled + '░' * (bar_length - filled)
    print(f"[{bar}]")
    
    print("-"*70)





def check_system_status():
    """Check system status."""
    print("\n" + "="*70)
    print("SYSTEM STATUS")
    print("="*70)
    
    detector = PhishingDetector()
    
    print(f"\n📊 Model Status:")
    print(f"  URL Model (GB): {'✅ Loaded' if detector.url_gb_model else '❌ Not loaded'}")
    print(f"  URL Model (RF): {'✅ Loaded' if detector.url_rf_model else '❌ Not loaded'}")
    print(f"  Email Model (GB): {'✅ Loaded' if detector.email_gb_model else '❌ Not loaded'}")
    print(f"  Email Model (RF): {'✅ Loaded' if detector.email_rf_model else '❌ Not loaded'}")
    
    print(f"\n📁 Models Directory: {detector.models_dir}")
    
    if os.path.exists(detector.models_dir):
        files = os.listdir(detector.models_dir)
        print(f"\n📋 Files in models directory:")
        for f in files:
            print(f"  - {f}")
    else:
        print(f"\n⚠️  Models directory not found: {detector.models_dir}")
        print("   Run 'python train_models.py' to train models.")
    
    print("\n" + "="*70)


def get_risk_label(risk_pct):
    """Get risk label based on percentage."""
    if risk_pct < 30:
        return "🟢 LOW"
    elif risk_pct < 60:
        return "🟡 MEDIUM"
    elif risk_pct < 80:
        return "🔴 HIGH"
    else:
        return "🔴 CRITICAL"


def main():
    """Main CLI loop."""
    print_header()
    
    while True:
        print_menu()
        choice = input("Select option (1-4): ").strip()
        
        if choice == '1':
            check_url_interactive()
        elif choice == '2':
            check_email_interactive()
        elif choice == '3':
            check_system_status()
        elif choice == '4':
            print("\n👋 Thank you for using Phishing Detection System!")
            break
        else:
            print("❌ Invalid option. Please select 1-4.")


if __name__ == '__main__':
    try:
        main()
    except KeyboardInterrupt:
        print("\n\n👋 Program interrupted by user.")
        sys.exit(0)
