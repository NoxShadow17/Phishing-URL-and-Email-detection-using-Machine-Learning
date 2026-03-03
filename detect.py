"""
Phishing URL and Email Detection System.
Uses trained models to detect phishing URLs and emails in real-time.
"""

import pickle
import pandas as pd
import numpy as np
import os
import re
from urllib.parse import urlparse
import warnings

warnings.filterwarnings('ignore')


class PhishingDetector:
    """Main phishing detection system."""
    
    def __init__(self, models_dir='models'):
        self.models_dir = models_dir
        self.url_gb_model = None
        self.url_rf_model = None
        self.email_gb_model = None
        self.email_rf_model = None
        self.url_scaler = None
        self.email_scaler = None
        
        self.load_models()
    
    def load_models(self):
        """Load pre-trained models from disk."""
        try:
            with open(os.path.join(self.models_dir, 'url_gb.pkl'), 'rb') as f:
                self.url_gb_model = pickle.load(f)
            with open(os.path.join(self.models_dir, 'url_rf.pkl'), 'rb') as f:
                self.url_rf_model = pickle.load(f)
            with open(os.path.join(self.models_dir, 'scaler_url.pkl'), 'rb') as f:
                self.url_scaler = pickle.load(f)
            
            with open(os.path.join(self.models_dir, 'email_gb.pkl'), 'rb') as f:
                self.email_gb_model = pickle.load(f)
            with open(os.path.join(self.models_dir, 'email_rf.pkl'), 'rb') as f:
                self.email_rf_model = pickle.load(f)
            with open(os.path.join(self.models_dir, 'scaler_email.pkl'), 'rb') as f:
                self.email_scaler = pickle.load(f)
            
            print("✓ All models loaded successfully!")
        except FileNotFoundError as e:
            print(f"⚠ Warning: Could not load models. Train models first using train_models.py")
            print(f"  Error: {e}")
    
    def detect_url(self, url_features_df):
        """
        Detect if a URL is phishing.
        
        Args:
            url_features_df: DataFrame with URL features
            
        Returns:
            dict with detection results
        """
        if self.url_gb_model is None:
            return {'error': 'Models not loaded. Train models first.'}
        
        try:
            # Preprocess features (remove non-numeric columns)
            cols_to_drop = ['URL', 'Domain', 'Title']
            X = url_features_df.drop(columns=[col for col in cols_to_drop if col in url_features_df.columns])
            X = X.fillna(0)
            
            # Convert all columns to numeric, coercing errors to NaN then filling
            X = X.apply(pd.to_numeric, errors='coerce')
            X = X.fillna(0)
            
            # Scale features
            X_scaled = self.url_scaler.transform(X)
            
            # Get predictions from both models
            gb_pred = self.url_gb_model.predict(X_scaled)[0]
            gb_proba = self.url_gb_model.predict_proba(X_scaled)[0]
            
            rf_pred = self.url_rf_model.predict(X_scaled)[0]
            rf_proba = self.url_rf_model.predict_proba(X_scaled)[0]
            
            # Ensemble: average probabilities
            ensemble_proba = (gb_proba + rf_proba) / 2
            ensemble_pred = 1 if ensemble_proba[1] >= 0.5 else 0
            
            return {
                'is_phishing': bool(ensemble_pred),
                'phishing_probability': float(ensemble_proba[1]),
                'confidence': float(max(ensemble_proba)),
                'gb_prediction': bool(gb_pred),
                'gb_probability': float(gb_proba[1]),
                'rf_prediction': bool(rf_pred),
                'rf_probability': float(rf_proba[1]),
                'risk_level': self._get_risk_level(ensemble_proba[1])
            }
        except Exception as e:
            return {'error': f'Error during URL detection: {str(e)}'}
    
    def detect_email(self, email_features_df):
        """
        Detect if an email is phishing.
        
        Args:
            email_features_df: DataFrame with email features
            
        Returns:
            dict with detection results
        """
        if self.email_gb_model is None:
            return {'error': 'Models not loaded. Train models first.'}
        
        try:
            # Preprocess features
            X = email_features_df.fillna(0)
            
            # Convert all columns to numeric, coercing errors to NaN then filling
            X = X.apply(pd.to_numeric, errors='coerce')
            X = X.fillna(0)
            
            # Scale features
            X_scaled = self.email_scaler.transform(X)
            
            # Get predictions from both models
            gb_pred = self.email_gb_model.predict(X_scaled)[0]
            gb_proba = self.email_gb_model.predict_proba(X_scaled)[0]
            
            rf_pred = self.email_rf_model.predict(X_scaled)[0]
            rf_proba = self.email_rf_model.predict_proba(X_scaled)[0]
            
            # Ensemble: average probabilities
            ensemble_proba = (gb_proba + rf_proba) / 2
            ensemble_pred = 1 if ensemble_proba[1] >= 0.5 else 0
            
            return {
                'is_phishing': bool(ensemble_pred),
                'phishing_probability': float(ensemble_proba[1]),
                'confidence': float(max(ensemble_proba)),
                'gb_prediction': bool(gb_pred),
                'gb_probability': float(gb_proba[1]),
                'rf_prediction': bool(rf_pred),
                'rf_probability': float(rf_proba[1]),
                'risk_level': self._get_risk_level(ensemble_proba[1])
            }
        except Exception as e:
            return {'error': f'Error during email detection: {str(e)}'}
    
    def _get_risk_level(self, phishing_probability):
        """Determine risk level based on probability."""
        if phishing_probability < 0.3:
            return 'LOW'
        elif phishing_probability < 0.6:
            return 'MEDIUM'
        elif phishing_probability < 0.8:
            return 'HIGH'
        else:
            return 'CRITICAL'
    
    def detect_from_csv(self, filepath, data_type='urls', limit=None):
        """
        Detect phishing in CSV file.
        
        Args:
            filepath: Path to CSV file with features
            data_type: 'urls' or 'emails'
            limit: Maximum number of rows to process (None = all)
            
        Returns:
            DataFrame with detection results
        """
        df = pd.read_csv(filepath)
        if limit:
            df = df.head(limit)
        results = []
        
        for idx, row in df.iterrows():
            if data_type == 'urls':
                detection = self.detect_url(pd.DataFrame([row]))
            else:
                detection = self.detect_email(pd.DataFrame([row]))
            
            results.append({
                'index': idx,
                'is_phishing': detection.get('is_phishing'),
                'phishing_probability': detection.get('phishing_probability'),
                'confidence': detection.get('confidence'),
                'risk_level': detection.get('risk_level')
            })
        
        return pd.DataFrame(results)
    
    def generate_report(self, results_df, data_type='urls'):
        """Generate detection report."""
        print(f"\n{'='*70}")
        print(f"PHISHING DETECTION REPORT - {data_type.upper()}")
        print(f"{'='*70}")
        print(f"\nTotal samples analyzed: {len(results_df)}")
        print(f"Phishing detected: {results_df['is_phishing'].sum()} ({results_df['is_phishing'].mean()*100:.2f}%)")
        print(f"Legitimate: {(~results_df['is_phishing']).sum()} ({(~results_df['is_phishing']).mean()*100:.2f}%)")
        
        if 'risk_level' in results_df.columns:
            print(f"\nRisk Level Distribution:")
            for risk in ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']:
                count = (results_df['risk_level'] == risk).sum()
                pct = (count / len(results_df) * 100) if len(results_df) > 0 else 0
                print(f"  {risk:10s}: {count:6d} ({pct:6.2f}%)")
        
        print(f"\nAverage Phishing Probability: {results_df['phishing_probability'].mean():.4f}")
        print(f"Average Confidence: {results_df['confidence'].mean():.4f}")
        print(f"{'='*70}\n")


class SimplePhishingChecker:
    """Simple rule-based phishing checker for quick assessments."""
    
    @staticmethod
    def check_url(url):
        """Basic URL phishing indicators."""
        red_flags = []
        
        # Check for HTTP (not HTTPS)
        if not url.startswith('https://'):
            red_flags.append('Uses HTTP instead of HTTPS')
        
        # Check for IP address
        try:
            parsed = urlparse(url)
            domain = parsed.netloc
            if all(part.isdigit() for part in domain.split('.')):
                red_flags.append('Domain appears to be IP address')
        except:
            pass
        
        # Check for suspicious keywords
        suspicious_keywords = ['login', 'verify', 'confirm', 'update', 'account', 'secure', 'urgent']
        if any(keyword in url.lower() for keyword in suspicious_keywords):
            red_flags.append('Contains suspicious keywords')
        
        # Check URL length
        if len(url) > 75:
            red_flags.append('Unusually long URL')
        
        # Check for homoglyph attacks
        if 'rn' in url.lower():  # rn looks like m
            red_flags.append('Possible homoglyph attack (rn/m confusion)')
        
        return {
            'red_flags': red_flags,
            'is_suspicious': len(red_flags) > 0,
            'risk_score': len(red_flags) / 5
        }
    
    @staticmethod
    def check_email(subject, body):
        """Basic email phishing indicators."""
        red_flags = []
        combined_text = f"{subject} {body}".lower()
        
        # Check for urgency indicators
        urgency_keywords = ['urgent', 'immediate', 'action required', 'verify', 'confirm', 'click here']
        if any(keyword in combined_text for keyword in urgency_keywords):
            red_flags.append('Uses urgency language')
        
        # Check for suspicious links
        if 'http' in combined_text:
            red_flags.append('Contains external links')
        
        # Check for requests for sensitive info
        sensitive_keywords = ['password', 'credit card', 'ssn', 'pin', 'banking']
        if any(keyword in combined_text for keyword in sensitive_keywords):
            red_flags.append('Requests sensitive information')
        
        # Check for generic greetings
        if 'dear user' in combined_text or 'dear customer' in combined_text:
            red_flags.append('Uses generic greeting instead of name')
        
        # Check for poor grammar/spelling
        if '!!!' in subject or '???' in subject:
            red_flags.append('Excessive punctuation in subject')
        
        return {
            'red_flags': red_flags,
            'is_suspicious': len(red_flags) > 0,
            'risk_score': len(red_flags) / 5
        }


if __name__ == '__main__':
    # Example usage
    detector = PhishingDetector()
    
    print("\n" + "="*70)
    print("PHISHING DETECTION SYSTEM")
    print("="*70)
    
    # Example: Check a URL
    print("\nExample: Basic URL check")
    url_check = SimplePhishingChecker.check_url("http://verify-paypal-account.com/login")
    print(f"URL: http://verify-paypal-account.com/login")
    print(f"Red flags: {url_check['red_flags']}")
    print(f"Risk score: {url_check['risk_score']:.2f}")
    
    # Example: Check an email
    print("\nExample: Basic Email check")
    email_check = SimplePhishingChecker.check_email(
        "URGENT: Verify your account",
        "Click here immediately to verify your password"
    )
    print(f"Red flags: {email_check['red_flags']}")
    print(f"Risk score: {email_check['risk_score']:.2f}")
