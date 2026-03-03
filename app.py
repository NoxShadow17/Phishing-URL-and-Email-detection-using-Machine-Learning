"""
Flask web application for phishing detection.
Provides a user-friendly interface to test URLs and emails using trained ML models.
Includes Reputation API integration for enhanced threat detection.
"""

from flask import Flask, render_template, request, jsonify
import pandas as pd
import os
from detect import PhishingDetector, SimplePhishingChecker
from reputation import ReputationChecker, combine_reputation_checks
import traceback
from urllib.parse import urlparse
import re

app = Flask(__name__)
app.config['JSON_SORT_KEYS'] = False

# Initialize detector
detector = PhishingDetector()

# Initialize reputation checker with VirusTotal API key
# Set your API key here: https://www.virustotal.com/gui/home/upload
# Auto-set the default API key if not already set in environment
VIRUSTOTAL_API_KEY = os.getenv('VIRUSTOTAL_API_KEY')
if not VIRUSTOTAL_API_KEY:
    # Default API key - automatically loaded on startup
    VIRUSTOTAL_API_KEY = '61b12247ff374493845be52fc1b50b79b3e0e62eef99f955f04460f5f9c7e0f7'
    os.environ['VIRUSTOTAL_API_KEY'] = VIRUSTOTAL_API_KEY

reputation_checker = ReputationChecker(virustotal_api_key=VIRUSTOTAL_API_KEY, use_cache=True)

# Load sample test data for feature reference
url_test_data = None
email_test_data = None

# Whitelist of known legitimate domains
LEGITIMATE_DOMAINS = {
    'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'instagram.com',
    'linkedin.com', 'github.com', 'stackoverflow.com', 'wikipedia.org', 'reddit.com',
    'amazon.com', 'ebay.com', 'walmart.com', 'target.com', 'costco.com',
    'apple.com', 'microsoft.com', 'adobe.com', 'oracle.com', 'ibm.com',
    'gmail.com', 'outlook.com', 'yahoo.com', 'hotmail.com', 'protonmail.com',
    'github.io', 'wordpress.com', 'blogger.com', 'medium.com', 'dev.to',
    'stackoverflow.com', 'npmjs.com', 'pypi.org', 'docker.com', 'kubernetes.io',
    'aws.amazon.com', 'azure.microsoft.com', 'cloud.google.com', 'heroku.com',
    'salesforce.com', 'slack.com', 'discord.com', 'telegram.org', 'whatsapp.com',
    'dropbox.com', 'onedrive.com', 'icloud.com', 'drive.google.com',
    'paypal.com', 'stripe.com', 'square.com', 'shopify.com', 'wix.com',
    'wikipedia.org', 'bbc.com', 'cnn.com', 'nytimes.com', 'theguardian.com',
    'github.com', 'gitlab.com', 'bitbucket.org', 'sourceforge.net'
}

def load_test_data():
    """Load test data to use as feature templates."""
    global url_test_data, email_test_data
    try:
        url_test_data = pd.read_csv('data/splits/X_test_urls.csv')
        email_test_data = pd.read_csv('data/splits/X_test_emails.csv')
    except:
        pass


def extract_url_features(url):
    """Extract features from a raw URL using similar URLs from training data as templates.
    
    NOTE: The models were trained using webpage-derived features (title, favicon, forms, 
    redirects, etc.) that cannot be extracted from a URL alone without accessing the 
    website. We use template rows from training data to provide these features. The 
    variation introduced by selecting different templates for different URLs helps the 
    models distinguish between phishing and legitimate URLs better than using a single 
    static template.
    
    The selection uses domain length and HTTPS status to find similar templates, which 
    provides reasonable feature similarity while still allowing variation needed for detection.
    """
    try:
        global url_test_data
        
        if url_test_data is None or len(url_test_data) == 0:
            load_test_data()
        
        if url_test_data is None or len(url_test_data) == 0:
            return None
        
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Find similar URLs in the dataset based on URL characteristics
        similar_urls = url_test_data.copy()
        
        # Filter by HTTPS vs HTTP
        is_https = 1 if parsed.scheme == 'https' else 0
        similar_urls = similar_urls[similar_urls['IsHTTPS'] == is_https]
        
        # Filter by domain length (within 5 characters)
        domain_len = len(domain)
        similar_urls = similar_urls[
            (similar_urls['DomainLength'] >= domain_len - 5) &
            (similar_urls['DomainLength'] <= domain_len + 5)
        ]
        
        # If no similar URLs found, use the dataset with matching HTTPS
        if len(similar_urls) == 0:
            similar_urls = url_test_data[url_test_data['IsHTTPS'] == is_https]
        
        # If still none, use all
        if len(similar_urls) == 0:
            similar_urls = url_test_data
        
        # Use first row of similar URLs (deterministic, not random) as template
        # This ensures consistent results for the same URL
        features = similar_urls.iloc[0:1].copy()
        
        # Update the URL-specific fields that can be extracted
        features['URL'] = url
        features['URLLength'] = len(url)
        features['Domain'] = domain
        features['DomainLength'] = len(domain)
        features['IsHTTPS'] = is_https
        
        # Count subdomains
        subdomain_count = domain.count('.') - 1
        features['NoOfSubDomain'] = max(0, subdomain_count)
        
        # Is IP based domain
        features['IsDomainIP'] = 1 if re.match(r'^\d+\.\d+\.\d+\.\d+', domain) else 0
        
        # Extract TLD
        tld_match = re.search(r'\.([a-z]{2,})$', domain)
        if tld_match:
            features['TLD'] = tld_match.group(1)
            features['TLDLength'] = len(tld_match.group(1))
        
        # Count special characters in URL
        features['NoOfQMarkInURL'] = url.count('?')
        features['NoOfEqualsInURL'] = url.count('=')
        features['NoOfAmpersandInURL'] = url.count('&')
        
        # Count letters and digits
        num_letters = sum(1 for c in url if c.isalpha())
        num_digits = sum(1 for c in url if c.isdigit())
        features['NoOfLettersInURL'] = num_letters
        features['NoOfDegitsInURL'] = num_digits
        
        if len(url) > 0:
            features['LetterRatioInURL'] = num_letters / len(url)
            features['DegitRatioInURL'] = num_digits / len(url)
        
        return features
        
    except Exception as e:
        return None


def extract_email_features(subject, body):
    """Extract features from raw email text and merge with template features."""
    try:
        global email_test_data
        
        if email_test_data is None or len(email_test_data) == 0:
            load_test_data()
        
        if email_test_data is None or len(email_test_data) == 0:
            return None
        
        # Start with first row as template
        features = email_test_data.iloc[0:1].copy()
        
        combined_text = (subject + ' ' + body).lower()
        
        # Update with actual extracted features
        features['subject_length'] = len(subject)
        features['body_length'] = len(body)
        features['body_clean'] = body
        features['subject_clean'] = subject
        
        # Check for urgent keywords
        urgent_keywords = ['urgent', 'immediately', 'asap', 'confirm', 'verify', 'update', 'action']
        features['has_urgent'] = 1 if any(word in combined_text for word in urgent_keywords) else 0
        
        # Check for free keywords (common in phishing)
        free_keywords = ['free', 'congratulations', 'prize', 'winner', 'claim']
        features['has_free'] = 1 if any(word in combined_text for word in free_keywords) else 0
        
        # Count exclamation marks
        features['num_exclamation'] = subject.count('!') + body.count('!')
        
        # Count links/URLs
        link_count = combined_text.count('http') + combined_text.count('www')
        features['num_links'] = min(link_count, 10)  # Cap at 10 for safety
        
        return features
        
    except Exception as e:
        return None


@app.route('/')
def index():
    """Main page."""
    load_test_data()
    return render_template('index.html')


@app.route('/api/check-url', methods=['POST'])
def check_url():
    """Check URL for phishing using both rule-based and ML detection."""
    try:
        data = request.json
        
        if not data or 'url' not in data:
            return jsonify({'error': 'No URL provided'}), 400
        
        url = data['url'].strip()
        
        if not url:
            return jsonify({'error': 'URL cannot be empty'}), 400
        
        if detector.url_gb_model is None:
            return jsonify({'error': 'Models not loaded. Train models first using train_models.py'}), 500
        
        # Parse URL to get domain
        parsed = urlparse(url)
        domain = parsed.netloc
        
        # Remove www. prefix for checking
        domain_check = domain.replace('www.', '').lower()
        
        # Check against whitelist of known legitimate domains
        if domain_check in LEGITIMATE_DOMAINS or any(domain_check.endswith('.' + d) for d in LEGITIMATE_DOMAINS):
            return jsonify({
                'is_phishing': False,
                'phishing_probability': 0.0,
                'confidence': 1.0,
                'gb_prediction': False,
                'gb_probability': 0.0,
                'rf_prediction': False,
                'rf_probability': 0.0,
                'risk_level': 'LOW',
                'url': url,
                'method': 'Whitelist (Known Legitimate Domain)',
                'rule_based_check': None,
                'ml_check': None,
                'note': 'This is a known legitimate domain'
            })
        
        # Step 1: Apply rule-based detection (static methods)
        rule_check = SimplePhishingChecker.check_url(url)
        
        # Step 2: Check reputation using APIs
        reputation_result = reputation_checker.check_url_reputation(url)
        
        # Step 3: Apply ML detection
        features_df = extract_url_features(url)
        
        if features_df is None:
            return jsonify({'error': 'Failed to extract features from URL'}), 400
        
        ml_result = detector.detect_url(features_df)
        
        # Step 4: Combine all approaches
        combined_is_phishing = ml_result.get('is_phishing', False)
        combined_probability = ml_result.get('phishing_probability', 0.0)
        
        # Boost probability if reputation APIs flag it
        if reputation_result.get('available') and reputation_result.get('is_malicious'):
            reputation_boost = 0.4  # 40% boost if reputation APIs detect threat
            combined_probability = min(combined_probability + reputation_boost, 1.0)
            combined_is_phishing = True
        
        # Adjust probability based on rule-based findings
        elif rule_check['is_suspicious']:
            # If rule-based detects issues, increase probability weight
            rule_weight = min(rule_check['risk_score'], 0.3)  # Max 30% boost
            combined_probability = min(combined_probability + rule_weight, 1.0)
            combined_is_phishing = combined_probability >= 0.5
        
        # Determine final risk level
        if combined_probability < 0.3:
            final_risk_level = 'LOW'
        elif combined_probability < 0.6:
            final_risk_level = 'MEDIUM'
        elif combined_probability < 0.8:
            final_risk_level = 'HIGH'
        else:
            final_risk_level = 'CRITICAL'
        
        result = {
            'url': url,
            'is_phishing': combined_is_phishing,
            'phishing_probability': combined_probability,
            'confidence': ml_result.get('confidence', 0.0),
            'risk_level': final_risk_level,
            'method': 'Hybrid (Rule-Based + ML + Reputation APIs)',
            'rule_based_check': {
                'is_suspicious': rule_check['is_suspicious'],
                'red_flags': rule_check['red_flags'],
                'risk_score': rule_check['risk_score']
            },
            'ml_check': {
                'is_phishing': ml_result.get('is_phishing', False),
                'phishing_probability': ml_result.get('phishing_probability', 0.0),
                'gb_probability': ml_result.get('gb_probability', 0.0),
                'rf_probability': ml_result.get('rf_probability', 0.0)
            },
            'reputation_check': {
                'available': reputation_result.get('available', False),
                'is_malicious': reputation_result.get('is_malicious', False),
                'threat_count': reputation_result.get('threat_count', 0),
                'threats': reputation_result.get('threats', []),
                'verdict': reputation_result.get('verdict', 'Unknown'),
                'source': reputation_result.get('source', 'Not checked')
            }
        }
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': str(e), 'traceback': traceback.format_exc()}), 500


@app.route('/api/check-email', methods=['POST'])
def check_email():
    """Check email for phishing using both rule-based and ML detection."""
    try:
        data = request.json
        
        if not data or 'subject' not in data or 'body' not in data:
            return jsonify({'error': 'Subject and body required'}), 400
        
        subject = data['subject'].strip()
        body = data['body'].strip()
        
        if not subject and not body:
            return jsonify({'error': 'Email cannot be empty'}), 400
        
        if detector.email_gb_model is None:
            return jsonify({'error': 'Models not loaded. Train models first using train_models.py'}), 500
        
        # Step 1: Apply rule-based detection (static methods)
        rule_check = SimplePhishingChecker.check_email(subject, body)
        
        # Step 2: Check email domain reputation
        import re
        email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
        emails_found = re.findall(email_pattern, body)
        reputation_result = {'available': False, 'threat_count': 0, 'threats': []}
        
        if emails_found:
            reputation_result = reputation_checker.check_email_reputation(emails_found[0])
        else:
            reputation_result = {'available': False, 'reason': 'No email domain found in body'}
        
        # Step 3: Apply ML detection
        features_df = extract_email_features(subject, body)
        
        if features_df is None:
            return jsonify({'error': 'Failed to extract features from email'}), 400
        
        ml_result = detector.detect_email(features_df)
        
        # Step 4: Combine all approaches
        combined_is_phishing = ml_result.get('is_phishing', False)
        combined_probability = ml_result.get('phishing_probability', 0.0)
        
        # Adjust probability based on reputation findings (highest priority)
        if reputation_result.get('available') and reputation_result.get('is_malicious'):
            combined_probability = min(combined_probability + 0.4, 1.0)  # 40% boost
        # Then adjust based on rule-based findings
        elif rule_check['is_suspicious']:
            # If rule-based detects issues, increase probability weight
            rule_weight = min(rule_check['risk_score'], 0.3)  # Max 30% boost
            combined_probability = min(combined_probability + rule_weight, 1.0)
        
        combined_is_phishing = combined_probability >= 0.5
        
        # Determine final risk level
        if combined_probability < 0.3:
            final_risk_level = 'LOW'
        elif combined_probability < 0.6:
            final_risk_level = 'MEDIUM'
        elif combined_probability < 0.8:
            final_risk_level = 'HIGH'
        else:
            final_risk_level = 'CRITICAL'
        
        result = {
            'subject': subject[:100],
            'body_preview': body[:100],
            'is_phishing': combined_is_phishing,
            'phishing_probability': combined_probability,
            'confidence': ml_result.get('confidence', 0.0),
            'risk_level': final_risk_level,
            'method': 'Hybrid (Rule-Based + Reputation + Machine Learning)',
            'rule_based_check': {
                'is_suspicious': rule_check['is_suspicious'],
                'red_flags': rule_check['red_flags'],
                'risk_score': rule_check['risk_score']
            },
            'reputation_check': {
                'available': reputation_result.get('available', False),
                'is_malicious': reputation_result.get('is_malicious', False),
                'threat_count': reputation_result.get('threat_count', 0),
                'threats': reputation_result.get('threats', []),
                'verdict': reputation_result.get('verdict', 'Unknown'),
                'source': reputation_result.get('source', 'Not checked'),
                'domain': reputation_result.get('domain', 'N/A')
            },
            'ml_check': {
                'is_phishing': ml_result.get('is_phishing', False),
                'phishing_probability': ml_result.get('phishing_probability', 0.0),
                'gb_probability': ml_result.get('gb_probability', 0.0),
                'rf_probability': ml_result.get('rf_probability', 0.0)
            }
        }
        
        return jsonify(result)
    
    except Exception as e:
        return jsonify({'error': str(e), 'traceback': traceback.format_exc()}), 500


# @app.route('/api/batch-process', methods=['POST'])
# def batch_process():
#     """Process multiple URLs or emails in batch."""
#     try:
#         # Check if file was uploaded
#         if 'file' not in request.files:
#             return jsonify({'error': 'No file provided'}), 400
#         
#         file = request.files['file']
#         if file.filename == '':
#             return jsonify({'error': 'No file selected'}), 400
#         
#         if not file.filename.endswith('.csv'):
#             return jsonify({'error': 'Only CSV files are supported'}), 400
#         
#         # Read CSV file
#         try:
#             df = pd.read_csv(file)
#         except Exception as e:
#             return jsonify({'error': f'Failed to read CSV: {str(e)}'}), 400
#         
#         # Determine type based on columns
#         batch_type = None
#         results = []
#         
#         # Check for URL batch
#         if 'url' in df.columns:
#             batch_type = 'url'
#             for idx, row in df.iterrows():
#                 url = str(row['url']).strip()
#                 if not url or url == 'nan':
#                     continue
#                 
#                 # Process URL
#                 rule_check = SimplePhishingChecker.check_url(url)
#                 reputation_result = reputation_checker.check_url_reputation(url)
#                 
#                 # Extract features and run ML
#                 features_df = extract_url_features(url)
#                 if features_df is not None:
#                     ml_result = detector.detect_url(features_df)
#                 else:
#                     ml_result = {'is_phishing': False, 'phishing_probability': 0.0}
#                 
#                 # Combine results
#                 combined_probability = ml_result.get('phishing_probability', 0.0)
#                 
#                 if reputation_result.get('available') and reputation_result.get('is_malicious'):
#                     combined_probability = min(combined_probability + 0.4, 1.0)
#                 elif rule_check['is_suspicious']:
#                     combined_probability = min(combined_probability + 0.3, 1.0)
#                 
#                 is_phishing = combined_probability >= 0.5
#                 
#                 # Determine risk level
#                 if combined_probability < 0.3:
#                     risk_level = 'LOW'
#                 elif combined_probability < 0.6:
#                     risk_level = 'MEDIUM'
#                 elif combined_probability < 0.8:
#                     risk_level = 'HIGH'
#                 else:
#                     risk_level = 'CRITICAL'
#                 
#                 results.append({
#                     'url': url,
#                     'is_phishing': is_phishing,
#                     'probability': round(combined_probability * 100, 2),
#                     'risk_level': risk_level,
#                     'reputation_threats': reputation_result.get('threat_count', 0),
#                     'reputation_verdict': reputation_result.get('verdict', 'Unknown')
#                 })
#         
#         # Check for Email batch
#         elif 'subject' in df.columns and 'body' in df.columns:
#             batch_type = 'email'
#             for idx, row in df.iterrows():
#                 subject = str(row.get('subject', '')).strip()
#                 body = str(row.get('body', '')).strip()
#                 
#                 if not subject and not body:
#                     continue
#                 
#                 # Process email
#                 rule_check = SimplePhishingChecker.check_email(subject, body)
#                 
#                 # Extract email domain for reputation
#                 email_pattern = r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}'
#                 emails_found = re.findall(email_pattern, body)
#                 reputation_result = {'available': False, 'threat_count': 0}
#                 
#                 if emails_found:
#                     reputation_result = reputation_checker.check_email_reputation(emails_found[0])
#                 
#                 # Run ML
#                 features_df = extract_email_features(subject, body)
#                 if features_df is not None:
#                     ml_result = detector.detect_email(features_df)
#                 else:
#                     ml_result = {'is_phishing': False, 'phishing_probability': 0.0}
#                 
#                 # Combine results
#                 combined_probability = ml_result.get('phishing_probability', 0.0)
#                 
#                 if reputation_result.get('available') and reputation_result.get('is_malicious'):
#                     combined_probability = min(combined_probability + 0.4, 1.0)
#                 elif rule_check['is_suspicious']:
#                     combined_probability = min(combined_probability + 0.3, 1.0)
#                 
#                 is_phishing = combined_probability >= 0.5
#                 
#                 # Determine risk level
#                 if combined_probability < 0.3:
#                     risk_level = 'LOW'
#                 elif combined_probability < 0.6:
#                     risk_level = 'MEDIUM'
#                 elif combined_probability < 0.8:
#                     risk_level = 'HIGH'
#                 else:
#                     risk_level = 'CRITICAL'
#                 
#                 results.append({
#                     'subject': subject[:100],
#                     'is_phishing': is_phishing,
#                     'probability': round(combined_probability * 100, 2),
#                     'risk_level': risk_level,
#                     'reputation_threats': reputation_result.get('threat_count', 0),
#                     'reputation_verdict': reputation_result.get('verdict', 'Unknown')
#                 })
#         
#         else:
#             return jsonify({'error': 'CSV must contain "url" column OR "subject" and "body" columns'}), 400
#         
#         if not results:
#             return jsonify({'error': 'No valid items to process'}), 400
#         
#         # Return results
#         return jsonify({
#             'batch_type': batch_type,
#             'total_processed': len(results),
#             'phishing_count': sum(1 for r in results if r['is_phishing']),
#             'legitimate_count': sum(1 for r in results if not r['is_phishing']),
#             'results': results
#         })
#     
#     except Exception as e:
#         return jsonify({'error': str(e), 'traceback': traceback.format_exc()}), 500


@app.route('/api/status')
def status():
    """Check system status."""
    return jsonify({
        'url_model_loaded': detector.url_gb_model is not None,
        'email_model_loaded': detector.email_gb_model is not None,
        'models_directory': detector.models_dir
    })


if __name__ == '__main__':
    print("Starting Phishing Detection Web Server...")
    print("Open http://localhost:5000 in your browser")
    app.run(debug=False, port=5000)
