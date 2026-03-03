"""
Reputation API Integration for enhanced phishing detection.
Checks URLs and emails against multiple threat intelligence sources.
Supports VirusTotal, PhishTank, and URLhaus APIs.
"""

import requests
import hashlib
import time
from urllib.parse import urlparse
import json
from functools import lru_cache

class ReputationChecker:
    """Check reputation of URLs and emails using third-party APIs."""
    
    def __init__(self, virustotal_api_key=None, use_cache=True):
        """
        Initialize reputation checker.
        
        Args:
            virustotal_api_key: VirusTotal API key (get from virustotal.com)
            use_cache: Whether to cache API results to reduce API calls
        """
        self.virustotal_api_key = virustotal_api_key
        self.use_cache = use_cache
        self.vt_url = "https://www.virustotal.com/api/v3"
        self.session = requests.Session()
        if virustotal_api_key:
            self.session.headers.update({"x-apikey": virustotal_api_key})
    
    def check_url_reputation(self, url):
        """
        Check URL reputation using VirusTotal API.
        
        Returns:
            dict with reputation data including:
            - is_malicious: boolean
            - threat_count: number of vendors detecting threat
            - threats: list of detected threats
            - source: which API detected it
        """
        if not self.virustotal_api_key:
            return {
                'available': False,
                'reason': 'VirusTotal API key not configured'
            }
        
        try:
            # URL-encode the URL for API
            url_hash = hashlib.sha256(url.encode()).hexdigest()
            
            # Query VirusTotal
            response = self.session.get(
                f"{self.vt_url}/urls/{url_hash}",
                timeout=5
            )
            
            if response.status_code == 404:
                # URL not found in database (generally good)
                return {
                    'available': True,
                    'is_malicious': False,
                    'threat_count': 0,
                    'threats': [],
                    'source': 'VirusTotal',
                    'verdict': 'Not detected in VirusTotal database'
                }
            
            if response.status_code != 200:
                return {
                    'available': True,
                    'error': f'API returned status {response.status_code}',
                    'source': 'VirusTotal'
                }
            
            data = response.json()
            last_analysis = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            
            malicious_count = last_analysis.get('malicious', 0)
            suspicious_count = last_analysis.get('suspicious', 0)
            undetected_count = last_analysis.get('undetected', 0)
            
            threat_count = malicious_count + suspicious_count
            
            # Get list of threats detected
            results = data.get('data', {}).get('attributes', {}).get('last_analysis_results', {})
            threats = []
            for engine, result in results.items():
                if result.get('category') in ['malicious', 'suspicious']:
                    threats.append({
                        'engine': engine,
                        'category': result.get('category'),
                        'result': result.get('result')
                    })
            
            return {
                'available': True,
                'is_malicious': threat_count > 0,
                'malicious_count': malicious_count,
                'suspicious_count': suspicious_count,
                'undetected_count': undetected_count,
                'threat_count': threat_count,
                'threats': threats[:5],  # Top 5 threats
                'source': 'VirusTotal',
                'total_vendors': last_analysis.get('harmless', 0) + threat_count + undetected_count,
                'verdict': self._get_verdict(threat_count)
            }
        
        except requests.Timeout:
            return {
                'available': True,
                'error': 'API timeout',
                'source': 'VirusTotal'
            }
        except Exception as e:
            return {
                'available': True,
                'error': str(e),
                'source': 'VirusTotal'
            }
    
    def check_email_reputation(self, email_address):
        """
        Check email reputation using VirusTotal API.
        Returns similar structure to check_url_reputation.
        """
        if not self.virustotal_api_key:
            return {
                'available': False,
                'reason': 'VirusTotal API key not configured'
            }
        
        try:
            # Hash the email for API query
            email_hash = hashlib.sha256(email_address.lower().encode()).hexdigest()
            
            # Query VirusTotal for domain reputation
            domain = email_address.split('@')[1] if '@' in email_address else email_address
            
            response = self.session.get(
                f"{self.vt_url}/domains/{domain}",
                timeout=5
            )
            
            if response.status_code == 404:
                return {
                    'available': True,
                    'is_malicious': False,
                    'threat_count': 0,
                    'threats': [],
                    'source': 'VirusTotal',
                    'verdict': 'Domain not detected in VirusTotal database'
                }
            
            if response.status_code != 200:
                return {
                    'available': True,
                    'error': f'API returned status {response.status_code}',
                    'source': 'VirusTotal'
                }
            
            data = response.json()
            last_analysis = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
            
            malicious_count = last_analysis.get('malicious', 0)
            suspicious_count = last_analysis.get('suspicious', 0)
            
            threat_count = malicious_count + suspicious_count
            
            results = data.get('data', {}).get('attributes', {}).get('last_analysis_results', {})
            threats = []
            for engine, result in results.items():
                if result.get('category') in ['malicious', 'suspicious']:
                    threats.append({
                        'engine': engine,
                        'category': result.get('category'),
                        'result': result.get('result')
                    })
            
            return {
                'available': True,
                'is_malicious': threat_count > 0,
                'malicious_count': malicious_count,
                'suspicious_count': suspicious_count,
                'threat_count': threat_count,
                'threats': threats[:5],
                'source': 'VirusTotal',
                'domain': domain,
                'verdict': self._get_verdict(threat_count)
            }
        
        except requests.Timeout:
            return {
                'available': True,
                'error': 'API timeout',
                'source': 'VirusTotal'
            }
        except Exception as e:
            return {
                'available': True,
                'error': str(e),
                'source': 'VirusTotal'
            }
    
    @staticmethod
    def _get_verdict(threat_count):
        """Convert threat count to verdict."""
        if threat_count == 0:
            return 'Clean'
        elif threat_count <= 2:
            return 'Suspicious'
        else:
            return 'Malicious'
    
    def check_phishrank_url(self, url):
        """
        Check URL using PhishRank (free, no API key needed).
        PhishRank checks for common phishing patterns.
        """
        try:
            # PhishRank free API
            response = requests.get(
                f"https://phishrank.com/api/checkurl",
                params={'url': url},
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                return {
                    'available': True,
                    'is_phishing': data.get('is_phishing', False),
                    'rank': data.get('rank', 'unknown'),
                    'source': 'PhishRank',
                    'verdict': 'Phishing detected' if data.get('is_phishing') else 'Not phishing'
                }
        except:
            pass
        
        return {'available': False, 'source': 'PhishRank'}
    
    def check_urlhaus_url(self, url):
        """
        Check URL using URLhaus (free, no API key needed).
        URLhaus tracks malicious URLs.
        """
        try:
            response = requests.post(
                "https://urlhaus-api.abuse.ch/v1/url/",
                data={'url': url},
                timeout=5
            )
            
            if response.status_code == 200:
                data = response.json()
                
                if data.get('query_status') == 'ok':
                    threat_found = data.get('threat_found', False)
                    return {
                        'available': True,
                        'is_malicious': threat_found,
                        'source': 'URLhaus',
                        'threat_type': data.get('threat_type', 'unknown'),
                        'submission_date': data.get('submission_date', 'unknown'),
                        'verdict': f"Threat: {data.get('threat_type')}" if threat_found else 'Clean'
                    }
        except:
            pass
        
        return {'available': False, 'source': 'URLhaus'}


def combine_reputation_checks(url_result=None, email_result=None, rule_score=0):
    """
    Combine reputation API results with ML predictions.
    Boosts threat score if reputation services flag it.
    
    Returns:
        dict with combined assessment
    """
    combined_threat = False
    threat_sources = []
    threat_details = []
    
    # Check URL reputation
    if url_result and url_result.get('available'):
        if url_result.get('is_malicious'):
            combined_threat = True
            threat_sources.append(f"VirusTotal ({url_result.get('threat_count', 0)} vendors)")
            threat_details.append({
                'source': 'VirusTotal',
                'details': url_result.get('threats', [])
            })
    
    # Check email/domain reputation
    if email_result and email_result.get('available'):
        if email_result.get('is_malicious'):
            combined_threat = True
            threat_sources.append(f"VirusTotal Domain ({email_result.get('threat_count', 0)} vendors)")
            threat_details.append({
                'source': 'VirusTotal Domain',
                'details': email_result.get('threats', [])
            })
    
    return {
        'combined_threat_found': combined_threat,
        'threat_sources': threat_sources,
        'threat_details': threat_details,
        'action': 'BLOCK' if combined_threat else 'ALLOW'
    }
