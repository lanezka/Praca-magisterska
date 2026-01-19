"""
SSL/TLS Certificate Analyzer for Thesis
Analyzes SSL/TLS certificate implementation on selected websites
"""

import ssl
import socket
import subprocess
import OpenSSL
from datetime import datetime
import json
from typing import Dict, List, Any
from cryptography import x509
from cryptography.hazmat.backends import default_backend
import requests
from urllib.parse import urlparse

class SSLAnalyzer:
    """Comprehensive SSL/TLS Certificate Analyzer"""
    
    def __init__(self):
        self.results = []
        
    def analyze_website(self, hostname: str) -> Dict[str, Any]:
        """
        Comprehensive analysis of a website's SSL/TLS implementation
        
        Args:
            hostname: Domain name to analyze (e.g., 'example.com')
            
        Returns:
            Dictionary containing all analysis results
        """
        print(f"\n{'='*60}")
        print(f"Analyzing: {hostname}")
        print(f"{'='*60}")
        
        result = {
            'hostname': hostname,
            'timestamp': datetime.now().isoformat(),
            'status': 'success'
        }
        
        try:
            # Get certificate and connection info
            cert_info = self._get_certificate_info(hostname)
            result.update(cert_info)
            
            # Test all supported protocols
            result['supported_protocols'] = self._test_all_protocols(hostname)
            
            # Add note about protocol testing limitations
            result['protocol_test_note'] = 'Note: Python 3.13 + OpenSSL 3.x may not detect TLS 1.0/1.1 even if server supports them due to security policies.'
            
            # Detect certificate type
            result['certificate_type'] = self._detect_certificate_type(cert_info)
            
            # Check HSTS
            result['hsts'] = self._check_hsts(hostname)
            
            # Analyze security features
            security_analysis = self._analyze_security(cert_info, result['supported_protocols'], result['hsts'])
            result['security_analysis'] = security_analysis
            
            # Calculate security score
            result['security_score'] = self._calculate_security_score(security_analysis)
            
        except Exception as e:
            result['status'] = 'error'
            result['error'] = str(e)
            print(f"Error analyzing {hostname}: {e}")
            
        return result
    
    def _get_certificate_info(self, hostname: str) -> Dict[str, Any]:
        """Extract detailed certificate information"""
        context = ssl.create_default_context()
        
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                # Get basic certificate info
                cert_dict = ssock.getpeercert()
                cert_bin = ssock.getpeercert(binary_form=True)
                tls_version = ssock.version()
                cipher = ssock.cipher()
                
                # Parse certificate using cryptography library
                cert_obj = x509.load_der_x509_certificate(cert_bin, default_backend())
                
                # Extract certificate details
                info = {
                    'tls_version': tls_version,
                    'cipher_suite': {
                        'name': cipher[0] if cipher else None,
                        'protocol': cipher[1] if cipher else None,
                        'bits': cipher[2] if cipher else None
                    },
                    'certificate': {
                        'subject': self._format_name(cert_dict.get('subject', [])),
                        'issuer': self._format_name(cert_dict.get('issuer', [])),
                        'version': cert_obj.version.name,
                        'serial_number': cert_obj.serial_number,
                        'not_before': cert_obj.not_valid_before.isoformat(),
                        'not_after': cert_obj.not_valid_after.isoformat(),
                        'signature_algorithm': cert_obj.signature_algorithm_oid._name,
                        'public_key_algorithm': cert_obj.public_key().__class__.__name__,
                        'public_key_size': cert_obj.public_key().key_size if hasattr(cert_obj.public_key(), 'key_size') else None,
                        'san': self._extract_san(cert_dict)
                    }
                }
                
                # Check if certificate is expired
                now = datetime.now()
                not_after = datetime.fromisoformat(info['certificate']['not_after'].replace('Z', '+00:00'))
                not_before = datetime.fromisoformat(info['certificate']['not_before'].replace('Z', '+00:00'))
                
                info['certificate']['is_expired'] = now > not_after.replace(tzinfo=None)
                info['certificate']['is_not_yet_valid'] = now < not_before.replace(tzinfo=None)
                info['certificate']['days_until_expiry'] = (not_after.replace(tzinfo=None) - now).days
                
                return info
    
    def _test_all_protocols(self, hostname: str) -> List[str]:
        """Test which TLS/SSL protocols the server supports"""
        supported = []
        
        # Test TLS 1.3
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_3
            context.maximum_version = ssl.TLSVersion.TLSv1_3
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    supported.append('TLS 1.3')
        except Exception:
            pass
        
        # Test TLS 1.2
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.maximum_version = ssl.TLSVersion.TLSv1_2
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    supported.append('TLS 1.2')
        except Exception:
            pass
        
        # Test TLS 1.1 (deprecated)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
            context.minimum_version = ssl.TLSVersion.TLSv1_1
            context.maximum_version = ssl.TLSVersion.TLSv1_1
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    supported.append('TLS 1.1')
        except Exception:
            pass
        
        # Test TLS 1.0 (deprecated)
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
            context.minimum_version = ssl.TLSVersion.TLSv1
            context.maximum_version = ssl.TLSVersion.TLSv1
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=5) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    supported.append('TLS 1.0')
        except Exception:
            pass
        
        # Test SSL 3.0 - Usually disabled
        try:
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.set_ciphers('DEFAULT:@SECLEVEL=0')
            context.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
            if hasattr(ssl, 'OP_NO_TLSv1_3'):
                context.options |= ssl.OP_NO_TLSv1_3
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            with socket.create_connection((hostname, 443), timeout=3) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    supported.append('SSL 3.0')
        except Exception:
            pass
        
        return supported
    
    def _detect_certificate_type(self, cert_info: Dict[str, Any]) -> str:
        """Detect if certificate is DV, OV, or EV"""
        cert = cert_info.get('certificate', {})
        subject = cert.get('subject', '')
        
        # Check for organization name
        if 'organizationName=' in subject or 'O=' in subject:
            # Check issuer for EV indicators
            issuer = cert.get('issuer', '').lower()
            if any(ev_indicator in issuer for ev_indicator in ['ev ', 'extended validation', 'ev rsa', 'ev ecc']):
                return 'EV'
            return 'OV'
        
        return 'DV'
    
    def _check_hsts(self, hostname: str) -> Dict[str, Any]:
        """Check for HTTP Strict Transport Security (HSTS) header"""
        hsts_info = {
            'enabled': False,
            'max_age': 0,
            'include_subdomains': False,
            'preload': False,
            'header': None
        }
        
        try:
            # Make HTTPS request to check headers
            response = requests.get(f'https://{hostname}', timeout=10, verify=True, allow_redirects=True)
            
            # Check for Strict-Transport-Security header
            hsts_header = response.headers.get('Strict-Transport-Security', '')
            
            if hsts_header:
                hsts_info['enabled'] = True
                hsts_info['header'] = hsts_header
                
                # Parse max-age
                for directive in hsts_header.split(';'):
                    directive = directive.strip().lower()
                    if directive.startswith('max-age='):
                        try:
                            hsts_info['max_age'] = int(directive.split('=')[1])
                        except:
                            pass
                    elif directive == 'includesubdomains':
                        hsts_info['include_subdomains'] = True
                    elif directive == 'preload':
                        hsts_info['preload'] = True
        except:
            pass  # HSTS check failed, but don't break the analysis
        
        return hsts_info
                
    def _format_name(self, name_tuple: tuple) -> str:
        """Format certificate subject/issuer name"""
        if not name_tuple:
            return ""
        parts = []
        for rdn in name_tuple:
            for attr in rdn:
                parts.append(f"{attr[0]}={attr[1]}")
        return ", ".join(parts)
    
    def _extract_san(self, cert_dict: dict) -> List[str]:
        """Extract Subject Alternative Names"""
        san = []
        if 'subjectAltName' in cert_dict:
            san = [name[1] for name in cert_dict['subjectAltName']]
        return san
    
    def _analyze_security(self, cert_info: Dict[str, Any], supported_protocols: List[str], hsts: Dict[str, Any]) -> Dict[str, Any]:
        """Analyze security aspects using SSL Labs methodology (version 2009r - May 2025)"""
        security = {
            'strengths': [],
            'weaknesses': [],
            'recommendations': [],
            'warnings': [],  # SSL Labs has warnings that affect A- grade
            'protocol_score': 0,
            'key_exchange_score': 0,
            'cipher_score': 0,
            'grade_cap': None,  # Caps grade to specific letter
            'grade_cap_reason': None,
            'is_grade_f': False,  # For critical failures
            'hsts_enabled': hsts.get('enabled', False),
            'hsts_max_age': hsts.get('max_age', 0),
            'supports_tls13': 'TLS 1.3' in supported_protocols
        }
        
        # Check for deprecated protocol support
        deprecated_protocols = [p for p in supported_protocols if p in ['SSL 2.0', 'SSL 3.0', 'TLS 1.0', 'TLS 1.1']]
        if deprecated_protocols:
            security['weaknesses'].append(f"Supports deprecated protocols: {', '.join(deprecated_protocols)}")
            security['recommendations'].append("Disable TLS 1.0 and TLS 1.1 support")
        
        # Check TLS version
        tls_version = cert_info.get('tls_version', '')
        if tls_version in ['TLSv1.3', 'TLSv1.2']:
            security['strengths'].append(f"Using secure TLS version: {tls_version}")
        elif tls_version == 'TLSv1.1':
            security['weaknesses'].append(f"Using outdated TLS version: {tls_version}")
            security['recommendations'].append("Upgrade to TLS 1.2 or 1.3")
        elif tls_version in ['TLSv1', 'SSLv3', 'SSLv2']:
            security['weaknesses'].append(f"Using insecure TLS/SSL version: {tls_version}")
            security['recommendations'].append("CRITICAL: Upgrade to TLS 1.2 or 1.3 immediately")
        
        # SSL Labs Protocol Score (30%)
        # Protocol ratings: SSL 2.0=0%, SSL 3.0=80%, TLS 1.0=90%, TLS 1.1=95%, TLS 1.2/1.3=100%
        protocol_scores = {
            'SSL 2.0': 0,
            'SSL 3.0': 80,
            'TLS 1.0': 90,
            'TLS 1.1': 95,
            'TLS 1.2': 100,
            'TLS 1.3': 100
        }
        
        protocol_values = [protocol_scores.get(p, 0) for p in supported_protocols]
        if protocol_values:
            best_protocol = max(protocol_values)
            worst_protocol = min(protocol_values)
            security['protocol_score'] = (best_protocol + worst_protocol) / 2
        else:
            security['protocol_score'] = 0
        
        # Check cipher suite
        cipher = cert_info.get('cipher_suite', {})
        cipher_name = cipher.get('name', '')
        has_aead = False
        if 'GCM' in cipher_name or 'CHACHA20' in cipher_name:
            security['strengths'].append(f"Using modern cipher suite with AEAD: {cipher_name}")
            has_aead = True
        if 'CBC' in cipher_name:
            security['weaknesses'].append(f"Using CBC mode cipher (vulnerable to padding oracle attacks)")
        
        # SSL Labs Cipher Strength Score (40%)
        # 0 bits=0%, <128=20%, <256=80%, >=256=100%
        cipher_bits = cipher.get('bits', 0)
        if cipher_bits == 0:
            cipher_strength = 0
        elif cipher_bits < 128:
            cipher_strength = 20
        elif cipher_bits < 256:
            cipher_strength = 80
        else:
            cipher_strength = 100
        
        # For SSL Labs: (strongest + weakest) / 2, but we only have one cipher
        security['cipher_score'] = cipher_strength
        
        if cipher_bits >= 256:
            security['strengths'].append(f"Strong key size: {cipher_bits} bits")
        elif cipher_bits < 128:
            security['weaknesses'].append(f"Weak key size: {cipher_bits} bits")
            security['recommendations'].append("Use cipher suites with at least 128-bit keys")
        
        # Check certificate
        cert = cert_info.get('certificate', {})
        
        # Check expiry
        if cert.get('is_expired'):
            security['weaknesses'].append("Certificate is EXPIRED")
            security['recommendations'].append("Renew the certificate immediately")
        elif cert.get('days_until_expiry', 999) < 30:
            security['weaknesses'].append(f"Certificate expiring soon: {cert.get('days_until_expiry')} days")
            security['recommendations'].append("Plan certificate renewal")
        else:
            security['strengths'].append(f"Certificate valid for {cert.get('days_until_expiry')} more days")
        
        # Check signature algorithm
        sig_alg = cert.get('signature_algorithm', '')
        if 'sha256' in sig_alg.lower() or 'sha384' in sig_alg.lower() or 'sha512' in sig_alg.lower():
            security['strengths'].append(f"Using strong signature algorithm: {sig_alg}")
        elif 'sha1' in sig_alg.lower():
            security['weaknesses'].append(f"Using weak signature algorithm: {sig_alg}")
            security['recommendations'].append("Use SHA-256 or stronger signature algorithm")
        elif 'md5' in sig_alg.lower():
            security['weaknesses'].append(f"Using insecure signature algorithm: {sig_alg}")
            security['recommendations'].append("CRITICAL: Replace MD5 with SHA-256 or stronger")
        
        # Check public key size
        key_size = cert.get('public_key_size')
        key_type = cert.get('public_key_algorithm', '')
        
        if key_size:
            # ECC keys have different strength equivalents
            is_ecc = 'EC' in key_type or 'Elliptic' in key_type
            
            if is_ecc:
                # ECC 256-bit ≈ RSA 3072-bit, very strong
                if key_size >= 256:
                    security['strengths'].append(f"Strong public key size: {key_size} bits (ECC)")
                else:
                    security['weaknesses'].append(f"Weak public key size: {key_size} bits (ECC)")
                    security['recommendations'].append("Use at least 256-bit ECC keys")
            else:
                # RSA keys
                if key_size >= 2048:
                    security['strengths'].append(f"Strong public key size: {key_size} bits")
                elif key_size < 2048:
                    security['weaknesses'].append(f"Weak public key size: {key_size} bits")
                    security['recommendations'].append("Use at least 2048-bit RSA keys")
        
        # SSL Labs Key Exchange Score (30%)
        # ECC 256-bit = ~RSA 3072-bit strength, so treat differently
        pub_key_size = key_size or 0
        
        if is_ecc and pub_key_size >= 256:
            # ECC 256+ bits is equivalent to RSA 3072+ bits
            key_exchange_strength = 100
        elif pub_key_size == 0:
            key_exchange_strength = 0
        elif pub_key_size < 512:
            key_exchange_strength = 20
        elif pub_key_size < 1024:
            key_exchange_strength = 40
        elif pub_key_size < 2048:
            key_exchange_strength = 80
        elif pub_key_size < 4096:
            key_exchange_strength = 90
        else:
            key_exchange_strength = 100
        
        security['key_exchange_score'] = key_exchange_strength
        
        # Check SAN
        san = cert.get('san', [])
        if san:
            security['strengths'].append(f"Certificate includes {len(san)} Subject Alternative Name(s)")
        
        # Check HSTS
        if hsts.get('enabled'):
            max_age = hsts.get('max_age', 0)
            max_age_months = max_age / (30 * 24 * 60 * 60)  # Convert to months
            if max_age >= 15768000:  # 6 months in seconds
                security['strengths'].append(f"HSTS enabled with long max-age: {max_age_months:.1f} months")
                if hsts.get('include_subdomains'):
                    security['strengths'].append("HSTS includeSubDomains enabled")
                if hsts.get('preload'):
                    security['strengths'].append("HSTS preload enabled")
            else:
                security['weaknesses'].append(f"HSTS max-age too short: {max_age_months:.1f} months")
                security['recommendations'].append("Set HSTS max-age to at least 6 months (15768000 seconds)")
        else:
            security['weaknesses'].append("HSTS not enabled")
            security['recommendations'].append("Enable HTTP Strict Transport Security (HSTS) with max-age >= 6 months")
        
        # ============================================
        # SSL Labs Grade Capping Rules (2009r - May 2025)
        # ============================================
        cap_reasons = []
        grade_cap = None  # Will hold the maximum grade allowed
        is_grade_f = False
        
        # CRITICAL FAILURES (Grade F)
        # Rule: SSL 2.0 support = F
        if 'SSL 2.0' in supported_protocols:
            is_grade_f = True
            cap_reasons.append('SSL 2.0 supported (F)')
            security['weaknesses'].append('CRITICAL: SSL 2.0 is supported - immediate F grade')
        
        # Rule: Key < 1024 bits = F (insecure key)
        if not is_ecc and pub_key_size > 0 and pub_key_size < 1024:
            is_grade_f = True
            cap_reasons.append('insecure key <1024 bits (F)')
            security['weaknesses'].append('CRITICAL: RSA key size < 1024 bits is insecure')
        
        # Rule: MD5 certificate signature = F
        if 'md5' in sig_alg.lower():
            is_grade_f = True
            cap_reasons.append('MD5 certificate signature (F)')
        
        # GRADE CAPS
        # Rule (2009q): TLS 1.0 or TLS 1.1 support = cap to B
        if any(p in supported_protocols for p in ['TLS 1.0', 'TLS 1.1']):
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('TLS 1.0/1.1 supported (cap B)')
        
        # Rule (2009h): SSL 3.0 support = cap to B
        if 'SSL 3.0' in supported_protocols:
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('SSL 3.0 supported (cap B)')
        
        # Rule (2009j): No TLS 1.2+ = cap to C
        if not any(p in supported_protocols for p in ['TLS 1.2', 'TLS 1.3']):
            if grade_cap is None or grade_cap > 'C':
                grade_cap = 'C'
            cap_reasons.append('no TLS 1.2+ (cap C)')
        
        # Rule (2009e): Weak key (<2048 bits RSA) = cap to B
        if not is_ecc and pub_key_size > 0 and pub_key_size < 2048:
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('weak RSA key <2048 bits (cap B)')
        
        # Rule (2009p): No AEAD ciphers = cap to B
        if not has_aead:
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('no AEAD cipher (cap B)')
            security['weaknesses'].append('No AEAD (authenticated encryption) cipher support')
            security['recommendations'].append('Enable AEAD ciphers (GCM, CHACHA20-POLY1305)')
        
        # Rule (2009p): No Forward Secrecy = cap to B
        tls_version = cert_info.get('tls_version', '')
        has_fs = False
        if tls_version == 'TLSv1.3':
            has_fs = True  # TLS 1.3 always has FS
        elif 'DHE' in cipher_name or 'ECDHE' in cipher_name:
            has_fs = True
        
        if not has_fs:
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('no forward secrecy (cap B)')
            security['weaknesses'].append('No Forward Secrecy support')
            security['recommendations'].append('Enable DHE or ECDHE key exchange')
        else:
            security['strengths'].append('Forward Secrecy supported')
        
        # Rule (2009i): RC4 support = cap to B
        if 'RC4' in cipher_name:
            if grade_cap is None or grade_cap > 'B':
                grade_cap = 'B'
            cap_reasons.append('RC4 cipher (cap B)')
            security['weaknesses'].append('RC4 cipher is weak and deprecated')
        
        # Rule (2009n): 3DES with TLS 1.1+ = cap to C (64-bit block size vulnerability)
        if '3DES' in cipher_name or 'DES-CBC3' in cipher_name:
            if tls_version in ['TLSv1.1', 'TLSv1.2', 'TLSv1.3']:
                if grade_cap is None or grade_cap > 'C':
                    grade_cap = 'C'
                cap_reasons.append('3DES with TLS 1.1+ (cap C)')
            security['weaknesses'].append('3DES cipher has 64-bit block size (SWEET32 vulnerable)')
        
        # WARNINGS (affect A- grade per 2009r)
        # Rule (2009r): No TLS 1.3 = warning, cap to A-
        if 'TLS 1.3' not in supported_protocols:
            security['warnings'].append('TLS 1.3 not supported')
            security['recommendations'].append('Enable TLS 1.3 for best security')
        
        # Rule (2009r): HSTS disabled = warning, cap to A-
        if not hsts.get('enabled'):
            security['warnings'].append('HSTS not enabled')
        
        if cap_reasons:
            security['grade_cap_reason'] = ', '.join(cap_reasons)
        security['grade_cap'] = grade_cap
        security['is_grade_f'] = is_grade_f
        
        return security
    
    def _calculate_security_score(self, security_analysis: Dict[str, Any]) -> Dict[str, Any]:
        """Calculate security score using SSL Labs methodology (version 2009r)"""
        strengths = len(security_analysis.get('strengths', []))
        weaknesses = len(security_analysis.get('weaknesses', []))
        warnings = len(security_analysis.get('warnings', []))
        
        # Get protocol score (30%)
        protocol_score = security_analysis.get('protocol_score', 0)
        
        # Get key exchange score (30%)
        key_exchange_score = security_analysis.get('key_exchange_score', 0)
        
        # Get cipher strength score (40%)
        cipher_score = security_analysis.get('cipher_score', 0)
        
        # Calculate weighted final score (SSL Labs methodology)
        # Formula: 0.3 * protocol + 0.3 * key_exchange + 0.4 * cipher
        score = int((protocol_score * 0.30) + (key_exchange_score * 0.30) + (cipher_score * 0.40))
        
        # Determine base grade from numerical score (SSL Labs Table 1)
        if score >= 80:
            grade = 'A'
        elif score >= 65:
            grade = 'B'
        elif score >= 50:
            grade = 'C'
        elif score >= 35:
            grade = 'D'
        elif score >= 20:
            grade = 'E'
        else:
            grade = 'F'
        
        # Step 1: Check for critical failures (immediate F)
        if security_analysis.get('is_grade_f', False):
            grade = 'F'
        
        # Step 2: Apply grade caps (can only lower the grade)
        grade_cap = security_analysis.get('grade_cap')
        if grade_cap and grade != 'F':
            grade_order = ['F', 'E', 'D', 'C', 'B', 'A-', 'A', 'A+']
            if grade in grade_order:
                current_idx = grade_order.index(grade)
                cap_idx = grade_order.index(grade_cap) if grade_cap in grade_order else current_idx
                if current_idx > cap_idx:
                    grade = grade_cap
        
        # Step 3: Handle warnings (2009e, 2009r) - warnings result in A- instead of A
        # Per SSL Labs: A- is for servers with good config that have warnings
        if grade == 'A' and warnings > 0:
            grade = 'A-'
        
        # Step 4: Award A+ for exceptional configurations (SSL Labs 2009e, 2009f, 2009h, 2009r criteria)
        # Requirements:
        # - Must have A grade (not A-)
        # - No grade caps
        # - No weaknesses
        # - No warnings
        # - HSTS enabled with max-age >= 6 months (15768000 seconds)
        # - TLS 1.3 supported (2009r)
        # - No SHA1 certificates (2009f)
        if grade == 'A':
            hsts_enabled = security_analysis.get('hsts_enabled', False)
            hsts_max_age = security_analysis.get('hsts_max_age', 0)
            supports_tls13 = security_analysis.get('supports_tls13', False)
            grade_cap_reason = security_analysis.get('grade_cap_reason')
            
            can_be_aplus = (
                not grade_cap_reason and
                weaknesses == 0 and
                warnings == 0 and
                hsts_enabled and
                hsts_max_age >= 15768000 and  # 6 months
                supports_tls13  # Required per 2009r
            )
            
            if can_be_aplus:
                grade = 'A+'
        
        return {
            'score': score,
            'grade': grade,
            'strengths_count': strengths,
            'weaknesses_count': weaknesses,
            'warnings_count': warnings,
            'protocol_score': protocol_score,
            'key_exchange_score': key_exchange_score,
            'cipher_score': cipher_score,
            'grade_cap': grade_cap,
            'grade_cap_reason': security_analysis.get('grade_cap_reason')
        }
    
    def analyze_multiple_websites(self, websites: Dict[str, List[str]]) -> Dict[str, List[Dict]]:
        """
        Analyze multiple websites grouped by category
        
        Args:
            websites: Dictionary with categories as keys and list of domains as values
            
        Returns:
            Dictionary with analysis results grouped by category
        """
        all_results = {}
        
        for category, domains in websites.items():
            print(f"\n\n{'#'*60}")
            print(f"Category: {category.upper()}")
            print(f"{'#'*60}")
            
            category_results = []
            for domain in domains:
                result = self.analyze_website(domain)
                category_results.append(result)
                self.results.append(result)
            
            all_results[category] = category_results
        
        return all_results
    
    def print_summary(self, results: Dict[str, List[Dict]]):
        """Print a summary comparison across categories"""
        print(f"\n\n{'='*80}")
        print("SUMMARY REPORT - SSL/TLS Certificate Implementation Analysis")
        print(f"{'='*80}\n")
        
        for category, sites in results.items():
            print(f"\n{category.upper()}")
            print(f"{'-'*80}")
            print(f"{'Website':<30} {'Grade':<8} {'TLS Version':<12} {'Key Size':<10} {'Days Left':<10}")
            print(f"{'-'*80}")
            
            for site in sites:
                if site['status'] == 'success':
                    hostname = site['hostname']
                    grade = site['security_score']['grade']
                    tls_ver = site['tls_version']
                    key_size = site['certificate']['public_key_size'] or 'N/A'
                    days_left = site['certificate']['days_until_expiry']
                    
                    print(f"{hostname:<30} {grade:<8} {tls_ver:<12} {key_size:<10} {days_left:<10}")
                else:
                    print(f"{site['hostname']:<30} {'ERROR':<8} {site.get('error', 'Unknown error')}")
            
            # Calculate category statistics
            successful = [s for s in sites if s['status'] == 'success']
            if successful:
                avg_score = sum(s['security_score']['score'] for s in successful) / len(successful)
                print(f"\nCategory Average Security Score: {avg_score:.1f}/100")
    
    def export_to_json(self, filename: str = "ssl_analysis_results.json"):
        """Export results to JSON file"""
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(self.results, f, indent=2, ensure_ascii=False)
        print(f"\nResults exported to {filename}")


# Example websites for thesis analysis
EXAMPLE_WEBSITES = {
    'Banks': [
        'www.chase.com',           # Chase Bank (US)
        'www.bankofamerica.com',   # Bank of America (US)
        'www.hsbc.com',            # HSBC (UK)
        'www.db.com',              # Deutsche Bank (Germany)
        'www.bnpparibas.com',      # BNP Paribas (France)
    ],
    'Online Stores': [
        'www.amazon.com',          # Amazon
        'www.ebay.com',            # eBay
        'www.walmart.com',         # Walmart
        'www.target.com',          # Target
        'www.bestbuy.com',         # Best Buy
    ],
    'News Portals': [
        'www.bbc.com',             # BBC News (UK)
        'www.cnn.com',             # CNN (US)
        'www.nytimes.com',         # New York Times (US)
        'www.theguardian.com',     # The Guardian (UK)
        'www.reuters.com',         # Reuters
    ]
}


def main():
    """Main function to run the SSL/TLS analysis"""
    analyzer = SSLAnalyzer()
    
    # Analyze all example websites
    results = analyzer.analyze_multiple_websites(EXAMPLE_WEBSITES)
    
    # Print summary
    analyzer.print_summary(results)
    
    # Export results
    analyzer.export_to_json()
    
    print("\n" + "="*80)
    print("Analysis completed! Check ssl_analysis_results.json for detailed results.")
    print("="*80)


if __name__ == "__main__":
    main()
