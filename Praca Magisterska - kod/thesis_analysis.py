"""
Thesis Analysis - Custom Website List
SSL/TLS Analysis for Selected Websites
"""

from ssl_analyzer import SSLAnalyzer
from datetime import datetime

# Comprehensive website list for thesis analysis
# 5 categories, each with 5 Polish and 5 International websites
THESIS_WEBSITES = {
    # ==================== 1. BANKI / BANKS ====================
    'Banki (Polska)': [
        'www.pkobp.pl',           # PKO Bank Polski - największy bank w Polsce
        'www.ing.pl',             # ING Bank Śląski
        'www.mbank.pl',           # mBank
        'www.santander.pl',       # Santander Bank Polska
        'www.pekao.com.pl',       # Bank Pekao SA
    ],
    'Banks (International)': [
        'www.chase.com',          # JPMorgan Chase (USA)
        'www.bankofamerica.com',  # Bank of America (USA)
        'www.hsbc.com',           # HSBC (UK)
        'www.db.com',             # Deutsche Bank (Germany)
        'www.ubs.com',            # UBS (Switzerland)
    ],
    
    # ==================== 2. E-COMMERCE ====================
    'E-commerce (Polska)': [
        'www.allegro.pl',         # Allegro - największy serwis e-commerce w Polsce
        'www.olx.pl',             # OLX Polska
        'www.ceneo.pl',           # Ceneo - porównywarka cen
        'www.empik.com',          # Empik
        'www.x-kom.pl',           # x-kom
    ],
    'E-commerce (International)': [
        'www.amazon.com',         # Amazon (USA)
        'www.ebay.com',           # eBay (USA)
        'www.walmart.com',        # Walmart (USA)
        'www.alibaba.com',        # Alibaba (China)
        'www.etsy.com',           # Etsy (USA)
    ],
    
    # ==================== 3. INSTYTUCJE RZĄDOWE + UCZELNIE ====================
    'Instytucje rządowe i uczelnie (Polska)': [
        'www.pacjent.gov.pl',     # Portal rządowy
        'www.zus.pl',             # Zakład Ubezpieczeń Społecznych
        'www.podatki.gov.pl',     # Portal podatkowy
        'www.uw.edu.pl',          # Uniwersytet Warszawski
        'www.pw.edu.pl',          # Politechnika Warszawska
    ],
    'Government & Universities (International)': [
        'www.usa.gov',            # USA Government Portal
        'www.gov.uk',             # UK Government Portal
        'www.europa.eu',          # European Union Portal
        'www.harvard.edu',        # Harvard University (USA)
        'www.ox.ac.uk',           # Oxford University (UK)
    ],
    
    # ==================== 4. WIADOMOŚCI / NEWS ====================
    'Wiadomości (Polska)': [
        'www.onet.pl',            # Onet
        'www.wp.pl',              # Wirtualna Polska
        'www.interia.pl',         # Interia
        'www.tvn24.pl',           # TVN24
        'www.polsatnews.pl',      # Polsat News
    ],
    'News (International)': [
        'www.bbc.com',            # BBC (UK)
        'www.cnn.com',            # CNN (USA)
        'www.nytimes.com',        # New York Times (USA)
        'www.reuters.com',        # Reuters (UK)
        'www.theguardian.com',    # The Guardian (UK)
    ],
    
    # ==================== 5. TELEKOMUNIKACJA + TECHNOLOGIA ====================
    'Telekomunikacja i technologia (Polska)': [
        'www.orange.pl',          # Orange Polska
        'www.plus.pl',            # Plus (Polkomtel)
        'www.t-mobile.pl',        # T-Mobile Polska
        'www.play.pl',            # Play
        'www.home.pl',            # home.pl - hosting/technologia
    ],
    'Telecom & Technology (International)': [
        'www.microsoft.com',      # Microsoft (USA)
        'www.apple.com',          # Apple (USA)
        'www.github.com',         # GitHub (USA)
        'www.cloudflare.com',     # Cloudflare (USA)
        'www.cisco.com',          # Cisco (USA)
    ],
}


def run_thesis_analysis():
    """Run complete analysis for thesis websites"""
    print("\n" + "="*80)
    print("SSL/TLS CERTIFICATE ANALYSIS")
    print("="*80)
    print(f"\nAnalysis date: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"Number of websites: {len(THESIS_WEBSITES)} categories, {sum(len(sites) for sites in THESIS_WEBSITES.values())} sites")
    print("\n" + "="*80)
    
    # Create analyzer
    analyzer = SSLAnalyzer()
    
    # Run analysis
    results = analyzer.analyze_multiple_websites(THESIS_WEBSITES)
    
    # Print summary
    print("\n\n" + "="*80)
    print("SUMMARY")
    print("="*80)
    analyzer.print_summary(results)
    
    # Export results
    filename = f'thesis_analysis_{datetime.now().strftime("%Y%m%d_%H%M%S")}.json'
    analyzer.export_to_json(filename)
    
    # Print detailed results for each site
    print_detailed_results(results)
    
    return results


def print_detailed_results(results):
    """Print detailed analysis for each website"""
    print("\n\n" + "="*80)
    print("DETAILED ANALYSIS RESULTS")
    print("="*80)
    
    lp = 1
    for category, sites in results.items():
        for site in sites:
            print(f"\n{'='*80}")
            print(f"{lp}. {category}: {site['hostname']}")
            print(f"{'='*80}")
            
            if site['status'] == 'success':
                print(f"\nStatus: SUCCESS")
                print(f"\nTLS Version: {site['tls_version']}")
                print(f"Supported Protocols: {', '.join(site.get('supported_protocols', []))}")
                print(f"Certificate Type: {site.get('certificate_type', 'N/A')}")
                print(f"Security Grade: {site['security_score']['grade']}")
                print(f"Score: {site['security_score']['score']}/100")
                
                print(f"\nCipher Suite:")
                print(f"  - Name: {site['cipher_suite']['name']}")
                print(f"  - Protocol: {site['cipher_suite']['protocol']}")
                print(f"  - Key Length: {site['cipher_suite']['bits']} bits")
                
                print(f"\nCertificate:")
                print(f"  - Issuer: {site['certificate']['issuer'][:80]}...")
                print(f"  - Valid Until: {site['certificate']['not_after']}")
                print(f"  - Days Until Expiry: {site['certificate']['days_until_expiry']}")
                print(f"  - Signature Algorithm: {site['certificate']['signature_algorithm']}")
                print(f"  - Key Size: {site['certificate']['public_key_size']} bits")
                print(f"  - Key Type: {site['certificate']['public_key_algorithm']}")
                
                if site['certificate']['is_expired']:
                    print(f"\n  WARNING: Certificate expired!")
                
                print(f"\nStrengths ({site['security_score']['strengths_count']}):")
                for strength in site['security_analysis']['strengths']:
                    print(f"  + {strength}")
                
                if site['security_analysis'].get('warnings'):
                    print(f"\nWarnings ({site['security_score'].get('warnings_count', 0)}):")
                    for warning in site['security_analysis']['warnings']:
                        print(f"  ! {warning}")
                
                if site['security_analysis']['weaknesses']:
                    print(f"\nWeaknesses ({site['security_score']['weaknesses_count']}):")
                    for weakness in site['security_analysis']['weaknesses']:
                        print(f"  - {weakness}")
                
                if site['security_score'].get('grade_cap_reason'):
                    print(f"\nGrade Cap Reason: {site['security_score']['grade_cap_reason']}")
                
                if site['security_analysis']['recommendations']:
                    print(f"\nRecommendations:")
                    for rec in site['security_analysis']['recommendations']:
                        print(f"  > {rec}")
            else:
                print(f"\nStatus: ERROR")
                print(f"Error message: {site.get('error', 'Unknown error')}")
            
            lp += 1
    
    print("\n" + "="*80)


def generate_thesis_table():
    """Generate a thesis-ready table from results (Markdown format)"""
    import json
    import os
    
    # Find most recent results file
    files = [f for f in os.listdir('.') if f.startswith('thesis_analysis_') and f.endswith('.json')]
    if not files:
        print("No results file found. Run the analysis first!")
        return
    
    latest_file = sorted(files)[-1]
    print(f"\nUsing results from: {latest_file}")
    
    with open(latest_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    # Group results by inferring category from hostname
    # First, build a reverse lookup from the THESIS_WEBSITES dict
    hostname_to_category = {}
    for category, sites in THESIS_WEBSITES.items():
        for site in sites:
            hostname_to_category[site] = category
    
    print("\n" + "="*120)
    print("TABELA WYNIKÓW ANALIZY SSL/TLS")
    print("="*120)
    
    print("\n| Lp. | Kategoria | Domena | Typ Cert. | Ocena | TLS | Protokoły | Klucz | Dni do wygaśnięcia |")
    print("|-----|-----------|--------|-----------|-------|-----|-----------|-------|-------------------|")
    
    lp = 1
    for item in data:
        hostname = item['hostname']
        category = hostname_to_category.get(hostname, 'Inne')
        
        if item['status'] == 'success':
            cert_type = item.get('certificate_type', 'DV')
            grade = item['security_score']['grade']
            tls = item['tls_version']
            protocols = ', '.join(item.get('supported_protocols', []))
            key_size = f"{item['certificate']['public_key_size']} bits"
            days_left = item['certificate']['days_until_expiry']
            print(f"| {lp} | {category[:20]} | {hostname} | {cert_type} | {grade} | {tls} | {protocols} | {key_size} | {days_left} |")
        else:
            print(f"| {lp} | {category[:20]} | {hostname} | - | ERROR | - | - | - | - |")
        lp += 1
    
    # Generate statistics
    print("\n" + "="*120)
    print("STATYSTYKI")
    print("="*120)
    
    successful = [d for d in data if d['status'] == 'success']
    failed = [d for d in data if d['status'] != 'success']
    
    print(f"\nPrzeanalizowano: {len(data)} stron")
    print(f"  - Sukces: {len(successful)}")
    print(f"  - Błędy: {len(failed)}")
    
    if failed:
        print(f"\nStrony z błędami:")
        for f in failed:
            print(f"  - {f['hostname']}: {f.get('error', 'Unknown error')}")
    
    if successful:
        from collections import Counter
        
        # Average score
        avg_score = sum(s['security_score']['score'] for s in successful) / len(successful)
        print(f"\nŚredni wynik bezpieczeństwa: {avg_score:.1f}/100")
        
        # Grade distribution
        grades = Counter(s['security_score']['grade'] for s in successful)
        print(f"\nRozkład ocen:")
        for grade in ['A+', 'A', 'A-', 'B', 'C', 'D', 'E', 'F']:
            count = grades.get(grade, 0)
            if count > 0:
                pct = count/len(successful)*100
                bar = '█' * int(pct/5)
                print(f"  {grade:3}: {count:3} ({pct:5.1f}%) {bar}")
        
        # TLS version distribution
        tls_versions = Counter(s['tls_version'] for s in successful)
        print(f"\nWersje TLS (negocjowane):")
        for version, count in sorted(tls_versions.items(), reverse=True):
            pct = count/len(successful)*100
            print(f"  {version}: {count} ({pct:.1f}%)")
        
        # Protocol support analysis
        print(f"\nWsparcie dla protokołów:")
        tls13_support = sum(1 for s in successful if 'TLS 1.3' in s.get('supported_protocols', []))
        tls12_support = sum(1 for s in successful if 'TLS 1.2' in s.get('supported_protocols', []))
        tls11_support = sum(1 for s in successful if 'TLS 1.1' in s.get('supported_protocols', []))
        tls10_support = sum(1 for s in successful if 'TLS 1.0' in s.get('supported_protocols', []))
        
        print(f"  TLS 1.3: {tls13_support}/{len(successful)} ({tls13_support/len(successful)*100:.1f}%)")
        print(f"  TLS 1.2: {tls12_support}/{len(successful)} ({tls12_support/len(successful)*100:.1f}%)")
        print(f"  TLS 1.1 (przestarzały): {tls11_support}/{len(successful)} ({tls11_support/len(successful)*100:.1f}%)")
        print(f"  TLS 1.0 (przestarzały): {tls10_support}/{len(successful)} ({tls10_support/len(successful)*100:.1f}%)")
        
        # Certificate type distribution
        cert_types = Counter(s.get('certificate_type', 'Unknown') for s in successful)
        print(f"\nTypy certyfikatów:")
        for ctype, count in cert_types.most_common():
            print(f"  {ctype}: {count} ({count/len(successful)*100:.1f}%)")
        
        # Key size analysis
        key_sizes = [s['certificate']['public_key_size'] for s in successful if s['certificate'].get('public_key_size')]
        if key_sizes:
            print(f"\nRozmiary kluczy:")
            key_counter = Counter(key_sizes)
            for size, count in sorted(key_counter.items()):
                print(f"  {size} bits: {count} ({count/len(successful)*100:.1f}%)")
        
        # HSTS analysis
        hsts_enabled = sum(1 for s in successful if s.get('hsts', {}).get('enabled', False))
        print(f"\nHSTS (HTTP Strict Transport Security):")
        print(f"  Włączone: {hsts_enabled}/{len(successful)} ({hsts_enabled/len(successful)*100:.1f}%)")
        
        # Grade caps analysis
        capped = [s for s in successful if s['security_score'].get('grade_cap_reason')]
        print(f"\nPrzyczyny obniżenia ocen:")
        if capped:
            cap_reasons = Counter()
            for s in capped:
                for reason in s['security_score']['grade_cap_reason'].split(', '):
                    cap_reasons[reason] += 1
            for reason, count in cap_reasons.most_common():
                print(f"  {reason}: {count}")
        else:
            print("  Brak obniżeń ocen")
    
    # Export to CSV for thesis
    csv_filename = latest_file.replace('.json', '.csv')
    export_to_csv(data, csv_filename, hostname_to_category)
    print(f"\n✓ Wyeksportowano do CSV: {csv_filename}")


def export_to_csv(data, filename, hostname_to_category):
    """Export results to CSV for use in thesis"""
    import csv
    
    with open(filename, 'w', newline='', encoding='utf-8-sig') as f:  # utf-8-sig for Excel compatibility
        writer = csv.writer(f, delimiter=';')  # Semicolon for Polish Excel
        
        # Header
        writer.writerow([
            'Lp.', 'Kategoria', 'Domena', 'Status', 'Typ Certyfikatu', 'Ocena', 'Wynik',
            'TLS Negocjowany', 'Protokoły', 'Szyfr', 'Klucz (bits)', 'Typ Klucza',
            'Algorytm Podpisu', 'Dni do Wygaśnięcia', 'HSTS', 'HSTS Max-Age',
            'Powód Obniżenia Oceny', 'Liczba Mocnych Stron', 'Liczba Słabości'
        ])
        
        for i, item in enumerate(data, 1):
            hostname = item['hostname']
            category = hostname_to_category.get(hostname, 'Inne')
            
            if item['status'] == 'success':
                writer.writerow([
                    i,
                    category,
                    hostname,
                    'OK',
                    item.get('certificate_type', ''),
                    item['security_score']['grade'],
                    item['security_score']['score'],
                    item['tls_version'],
                    ', '.join(item.get('supported_protocols', [])),
                    item['cipher_suite']['name'],
                    item['certificate']['public_key_size'],
                    item['certificate']['public_key_algorithm'],
                    item['certificate']['signature_algorithm'],
                    item['certificate']['days_until_expiry'],
                    'Tak' if item.get('hsts', {}).get('enabled') else 'Nie',
                    item.get('hsts', {}).get('max_age', 0),
                    item['security_score'].get('grade_cap_reason', ''),
                    item['security_score']['strengths_count'],
                    item['security_score']['weaknesses_count']
                ])
            else:
                writer.writerow([
                    i, category, hostname, 'BŁĄD', '', '', '', '', '', '', '', '', '', '', '', '', 
                    item.get('error', 'Unknown'), '', ''
                ])


if __name__ == "__main__":
    import sys
    
    if len(sys.argv) > 1 and sys.argv[1] == 'table':
        # Generate table from existing results
        generate_thesis_table()
    else:
        # Run analysis
        print("\nStarting analysis...")
        print("Duration: approximately 50-100 seconds")
        print("="*80)
        
        results = run_thesis_analysis()
        
        print("\n\n" + "="*80)
        print("ANALYSIS COMPLETED")
        print("="*80)
        print("\nTo generate table, run:")
        print("  python thesis_analysis.py table")
        print("\nTo generate statistics, run:")
        print("  python thesis_statistics.py thesis_analysis_*.json")
        print("="*80 + "\n")
