"""
Statistical Analysis and Reporting Tools for Thesis
Helps convert SSL analysis results into thesis-ready tables and statistics
"""

import json
from typing import Dict, List, Any
from collections import Counter, defaultdict
import statistics


class ThesisStatistics:
    """Generate statistical analysis and tables for thesis"""
    
    def __init__(self, json_file: str):
        """Load results from JSON file"""
        with open(json_file, 'r', encoding='utf-8') as f:
            self.data = json.load(f)
        
        # Filter successful analyses only
        self.successful = [d for d in self.data if d['status'] == 'success']
        
    def overview_table(self):
        """Generate overview statistics table"""
        print("\n" + "="*80)
        print("TABLE 1: Overview of Analyzed Websites")
        print("="*80)
        
        total = len(self.data)
        successful = len(self.successful)
        failed = total - successful
        
        print(f"\nTotal websites analyzed: {total}")
        print(f"Successful analyses: {successful}")
        print(f"Failed analyses: {failed}")
        print(f"Success rate: {(successful/total*100):.1f}%")
        
        # Markdown table format
        print("\n| Metric | Count | Percentage |")
        print("|--------|-------|------------|")
        print(f"| Total Analyzed | {total} | 100% |")
        print(f"| Successful | {successful} | {(successful/total*100):.1f}% |")
        print(f"| Failed | {failed} | {(failed/total*100):.1f}% |")
        
    def tls_version_distribution(self):
        """Analyze TLS version distribution"""
        print("\n" + "="*80)
        print("TABLE 2: TLS Version Distribution")
        print("="*80)
        
        versions = Counter(d['tls_version'] for d in self.successful)
        total = len(self.successful)
        
        print("\n| TLS Version | Count | Percentage |")
        print("|-------------|-------|------------|")
        for version, count in sorted(versions.items(), reverse=True):
            print(f"| {version} | {count} | {(count/total*100):.1f}% |")
        
        return versions
    
    def security_grade_distribution(self):
        """Analyze security grade distribution"""
        print("\n" + "="*80)
        print("TABLE 3: Security Grade Distribution")
        print("="*80)
        
        grades = Counter(d['security_score']['grade'] for d in self.successful)
        total = len(self.successful)
        
        print("\n| Grade | Count | Percentage | Description |")
        print("|-------|-------|------------|-------------|")
        grade_desc = {
            'A': 'Excellent',
            'B': 'Good',
            'C': 'Adequate',
            'D': 'Poor',
            'F': 'Inadequate'
        }
        for grade in ['A', 'B', 'C', 'D', 'F']:
            count = grades.get(grade, 0)
            desc = grade_desc[grade]
            print(f"| {grade} | {count} | {(count/total*100):.1f}% | {desc} |")
        
        return grades
    
    def security_scores_statistics(self):
        """Calculate security score statistics"""
        print("\n" + "="*80)
        print("TABLE 4: Security Score Statistics")
        print("="*80)
        
        scores = [d['security_score']['score'] for d in self.successful]
        
        stats = {
            'Mean': statistics.mean(scores),
            'Median': statistics.median(scores),
            'Mode': statistics.mode(scores) if len(set(scores)) < len(scores) else 'N/A',
            'Std Dev': statistics.stdev(scores) if len(scores) > 1 else 0,
            'Min': min(scores),
            'Max': max(scores),
            'Range': max(scores) - min(scores)
        }
        
        print("\n| Statistic | Value |")
        print("|-----------|-------|")
        for stat, value in stats.items():
            if isinstance(value, float):
                print(f"| {stat} | {value:.2f} |")
            else:
                print(f"| {stat} | {value} |")
        
        return stats
    
    def certificate_analysis(self):
        """Analyze certificate properties"""
        print("\n" + "="*80)
        print("TABLE 5: Certificate Analysis")
        print("="*80)
        
        # Public key sizes
        key_sizes = Counter(d['certificate']['public_key_size'] for d in self.successful)
        
        print("\n### Public Key Size Distribution")
        print("| Key Size (bits) | Count | Percentage |")
        print("|-----------------|-------|------------|")
        total = len(self.successful)
        for size, count in sorted(key_sizes.items(), reverse=True):
            print(f"| {size} | {count} | {(count/total*100):.1f}% |")
        
        # Signature algorithms
        sig_algs = Counter(d['certificate']['signature_algorithm'] for d in self.successful)
        
        print("\n### Signature Algorithm Distribution")
        print("| Algorithm | Count | Percentage |")
        print("|-----------|-------|------------|")
        for alg, count in sorted(sig_algs.items(), key=lambda x: x[1], reverse=True):
            print(f"| {alg} | {count} | {(count/total*100):.1f}% |")
        
        # Certificate validity
        expiry_days = [d['certificate']['days_until_expiry'] for d in self.successful]
        
        print("\n### Certificate Validity Statistics")
        print("| Statistic | Days |")
        print("|-----------|------|")
        print(f"| Average | {statistics.mean(expiry_days):.1f} |")
        print(f"| Median | {statistics.median(expiry_days):.1f} |")
        print(f"| Min | {min(expiry_days)} |")
        print(f"| Max | {max(expiry_days)} |")
        
        return {
            'key_sizes': key_sizes,
            'signature_algorithms': sig_algs,
            'expiry_stats': {
                'mean': statistics.mean(expiry_days),
                'median': statistics.median(expiry_days),
                'min': min(expiry_days),
                'max': max(expiry_days)
            }
        }
    
    def cipher_suite_analysis(self):
        """Analyze cipher suite usage"""
        print("\n" + "="*80)
        print("TABLE 6: Cipher Suite Analysis")
        print("="*80)
        
        # Cipher names
        ciphers = Counter(d['cipher_suite']['name'] for d in self.successful)
        
        print("\n### Most Common Cipher Suites")
        print("| Cipher Suite | Count | Key Size |")
        print("|--------------|-------|----------|")
        
        # Show top 10
        for cipher, count in ciphers.most_common(10):
            # Find key size for this cipher
            key_size = next((d['cipher_suite']['bits'] for d in self.successful 
                           if d['cipher_suite']['name'] == cipher), 'N/A')
            print(f"| {cipher[:50]} | {count} | {key_size} bits |")
        
        # Key size distribution
        key_bits = Counter(d['cipher_suite']['bits'] for d in self.successful)
        
        print("\n### Cipher Key Size Distribution")
        print("| Key Size (bits) | Count | Percentage |")
        print("|-----------------|-------|------------|")
        total = len(self.successful)
        for bits, count in sorted(key_bits.items(), reverse=True):
            print(f"| {bits} | {count} | {(count/total*100):.1f}% |")
        
        return {
            'ciphers': ciphers,
            'key_sizes': key_bits
        }
    
    def security_issues_summary(self):
        """Summarize security strengths and weaknesses"""
        print("\n" + "="*80)
        print("TABLE 7: Security Issues Summary")
        print("="*80)
        
        all_strengths = []
        all_weaknesses = []
        all_recommendations = []
        
        for d in self.successful:
            all_strengths.extend(d['security_analysis']['strengths'])
            all_weaknesses.extend(d['security_analysis']['weaknesses'])
            all_recommendations.extend(d['security_analysis']['recommendations'])
        
        print("\n### Most Common Strengths (Top 10)")
        strength_counts = Counter(all_strengths)
        print("| Strength | Occurrences |")
        print("|----------|-------------|")
        for strength, count in strength_counts.most_common(10):
            print(f"| {strength[:60]} | {count} |")
        
        if all_weaknesses:
            print("\n### Most Common Weaknesses")
            weakness_counts = Counter(all_weaknesses)
            print("| Weakness | Occurrences |")
            print("|----------|-------------|")
            for weakness, count in weakness_counts.most_common(10):
                print(f"| {weakness[:60]} | {count} |")
        else:
            print("\n✅ No weaknesses found in analyzed websites!")
        
        if all_recommendations:
            print("\n### Most Common Recommendations")
            rec_counts = Counter(all_recommendations)
            print("| Recommendation | Occurrences |")
            print("|----------------|-------------|")
            for rec, count in rec_counts.most_common(10):
                print(f"| {rec[:60]} | {count} |")
        
        return {
            'strengths': strength_counts,
            'weaknesses': weakness_counts,
            'recommendations': Counter(all_recommendations)
        }
    
    def generate_full_report(self):
        """Generate complete statistical report for thesis"""
        print("\n" + "#"*80)
        print("COMPLETE STATISTICAL ANALYSIS REPORT")
        print("SSL/TLS Certificate Implementation Analysis")
        print("#"*80)
        
        self.overview_table()
        self.tls_version_distribution()
        self.security_grade_distribution()
        self.security_scores_statistics()
        self.certificate_analysis()
        self.cipher_suite_analysis()
        self.security_issues_summary()
        
        print("\n" + "#"*80)
        print("END OF REPORT")
        print("#"*80 + "\n")
    
    def export_to_csv(self, output_file='thesis_data.csv'):
        """Export data to CSV for Excel analysis"""
        import csv
        
        # Prepare flat data structure
        csv_data = []
        for d in self.successful:
            row = {
                'hostname': d['hostname'],
                'tls_version': d['tls_version'],
                'security_grade': d['security_score']['grade'],
                'security_score': d['security_score']['score'],
                'cipher_suite': d['cipher_suite']['name'],
                'cipher_bits': d['cipher_suite']['bits'],
                'public_key_size': d['certificate']['public_key_size'],
                'signature_algorithm': d['certificate']['signature_algorithm'],
                'days_until_expiry': d['certificate']['days_until_expiry'],
                'is_expired': d['certificate']['is_expired'],
                'strengths_count': d['security_score']['strengths_count'],
                'weaknesses_count': d['security_score']['weaknesses_count'],
            }
            csv_data.append(row)
        
        # Write to CSV
        with open(output_file, 'w', newline='', encoding='utf-8') as f:
            if csv_data:
                writer = csv.DictWriter(f, fieldnames=csv_data[0].keys())
                writer.writeheader()
                writer.writerows(csv_data)
        
        print(f"\n✅ Data exported to {output_file}")
        print(f"   {len(csv_data)} records exported")
        print(f"   Open in Excel for charts and pivot tables")


def compare_categories(json_file: str, category_field='hostname'):
    """
    Compare statistics across different categories
    Requires that hostnames contain category identifiers
    """
    with open(json_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    successful = [d for d in data if d['status'] == 'success']
    
    # Try to categorize by hostname patterns
    categories = defaultdict(list)
    
    # Simple categorization - you can customize this
    for d in successful:
        hostname = d['hostname'].lower()
        if any(bank in hostname for bank in ['bank', 'chase', 'hsbc', 'pkobp', 'mbank']):
            categories['Banks'].append(d)
        elif any(store in hostname for store in ['amazon', 'ebay', 'walmart', 'allegro', 'empik']):
            categories['E-commerce'].append(d)
        elif any(news in hostname for news in ['cnn', 'bbc', 'news', 'gazeta', 'onet', 'wp.pl']):
            categories['News'].append(d)
        else:
            categories['Other'].append(d)
    
    print("\n" + "="*80)
    print("CATEGORY COMPARISON")
    print("="*80)
    
    print("\n| Category | Count | Avg Score | Avg Grade | TLS 1.3 % |")
    print("|----------|-------|-----------|-----------|-----------|")
    
    for category, sites in sorted(categories.items()):
        if not sites:
            continue
        
        avg_score = statistics.mean(s['security_score']['score'] for s in sites)
        grades = [s['security_score']['grade'] for s in sites]
        # Calculate average grade (A=4, B=3, C=2, D=1, F=0)
        grade_values = {'A': 4, 'B': 3, 'C': 2, 'D': 1, 'F': 0}
        avg_grade_value = statistics.mean(grade_values[g] for g in grades)
        grade_reverse = {4: 'A', 3: 'B', 2: 'C', 1: 'D', 0: 'F'}
        avg_grade = grade_reverse[round(avg_grade_value)]
        
        tls13_count = sum(1 for s in sites if s['tls_version'] == 'TLSv1.3')
        tls13_pct = (tls13_count / len(sites)) * 100
        
        print(f"| {category} | {len(sites)} | {avg_score:.1f} | {avg_grade} | {tls13_pct:.0f}% |")


def main():
    """Main function to generate thesis statistics"""
    import sys
    
    if len(sys.argv) > 1:
        json_file = sys.argv[1]
    else:
        # Try to find a results file
        import os
        possible_files = [
            'ssl_analysis_results.json',
            'test_results.json',
            'polish_websites_ssl_analysis.json',
            'thesis_data.json'
        ]
        
        json_file = None
        for f in possible_files:
            if os.path.exists(f):
                json_file = f
                break
        
        if not json_file:
            print("❌ No results file found!")
            print("\nUsage: python thesis_statistics.py [results_file.json]")
            print("\nOr run ssl_analyzer.py first to generate results.")
            return
    
    print(f"\n📊 Analyzing: {json_file}")
    
    # Generate statistics
    stats = ThesisStatistics(json_file)
    stats.generate_full_report()
    
    # Export to CSV
    csv_file = json_file.replace('.json', '.csv')
    stats.export_to_csv(csv_file)
    
    # Try category comparison
    try:
        compare_categories(json_file)
    except Exception as e:
        print(f"\nℹ️  Category comparison not available: {e}")


if __name__ == "__main__":
    main()
