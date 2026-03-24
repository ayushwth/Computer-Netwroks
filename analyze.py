"""
Command-line packet analyzer
Pass packets as arguments and auto-extract results
Usage: python analyze.py "packet1" "packet2" "packet3"
"""

import sys
import joblib
import json
import csv
from datetime import datetime
from tabulate import tabulate

def load_model():
    """Load trained model and vectorizer"""
    try:
        model = joblib.load('models/multiclass_model.pkl')
        vectorizer = joblib.load('models/multiclass_vectorizer.pkl')
        with open('models/multiclass_metadata.json', 'r') as f:
            metadata = json.load(f)
        return model, vectorizer, metadata
    except Exception as e:
        print(f"✗ Error loading model: {e}")
        print("  Run: python train_multiclass_model.py")
        sys.exit(1)

def analyze_packets(packets, model, vectorizer, metadata):
    """Analyze multiple packets"""
    results = []
    
    for packet in packets:
        if not packet.strip():
            continue
        
        # Vectorize
        packet_vec = vectorizer.transform([packet])
        
        # Get probabilities
        probabilities = model.predict_proba(packet_vec)[0]
        classes = model.classes_
        
        # Get prediction
        prediction = model.predict(packet_vec)[0]
        
        # Build result
        probs_dict = {}
        for class_name, prob in zip(classes, probabilities):
            probs_dict[class_name] = round(prob * 100, 2)
        
        results.append({
            'packet': packet,
            'classification': prediction,
            'confidence': round(max(probabilities) * 100, 2),
            'probabilities': probs_dict
        })
    
    return results

def print_console(results):
    """Print results to console"""
    print("\n" + "=" * 80)
    print("PACKET ANALYSIS RESULTS")
    print("=" * 80)
    
    for i, result in enumerate(results, 1):
        print(f"\n[{i}] {result['packet']}")
        print(f"    Classification: {result['classification'].upper()}")
        print(f"    Confidence: {result['confidence']:.2f}%")
        print("\n    Probability Breakdown:")
        
        # Sort by probability
        probs_sorted = sorted(result['probabilities'].items(), 
                             key=lambda x: x[1], reverse=True)
        
        for attack_type, prob in probs_sorted:
            bar_length = int(prob / 2)
            bar = "#" * bar_length
            print(f"      {attack_type:10} {prob:6.2f}% {bar}")
        print()

def export_csv(results, filename=None):
    """Export results to CSV"""
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"packet_analysis_{timestamp}.csv"
    
    if not results:
        return None
    
    with open(filename, 'w', newline='') as f:
        writer = csv.writer(f)
        
        # Headers
        headers = ['packet', 'classification', 'confidence'] + sorted(results[0]['probabilities'].keys())
        writer.writerow(headers)
        
        # Data
        for result in results:
            row = [
                result['packet'],
                result['classification'],
                result['confidence']
            ]
            for attack_type in sorted(result['probabilities'].keys()):
                row.append(result['probabilities'][attack_type])
            writer.writerow(row)
    
    return filename

def export_json(results, filename=None):
    """Export results to JSON"""
    if filename is None:
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        filename = f"packet_analysis_{timestamp}.json"
    
    with open(filename, 'w') as f:
        json.dump({
            'timestamp': datetime.now().isoformat(),
            'total_packets': len(results),
            'results': results
        }, f, indent=2)
    
    return filename

def print_table(results):
    """Print results as table"""
    table_data = []
    
    for i, result in enumerate(results, 1):
        # Get top 3 probabilities
        probs_sorted = sorted(result['probabilities'].items(), 
                             key=lambda x: x[1], reverse=True)
        top_probs = ', '.join([f"{k}:{v:.1f}%" for k, v in probs_sorted[:3]])
        
        table_data.append([
            i,
            result['packet'][:40] + '...' if len(result['packet']) > 40 else result['packet'],
            result['classification'],
            f"{result['confidence']:.1f}%",
            top_probs
        ])
    
    headers = ['#', 'Packet', 'Classification', 'Confidence', 'Top 3 Probabilities']
    print("\n" + "=" * 120)
    print(tabulate(table_data, headers=headers, tablefmt='grid'))
    print("=" * 120)

def main():
    """Main function"""
    if len(sys.argv) < 2:
        print("Usage: python analyze.py \"packet1\" \"packet2\" \"packet3\" ...")
        print("\nExamples:")
        print('  python analyze.py "SYN flood" "SELECT * FROM admin"')
        print('  python analyze.py "NMAP scan" "GET / HTTP/1.1" "telnet admin"')
        print("\nOptions:")
        print('  --csv       Export to CSV file')
        print('  --json      Export to JSON file')
        print('  --table     Print as table')
        print('  --all       All export formats')
        sys.exit(0)
    
    # Parse arguments
    packets = []
    export_format = 'console'  # default
    
    for arg in sys.argv[1:]:
        if arg == '--csv':
            export_format = 'csv'
        elif arg == '--json':
            export_format = 'json'
        elif arg == '--table':
            export_format = 'table'
        elif arg == '--all':
            export_format = 'all'
        else:
            packets.append(arg)
    
    if not packets:
        print("✗ No packets provided")
        sys.exit(1)
    
    # Load model
    print(f"Loading model... ", end='', flush=True)
    model, vectorizer, metadata = load_model()
    print("[OK]")
    
    # Analyze packets
    print(f"Analyzing {len(packets)} packet(s)... ", end='', flush=True)
    results = analyze_packets(packets, model, vectorizer, metadata)
    print("[OK]\n")
    
    # Export/Display results
    if export_format in ['console', 'all']:
        print_console(results)
    
    if export_format in ['table', 'all']:
        print_table(results)
    
    if export_format in ['csv', 'all']:
        csv_file = export_csv(results)
        print(f"[CSV] Exported to: {csv_file}")
    
    if export_format in ['json', 'all']:
        json_file = export_json(results)
        print(f"[JSON] Exported to: {json_file}")
    
    # Summary
    print(f"\n{'='*80}")
    print(f"Total packets analyzed: {len(results)}")
    print(f"Confidence average: {sum(r['confidence'] for r in results) / len(results):.2f}%")
    print(f"{'='*80}\n")

if __name__ == "__main__":
    main()
