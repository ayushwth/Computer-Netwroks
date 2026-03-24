"""
Multi-class packet detector
Shows probability breakdown for each attack type:
Normal, DoS, R2L, U2R, Probe
"""

import joblib
import json
import os
from tabulate import tabulate

print("=" * 50)
print("MULTI-CLASS MALICIOUS PACKET DETECTOR")
print("=" * 50)

# Load model and vectorizer
print("\nLoading model...")
try:
    model = joblib.load('models/multiclass_model.pkl')
    vectorizer = joblib.load('models/multiclass_vectorizer.pkl')
    
    with open('models/multiclass_metadata.json', 'r') as f:
        metadata = json.load(f)
    
    print("✓ Model loaded successfully")
    print(f"✓ Attack types: {', '.join(metadata['attack_types'])}")
    print(f"✓ Model accuracy: {metadata['testing_accuracy']:.2%}")
    print(f"✓ Precision: {metadata['precision']:.2%}")
    print(f"✓ Recall: {metadata['recall']:.2%}")
except Exception as e:
    print(f"✗ Error loading model: {e}")
    print("  Run: python train_multiclass_model.py")
    exit(1)

print("\n" + "=" * 50)
print("PACKET ANALYSIS MODE")
print("=" * 50)
print("\nCommands:")
print("  - Type a packet to analyze (shows all attack probabilities)")
print("  - 'examples' to see sample packets")
print("  - 'test' to run preset test cases")
print("  - 'quit' or 'exit' to quit")

def analyze_packet(packet_data):
    """Analyze packet and show probabilities for each attack type"""
    
    # Vectorize
    packet_vec = vectorizer.transform([packet_data])
    
    # Get probabilities
    probabilities = model.predict_proba(packet_vec)[0]
    classes = model.classes_
    
    # Get prediction
    prediction = model.predict(packet_vec)[0]
    
    # Prepare results
    results = []
    for class_name, prob in zip(classes, probabilities):
        results.append([class_name, f"{prob * 100:.2f}%"])
    
    # Sort by probability (highest first)
    results.sort(key=lambda x: float(x[1].rstrip('%')), reverse=True)
    
    return prediction, results, packet_data

def show_examples():
    """Show example packets"""
    examples = {
        'Normal': [
            'GET / HTTP/1.1',
            'POST /api/users HTTP/1.1',
            'DNS query google.com',
            'TCP SYN 192.168.1.1:22'
        ],
        'DoS': [
            'SYN flood 192.168.1.5',
            'UDP flood 192.168.1.5:53',
            'HTTP flood GET /',
            'ICMP flood 192.168.1.5'
        ],
        'Probe': [
            'NMAP syn scan',
            'Masscan port enumeration',
            'Service enumeration',
            'Host discovery ping sweep'
        ],
        'R2L': [
            'SQL injection admin\' OR \'1\'=\'1',
            'telnet admin password123',
            'FTP anonymous login',
            'Buffer overflow attack'
        ],
        'U2R': [
            'sudo exploit privilege escalation',
            'Kernel exploit shellcode',
            'DLL hijacking escalation',
            'Registry modification exploit'
        ]
    }
    
    print("\n" + "=" * 50)
    print("EXAMPLE PACKETS BY ATTACK TYPE")
    print("=" * 50)
    for attack_type, packets in examples.items():
        print(f"\n{attack_type}:")
        for packet in packets:
            print(f"  - {packet}")

def run_tests():
    """Run preset test cases"""
    test_cases = [
        # Normal
        ('GET /index.html HTTP/1.1', 'Normal'),
        ('DNS query example.com', 'Normal'),
        ('HTTPS connection 192.168.1.1', 'Normal'),
        
        # DoS
        ('SYN flood attack 192.168.1.5', 'DoS'),
        ('UDP flood 192.168.1.5:53', 'DoS'),
        ('HTTP flood GET /', 'DoS'),
        
        # Probe
        ('NMAP syn scan', 'Probe'),
        ('Port scan 1-65535', 'Probe'),
        ('Service enumeration', 'Probe'),
        
        # R2L
        ('SELECT * FROM users WHERE id=1', 'R2L'),
        ('telnet admin password', 'R2L'),
        
        # U2R
        ('sudo privilege escalation', 'U2R'),
        ('Kernel exploit shellcode', 'U2R'),
    ]
    
    print("\n" + "=" * 50)
    print("RUNNING TEST CASES")
    print("=" * 50)
    
    passed = 0
    failed = 0
    results_data = []
    
    for i, (packet, expected) in enumerate(test_cases, 1):
        prediction, probs, _ = analyze_packet(packet)
        
        status = "✓ PASS" if prediction == expected else "✗ FAIL"
        if prediction == expected:
            passed += 1
        else:
            failed += 1
        
        # Get top probability
        top_prob = float(probs[0][1].rstrip('%'))
        
        results_data.append([
            i,
            status,
            packet[:30] + '...' if len(packet) > 30 else packet,
            expected,
            prediction,
            f"{top_prob:.1f}%"
        ])
    
    # Print table
    headers = ['#', 'Status', 'Packet', 'Expected', 'Got', 'Confidence']
    print("\n" + tabulate(results_data, headers=headers, tablefmt='grid'))
    
    print(f"\n" + "=" * 50)
    print(f"RESULTS: {passed}/{len(test_cases)} passed ({passed/len(test_cases)*100:.1f}%)")
    print("=" * 50)

# Main loop
print("-" * 50)

while True:
    try:
        packet_input = input("\nEnter packet data: ").strip()
        
        if not packet_input:
            continue
        
        if packet_input.lower() in ['quit', 'exit']:
            print("Exiting detector...")
            break
        
        if packet_input.lower() == 'examples':
            show_examples()
            continue
        
        if packet_input.lower() == 'test':
            run_tests()
            continue
        
        # Analyze packet
        prediction, probs, packet_display = analyze_packet(packet_input)
        
        print("-" * 50)
        print(f"\n[PRIMARY CLASSIFICATION: {prediction.upper()}]\n")
        
        # Show all probabilities
        table_data = [[cls, prob] for cls, prob in probs]
        print(tabulate(table_data, headers=['Attack Type', 'Probability'], tablefmt='grid'))
        
        print(f"\nPacket: {packet_display[:80]}{'...' if len(packet_display) > 80 else ''}")
        print("-" * 50)
        
    except KeyboardInterrupt:
        print("\n\nExiting detector...")
        break
    except Exception as e:
        print(f"Error: {e}")
        continue
