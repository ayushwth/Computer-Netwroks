#!/usr/bin/env python3
"""
Real-time Malicious Packet Detector
Test packets to detect if they are malicious or benign
"""

import joblib
import json
import sys

print("="*70)
print("MALICIOUS PACKET DETECTOR")
print("="*70)

# Load model and vectorizer
print("\nLoading model...")
try:
    model = joblib.load('models/packet_model.pkl')
    vectorizer = joblib.load('models/vectorizer.pkl')
    
    with open('models/model_metadata.json', 'r') as f:
        metadata = json.load(f)
    
    print("✓ Model loaded successfully")
    print(f"✓ Model accuracy: {metadata['testing_accuracy']:.2%}")
    print(f"✓ Precision: {metadata['precision']:.2%}")
    print(f"✓ Recall: {metadata['recall']:.2%}")
except FileNotFoundError:
    print("ERROR: Model files not found!")
    print("Run: python train_model.py")
    sys.exit(1)

print("\n" + "="*70)
print("PACKET DETECTION MODE")
print("="*70)
print("\nCommands:")
print("  - Type a packet to analyze")
print("  - 'test' to run preset test cases")
print("  - 'quit' or 'exit' to quit")
print("\n" + "-"*70)

TEST_CASES = [
    ("GET / HTTP/1.1", "SAFE"),
    ("POST /api/users HTTP/1.1", "SAFE"),
    ("SELECT * FROM users WHERE id=1", "MALICIOUS"),
    ("'; DROP TABLE users;", "MALICIOUS"),
    ("<script>alert(1)</script>", "MALICIOUS"),
    ("NMAP syn scan", "MALICIOUS"),
    ("GET /download/file.pdf HTTP/1.1", "SAFE"),
    ("cmd.exe /c whoami", "MALICIOUS"),
    ("TCP SYN 192.168.1.1:22", "SAFE"),
    ("Buffer overflow aaaaaaaaaa", "MALICIOUS"),
]

def analyze_packet(packet_data):
    """Analyze a single packet"""
    if not packet_data.strip():
        print("ERROR: Empty packet data")
        return
    
    try:
        # Vectorize packet
        vector = vectorizer.transform([packet_data])
        
        # Get probability
        probability = model.predict_proba(vector)[0][1]  # Probability of being malicious
        
        # Prediction
        prediction = model.predict(vector)[0]
        
        # Determine result
        if probability > 0.5:
            result = "MALICIOUS"
            color = "\033[91m"  # Red
        else:
            result = "BENIGN"
            color = "\033[92m"  # Green
        
        reset = "\033[0m"
        
        print(f"\n{color}[{result}]{reset}")
        print(f"Malicious Probability: {probability*100:.2f}%")
        print(f"Safe Probability: {(1-probability)*100:.2f}%")
        print(f"Packet: {packet_data[:80]}{'...' if len(packet_data) > 80 else ''}")
        print("-"*70)
        
    except Exception as e:
        print(f"ERROR processing packet: {e}")

def run_tests():
    """Run preset test cases"""
    print("\n" + "="*70)
    print("RUNNING TEST CASES")
    print("="*70)
    
    passed = 0
    for i, (packet, expected) in enumerate(TEST_CASES, 1):
        vector = vectorizer.transform([packet])
        probability = model.predict_proba(vector)[0][1]
        prediction = "MALICIOUS" if probability > 0.5 else "BENIGN"
        
        status = "✓ PASS" if prediction == expected else "✗ FAIL"
        color = "\033[92m" if prediction == expected else "\033[91m"
        reset = "\033[0m"
        
        print(f"{i}. {color}{status}{reset}")
        print(f"   Packet: {packet[:60]}...")
        print(f"   Expected: {expected}, Got: {prediction}")
        print(f"   Probability: {probability*100:.2f}%")
        
        if prediction == expected:
            passed += 1
    
    print("\n" + "="*70)
    print(f"RESULTS: {passed}/{len(TEST_CASES)} passed ({passed/len(TEST_CASES)*100:.1f}%)")
    print("="*70)

# Main loop
if __name__ == "__main__":
    try:
        while True:
            user_input = input("\nEnter packet data: ").strip()
            
            if not user_input:
                continue
            
            if user_input.lower() in ['quit', 'exit']:
                print("\nExiting detector...")
                break
            
            if user_input.lower() == 'test':
                run_tests()
                continue
            
            analyze_packet(user_input)
    
    except KeyboardInterrupt:
        print("\n\nInterrupted by user")
        sys.exit(0)
