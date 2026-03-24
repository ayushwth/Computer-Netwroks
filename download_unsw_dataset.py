"""
Download and process UNSW-NB15 dataset
Multi-class attack classification: Normal, DoS, R2L, U2R, Probe
"""

import os
import pandas as pd
import numpy as np
from sklearn.preprocessing import LabelEncoder

def download_unsw_dataset():
    """Download UNSW-NB15 dataset"""
    print("Downloading UNSW-NB15 dataset...")
    
    # UNSW-NB15 dataset URLs
    train_url = "https://raw.githubusercontent.com/unsw-sydneyuni/unsw-nb15-datasets/master/UNSW_NB15_training-set.csv"
    test_url = "https://raw.githubusercontent.com/unsw-sydneyuni/unsw-nb15-datasets/master/UNSW_NB15_testing-set.csv"
    
    try:
        # Download training set
        print("  Downloading training set...")
        df_train = pd.read_csv(train_url)
        
        # Download test set
        print("  Downloading test set...")
        df_test = pd.read_csv(test_url)
        
        # Combine datasets
        df = pd.concat([df_train, df_test], ignore_index=True)
        print(f"✓ Dataset downloaded: {len(df)} records")
        
        return df
    except Exception as e:
        print(f"✗ Download failed: {e}")
        print("  Creating synthetic dataset instead...")
        return create_synthetic_unsw_dataset()

def create_synthetic_unsw_dataset():
    """Create synthetic UNSW-NB15-like dataset"""
    print("Creating synthetic UNSW-NB15-like dataset...")
    
    np.random.seed(42)
    
    # Attack types
    attack_types = ['Normal', 'DoS', 'Probe', 'R2L', 'U2R']
    
    # Synthetic packet data
    packets = []
    labels = []
    
    # Normal traffic (25%)
    normal_samples = [
        "GET / HTTP/1.1",
        "POST /api/users HTTP/1.1",
        "DNS query google.com",
        "HTTPS connection 192.168.1.1:443",
        "TCP SYN 192.168.1.1:22",
        "UDP packet port 53",
        "SSH login 192.168.1.1",
        "SMTP connection port 25",
        "FTP data transfer",
        "SSL/TLS handshake"
    ]
    
    # DoS attacks (25%)
    dos_samples = [
        "SYN flood 192.168.1.5",
        "UDP flood 192.168.1.5:53",
        "ICMP flood 192.168.1.5",
        "HTTP flood GET /",
        "Slowloris attack",
        "ACK flood 192.168.1.5",
        "DNS amplification",
        "NTP reflection attack",
        "Smurf attack",
        "LAND attack"
    ]
    
    # Probe/Scan (20%)
    probe_samples = [
        "NMAP syn scan",
        "Masscan port enumeration",
        "Port scan 1-65535",
        "Host discovery ping sweep",
        "Service enumeration",
        "OS fingerprinting",
        "Vulnerability scan",
        "Banner grabbing",
        "Network reconnaissance",
        "Traceroute mapping"
    ]
    
    # R2L - Remote to Local (15%)
    r2l_samples = [
        "telnet admin password123",
        "FTP anonymous login",
        "SSH brute force admin:pass",
        "rlogin -l root",
        "SQL injection admin' OR '1'='1",
        "Buffer overflow attack",
        "Exploit CVE-2021-12345",
        "RCE command injection",
        "LDAP injection",
        "XXE XML external entity"
    ]
    
    # U2R - User to Root (15%)
    u2r_samples = [
        "sudo exploit privilege escalation",
        "UAC bypass technique",
        "Kernel exploit shellcode",
        "DLL hijacking escalation",
        "Token impersonation attack",
        "Registry modification exploit",
        "Process hollowing rootkit",
        "Syscall hooking attack",
        "Driver exploit loading",
        "Capability escalation"
    ]
    
    # Generate balanced dataset
    samples_per_class = 200
    
    for sample in normal_samples * (samples_per_class // len(normal_samples)):
        packets.append(sample)
        labels.append('Normal')
    
    for sample in dos_samples * (samples_per_class // len(dos_samples)):
        packets.append(sample)
        labels.append('DoS')
    
    for sample in probe_samples * (samples_per_class // len(probe_samples)):
        packets.append(sample)
        labels.append('Probe')
    
    for sample in r2l_samples * (samples_per_class // len(r2l_samples)):
        packets.append(sample)
        labels.append('R2L')
    
    for sample in u2r_samples * (samples_per_class // len(u2r_samples)):
        packets.append(sample)
        labels.append('U2R')
    
    # Create DataFrame
    df = pd.DataFrame({
        'packet_data': packets,
        'attack_type': labels  # Use attack_type directly instead of label
    })
    
    # Shuffle
    df = df.sample(frac=1).reset_index(drop=True)
    
    print(f"✓ Synthetic dataset created: {len(df)} records")
    print(f"  Distribution:")
    print(df['attack_type'].value_counts())
    
    return df

def process_dataset(df):
    """Preprocess dataset"""
    print("\nProcessing dataset...")
    
    # If attack_type already exists, use it
    if 'attack_type' in df.columns:
        df_processed = df[['packet_data', 'attack_type']].copy()
    elif 'label' in df.columns:
        # Map attack categories - case insensitive
        def map_attack_type(x):
            x_lower = str(x).strip().lower()
            label_mapping = {
                'normal': 'Normal',
                'dos': 'DoS',
                'probe': 'Probe',
                'r2l': 'R2L',
                'u2r': 'U2R',
                'generic': 'Probe',
                'exploits': 'U2R',
                'fuzzers': 'DoS',
                'reconnaissance': 'Probe',
                'shellcode': 'U2R',
                'worms': 'DoS',
                'backdoors': 'R2L'
            }
            return label_mapping.get(x_lower, 'Normal')
        
        df['attack_type'] = df['label'].apply(map_attack_type)
        df_processed = df[['packet_data', 'attack_type']].copy()
    elif 'attack_cat' in df.columns:
        df['attack_type'] = df['attack_cat']
        df_processed = df[['packet_data', 'attack_type']].copy()
    else:
        print("✗ No attack type column found")
        return None
    
    # Show distribution
    print("Attack type distribution:")
    print(df_processed['attack_type'].value_counts())
    
    return df_processed

def save_dataset(df, filepath):
    """Save processed dataset"""
    df.to_csv(filepath, index=False)
    print(f"\n✓ Dataset saved to {filepath}")
    return filepath

if __name__ == "__main__":
    print("=" * 50)
    print("UNSW-NB15 Dataset Preparation")
    print("=" * 50)
    
    # Download or create dataset
    df = download_unsw_dataset()
    
    # Process
    df_processed = process_dataset(df)
    
    if df_processed is not None:
        # Save
        output_path = 'dataset/unsw_nb15_processed.csv'
        save_dataset(df_processed, output_path)
        
        print("\n" + "=" * 50)
        print("NEXT STEP: python train_multiclass_model.py")
        print("=" * 50)
