# Malicious Packet Detection System

An ML-powered network security tool that detects malicious packets using TF-IDF vectorization and Logistic Regression.

## Installation

```bash
pip install -r requirements.txt
```

## Quick Start

### 1. Train the Model
```bash
python train_model.py
```
This trains the detector on 100 labeled packet examples (50 benign, 50 malicious).

**Output:**
- `models/packet_model.pkl` - Trained classifier
- `models/vectorizer.pkl` - Text vectorizer
- `models/model_metadata.json` - Model metrics

### 2. Run the Interactive Detector
```bash
python detector.py
```

**Usage:**
- Type any packet text to analyze
- Command `test` to run 10 preset test cases
- Command `quit` or `exit` to stop

**Example:**
```
> SELECT * FROM users WHERE id=1
[MALICIOUS]
Malicious Probability: 92.34%
Safe Probability: 7.66%

> GET / HTTP/1.1
[BENIGN]
Malicious Probability: 3.45%
Safe Probability: 96.55%

> test
Running test cases...
Test 1: HTTP GET... [PASS] Expected: BENIGN, Got: BENIGN
...
Test accuracy: 100% (10/10)
```

## Detection Categories

- **SQL Injection**: `SELECT * FROM`, `DROP TABLE`, `' OR '1'='1`
- **XSS Payloads**: `<script>`, `javascript:`, event handlers
- **Port Scans**: NMAP, Masscan, rapid port enumeration
- **DDoS Attacks**: SYN flood, UDP flood, ICMP flood patterns
- **Command Injection**: Shell commands, reverse shells
- **Privilege Escalation**: `cmd.exe`, `powershell`, registry modification
- **Buffer Overflow**: Shellcode, ROP gadgets, format strings
- **Weak Auth**: Telnet, rlogin, brute force patterns
- **Benign Traffic**: HTTP, DNS, HTTPS, SSH normal operations

## Project Structure

```
Packet_Detection/
├── dataset/
│   └── packets_dataset.csv       (100 labeled packet examples)
├── models/                        (trained model artifacts)
│   ├── packet_model.pkl
│   ├── vectorizer.pkl
│   └── model_metadata.json
├── train_model.py                (training script)
├── detector.py                   (interactive detection CLI)
├── requirements.txt              (dependencies)
└── README.md                     (this file)
```

## Performance

- **Accuracy**: ~95%+ on test set
- **Training Samples**: 80
- **Test Samples**: 20
- **Features**: 500 TF-IDF features with 1-2 word n-grams
- **Algorithm**: Logistic Regression (max_iter=1000)

## Files

- `packets_dataset.csv` - Training dataset with packet data and labels
- `train_model.py` - Creates and trains the ML model
- `detector.py` - Interactive packet analyzer with test mode
- `requirements.txt` - Python dependencies
- `README.md` - Documentation

---
**For CN (Computer Networks) course project**
