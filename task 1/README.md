# Task 1 — Password Strength Analyzer

A Python tool (zero external dependencies) that evaluates password strength, suggests cryptographically secure alternatives, and integrates with SQLite to prevent password reuse using salted key-derivation hashing.

## Key Features

1. **Password Strength Evaluation (`analyzer.py`)**
   - **Length & Character Complexity**: Checks length thresholds (8+, 12+, 16+), lowercase, uppercase, digits, and special characters.
   - **Uniqueness & Pattern Detection**: Detects common/breached passwords, simple l33t substitutions (e.g., `p@ssw0rd`), repeated character runs (`aaa`), sequential characters (`1234`, `abcd`), keyboard walks (`qwerty`), year patterns (`2026`), and low character diversity.
   - **Entropy & Crack-Time Estimates**: Computes effective entropy in bits and estimates brute-force resistance across online throttled, offline slow-hash (`scrypt`/`bcrypt`), and offline fast-GPU scenarios.

2. **Stronger Password Alternatives (`suggester.py`)**
   - Uses Python's OS-backed CSPRNG (`secrets`) to generate:
     - **16-character strong random passwords** covering all 4 character classes
     - **Memorable Diceware-style passphrases** (4 random words + mixed case + digits + symbols)
     - **20-character ultra-strong keys**

3. **SQLite Password Reuse Prevention (`storage.py`)**
   - Stores password history per user in SQLite (`password_history.db`) **without ever storing plaintext passwords**.
   - Generates a fresh 128-bit random salt (`secrets.token_bytes(16)`) per password.
   - Derives hashes with memory-hard `hashlib.scrypt` (`N=16384, r=8, p=1`) and verifies using constant-time `hmac.compare_digest`.

4. **CLI & Web UI (`cli.py`, `web_app.py`)**
   - Interactive & flag-driven CLI.
   - Local Web Dashboard (`http://127.0.0.1:8000`) with real-time strength meter, alternative generator, and live SQLite hash inspector.

## Usage

### Run Unit Tests
```bash
cd "task 1"
python3 -m unittest discover -s tests -v
```

### Run Web UI
```bash
cd "task 1"
python3 web_app.py
# Open http://127.0.0.1:8000
```

### Run CLI
```bash
cd "task 1"
# Interactive mode
python3 cli.py

# Analyze a password and check reuse for user 'alice'
python3 cli.py -u alice -p "My$ecurePass2026!"

# Save a strong password hash to SQLite history
python3 cli.py -u alice -p "T!ger-Cobalt-74-River" --save

# View saved hash history
python3 cli.py -u alice --history

# Generate strong password alternatives
python3 cli.py --suggest
```

## Screenshots & Verification

### Web UI
- **Weak Password Evaluation & Suggestions**
  ![Weak Password Analysis](screenshots/01_weak_password_analysis.png)
- **Strong Password Evaluation & SQLite Reuse Detection**
  ![Strong Password and SQLite Reuse Detection](screenshots/02_strong_password_and_sqlite_reuse.png)

### CLI & Unit Tests
The CLI (`cli.py`) shares the same analyzer, CSPRNG suggester, and SQLite `scrypt` history store as the Web UI (e.g., `python3 cli.py -u demo_user -p "P@ssw0rd123"` scores `20/100 (Very Weak)` and suggests stronger alternatives, `python3 cli.py -u demo_user -p "JxqH2nu(YQ#bn3f_"` scores `100/100 (Very Strong)` and flags `Reuse : [FAIL]` for previously saved passwords, and `python3 cli.py -u demo_user --history` lists stored salted hash metadata).

All 7 unit tests pass (`python3 -m unittest discover -s tests -v`).

## Cryptography & Security Concepts Covered
- **Entropy**: Exponential growth of search space with length and character pool diversity.
- **Salting**: Unique random per-password salts defeat rainbow tables and duplicate hash correlation.
- **Key Stretching (`scrypt`)**: Memory-hard derivation increases attacker cost on CPUs/GPUs.
- **Constant-Time Verification (`hmac.compare_digest`)**: Mitigates timing side-channel attacks.
- **CSPRNG (`secrets`)**: Ensures generated passwords cannot be predicted from seeded PRNG states.
