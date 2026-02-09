# PoIS (Provable and Information-Theoretic Security) Assignments

This repository contains Python implementations for PoIS course assignments focusing on provably secure cryptographic constructions.

---

## Assignment Index

| Assignment | File | Topic | Description |
|------------|------|-------|-------------|
| 1 | [assignment1.py](./assignment1.py) | PRG based on DLP | Provably secure Pseudo Random Generator based on Discrete Logarithm Problem |
| 2 | [assignment2.py](./assignment2.py) | PRF from PRG | Pseudo Random Function constructed from PRG using GGM construction |
| 3 | [assignment3.py](./assignment3.py) | CPA-Secure Encryption | CPA-secure encryption scheme constructed from PRF |

---

## Assignment 1: Provably Secure PRG based on DLP

**File:** `assignment1.py`

### Overview

Implementation of the **Blum-Micali Pseudo Random Generator**, a provably secure PRG whose security is based on the hardness of the Discrete Logarithm Problem (DLP).

### Theoretical Background

The Blum-Micali generator works as follows:
- Uses a safe prime $p$ and a generator $g$ of $\mathbb{Z}_p^*$
- Given a seed $x_0$, computes $x_{i+1} = g^{x_i} \mod p$
- Output bit: $b_i = 1$ if $x_i < \frac{p-1}{2}$, else $b_i = 0$

**Security Theorem:** If the Discrete Logarithm Problem is hard in $\mathbb{Z}_p^*$, then the Blum-Micali generator is a cryptographically secure PRG.

### Features

- **Safe Prime Generation:** Generates primes $p = 2q + 1$ where both $p$ and $q$ are prime
- **Generator Finding:** Finds a generator $g$ of the multiplicative group $\mathbb{Z}_p^*$
- **Bit Generation:** Produces pseudorandom bits using the hardcore predicate
- **Byte/Integer Generation:** Utility functions for generating random bytes and integers
- **Range Generation:** Generate random numbers in a specified range

### Usage

```python
from assignment1 import BlumMicaliPRG

# Create PRG with 256-bit security parameter
prg = BlumMicaliPRG(bits=256)

# Generate random data
random_bits = prg.generate_bits(20)       # List of 20 bits
random_bytes = prg.generate_bytes(16)      # 16 random bytes
random_int = prg.generate_int(64)          # 64-bit random integer
random_range = prg.generate_range(1, 100)  # Random int in [1, 100)
```

### Running Tests

```bash
python3 assignment1.py
```

This runs a comprehensive test suite including:
1. Safe prime generation verification
2. Generator validation
3. Basic PRG functionality
4. Determinism (same seed → same output)
5. Statistical tests (frequency, runs, autocorrelation)
6. Range generation bounds
7. Security demonstration
8. Byte distribution analysis

---

## Assignment 2: Pseudo Random Function from PRG

**File:** `assignment2.py`

### Overview

Implementation of a **Pseudo Random Function (PRF)** constructed from the PRG in Assignment 1 using the **GGM (Goldreich-Goldwasser-Micali) construction**.

### Theoretical Background

The GGM construction builds a PRF from any length-doubling PRG:
- Given a PRG $G: \{0,1\}^n \to \{0,1\}^{2n}$, write $G(s) = G_0(s) \| G_1(s)$
- For key $k$ and input $x = x_1 x_2 \ldots x_m$:
  $$F_k(x) = G_{x_m}(G_{x_{m-1}}(\ldots G_{x_1}(k)\ldots))$$

**Security Theorem:** If $G$ is a secure PRG, then the GGM construction yields a secure PRF.

**Security Chain:** DLP Hardness → Blum-Micali PRG → GGM PRF

### Features

- **Length-Doubling PRG:** Wrapper around Blum-Micali that doubles input length
- **GGM PRF:** Full tree-based PRF construction
- **Simple PRF:** Alternative practical construction
- **Bytes Interface:** Evaluate PRF on byte inputs
- **Configurable Parameters:** Adjustable input/output sizes and security level

### Usage

```python
from assignment2 import GGMPRF, SimplePRF

# Create GGM PRF
prf = GGMPRF(input_bits=16, key_bits=128, prime_bits=256)

# Evaluate PRF
output = prf(100)                      # Evaluate on integer input
output = prf.evaluate(100)             # Same as above
output_bytes = prf.evaluate_bytes(b'\x00\x64')  # Bytes interface

# Simple PRF alternative
simple_prf = SimplePRF(key_bits=128, output_bits=128, prime_bits=256)
output = simple_prf(12345)
```

### Running Tests

```bash
python3 assignment2.py
```

This runs a comprehensive test suite including:
1. Length-doubling PRG verification
2. Basic PRF functionality
3. Key sensitivity (different keys → different outputs)
4. Output distribution analysis
5. Simple PRF construction
6. Bytes interface testing
7. Security properties demonstration
8. Collision resistance verification
9. GGM tree structure verification

---

## Assignment 3: CPA-Secure Encryption from PRF

**File:** `assignment3.py`

### Overview

Implementation of a **CPA-Secure (Chosen Plaintext Attack secure) Encryption Scheme** constructed from the PRF in Assignment 2.

### Theoretical Background

The construction uses the PRF to create a one-time pad for each encryption:
- **Key:** A random key $k$ for the PRF $F_k$
- **Encrypt:** $\text{Enc}(k, m) = (r, F_k(r) \oplus m)$ where $r$ is random
- **Decrypt:** $\text{Dec}(k, (r, c)) = F_k(r) \oplus c$

**Security Theorem (IND-CPA):** If $F$ is a secure PRF, then this encryption scheme is CPA-secure.

**Proof Sketch:**
1. Replace $F_k$ with truly random function $f$ (indistinguishable by PRF security)
2. For fresh $r$, $f(r)$ is truly random and independent
3. $c = f(r) \oplus m$ is a one-time pad → information-theoretically secure

**Security Chain:** DLP Hardness → Blum-Micali PRG → GGM PRF → CPA Encryption

### Features

- **Block Encryption:** Encrypt/decrypt single blocks with explicit nonce
- **Multi-Block Encryption:** CTR-like mode for arbitrary-length messages
- **PKCS7 Padding:** Standard padding for variable-length messages
- **Integer Interface:** Encrypt/decrypt integers directly
- **Simple Variant:** Lighter-weight encryption using SimplePRF

### Usage

```python
from assignment3 import CPASecureEncryption, SimpleCPAEncryption

# Create CPA-secure encryption
enc = CPASecureEncryption(block_bits=128, nonce_bits=64, prime_bits=256)

# Encrypt a message
message = b"This is a secret message!"
ciphertext = enc.encrypt(message)

# Decrypt
decrypted = enc.decrypt(ciphertext)

# Same message encrypts differently each time (CPA security)
ct1 = enc.encrypt(b"Hello")
ct2 = enc.encrypt(b"Hello")  # Different from ct1!

# Integer encryption
nonce, ct = enc.encrypt_int(12345)
plaintext = enc.decrypt_int(nonce, ct)
```

### Running Tests

```bash
python3 assignment3.py
```

This runs a comprehensive test suite including:
1. Basic encryption/decryption
2. Single block encryption
3. Determinism with same nonce
4. Randomness with different nonces (CPA security)
5. Multi-block encryption
6. Integer encryption
7. CPA security simulation
8. Key sensitivity
9. Simple CPA encryption
10. PKCS7 padding verification
11. Edge cases (empty, single byte, large messages)

---

## Requirements

- Python 3.6+
- No external dependencies (uses only standard library)

---

## Author

Generated for PoIS Assignments - February 2026
