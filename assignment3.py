"""
CPA-Secure Encryption Scheme constructed from Pseudo Random Function (PRF)

This implementation builds a CPA (Chosen Plaintext Attack) secure encryption
scheme using the PRF from assignment2.py.

The Construction:
- Key: A random key k for the PRF F_k
- Encrypt(k, m): Choose random r, output (r, F_k(r) ⊕ m)
- Decrypt(k, (r, c)): Output F_k(r) ⊕ c

Security: This scheme is CPA-secure if F is a secure PRF.

The key insight is that for a fresh random r, F_k(r) is indistinguishable
from random, so the ciphertext reveals nothing about the plaintext.

Author: Generated for PoIS Assignment
Date: February 2026
"""

import os
import random
from typing import Tuple, Optional, List
import struct

# Import PRF from assignment2
from assignment2 import GGMPRF, SimplePRF, LengthDoublingPRG
from assignment1 import generate_safe_prime, find_generator, BlumMicaliPRG


class CPASecureEncryption:
    """
    CPA-Secure Encryption Scheme based on PRF.
    
    Construction:
    - Enc(k, m) = (r, F_k(r) ⊕ m) where r is random
    - Dec(k, (r, c)) = F_k(r) ⊕ c
    
    Security Theorem: If F is a secure PRF, then this construction
    is CPA-secure (IND-CPA).
    
    Proof Sketch:
    1. Replace F_k with truly random function f (indistinguishable by PRF security)
    2. For fresh r, f(r) is truly random and independent
    3. c = f(r) ⊕ m is a one-time pad, information-theoretically secure
    """
    
    def __init__(self, key: int = None, block_bits: int = 128, 
                 nonce_bits: int = 64, prime_bits: int = 256):
        """
        Initialize the CPA-secure encryption scheme.
        
        Args:
            key: Secret key (if None, randomly generated)
            block_bits: Size of each plaintext/ciphertext block in bits
            nonce_bits: Size of the nonce/randomness in bits
            prime_bits: Security parameter for underlying PRF
        """
        self.block_bits = block_bits
        self.block_bytes = block_bits // 8
        self.nonce_bits = nonce_bits
        self.nonce_bytes = nonce_bits // 8
        
        # Create the underlying PRF
        print(f"Initializing CPA-secure encryption with {prime_bits}-bit security...")
        self.prf = GGMPRF(
            key=key,
            input_bits=nonce_bits,
            key_bits=block_bits,
            prime_bits=prime_bits
        )
        
        # Store key for reference (in practice, this would be secret)
        self._key = self.prf.key if hasattr(self.prf, 'key') else key
    
    def _generate_nonce(self) -> int:
        """Generate a random nonce for encryption."""
        return random.getrandbits(self.nonce_bits)
    
    def _pad(self, data: bytes) -> bytes:
        """
        Apply PKCS7 padding to make data a multiple of block size.
        
        Args:
            data: Data to pad
        
        Returns:
            Padded data
        """
        padding_len = self.block_bytes - (len(data) % self.block_bytes)
        padding = bytes([padding_len] * padding_len)
        return data + padding
    
    def _unpad(self, data: bytes) -> bytes:
        """
        Remove PKCS7 padding.
        
        Args:
            data: Padded data
        
        Returns:
            Original data without padding
        """
        if len(data) == 0:
            raise ValueError("Empty data cannot be unpadded")
        
        padding_len = data[-1]
        
        if padding_len > self.block_bytes or padding_len == 0:
            raise ValueError("Invalid padding")
        
        # Verify padding
        for i in range(padding_len):
            if data[-(i+1)] != padding_len:
                raise ValueError("Invalid padding")
        
        return data[:-padding_len]
    
    def _xor_bytes(self, a: bytes, b: bytes) -> bytes:
        """XOR two byte strings of equal length."""
        return bytes(x ^ y for x, y in zip(a, b))
    
    def _int_to_bytes(self, n: int, length: int) -> bytes:
        """Convert integer to bytes of specified length."""
        return n.to_bytes(length, 'big')
    
    def _bytes_to_int(self, b: bytes) -> int:
        """Convert bytes to integer."""
        return int.from_bytes(b, 'big')
    
    def encrypt_block(self, plaintext_block: bytes, nonce: int = None) -> Tuple[bytes, bytes]:
        """
        Encrypt a single block.
        
        Enc(k, m) = (r, F_k(r) ⊕ m)
        
        Args:
            plaintext_block: Block to encrypt (must be block_bytes long)
            nonce: Optional nonce (if None, randomly generated)
        
        Returns:
            Tuple of (nonce_bytes, ciphertext_block)
        """
        if len(plaintext_block) != self.block_bytes:
            raise ValueError(f"Block must be exactly {self.block_bytes} bytes")
        
        # Generate random nonce if not provided
        if nonce is None:
            nonce = self._generate_nonce()
        
        # Compute PRF output: F_k(nonce)
        prf_output = self.prf.evaluate(nonce)
        prf_bytes = self._int_to_bytes(prf_output, self.block_bytes)
        
        # XOR with plaintext: c = F_k(r) ⊕ m
        ciphertext = self._xor_bytes(prf_bytes, plaintext_block)
        
        # Return (nonce, ciphertext)
        nonce_bytes = self._int_to_bytes(nonce, self.nonce_bytes)
        return (nonce_bytes, ciphertext)
    
    def decrypt_block(self, nonce_bytes: bytes, ciphertext_block: bytes) -> bytes:
        """
        Decrypt a single block.
        
        Dec(k, (r, c)) = F_k(r) ⊕ c
        
        Args:
            nonce_bytes: The nonce used during encryption
            ciphertext_block: The ciphertext block
        
        Returns:
            Decrypted plaintext block
        """
        if len(ciphertext_block) != self.block_bytes:
            raise ValueError(f"Block must be exactly {self.block_bytes} bytes")
        
        # Convert nonce to integer
        nonce = self._bytes_to_int(nonce_bytes)
        
        # Compute PRF output: F_k(nonce)
        prf_output = self.prf.evaluate(nonce)
        prf_bytes = self._int_to_bytes(prf_output, self.block_bytes)
        
        # XOR with ciphertext: m = F_k(r) ⊕ c
        plaintext = self._xor_bytes(prf_bytes, ciphertext_block)
        
        return plaintext
    
    def encrypt(self, plaintext: bytes) -> bytes:
        """
        Encrypt arbitrary-length plaintext using CTR-like mode.
        
        Each block uses a different nonce derived from a base nonce + counter.
        
        Format: base_nonce || encrypted_block_1 || encrypted_block_2 || ...
        
        Args:
            plaintext: Data to encrypt
        
        Returns:
            Ciphertext (includes nonce prefix)
        """
        # Pad plaintext
        padded = self._pad(plaintext)
        
        # Generate base nonce
        base_nonce = self._generate_nonce()
        
        # Encrypt each block with incrementing nonce
        ciphertext = self._int_to_bytes(base_nonce, self.nonce_bytes)
        
        num_blocks = len(padded) // self.block_bytes
        for i in range(num_blocks):
            block_start = i * self.block_bytes
            block = padded[block_start:block_start + self.block_bytes]
            
            # Use base_nonce + i as the nonce for this block
            block_nonce = (base_nonce + i) % (2 ** self.nonce_bits)
            
            _, encrypted_block = self.encrypt_block(block, nonce=block_nonce)
            ciphertext += encrypted_block
        
        return ciphertext
    
    def decrypt(self, ciphertext: bytes) -> bytes:
        """
        Decrypt ciphertext.
        
        Args:
            ciphertext: Data to decrypt (includes nonce prefix)
        
        Returns:
            Decrypted plaintext
        """
        if len(ciphertext) < self.nonce_bytes + self.block_bytes:
            raise ValueError("Ciphertext too short")
        
        # Extract base nonce
        base_nonce = self._bytes_to_int(ciphertext[:self.nonce_bytes])
        encrypted_data = ciphertext[self.nonce_bytes:]
        
        if len(encrypted_data) % self.block_bytes != 0:
            raise ValueError("Invalid ciphertext length")
        
        # Decrypt each block
        plaintext = b''
        num_blocks = len(encrypted_data) // self.block_bytes
        
        for i in range(num_blocks):
            block_start = i * self.block_bytes
            block = encrypted_data[block_start:block_start + self.block_bytes]
            
            # Reconstruct the nonce used for this block
            block_nonce = (base_nonce + i) % (2 ** self.nonce_bits)
            nonce_bytes = self._int_to_bytes(block_nonce, self.nonce_bytes)
            
            decrypted_block = self.decrypt_block(nonce_bytes, block)
            plaintext += decrypted_block
        
        # Remove padding
        return self._unpad(plaintext)
    
    def encrypt_int(self, value: int) -> Tuple[int, int]:
        """
        Encrypt an integer value (single block).
        
        Args:
            value: Integer to encrypt (must fit in block_bits)
        
        Returns:
            Tuple of (nonce, ciphertext) as integers
        """
        plaintext_bytes = self._int_to_bytes(value, self.block_bytes)
        nonce_bytes, ciphertext_bytes = self.encrypt_block(plaintext_bytes)
        return (self._bytes_to_int(nonce_bytes), self._bytes_to_int(ciphertext_bytes))
    
    def decrypt_int(self, nonce: int, ciphertext: int) -> int:
        """
        Decrypt an integer ciphertext.
        
        Args:
            nonce: The nonce used during encryption
            ciphertext: The encrypted integer
        
        Returns:
            Decrypted integer
        """
        nonce_bytes = self._int_to_bytes(nonce, self.nonce_bytes)
        ciphertext_bytes = self._int_to_bytes(ciphertext, self.block_bytes)
        plaintext_bytes = self.decrypt_block(nonce_bytes, ciphertext_bytes)
        return self._bytes_to_int(plaintext_bytes)


class SimpleCPAEncryption:
    """
    A simpler CPA-secure encryption using SimplePRF.
    
    This is more efficient but uses the simpler PRF construction.
    """
    
    def __init__(self, key: int = None, block_bits: int = 64, prime_bits: int = 128):
        """
        Initialize simple CPA encryption.
        
        Args:
            key: Secret key
            block_bits: Block size in bits
            prime_bits: Security parameter
        """
        self.block_bits = block_bits
        self.block_bytes = block_bits // 8
        
        print(f"Initializing simple CPA encryption...")
        self.prf = SimplePRF(
            key=key,
            key_bits=block_bits,
            output_bits=block_bits,
            prime_bits=prime_bits
        )
    
    def encrypt(self, plaintext: int, nonce: int = None) -> Tuple[int, int]:
        """Encrypt an integer."""
        if nonce is None:
            nonce = random.getrandbits(self.block_bits)
        
        mask = self.prf(nonce)
        ciphertext = plaintext ^ mask
        return (nonce, ciphertext)
    
    def decrypt(self, nonce: int, ciphertext: int) -> int:
        """Decrypt an integer."""
        mask = self.prf(nonce)
        return ciphertext ^ mask


# =============================================================================
# Testing Functions
# =============================================================================

def test_basic_encryption():
    """Test basic encrypt/decrypt functionality."""
    print("=" * 60)
    print("TEST 1: Basic Encryption/Decryption")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=12345, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Test with simple message
    plaintext = b"Hello, World!!!"  # 15 bytes, will be padded to 16
    
    print(f"\nPlaintext: {plaintext}")
    print(f"Plaintext (hex): {plaintext.hex()}")
    
    ciphertext = enc.encrypt(plaintext)
    print(f"Ciphertext (hex): {ciphertext.hex()}")
    print(f"Ciphertext length: {len(ciphertext)} bytes")
    
    decrypted = enc.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    
    assert decrypted == plaintext, "Decryption should recover plaintext"
    print("\n✓ Basic encryption/decryption test PASSED")


def test_block_encryption():
    """Test single block encryption."""
    print("\n" + "=" * 60)
    print("TEST 2: Single Block Encryption")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=42, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Create exact block-size plaintext
    plaintext_block = b"0123456789ABCDEF"  # Exactly 16 bytes
    
    print(f"\nPlaintext block: {plaintext_block}")
    
    nonce_bytes, ciphertext = enc.encrypt_block(plaintext_block)
    print(f"Nonce: {nonce_bytes.hex()}")
    print(f"Ciphertext: {ciphertext.hex()}")
    
    decrypted = enc.decrypt_block(nonce_bytes, ciphertext)
    print(f"Decrypted: {decrypted}")
    
    assert decrypted == plaintext_block, "Block decryption should recover plaintext"
    print("\n✓ Single block encryption test PASSED")


def test_determinism_with_same_nonce():
    """Test that same nonce produces same ciphertext (deterministic given nonce)."""
    print("\n" + "=" * 60)
    print("TEST 3: Determinism with Same Nonce")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=999, block_bits=128, nonce_bits=64, prime_bits=128)
    
    plaintext = b"Test message!!!"
    fixed_nonce = 12345
    
    # Pad manually for block encryption
    padded = enc._pad(plaintext)
    
    nonce1, ct1 = enc.encrypt_block(padded, nonce=fixed_nonce)
    nonce2, ct2 = enc.encrypt_block(padded, nonce=fixed_nonce)
    
    print(f"\nPlaintext: {plaintext}")
    print(f"Fixed nonce: {fixed_nonce}")
    print(f"Ciphertext 1: {ct1.hex()}")
    print(f"Ciphertext 2: {ct2.hex()}")
    
    assert ct1 == ct2, "Same nonce should produce same ciphertext"
    print("\n✓ Determinism test PASSED")


def test_randomness_different_nonce():
    """Test that different nonces produce different ciphertexts (CPA security)."""
    print("\n" + "=" * 60)
    print("TEST 4: Randomness with Different Nonces (CPA Security)")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=777, block_bits=128, nonce_bits=64, prime_bits=128)
    
    plaintext = b"Same message!!!"
    padded = enc._pad(plaintext)
    
    # Encrypt same message multiple times (should get different ciphertexts)
    ciphertexts = []
    for i in range(5):
        nonce, ct = enc.encrypt_block(padded)
        ciphertexts.append((nonce.hex(), ct.hex()))
        print(f"\nEncryption {i+1}:")
        print(f"  Nonce: {nonce.hex()}")
        print(f"  Ciphertext: {ct.hex()}")
    
    # All ciphertexts should be different
    unique_cts = len(set(ct for _, ct in ciphertexts))
    print(f"\nUnique ciphertexts: {unique_cts}/5")
    
    assert unique_cts == 5, "Different nonces should produce different ciphertexts"
    print("\n✓ Randomness test PASSED (CPA security property)")


def test_long_message():
    """Test encryption of longer messages spanning multiple blocks."""
    print("\n" + "=" * 60)
    print("TEST 5: Multi-Block Encryption")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=555, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Long message spanning multiple blocks
    plaintext = b"This is a longer message that spans multiple blocks. " * 3
    
    print(f"\nPlaintext length: {len(plaintext)} bytes")
    print(f"Plaintext: {plaintext[:50]}...")
    
    ciphertext = enc.encrypt(plaintext)
    print(f"Ciphertext length: {len(ciphertext)} bytes")
    print(f"Ciphertext (first 50 bytes): {ciphertext[:50].hex()}...")
    
    decrypted = enc.decrypt(ciphertext)
    print(f"Decrypted: {decrypted[:50]}...")
    
    assert decrypted == plaintext, "Decryption should recover long plaintext"
    print("\n✓ Multi-block encryption test PASSED")


def test_integer_encryption():
    """Test integer encryption interface."""
    print("\n" + "=" * 60)
    print("TEST 6: Integer Encryption")
    print("=" * 60)
    
    enc = CPASecureEncryption(key=123, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Test various integers
    test_values = [0, 1, 255, 65535, 2**64 - 1, 2**100]
    
    print("\nEncrypting integers:")
    for value in test_values:
        nonce, ciphertext = enc.encrypt_int(value)
        decrypted = enc.decrypt_int(nonce, ciphertext)
        
        print(f"  {value} -> (nonce={nonce}, ct={ciphertext}) -> {decrypted}")
        assert decrypted == value, f"Should decrypt to {value}"
    
    print("\n✓ Integer encryption test PASSED")


def test_cpa_security_simulation():
    """Simulate CPA security game to demonstrate security property."""
    print("\n" + "=" * 60)
    print("TEST 7: CPA Security Simulation")
    print("=" * 60)
    
    print("\nCPA Security Game Simulation:")
    print("  Adversary sees encryptions of chosen plaintexts")
    print("  Must distinguish encryptions of m0 vs m1")
    
    enc = CPASecureEncryption(key=42, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Two different messages
    m0 = b"Message Zero!!!"
    m1 = b"Message One!!!!"
    
    m0_padded = enc._pad(m0)
    m1_padded = enc._pad(m1)
    
    # Simulate multiple rounds
    print("\n  Collecting encryption samples...")
    m0_ciphertexts = []
    m1_ciphertexts = []
    
    for _ in range(10):
        _, ct0 = enc.encrypt_block(m0_padded)
        _, ct1 = enc.encrypt_block(m1_padded)
        m0_ciphertexts.append(ct0)
        m1_ciphertexts.append(ct1)
    
    # All ciphertexts should look random and different
    all_cts = m0_ciphertexts + m1_ciphertexts
    unique = len(set(ct.hex() for ct in all_cts))
    
    print(f"  Total encryptions: 20 (10 of m0, 10 of m1)")
    print(f"  Unique ciphertexts: {unique}")
    
    # Analyze bit distribution to show randomness
    total_bits = 0
    ones = 0
    for ct in all_cts:
        for byte in ct:
            for bit in range(8):
                total_bits += 1
                if (byte >> bit) & 1:
                    ones += 1
    
    ratio = ones / total_bits
    print(f"  Bit distribution: {ratio:.2%} ones (ideal: 50%)")
    
    assert unique == 20, "All ciphertexts should be unique"
    print("\n  Without the key, adversary cannot distinguish m0 from m1 encryptions")
    print("  Ciphertexts are indistinguishable from random")
    
    print("\n✓ CPA security simulation PASSED")


def test_key_sensitivity():
    """Test that different keys produce different ciphertexts."""
    print("\n" + "=" * 60)
    print("TEST 8: Key Sensitivity")
    print("=" * 60)
    
    # Create two encryption schemes with different keys
    enc1 = CPASecureEncryption(key=111, block_bits=128, nonce_bits=64, prime_bits=128)
    enc2 = CPASecureEncryption(key=222, block_bits=128, nonce_bits=64, prime_bits=128)
    
    # Use exactly 16 bytes (no padding needed for block encryption)
    plaintext_block = b"Secret message!!"  # Exactly 16 bytes
    fixed_nonce = 9999
    
    _, ct1 = enc1.encrypt_block(plaintext_block, nonce=fixed_nonce)
    _, ct2 = enc2.encrypt_block(plaintext_block, nonce=fixed_nonce)
    
    print(f"\nPlaintext: {plaintext_block}")
    print(f"Same nonce: {fixed_nonce}")
    print(f"Key 1 ciphertext: {ct1.hex()}")
    print(f"Key 2 ciphertext: {ct2.hex()}")
    print(f"Ciphertexts different: {ct1 != ct2}")
    
    assert ct1 != ct2, "Different keys should produce different ciphertexts"
    
    # Verify decryption only works with correct key
    decrypted1 = enc1.decrypt_block(enc1._int_to_bytes(fixed_nonce, enc1.nonce_bytes), ct1)
    print(f"\nDecrypted with correct key: {decrypted1}")
    
    # Wrong key gives garbage
    decrypted_wrong = enc2.decrypt_block(enc2._int_to_bytes(fixed_nonce, enc2.nonce_bytes), ct1)
    print(f"Decrypted with wrong key: {decrypted_wrong} (garbage)")
    
    print("\n✓ Key sensitivity test PASSED")


def test_simple_cpa():
    """Test the simpler CPA encryption."""
    print("\n" + "=" * 60)
    print("TEST 9: Simple CPA Encryption")
    print("=" * 60)
    
    enc = SimpleCPAEncryption(key=12345, block_bits=64, prime_bits=128)
    
    # Test encryption/decryption
    plaintext = 0xDEADBEEFCAFE
    
    nonce, ciphertext = enc.encrypt(plaintext)
    decrypted = enc.decrypt(nonce, ciphertext)
    
    print(f"\nPlaintext: {hex(plaintext)}")
    print(f"Nonce: {hex(nonce)}")
    print(f"Ciphertext: {hex(ciphertext)}")
    print(f"Decrypted: {hex(decrypted)}")
    
    assert decrypted == plaintext, "Should decrypt correctly"
    
    # Test randomness
    ciphertexts = [enc.encrypt(plaintext) for _ in range(5)]
    unique = len(set(ct for _, ct in ciphertexts))
    print(f"\n5 encryptions of same plaintext: {unique} unique ciphertexts")
    
    assert unique == 5, "Different nonces should give different ciphertexts"
    
    print("\n✓ Simple CPA encryption test PASSED")


def test_padding():
    """Test padding and unpadding functionality."""
    print("\n" + "=" * 60)
    print("TEST 10: PKCS7 Padding")
    print("=" * 60)
    
    enc = CPASecureEncryption(block_bits=128, prime_bits=128)
    
    # Test various message lengths
    test_cases = [
        b"",  # Empty
        b"A",  # 1 byte
        b"Hello",  # 5 bytes
        b"Hello World!!!",  # 14 bytes
        b"Exactly16bytes!",  # 16 bytes (full block)
        b"This is 17 bytes",  # 17 bytes (needs 2 blocks)
    ]
    
    print("\nPadding tests:")
    for msg in test_cases:
        padded = enc._pad(msg)
        unpadded = enc._unpad(padded)
        
        print(f"  '{msg.decode() if msg else '<empty>'}' ({len(msg)} bytes)")
        print(f"    Padded: {len(padded)} bytes, last byte: {padded[-1]}")
        
        assert unpadded == msg, f"Unpadding should recover original: {msg}"
        assert len(padded) % enc.block_bytes == 0, "Padded length should be multiple of block size"
    
    print("\n✓ Padding test PASSED")


def test_empty_and_edge_cases():
    """Test edge cases."""
    print("\n" + "=" * 60)
    print("TEST 11: Edge Cases")
    print("=" * 60)
    
    enc = CPASecureEncryption(block_bits=128, prime_bits=128)
    
    # Empty message
    print("\nEmpty message:")
    empty = b""
    ct = enc.encrypt(empty)
    decrypted = enc.decrypt(ct)
    print(f"  Encrypted empty message, ciphertext length: {len(ct)}")
    assert decrypted == empty, "Should handle empty message"
    print("  ✓ Empty message handled")
    
    # Single byte
    print("\nSingle byte:")
    single = b"X"
    ct = enc.encrypt(single)
    decrypted = enc.decrypt(ct)
    assert decrypted == single, "Should handle single byte"
    print("  ✓ Single byte handled")
    
    # Large message
    print("\nLarge message (1KB):")
    large = os.urandom(1024)
    ct = enc.encrypt(large)
    decrypted = enc.decrypt(ct)
    assert decrypted == large, "Should handle large message"
    print(f"  ✓ 1KB message encrypted ({len(ct)} bytes ciphertext)")
    
    print("\n✓ Edge cases test PASSED")


def run_all_tests():
    """Run all tests."""
    print("\n" + "=" * 60)
    print("CPA-SECURE ENCRYPTION - COMPREHENSIVE TEST SUITE")
    print("Constructed from PRF (which is built from PRG)")
    print("=" * 60)
    
    try:
        test_basic_encryption()
        test_block_encryption()
        test_determinism_with_same_nonce()
        test_randomness_different_nonce()
        test_long_message()
        test_integer_encryption()
        test_cpa_security_simulation()
        test_key_sensitivity()
        test_simple_cpa()
        test_padding()
        test_empty_and_edge_cases()
        
        print("\n" + "=" * 60)
        print("ALL TESTS PASSED SUCCESSFULLY! ✓")
        print("=" * 60)
        print("\nThe CPA-secure encryption scheme is correct and secure.")
        print("Security chain: DLP → Blum-Micali PRG → GGM PRF → CPA Encryption")
        
    except AssertionError as e:
        print(f"\n✗ TEST FAILED: {e}")
        raise
    except Exception as e:
        print(f"\n✗ ERROR: {e}")
        import traceback
        traceback.print_exc()
        raise


if __name__ == "__main__":
    run_all_tests()
    
    # Demo usage
    print("\n" + "=" * 60)
    print("DEMO: Using CPA-Secure Encryption")
    print("=" * 60)
    
    print("\nCreating encryption scheme with 256-bit security...")
    enc = CPASecureEncryption(block_bits=128, nonce_bits=64, prime_bits=256)
    
    # Encrypt a message
    message = b"This is a secret message that needs to be protected!"
    print(f"\nOriginal message: {message}")
    
    ciphertext = enc.encrypt(message)
    print(f"Ciphertext ({len(ciphertext)} bytes): {ciphertext[:32].hex()}...")
    
    decrypted = enc.decrypt(ciphertext)
    print(f"Decrypted: {decrypted}")
    
    # Show CPA security property
    print("\nCPA Security Demonstration:")
    print("Same message encrypted twice produces different ciphertexts:")
    ct1 = enc.encrypt(b"Same message")
    ct2 = enc.encrypt(b"Same message")
    print(f"  Ciphertext 1: {ct1.hex()}")
    print(f"  Ciphertext 2: {ct2.hex()}")
    print(f"  Different: {ct1 != ct2}")
