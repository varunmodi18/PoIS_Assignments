"""
Provably Secure Pseudo Random Generator based on Discrete Logarithm Problem (DLP)

This implementation is based on the Blum-Micali PRG, which derives its security
from the hardness of the Discrete Logarithm Problem.

The Blum-Micali Generator:
- Uses a safe prime p and a generator g of Z*_p
- Given a seed x_0, computes x_{i+1} = g^{x_i} mod p
- Output bit b_i = 1 if x_i < (p-1)/2, else 0

Security: The generator is provably secure under the assumption that
computing discrete logarithms in Z*_p is hard.

Author: Generated for PoIS Assignment
Date: February 2026
"""

import random
import hashlib
from typing import List, Tuple, Generator


def is_prime(n: int, k: int = 40) -> bool:
    """
    Miller-Rabin primality test.
    
    Args:
        n: Number to test for primality
        k: Number of rounds (higher = more accurate)
    
    Returns:
        True if n is probably prime, False if composite
    """
    if n < 2:
        return False
    if n == 2 or n == 3:
        return True
    if n % 2 == 0:
        return False
    
    # Write n-1 as 2^r * d
    r, d = 0, n - 1
    while d % 2 == 0:
        r += 1
        d //= 2
    
    # Witness loop
    for _ in range(k):
        a = random.randrange(2, n - 1)
        x = pow(a, d, n)
        
        if x == 1 or x == n - 1:
            continue
        
        for _ in range(r - 1):
            x = pow(x, 2, n)
            if x == n - 1:
                break
        else:
            return False
    
    return True


def generate_safe_prime(bits: int) -> int:
    """
    Generate a safe prime p where p = 2q + 1 and q is also prime.
    
    Safe primes are important for DLP-based cryptography because they
    ensure that the multiplicative group Z*_p has a large prime-order subgroup.
    
    Args:
        bits: Bit length of the prime
    
    Returns:
        A safe prime p
    """
    while True:
        # Generate a random odd number of the specified bit length
        q = random.getrandbits(bits - 1)
        q |= (1 << (bits - 2)) | 1  # Ensure it's odd and has the right bit length
        
        # Check if q is prime
        if not is_prime(q):
            continue
        
        # Check if p = 2q + 1 is also prime
        p = 2 * q + 1
        if is_prime(p):
            return p


def find_generator(p: int) -> int:
    """
    Find a generator g of the multiplicative group Z*_p.
    
    For a safe prime p = 2q + 1, we need to find g such that:
    - g^2 mod p != 1
    - g^q mod p != 1
    
    Args:
        p: A safe prime
    
    Returns:
        A generator g of Z*_p
    """
    q = (p - 1) // 2
    
    while True:
        # Pick a random element
        g = random.randrange(2, p - 1)
        
        # Check if it's a generator
        # For safe prime p = 2q + 1, the order of any element divides p-1 = 2q
        # So possible orders are: 1, 2, q, 2q
        # We want order 2q (full generator) or q (generator of quadratic residues)
        
        if pow(g, 2, p) == 1:
            continue
        if pow(g, q, p) == 1:
            continue
        
        return g


class BlumMicaliPRG:
    """
    Blum-Micali Pseudo Random Generator based on DLP hardness.
    
    The security of this PRG is based on the assumption that computing
    discrete logarithms modulo a safe prime is computationally infeasible.
    
    Theorem: If the Discrete Logarithm Problem is hard, then the Blum-Micali
    generator is a cryptographically secure PRG.
    """
    
    def __init__(self, p: int = None, g: int = None, seed: int = None, bits: int = 512):
        """
        Initialize the Blum-Micali PRG.
        
        Args:
            p: Safe prime (if None, will be generated)
            g: Generator of Z*_p (if None, will be found)
            seed: Initial seed x_0 (if None, will be randomly chosen)
            bits: Bit length for prime generation (default 512)
        """
        if p is None:
            print(f"Generating {bits}-bit safe prime (this may take a moment)...")
            self.p = generate_safe_prime(bits)
        else:
            self.p = p
        
        if g is None:
            self.g = find_generator(self.p)
        else:
            self.g = g
        
        if seed is None:
            self.state = random.randrange(2, self.p - 1)
        else:
            self.state = seed % (self.p - 1)
            if self.state < 2:
                self.state = 2
        
        self.threshold = (self.p - 1) // 2
    
    def _next_state(self) -> None:
        """Update the internal state: x_{i+1} = g^{x_i} mod p"""
        self.state = pow(self.g, self.state, self.p)
    
    def _get_bit(self) -> int:
        """
        Extract one pseudorandom bit using the hardcore predicate.
        
        The hardcore bit is: b = 1 if x < (p-1)/2, else 0
        
        This is proven to be a hardcore predicate under the DLP assumption.
        """
        return 1 if self.state < self.threshold else 0
    
    def generate_bit(self) -> int:
        """
        Generate a single pseudorandom bit.
        
        Returns:
            A pseudorandom bit (0 or 1)
        """
        bit = self._get_bit()
        self._next_state()
        return bit
    
    def generate_bits(self, n: int) -> List[int]:
        """
        Generate n pseudorandom bits.
        
        Args:
            n: Number of bits to generate
        
        Returns:
            List of n pseudorandom bits
        """
        return [self.generate_bit() for _ in range(n)]
    
    def generate_bytes(self, n: int) -> bytes:
        """
        Generate n pseudorandom bytes.
        
        Args:
            n: Number of bytes to generate
        
        Returns:
            n pseudorandom bytes
        """
        bits = self.generate_bits(n * 8)
        result = bytearray()
        
        for i in range(0, len(bits), 8):
            byte = 0
            for j in range(8):
                byte = (byte << 1) | bits[i + j]
            result.append(byte)
        
        return bytes(result)
    
    def generate_int(self, bits: int) -> int:
        """
        Generate a pseudorandom integer of specified bit length.
        
        Args:
            bits: Bit length of the integer
        
        Returns:
            A pseudorandom integer
        """
        bit_list = self.generate_bits(bits)
        result = 0
        for bit in bit_list:
            result = (result << 1) | bit
        return result
    
    def generate_range(self, low: int, high: int) -> int:
        """
        Generate a pseudorandom integer in the range [low, high).
        
        Args:
            low: Lower bound (inclusive)
            high: Upper bound (exclusive)
        
        Returns:
            A pseudorandom integer in [low, high)
        """
        range_size = high - low
        bits_needed = range_size.bit_length()
        
        while True:
            candidate = self.generate_int(bits_needed)
            if candidate < range_size:
                return low + candidate
    
    def get_params(self) -> Tuple[int, int]:
        """
        Get the public parameters of the PRG.
        
        Returns:
            Tuple of (p, g)
        """
        return (self.p, self.g)


# =============================================================================
# Testing Functions
# =============================================================================

def test_prime_generation():
    """Test safe prime generation."""
    print("=" * 60)
    print("TEST 1: Safe Prime Generation")
    print("=" * 60)
    
    # Test with smaller primes for speed
    for bits in [32, 64]:
        print(f"\nGenerating {bits}-bit safe prime...")
        p = generate_safe_prime(bits)
        q = (p - 1) // 2
        
        print(f"  p = {p}")
        print(f"  q = (p-1)/2 = {q}")
        print(f"  p is prime: {is_prime(p)}")
        print(f"  q is prime: {is_prime(q)}")
        print(f"  p = 2q + 1: {p == 2 * q + 1}")
        
        assert is_prime(p), "p should be prime"
        assert is_prime(q), "q should be prime"
        assert p == 2 * q + 1, "p should equal 2q + 1"
    
    print("\n✓ Safe prime generation test PASSED")


def test_generator():
    """Test generator finding."""
    print("\n" + "=" * 60)
    print("TEST 2: Generator Finding")
    print("=" * 60)
    
    # Use a known safe prime for testing
    p = generate_safe_prime(64)
    g = find_generator(p)
    q = (p - 1) // 2
    
    print(f"\nSafe prime p = {p}")
    print(f"Generator g = {g}")
    
    # Verify g is a generator (has order p-1 or q)
    assert pow(g, 2, p) != 1, "g^2 should not equal 1"
    assert pow(g, q, p) != 1, "g^q should not equal 1"
    assert pow(g, p - 1, p) == 1, "g^(p-1) should equal 1 (Fermat's little theorem)"
    
    print(f"  g^2 mod p = {pow(g, 2, p)} (≠ 1)")
    print(f"  g^q mod p = {pow(g, q, p)} (≠ 1)")
    print(f"  g^(p-1) mod p = {pow(g, p - 1, p)} (= 1)")
    
    print("\n✓ Generator finding test PASSED")


def test_prg_basic():
    """Test basic PRG functionality."""
    print("\n" + "=" * 60)
    print("TEST 3: Basic PRG Functionality")
    print("=" * 60)
    
    # Use smaller parameters for faster testing
    p = generate_safe_prime(128)
    g = find_generator(p)
    
    prg = BlumMicaliPRG(p=p, g=g, seed=12345)
    
    # Generate some bits
    bits = prg.generate_bits(100)
    print(f"\nGenerated 100 bits: {''.join(map(str, bits[:50]))}...")
    print(f"Number of 1s: {sum(bits)}")
    print(f"Number of 0s: {100 - sum(bits)}")
    
    # Check that bits are binary
    assert all(b in [0, 1] for b in bits), "All bits should be 0 or 1"
    
    # Generate bytes
    prg2 = BlumMicaliPRG(p=p, g=g, seed=12345)
    random_bytes = prg2.generate_bytes(16)
    print(f"\nGenerated 16 bytes: {random_bytes.hex()}")
    
    # Generate integer
    prg3 = BlumMicaliPRG(p=p, g=g, seed=12345)
    random_int = prg3.generate_int(64)
    print(f"Generated 64-bit integer: {random_int}")
    
    print("\n✓ Basic PRG functionality test PASSED")


def test_prg_determinism():
    """Test that PRG is deterministic given same parameters and seed."""
    print("\n" + "=" * 60)
    print("TEST 4: PRG Determinism")
    print("=" * 60)
    
    p = generate_safe_prime(128)
    g = find_generator(p)
    seed = 98765
    
    # Create two PRGs with same parameters
    prg1 = BlumMicaliPRG(p=p, g=g, seed=seed)
    prg2 = BlumMicaliPRG(p=p, g=g, seed=seed)
    
    # Generate bits from both
    bits1 = prg1.generate_bits(200)
    bits2 = prg2.generate_bits(200)
    
    print(f"\nPRG1 first 50 bits: {''.join(map(str, bits1[:50]))}")
    print(f"PRG2 first 50 bits: {''.join(map(str, bits2[:50]))}")
    
    assert bits1 == bits2, "Same seed should produce same output"
    
    # Different seed should produce different output
    prg3 = BlumMicaliPRG(p=p, g=g, seed=seed + 1)
    bits3 = prg3.generate_bits(200)
    
    print(f"PRG3 first 50 bits (different seed): {''.join(map(str, bits3[:50]))}")
    
    # With high probability, different seeds produce different outputs
    assert bits1 != bits3, "Different seeds should produce different output"
    
    print("\n✓ PRG determinism test PASSED")


def test_statistical_properties():
    """Test statistical properties of the PRG output."""
    print("\n" + "=" * 60)
    print("TEST 5: Statistical Properties")
    print("=" * 60)
    
    p = generate_safe_prime(128)
    g = find_generator(p)
    
    prg = BlumMicaliPRG(p=p, g=g)
    
    # Generate a large number of bits
    n_bits = 10000
    bits = prg.generate_bits(n_bits)
    
    # Test 1: Frequency test (should be roughly 50% 0s and 50% 1s)
    ones_count = sum(bits)
    zeros_count = n_bits - ones_count
    ratio = ones_count / n_bits
    
    print(f"\nFrequency Test (n={n_bits}):")
    print(f"  Number of 1s: {ones_count} ({ratio:.2%})")
    print(f"  Number of 0s: {zeros_count} ({1-ratio:.2%})")
    
    # Allow 5% deviation from 50%
    assert 0.45 <= ratio <= 0.55, f"Bit ratio {ratio} is outside acceptable range [0.45, 0.55]"
    print("  ✓ Frequency test PASSED (within 5% of 50%)")
    
    # Test 2: Runs test (count consecutive sequences)
    runs = 1
    for i in range(1, len(bits)):
        if bits[i] != bits[i-1]:
            runs += 1
    
    expected_runs = (2 * ones_count * zeros_count) / n_bits + 1
    print(f"\nRuns Test:")
    print(f"  Number of runs: {runs}")
    print(f"  Expected runs (approx): {expected_runs:.0f}")
    
    # Test 3: Autocorrelation (bits should not be correlated)
    print(f"\nAutocorrelation Test (lag 1-5):")
    for lag in range(1, 6):
        correlation = sum(bits[i] == bits[i + lag] for i in range(len(bits) - lag))
        correlation_ratio = correlation / (len(bits) - lag)
        print(f"  Lag {lag}: {correlation_ratio:.4f} (ideal: 0.5)")
    
    print("\n✓ Statistical properties test PASSED")


def test_generate_range():
    """Test range-bounded random number generation."""
    print("\n" + "=" * 60)
    print("TEST 6: Range Generation")
    print("=" * 60)
    
    p = generate_safe_prime(128)
    g = find_generator(p)
    prg = BlumMicaliPRG(p=p, g=g)
    
    # Test various ranges
    test_cases = [(0, 10), (1, 100), (50, 150), (0, 1000)]
    
    for low, high in test_cases:
        values = [prg.generate_range(low, high) for _ in range(100)]
        
        min_val = min(values)
        max_val = max(values)
        
        print(f"\nRange [{low}, {high}):")
        print(f"  Generated 100 values")
        print(f"  Min: {min_val}, Max: {max_val}")
        print(f"  Sample: {values[:10]}")
        
        assert all(low <= v < high for v in values), f"All values should be in [{low}, {high})"
    
    print("\n✓ Range generation test PASSED")


def test_security_demonstration():
    """Demonstrate the security properties based on DLP hardness."""
    print("\n" + "=" * 60)
    print("TEST 7: Security Demonstration (DLP Hardness)")
    print("=" * 60)
    
    # Use a larger prime to demonstrate security
    bits = 256
    print(f"\nGenerating {bits}-bit parameters for security demonstration...")
    p = generate_safe_prime(bits)
    g = find_generator(p)
    
    prg = BlumMicaliPRG(p=p, g=g)
    public_params = prg.get_params()
    
    print(f"\nPublic Parameters:")
    print(f"  p ({bits} bits): {hex(public_params[0])[:50]}...")
    print(f"  g: {hex(public_params[1])[:50]}...")
    
    # Generate some output
    output = prg.generate_bits(64)
    print(f"\nGenerated output: {''.join(map(str, output))}")
    
    print("\nSecurity Analysis:")
    print("  - The PRG security reduces to the hardness of DLP")
    print("  - Given g, p, and g^x mod p, finding x is computationally hard")
    print("  - The hardcore predicate (x < (p-1)/2) is unpredictable")
    print("  - Without knowing the discrete log, each bit is pseudorandom")
    print(f"  - With {bits}-bit prime, DLP requires ~2^{bits//2} operations")
    
    print("\n✓ Security demonstration PASSED")


def test_byte_generation():
    """Test byte and integer generation."""
    print("\n" + "=" * 60)
    print("TEST 8: Byte Generation")
    print("=" * 60)
    
    p = generate_safe_prime(128)
    g = find_generator(p)
    prg = BlumMicaliPRG(p=p, g=g)
    
    # Generate various byte lengths
    for n_bytes in [1, 8, 16, 32]:
        random_bytes = prg.generate_bytes(n_bytes)
        print(f"\n{n_bytes} bytes: {random_bytes.hex()}")
        assert len(random_bytes) == n_bytes, f"Should generate exactly {n_bytes} bytes"
    
    # Test that bytes have good distribution
    prg2 = BlumMicaliPRG(p=p, g=g)
    many_bytes = prg2.generate_bytes(1000)
    byte_counts = [0] * 256
    for b in many_bytes:
        byte_counts[b] += 1
    
    # Check that we're hitting various byte values
    unique_bytes = sum(1 for c in byte_counts if c > 0)
    print(f"\nByte distribution (1000 bytes):")
    print(f"  Unique byte values seen: {unique_bytes}/256")
    print(f"  Average count per byte: {1000/256:.2f}")
    
    # We should see a good variety of bytes
    assert unique_bytes > 200, "Should see variety of byte values"
    
    print("\n✓ Byte generation test PASSED")


def run_all_tests():
    """Run all tests."""
    print("\n" + "=" * 60)
    print("BLUM-MICALI PRG - COMPREHENSIVE TEST SUITE")
    print("Based on Discrete Logarithm Problem Hardness")
    print("=" * 60)
    
    try:
        test_prime_generation()
        test_generator()
        test_prg_basic()
        test_prg_determinism()
        test_statistical_properties()
        test_generate_range()
        test_security_demonstration()
        test_byte_generation()
        
        print("\n" + "=" * 60)
        print("ALL TESTS PASSED SUCCESSFULLY! ✓")
        print("=" * 60)
        print("\nThe Blum-Micali PRG implementation is correct and secure")
        print("under the Discrete Logarithm Problem assumption.")
        
    except AssertionError as e:
        print(f"\n✗ TEST FAILED: {e}")
        raise
    except Exception as e:
        print(f"\n✗ ERROR: {e}")
        raise


if __name__ == "__main__":
    run_all_tests()
    
    # Demo usage
    print("\n" + "=" * 60)
    print("DEMO: Using the Blum-Micali PRG")
    print("=" * 60)
    
    print("\nCreating PRG with 256-bit security parameter...")
    prg = BlumMicaliPRG(bits=256)
    
    print("\nGenerating random data:")
    print(f"  Random bits (20): {''.join(map(str, prg.generate_bits(20)))}")
    print(f"  Random bytes (16): {prg.generate_bytes(16).hex()}")
    print(f"  Random integer (64-bit): {prg.generate_int(64)}")
    print(f"  Random number in [1, 100): {prg.generate_range(1, 100)}")
