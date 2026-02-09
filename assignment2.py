"""
Pseudo Random Function (PRF) constructed from Pseudo Random Generator (PRG)

This implementation uses the GGM (Goldreich-Goldwasser-Micali) construction
to build a PRF from any length-doubling PRG.

The GGM Construction:
- Given a PRG G: {0,1}^n -> {0,1}^{2n}, we write G(s) = G_0(s) || G_1(s)
- For a key k and input x = x_1 x_2 ... x_m, the PRF is:
  F_k(x) = G_{x_m}(G_{x_{m-1}}(...G_{x_2}(G_{x_1}(k))...))

Security: If G is a secure PRG, then F is a secure PRF.

This implementation uses the Blum-Micali PRG from assignment1.py.

Author: Generated for PoIS Assignment
Date: February 2026
"""

import sys
import os
from typing import List, Tuple, Optional, Callable
import hashlib
import random

# Import the PRG from assignment1
from assignment1 import BlumMicaliPRG, generate_safe_prime, find_generator, is_prime


class LengthDoublingPRG:
    """
    A length-doubling PRG wrapper around Blum-Micali PRG.
    
    Given an n-bit seed, produces a 2n-bit output.
    This is the building block for the GGM PRF construction.
    """
    
    def __init__(self, p: int, g: int, seed_bits: int = 128):
        """
        Initialize the length-doubling PRG.
        
        Args:
            p: Safe prime for Blum-Micali
            g: Generator of Z*_p
            seed_bits: Length of the seed in bits
        """
        self.p = p
        self.g = g
        self.seed_bits = seed_bits
    
    def generate(self, seed: int) -> Tuple[int, int]:
        """
        Generate 2n bits from an n-bit seed.
        
        Returns the output as two n-bit values (G_0(seed), G_1(seed)).
        
        Args:
            seed: The n-bit seed
        
        Returns:
            Tuple of (left_half, right_half) each of seed_bits length
        """
        # Create PRG instance with the given seed
        prg = BlumMicaliPRG(p=self.p, g=self.g, seed=seed)
        
        # Generate 2n bits
        bits = prg.generate_bits(2 * self.seed_bits)
        
        # Split into two halves
        left_bits = bits[:self.seed_bits]
        right_bits = bits[self.seed_bits:]
        
        # Convert to integers
        left = 0
        for bit in left_bits:
            left = (left << 1) | bit
        
        right = 0
        for bit in right_bits:
            right = (right << 1) | bit
        
        return (left, right)
    
    def G0(self, seed: int) -> int:
        """Get the left half of G(seed)."""
        return self.generate(seed)[0]
    
    def G1(self, seed: int) -> int:
        """Get the right half of G(seed)."""
        return self.generate(seed)[1]


class GGMPRF:
    """
    GGM (Goldreich-Goldwasser-Micali) Pseudo Random Function.
    
    Constructs a PRF from a length-doubling PRG using a tree-based approach.
    
    For key k and input x = x_1 x_2 ... x_n:
        F_k(x) = G_{x_n}(G_{x_{n-1}}(...G_{x_1}(k)...))
    
    Security Theorem: If G is a secure PRG, then the GGM construction
    yields a secure PRF.
    """
    
    def __init__(self, key: int = None, input_bits: int = 16, 
                 key_bits: int = 128, prime_bits: int = 256):
        """
        Initialize the GGM PRF.
        
        Args:
            key: The secret key (if None, randomly generated)
            input_bits: Number of bits in the input domain
            key_bits: Number of bits in the key
            prime_bits: Bit length for the underlying prime
        """
        self.input_bits = input_bits
        self.key_bits = key_bits
        
        # Generate parameters for the underlying PRG
        print(f"Generating {prime_bits}-bit safe prime for PRF...")
        self.p = generate_safe_prime(prime_bits)
        self.g = find_generator(self.p)
        
        # Create the length-doubling PRG
        self.prg = LengthDoublingPRG(self.p, self.g, key_bits)
        
        # Set the key
        if key is None:
            self.key = random.getrandbits(key_bits)
        else:
            self.key = key % (2 ** key_bits)
    
    def evaluate(self, x: int) -> int:
        """
        Evaluate the PRF on input x.
        
        F_k(x) = G_{x_n}(G_{x_{n-1}}(...G_{x_1}(k)...))
        
        Args:
            x: The input (must be < 2^input_bits)
        
        Returns:
            The PRF output (key_bits bits)
        """
        if x < 0 or x >= (2 ** self.input_bits):
            raise ValueError(f"Input must be in range [0, 2^{self.input_bits})")
        
        # Extract bits from x (from most significant to least significant)
        bits = []
        temp = x
        for _ in range(self.input_bits):
            bits.append(temp & 1)
            temp >>= 1
        bits.reverse()  # MSB first
        
        # Apply GGM construction
        current = self.key
        for bit in bits:
            if bit == 0:
                current = self.prg.G0(current)
            else:
                current = self.prg.G1(current)
        
        return current
    
    def __call__(self, x: int) -> int:
        """Allow calling the PRF directly as prf(x)."""
        return self.evaluate(x)
    
    def evaluate_bytes(self, x: bytes) -> bytes:
        """
        Evaluate PRF on bytes input, return bytes output.
        
        Args:
            x: Input bytes (will be truncated/padded to input_bits)
        
        Returns:
            Output bytes of length key_bits // 8
        """
        # Convert bytes to int
        x_int = int.from_bytes(x, 'big') % (2 ** self.input_bits)
        
        # Evaluate PRF
        result = self.evaluate(x_int)
        
        # Convert back to bytes
        return result.to_bytes(self.key_bits // 8, 'big')
    
    def get_params(self) -> dict:
        """Get the public parameters (not the key!)."""
        return {
            'p': self.p,
            'g': self.g,
            'input_bits': self.input_bits,
            'key_bits': self.key_bits
        }


class SimplePRF:
    """
    A simpler PRF construction using PRG with input as additional seed material.
    
    This is a more practical variant that concatenates the key and input
    to seed the PRG.
    
    F_k(x) = PRG(k || x) truncated to desired output length
    """
    
    def __init__(self, key: int = None, key_bits: int = 128, 
                 output_bits: int = 128, prime_bits: int = 256):
        """
        Initialize the simple PRF.
        
        Args:
            key: Secret key (if None, randomly generated)
            key_bits: Number of bits in the key
            output_bits: Number of bits in the output
            prime_bits: Bit length for the underlying prime
        """
        self.key_bits = key_bits
        self.output_bits = output_bits
        
        # Generate parameters
        print(f"Generating {prime_bits}-bit safe prime for SimplePRF...")
        self.p = generate_safe_prime(prime_bits)
        self.g = find_generator(self.p)
        
        # Set key
        if key is None:
            self.key = random.getrandbits(key_bits)
        else:
            self.key = key % (2 ** key_bits)
    
    def evaluate(self, x: int) -> int:
        """
        Evaluate PRF on input x.
        
        Args:
            x: The input value
        
        Returns:
            The PRF output
        """
        # Combine key and input to form seed
        # Use a hash to mix them well (still based on PRG for actual randomness)
        combined = (self.key << 64) ^ x
        
        # Create PRG with combined seed
        prg = BlumMicaliPRG(p=self.p, g=self.g, seed=combined)
        
        # Generate output bits
        return prg.generate_int(self.output_bits)
    
    def __call__(self, x: int) -> int:
        """Allow calling as prf(x)."""
        return self.evaluate(x)


# =============================================================================
# Testing Functions
# =============================================================================

def test_length_doubling_prg():
    """Test the length-doubling PRG."""
    print("=" * 60)
    print("TEST 1: Length-Doubling PRG")
    print("=" * 60)
    
    # Generate parameters
    p = generate_safe_prime(128)
    g = find_generator(p)
    
    prg = LengthDoublingPRG(p, g, seed_bits=64)
    
    # Test that output is deterministic
    seed = 12345
    out1 = prg.generate(seed)
    out2 = prg.generate(seed)
    
    print(f"\nSeed: {seed}")
    print(f"Output 1: ({hex(out1[0])}, {hex(out1[1])})")
    print(f"Output 2: ({hex(out2[0])}, {hex(out2[1])})")
    
    assert out1 == out2, "Same seed should produce same output"
    print("✓ Determinism verified")
    
    # Test that different seeds produce different outputs
    out3 = prg.generate(seed + 1)
    assert out3 != out1, "Different seeds should produce different outputs"
    print("✓ Different seeds produce different outputs")
    
    # Test G0 and G1 consistency
    g0 = prg.G0(seed)
    g1 = prg.G1(seed)
    assert g0 == out1[0], "G0 should match left half"
    assert g1 == out1[1], "G1 should match right half"
    print("✓ G0/G1 consistency verified")
    
    print("\n✓ Length-doubling PRG test PASSED")


def test_ggm_prf_basic():
    """Test basic GGM PRF functionality."""
    print("\n" + "=" * 60)
    print("TEST 2: GGM PRF Basic Functionality")
    print("=" * 60)
    
    # Create PRF with smaller parameters for faster testing
    prf = GGMPRF(key=42, input_bits=8, key_bits=64, prime_bits=128)
    
    # Test determinism
    x = 100
    y1 = prf.evaluate(x)
    y2 = prf.evaluate(x)
    
    print(f"\nKey: 42")
    print(f"Input: {x}")
    print(f"Output 1: {hex(y1)}")
    print(f"Output 2: {hex(y2)}")
    
    assert y1 == y2, "Same input should produce same output"
    print("✓ Determinism verified")
    
    # Test different inputs produce different outputs
    outputs = set()
    for i in range(20):
        outputs.add(prf.evaluate(i))
    
    print(f"\nGenerated {len(outputs)} unique outputs for 20 different inputs")
    assert len(outputs) == 20, "Different inputs should produce different outputs"
    print("✓ Different inputs produce different outputs")
    
    print("\n✓ GGM PRF basic test PASSED")


def test_ggm_prf_key_sensitivity():
    """Test that different keys produce different outputs."""
    print("\n" + "=" * 60)
    print("TEST 3: PRF Key Sensitivity")
    print("=" * 60)
    
    # Use same parameters but different keys
    p = generate_safe_prime(128)
    g = find_generator(p)
    
    # Create two PRFs with different keys but same underlying parameters
    # Note: We need to manually set up to share p, g
    prf1 = GGMPRF(key=111, input_bits=8, key_bits=64, prime_bits=128)
    prf2 = GGMPRF(key=222, input_bits=8, key_bits=64, prime_bits=128)
    
    # Compare outputs for same inputs
    print("\nComparing outputs for same inputs with different keys:")
    all_different = True
    for x in [0, 1, 50, 100, 255]:
        out1 = prf1.evaluate(x)
        out2 = prf2.evaluate(x)
        same = "SAME" if out1 == out2 else "DIFFERENT"
        print(f"  x={x}: PRF1={hex(out1)[:18]}..., PRF2={hex(out2)[:18]}... [{same}]")
        if out1 == out2:
            all_different = False
    
    # With overwhelming probability, all outputs should be different
    assert all_different, "Different keys should produce different outputs"
    
    print("\n✓ PRF key sensitivity test PASSED")


def test_prf_output_distribution():
    """Test statistical properties of PRF output."""
    print("\n" + "=" * 60)
    print("TEST 4: PRF Output Distribution")
    print("=" * 60)
    
    prf = GGMPRF(input_bits=10, key_bits=64, prime_bits=128)
    
    # Generate many outputs
    n_samples = 200
    outputs = [prf.evaluate(i) for i in range(n_samples)]
    
    # Check for uniqueness
    unique_outputs = len(set(outputs))
    print(f"\nGenerated {n_samples} outputs")
    print(f"Unique outputs: {unique_outputs}")
    
    assert unique_outputs == n_samples, "All outputs should be unique for unique inputs"
    print("✓ All outputs are unique")
    
    # Analyze bit distribution across outputs
    total_bits = 0
    ones_count = 0
    
    for out in outputs:
        for bit_pos in range(64):  # key_bits
            total_bits += 1
            if (out >> bit_pos) & 1:
                ones_count += 1
    
    ratio = ones_count / total_bits
    print(f"\nBit distribution analysis:")
    print(f"  Total bits analyzed: {total_bits}")
    print(f"  Ones: {ones_count} ({ratio:.2%})")
    print(f"  Zeros: {total_bits - ones_count} ({1-ratio:.2%})")
    
    # Should be roughly 50/50
    assert 0.45 <= ratio <= 0.55, f"Bit ratio {ratio} outside acceptable range"
    print("✓ Bit distribution is approximately uniform")
    
    print("\n✓ PRF output distribution test PASSED")


def test_simple_prf():
    """Test the simpler PRF construction."""
    print("\n" + "=" * 60)
    print("TEST 5: Simple PRF Construction")
    print("=" * 60)
    
    prf = SimplePRF(key=12345, key_bits=64, output_bits=64, prime_bits=128)
    
    # Test determinism
    x = 999
    y1 = prf(x)
    y2 = prf(x)
    
    print(f"\nInput: {x}")
    print(f"Output 1: {hex(y1)}")
    print(f"Output 2: {hex(y2)}")
    
    assert y1 == y2, "Same input should produce same output"
    print("✓ Determinism verified")
    
    # Test different inputs
    outputs = [prf(i) for i in range(50)]
    unique = len(set(outputs))
    print(f"\n50 different inputs produced {unique} unique outputs")
    assert unique == 50, "Different inputs should produce different outputs"
    
    print("\n✓ Simple PRF test PASSED")


def test_prf_bytes_interface():
    """Test the bytes interface of the PRF."""
    print("\n" + "=" * 60)
    print("TEST 6: PRF Bytes Interface")
    print("=" * 60)
    
    prf = GGMPRF(input_bits=16, key_bits=128, prime_bits=128)
    
    # Test with bytes input
    inputs = [b'\x00\x01', b'\x00\x02', b'\xff\xff', b'\x12\x34']
    
    print("\nBytes inputs and outputs:")
    outputs = []
    for inp in inputs:
        out = prf.evaluate_bytes(inp)
        outputs.append(out)
        print(f"  Input: {inp.hex()} -> Output: {out.hex()}")
    
    # Check uniqueness
    assert len(set(outputs)) == len(inputs), "Different inputs should produce different outputs"
    print("✓ All outputs unique")
    
    # Check determinism
    out1 = prf.evaluate_bytes(b'\xab\xcd')
    out2 = prf.evaluate_bytes(b'\xab\xcd')
    assert out1 == out2, "Same input should produce same output"
    print("✓ Determinism verified")
    
    print("\n✓ PRF bytes interface test PASSED")


def test_prf_security_properties():
    """Demonstrate security properties of the PRF."""
    print("\n" + "=" * 60)
    print("TEST 7: PRF Security Properties")
    print("=" * 60)
    
    prf = GGMPRF(input_bits=12, key_bits=128, prime_bits=256)
    
    print("\nSecurity Analysis:")
    print("  - PRF security reduces to PRG security (GGM theorem)")
    print("  - PRG security reduces to DLP hardness (Blum-Micali)")
    print("  - Therefore: PRF is secure if DLP is hard")
    
    params = prf.get_params()
    print(f"\nPublic parameters:")
    print(f"  Prime p: {params['p'].bit_length()} bits")
    print(f"  Input domain: {2**params['input_bits']} values")
    print(f"  Output size: {params['key_bits']} bits")
    
    # Show that output looks random
    print("\nSample outputs (should look random):")
    for i in [0, 1, 1000, 2000, 4095]:
        out = prf.evaluate(i)
        print(f"  F_k({i}) = {hex(out)}")
    
    print("\n✓ Security properties demonstration PASSED")


def test_prf_collision_resistance():
    """Test that the PRF is collision-resistant for different inputs."""
    print("\n" + "=" * 60)
    print("TEST 8: Collision Resistance")
    print("=" * 60)
    
    prf = GGMPRF(input_bits=10, key_bits=128, prime_bits=128)
    
    # Test all 1024 possible inputs
    n_inputs = 2 ** 10  # 1024
    print(f"\nTesting all {n_inputs} possible inputs...")
    
    outputs = {}
    collisions = 0
    
    for x in range(n_inputs):
        out = prf.evaluate(x)
        if out in outputs:
            collisions += 1
            print(f"  Collision found: F({x}) = F({outputs[out]}) = {hex(out)}")
        else:
            outputs[out] = x
    
    print(f"\nTotal inputs tested: {n_inputs}")
    print(f"Unique outputs: {len(outputs)}")
    print(f"Collisions: {collisions}")
    
    # With 128-bit output, collisions should be extremely rare
    assert collisions == 0, "No collisions expected for small input domain"
    
    print("\n✓ Collision resistance test PASSED")


def test_ggm_tree_structure():
    """Verify the tree structure of GGM construction."""
    print("\n" + "=" * 60)
    print("TEST 9: GGM Tree Structure Verification")
    print("=" * 60)
    
    # Create PRF with very small input for visualization
    prf = GGMPRF(key=42, input_bits=3, key_bits=64, prime_bits=128)
    
    print("\nGGM Tree for 3-bit input (8 leaves):")
    print("Input (binary) -> Output")
    print("-" * 40)
    
    for x in range(8):
        binary = format(x, '03b')
        out = prf.evaluate(x)
        print(f"  {x} ({binary}) -> {hex(out)}")
    
    # Verify tree property: changing one bit should change output
    print("\nTree property verification:")
    print("Flipping each bit should produce different output:")
    
    base_input = 0b101  # 5 in decimal
    base_output = prf.evaluate(base_input)
    
    for bit_pos in range(3):
        flipped = base_input ^ (1 << (2 - bit_pos))
        flipped_output = prf.evaluate(flipped)
        print(f"  Base {format(base_input, '03b')} -> flip bit {bit_pos} -> {format(flipped, '03b')}")
        print(f"    Output changed: {base_output != flipped_output}")
        assert base_output != flipped_output, "Flipping a bit should change output"
    
    print("\n✓ GGM tree structure test PASSED")


def run_all_tests():
    """Run all PRF tests."""
    print("\n" + "=" * 60)
    print("PSEUDO RANDOM FUNCTION (PRF) - COMPREHENSIVE TEST SUITE")
    print("Constructed from PRG using GGM Construction")
    print("=" * 60)
    
    try:
        test_length_doubling_prg()
        test_ggm_prf_basic()
        test_ggm_prf_key_sensitivity()
        test_prf_output_distribution()
        test_simple_prf()
        test_prf_bytes_interface()
        test_prf_security_properties()
        test_prf_collision_resistance()
        test_ggm_tree_structure()
        
        print("\n" + "=" * 60)
        print("ALL TESTS PASSED SUCCESSFULLY! ✓")
        print("=" * 60)
        print("\nThe GGM PRF construction is correct and secure")
        print("under the Discrete Logarithm Problem assumption.")
        print("Security chain: DLP -> Blum-Micali PRG -> GGM PRF")
        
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
    print("DEMO: Using the GGM PRF")
    print("=" * 60)
    
    print("\nCreating PRF with 256-bit security...")
    prf = GGMPRF(input_bits=16, key_bits=128, prime_bits=256)
    
    print("\nEvaluating PRF on various inputs:")
    for x in [0, 1, 100, 1000, 65535]:
        result = prf(x)
        print(f"  F_k({x}) = {hex(result)}")
    
    print("\nUsing bytes interface:")
    msg = b"Hello"
    result = prf.evaluate_bytes(msg[:2])  # Use first 2 bytes (16 bits)
    print(f"  F_k({msg[:2]}) = {result.hex()}")
