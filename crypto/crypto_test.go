package crypto

import (
	"bytes"
	"crypto/sha512"
	"encoding/hex"
	"testing"
)

// TestHMAC_RFC4231_TestCase1 tests HMAC-SHA512 with RFC 4231 Test Case 1
func TestHMAC_RFC4231_TestCase1(t *testing.T) {
	// Test Case 1: Key = 0x0b repeated 20 times
	key := make([]byte, 20)
	for i := range key {
		key[i] = 0x0b
	}
	data := []byte("Hi There")

	expectedHex := "87aa7cdea5ef619d4ff0b4241a1d6cb02379f4e2ce4ec2787ad0b30545e17cdedaa833b7d6b8a702038b274eaea3f4e4be9d914eeb61f1702e696c203a126854"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 1 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase2 tests HMAC-SHA512 with RFC 4231 Test Case 2
func TestHMAC_RFC4231_TestCase2(t *testing.T) {
	key := []byte("Jefe")
	data := []byte("what do ya want for nothing?")

	expectedHex := "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 2 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase3 tests HMAC-SHA512 with RFC 4231 Test Case 3
func TestHMAC_RFC4231_TestCase3(t *testing.T) {
	// Key = 0xaa repeated 20 times
	key := make([]byte, 20)
	for i := range key {
		key[i] = 0xaa
	}
	// Data = 0xdd repeated 50 times
	data := make([]byte, 50)
	for i := range data {
		data[i] = 0xdd
	}

	expectedHex := "fa73b0089d56a284efb0f0756c890be9b1b5dbdd8ee81a3655f83e33b2279d39bf3e848279a722c806b485a47e67c807b946a337bee8942674278859e13292fb"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 3 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase4 tests HMAC-SHA512 with RFC 4231 Test Case 4
func TestHMAC_RFC4231_TestCase4(t *testing.T) {
	// Key = 0x0102030405060708090a0b0c0d0e0f10111213141516171819
	key := []byte{
		0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a,
		0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x10, 0x11, 0x12, 0x13, 0x14,
		0x15, 0x16, 0x17, 0x18, 0x19,
	}
	// Data = 0xcd repeated 50 times
	data := make([]byte, 50)
	for i := range data {
		data[i] = 0xcd
	}

	expectedHex := "b0ba465637458c6990e5a8c5f61d4af7e576d97ff94b872de76f8050361ee3dba91ca5c11aa25eb4d679275cc5788063a5f19741120c4f2de2adebeb10a298dd"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 4 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase5 tests HMAC-SHA512 with RFC 4231 Test Case 5
func TestHMAC_RFC4231_TestCase5(t *testing.T) {
	// Key = 0x0c repeated 20 times
	key := make([]byte, 20)
	for i := range key {
		key[i] = 0x0c
	}
	data := []byte("Test With Truncation")

	// Full HMAC-SHA512 output (RFC tests truncation, but we test full output)
	expectedHex := "415fad6271580a531d4179bc891d87a650188707922a4fbb36663a1eb16da008711c5b50ddd0fc235084eb9d3364a1454fb2ef67cd1d29fe6773068ea266e96b"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 5 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase6 tests HMAC-SHA512 with RFC 4231 Test Case 6
func TestHMAC_RFC4231_TestCase6(t *testing.T) {
	// Key: 0xaa repeated 131 times (longer than 128-byte block size)
	key := make([]byte, 131)
	for i := range key {
		key[i] = 0xaa
	}
	data := []byte("Test Using Larger Than Block-Size Key - Hash Key First")

	expectedHex := "80b24263c7c1a3ebb71493c1dd7be8b49b46d1f41b4aeec1121b013783f8f3526b56d037e05f2598bd0fd2215d6a1e5295e64f73f63f0aec8b915a985d786598"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 6 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHMAC_RFC4231_TestCase7 tests HMAC-SHA512 with RFC 4231 Test Case 7
func TestHMAC_RFC4231_TestCase7(t *testing.T) {
	// Key: 0xaa repeated 131 times
	key := make([]byte, 131)
	for i := range key {
		key[i] = 0xaa
	}
	data := []byte("This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm.")

	expectedHex := "e37b6a775dc87dbaa4dfa9f96e5e3ffddebd71f8867289865df5a32d20cdc944b6022cac3c4982b10d5eeb55c3e4de15134676fb6de0446065c97440fa8c6a58"
	expected, _ := hex.DecodeString(expectedHex)

	result := HMAC(key, data)

	if !bytes.Equal(result, expected) {
		t.Errorf("RFC 4231 Test Case 7 failed\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestPBKDF2_RFC6070_TestCase1 tests PBKDF2 with RFC 6070 test vector (adapted for SHA-512)
func TestPBKDF2_Simple(t *testing.T) {
	password := []byte("password")
	salt := []byte("salt")
	iterations := 1
	keyLength := 64

	// Compute PBKDF2
	result := PBKDF2(password, salt, iterations, keyLength)

	// Verify length
	if len(result) != keyLength {
		t.Errorf("PBKDF2 length mismatch: got %d, expected %d", len(result), keyLength)
	}

	// With 1 iteration, PBKDF2 should be HMAC(password, salt || 0x00000001)
	saltWithBlock := append(salt, []byte{0, 0, 0, 1}...)
	expected := HMAC(password, saltWithBlock)

	if !bytes.Equal(result, expected) {
		t.Errorf("PBKDF2 (1 iteration) mismatch\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestPBKDF2_MultipleIterations tests PBKDF2 with multiple iterations
func TestPBKDF2_MultipleIterations(t *testing.T) {
	password := []byte("password")
	salt := []byte("salt")
	iterations := 2
	keyLength := 64

	result := PBKDF2(password, salt, iterations, keyLength)

	// Verify length
	if len(result) != keyLength {
		t.Errorf("PBKDF2 length mismatch: got %d, expected %d", len(result), keyLength)
	}

	// Manually compute expected result
	saltWithBlock := append(salt, []byte{0, 0, 0, 1}...)
	u1 := HMAC(password, saltWithBlock)
	u2 := HMAC(password, u1)

	expected := make([]byte, len(u1))
	for i := range expected {
		expected[i] = u1[i] ^ u2[i]
	}

	if !bytes.Equal(result, expected) {
		t.Errorf("PBKDF2 (2 iterations) mismatch\nGot:      %x\nExpected: %x", result, expected)
	}
}

// TestHashPasswordWithSalt tests the password hashing function
func TestHashPasswordWithSalt(t *testing.T) {
	password := []byte("mypassword")
	salt := []byte("somesalt")

	result := HashPasswordWithSalt(password, salt)

	// Verify length is SHA-512 output (64 bytes)
	if len(result) != 64 {
		t.Errorf("Hash length mismatch: got %d, expected 64", len(result))
	}

	// Verify it matches manual computation
	combined := append(password, salt...)
	expected := sha512.Sum512(combined)

	if !bytes.Equal(result, expected[:]) {
		t.Errorf("Password hash mismatch")
	}
}

// TestGenerateRandomBytes tests random byte generation
func TestGenerateRandomBytes(t *testing.T) {
	length := 32
	bytes1, err := GenerateRandomBytes(length)
	if err != nil {
		t.Fatalf("GenerateRandomBytes failed: %v", err)
	}

	if len(bytes1) != length {
		t.Errorf("Generated bytes length mismatch: got %d, expected %d", len(bytes1), length)
	}

	// Generate another set and ensure they're different (extremely unlikely to be same)
	bytes2, err := GenerateRandomBytes(length)
	if err != nil {
		t.Fatalf("GenerateRandomBytes failed: %v", err)
	}

	if bytes.Equal(bytes1, bytes2) {
		t.Errorf("Generated random bytes are identical (extremely unlikely)")
	}
}
