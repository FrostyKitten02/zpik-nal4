package crypto

import (
	"encoding/binary"
)

// PBKDF2 derives a key from a password using PBKDF2 with HMAC-SHA512 as the PRF.
// This is a manual implementation according to RFC 2898.
func PBKDF2(password, salt []byte, iterations, keyLength int) []byte {
	if iterations < 1 {
		iterations = 1
	}

	numBlocks := (keyLength + HashSize - 1) / HashSize
	derivedKey := make([]byte, 0, numBlocks*HashSize)

	for i := 1; i <= numBlocks; i++ {
		block := generateBlock(password, salt, iterations, i)
		derivedKey = append(derivedKey, block...)
	}

	return derivedKey[:keyLength]
}

func generateBlock(password, salt []byte, iterations, blockNumber int) []byte {
	saltWithBlock := make([]byte, len(salt)+4)
	copy(saltWithBlock, salt)
	binary.BigEndian.PutUint32(saltWithBlock[len(salt):], uint32(blockNumber))

	u := HMAC(password, saltWithBlock)
	result := make([]byte, len(u))
	copy(result, u)

	for j := 2; j <= iterations; j++ {
		u = HMAC(password, u)
		for k := 0; k < len(result); k++ {
			result[k] ^= u[k]
		}
	}

	return result
}
