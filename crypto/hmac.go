package crypto

import (
	"crypto/sha512"
)

const (
	BlockSize = 128
	HashSize  = 64
)

// HMAC computes the HMAC-SHA512 of a message using the provided key.
// This is a manual implementation according to RFC 2104.
func HMAC(key, message []byte) []byte {
	var processedKey []byte

	if len(key) > BlockSize {
		hash := sha512.Sum512(key)
		processedKey = hash[:]
	} else {
		processedKey = make([]byte, len(key))
		copy(processedKey, key)
	}

	if len(processedKey) < BlockSize {
		paddedKey := make([]byte, BlockSize)
		copy(paddedKey, processedKey)
		processedKey = paddedKey
	}

	ipad := make([]byte, BlockSize)
	opad := make([]byte, BlockSize)

	for i := 0; i < BlockSize; i++ {
		ipad[i] = processedKey[i] ^ 0x36
		opad[i] = processedKey[i] ^ 0x5C
	}

	//H(K ⊕ ipad || message)
	innerHasher := sha512.New()
	innerHasher.Write(ipad)
	innerHasher.Write(message)
	innerHash := innerHasher.Sum(nil)

	//H(K ⊕ opad || innerHash)
	outerHasher := sha512.New()
	outerHasher.Write(opad)
	outerHasher.Write(innerHash)

	return outerHasher.Sum(nil)
}
