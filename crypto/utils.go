package crypto

import (
	"crypto/rand"
	"crypto/sha512"
)

func GenerateRandomBytes(length int) ([]byte, error) {
	bytes := make([]byte, length)
	_, err := rand.Read(bytes)
	if err != nil {
		return nil, err
	}
	return bytes, nil
}

func HashPasswordWithSalt(password, salt []byte) []byte {
	combined := make([]byte, len(password)+len(salt))
	copy(combined, password)
	copy(combined[len(password):], salt)

	hash := sha512.Sum512(combined)
	return hash[:]
}
