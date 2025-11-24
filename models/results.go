package models

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"time"
)

type PasswordHashResult struct {
	Timestamp string `json:"timestamp"`
	Password  string `json:"password"`
	Salt      string `json:"salt_hex"`
	Hash      string `json:"hash_hex"`
	Algorithm string `json:"algorithm"`
}

type HMACResult struct {
	Timestamp string `json:"timestamp"`
	Message   string `json:"message"`
	Key       string `json:"key_hex"`
	HMAC      string `json:"hmac_hex"`
	Algorithm string `json:"algorithm"`
}

type PBKDF2Result struct {
	Timestamp       string `json:"timestamp"`
	Password        string `json:"password"`
	Salt            string `json:"salt_hex"`
	Iterations      int    `json:"iterations"`
	KeyLength       int    `json:"key_length_bytes"`
	DerivedKey      string `json:"derived_key_hex"`
	ComputationTime string `json:"computation_time"`
	Algorithm       string `json:"algorithm"`
}

func SavePasswordHashResult(filename string, password, salt, hash []byte) error {
	result := PasswordHashResult{
		Timestamp: time.Now().Format(time.RFC3339),
		Password:  string(password),
		Salt:      hex.EncodeToString(salt),
		Hash:      hex.EncodeToString(hash),
		Algorithm: "SHA-512",
	}
	return saveJSON(filename, result)
}

func SaveHMACResult(filename string, message, key, hmac []byte) error {
	result := HMACResult{
		Timestamp: time.Now().Format(time.RFC3339),
		Message:   string(message),
		Key:       hex.EncodeToString(key),
		HMAC:      hex.EncodeToString(hmac),
		Algorithm: "HMAC-SHA512",
	}
	return saveJSON(filename, result)
}

func SavePBKDF2Result(filename string, password, salt, derivedKey []byte, iterations, keyLength int, computationTime time.Duration) error {
	result := PBKDF2Result{
		Timestamp:       time.Now().Format(time.RFC3339),
		Password:        string(password),
		Salt:            hex.EncodeToString(salt),
		Iterations:      iterations,
		KeyLength:       keyLength,
		DerivedKey:      hex.EncodeToString(derivedKey),
		ComputationTime: computationTime.String(),
		Algorithm:       "PBKDF2-HMAC-SHA512",
	}
	return saveJSON(filename, result)
}

func saveJSON(filename string, data interface{}) error {
	jsonData, err := json.MarshalIndent(data, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filename, jsonData, 0644)
}
