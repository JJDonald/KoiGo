package store

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
)

const (
	// CryptoEnvelopeVersion is the version of the AES-256-GCM encrypted payload envelope.
	CryptoEnvelopeVersion = 1
	// CryptoAlgorithmAES256GCM identifies Go stdlib AES-256-GCM authenticated encryption.
	CryptoAlgorithmAES256GCM = "AES-256-GCM"
	// RequiredKeyBytes is the mandatory length (32 bytes / 256 bits) for both data and index keys.
	RequiredKeyBytes = 32
)

var (
	ErrKeyEnvInvalidName = errors.New("store: invalid key environment variable name")
	ErrKeyEnvMissing     = errors.New("store: key environment variable is unset or empty")
	ErrKeyEnvDuplicate   = errors.New("store: data key and index key must use distinct environment variables")
	ErrKeyInvalidBase64  = errors.New("store: key is not valid standard Base64")
	ErrKeyInvalidLength  = errors.New("store: decoded key must be exactly 32 bytes")
	ErrKeyIdentical      = errors.New("store: data key and index key must not be identical")
	ErrKeyWeakAllZero    = errors.New("store: key must not be all-zero bytes")
	ErrWrongKey          = errors.New("store: data key ID does not match encrypted record")
	ErrDecryptFailed     = errors.New("store: authenticated decryption failed")
	ErrEnvelopeInvalid   = errors.New("store: encrypted envelope format is invalid")
)

// CipherAAD binds an AES-256-GCM ciphertext to its immutable object kind, record ID,
// owning internal identity ID, and field name so ciphertext swapping across records,
// owners, or fields is always rejected.
type CipherAAD struct {
	ObjectKind string
	RecordID   string
	OwnerID    string
	Field      string
}

// EncryptedEnvelope is the self-describing serialized AES-256-GCM ciphertext wrapper persisted in SQLite.
type EncryptedEnvelope struct {
	V     int    `json:"v"`
	Alg   string `json:"alg"`
	KID   string `json:"kid"`
	Nonce string `json:"nonce"`
	CT    string `json:"ct"`
}

// CryptoKeyRing holds the separate 32-byte AES-256-GCM data encryption key and 32-byte HMAC index key.
// Raw key material is never logged, serialized, or exported by String/GoString.
type CryptoKeyRing struct {
	dataKey          [RequiredKeyBytes]byte
	indexKey         [RequiredKeyBytes]byte
	dataKeyID        string
	indexKeyID       string
	dataKeyCheck     string
	indexKeyCheck    string
	combinedKeyCheck string
}

// String redacts raw key material in formatted output.
func (k *CryptoKeyRing) String() string {
	if k == nil {
		return "CryptoKeyRing{<nil>}"
	}
	return fmt.Sprintf("CryptoKeyRing{data_key_id=%s,index_key_id=%s}", k.dataKeyID, k.indexKeyID)
}

// GoString redacts raw key material in %#v formatted output.
func (k *CryptoKeyRing) GoString() string {
	return k.String()
}

// LoadCryptoKeyRingFromEnv loads independent 32-byte standard-Base64 data and index keys from
// environment variable names. Raw key values must never be passed on the command line.
func LoadCryptoKeyRingFromEnv(dataKeyEnv, indexKeyEnv string) (*CryptoKeyRing, error) {
	if !isValidEnvVarName(dataKeyEnv) {
		return nil, fmt.Errorf("%w: data key env name is invalid", ErrKeyEnvInvalidName)
	}
	if !isValidEnvVarName(indexKeyEnv) {
		return nil, fmt.Errorf("%w: index key env name is invalid", ErrKeyEnvInvalidName)
	}
	if dataKeyEnv == indexKeyEnv {
		return nil, ErrKeyEnvDuplicate
	}

	rawData, ok := os.LookupEnv(dataKeyEnv)
	if !ok || rawData == "" {
		return nil, fmt.Errorf("%w: data key env", ErrKeyEnvMissing)
	}
	rawIndex, ok := os.LookupEnv(indexKeyEnv)
	if !ok || rawIndex == "" {
		return nil, fmt.Errorf("%w: index key env", ErrKeyEnvMissing)
	}

	dataBytes, err := decodeStrictBase64Key(rawData)
	if err != nil {
		return nil, fmt.Errorf("data key: %w", err)
	}
	indexBytes, err := decodeStrictBase64Key(rawIndex)
	if err != nil {
		return nil, fmt.Errorf("index key: %w", err)
	}

	return NewCryptoKeyRing(dataBytes, indexBytes)
}

// NewCryptoKeyRing constructs a validated key ring from two independent 32-byte keys.
func NewCryptoKeyRing(dataKey, indexKey []byte) (*CryptoKeyRing, error) {
	if len(dataKey) != RequiredKeyBytes {
		return nil, fmt.Errorf("data key: %w", ErrKeyInvalidLength)
	}
	if len(indexKey) != RequiredKeyBytes {
		return nil, fmt.Errorf("index key: %w", ErrKeyInvalidLength)
	}
	if isAllZero(dataKey) {
		return nil, fmt.Errorf("data key: %w", ErrKeyWeakAllZero)
	}
	if isAllZero(indexKey) {
		return nil, fmt.Errorf("index key: %w", ErrKeyWeakAllZero)
	}
	if subtle.ConstantTimeCompare(dataKey, indexKey) == 1 {
		return nil, ErrKeyIdentical
	}

	kr := &CryptoKeyRing{}
	copy(kr.dataKey[:], dataKey)
	copy(kr.indexKey[:], indexKey)

	dkIDMac := hmacSHA256Raw(kr.dataKey[:], "koigo-kcv-v1", "data_key_id")
	kr.dataKeyID = "dk1_" + hex.EncodeToString(dkIDMac[:8])
	kr.dataKeyCheck = hex.EncodeToString(hmacSHA256Raw(kr.dataKey[:], "koigo-kcv-v1", "data_key_check"))

	ikIDMac := hmacSHA256Raw(kr.indexKey[:], "koigo-kcv-v1", "index_key_id")
	kr.indexKeyID = "ik1_" + hex.EncodeToString(ikIDMac[:8])
	kr.indexKeyCheck = hex.EncodeToString(hmacSHA256Raw(kr.indexKey[:], "koigo-kcv-v1", "index_key_check"))

	kr.combinedKeyCheck = hex.EncodeToString(hmacSHA256Raw(
		kr.indexKey[:],
		"koigo-kcv-v1",
		"combined_key_check",
		kr.dataKeyID,
		kr.dataKeyCheck,
		kr.indexKeyID,
		kr.indexKeyCheck,
	))

	return kr, nil
}

// DataKeyID returns the non-secret identifier for the data encryption key.
func (k *CryptoKeyRing) DataKeyID() string {
	if k == nil {
		return ""
	}
	return k.dataKeyID
}

// IndexKeyID returns the non-secret identifier for the index HMAC key.
func (k *CryptoKeyRing) IndexKeyID() string {
	if k == nil {
		return ""
	}
	return k.indexKeyID
}

// DataKeyCheck returns the non-reversible KCV digest for the data encryption key.
func (k *CryptoKeyRing) DataKeyCheck() string {
	if k == nil {
		return ""
	}
	return k.dataKeyCheck
}

// IndexKeyCheck returns the non-reversible KCV digest for the index HMAC key.
func (k *CryptoKeyRing) IndexKeyCheck() string {
	if k == nil {
		return ""
	}
	return k.indexKeyCheck
}

// CombinedKeyCheck returns the combined non-reversible KCV digest binding both keys.
func (k *CryptoKeyRing) CombinedKeyCheck() string {
	if k == nil {
		return ""
	}
	return k.combinedKeyCheck
}

// MatchesKeyChecks verifies both data and index key verification digests in constant time.
func (k *CryptoKeyRing) MatchesKeyChecks(dataKeyID, indexKeyID, dataKeyCheck, indexKeyCheck string) bool {
	if k == nil {
		return false
	}
	ok1 := subtle.ConstantTimeCompare([]byte(k.dataKeyID), []byte(dataKeyID)) == 1
	ok2 := subtle.ConstantTimeCompare([]byte(k.indexKeyID), []byte(indexKeyID)) == 1
	ok3 := subtle.ConstantTimeCompare([]byte(k.dataKeyCheck), []byte(dataKeyCheck)) == 1
	ok4 := subtle.ConstantTimeCompare([]byte(k.indexKeyCheck), []byte(indexKeyCheck)) == 1
	return ok1 && ok2 && ok3 && ok4
}

// IndexHMAC computes a domain-separated, length-prefixed HMAC-SHA256 hex digest using the index key.
func (k *CryptoKeyRing) IndexHMAC(domain string, parts ...string) string {
	all := make([]string, 0, len(parts)+1)
	all = append(all, domain)
	all = append(all, parts...)
	return hex.EncodeToString(hmacSHA256Raw(k.indexKey[:], "koigo-idx-v1", all...))
}

// PlanHMAC computes a versioned, purpose-isolated, length-prefixed HMAC-SHA256 plan ID
// over explicit binary frames (never delimiter concatenation) using the index key.
func (k *CryptoKeyRing) PlanHMAC(purpose string, frames ...[]byte) string {
	mac := hmac.New(sha256.New, k.indexKey[:])
	_, _ = mac.Write([]byte("koigo-plan-v1\x00"))
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(frames)+1))
	_, _ = mac.Write(countBuf[:])

	writeFrame := func(b []byte) {
		var lenBuf [8]byte
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(b)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write(b)
	}
	writeFrame([]byte(purpose))
	for _, f := range frames {
		writeFrame(f)
	}
	return "mp1_" + hex.EncodeToString(mac.Sum(nil))
}

// Encrypt encrypts plaintext using AES-256-GCM with a fresh random 96-bit nonce and explicit AAD.
func (k *CryptoKeyRing) Encrypt(plaintext []byte, aad CipherAAD) (string, error) {
	if k == nil {
		return "", ErrWrongKey
	}
	aadBytes, err := encodeAAD(aad)
	if err != nil {
		return "", err
	}

	block, err := aes.NewCipher(k.dataKey[:])
	if err != nil {
		return "", fmt.Errorf("store: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", fmt.Errorf("store: init gcm: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", fmt.Errorf("store: generate gcm nonce: %w", err)
	}

	ct := gcm.Seal(nil, nonce, plaintext, aadBytes)
	env := EncryptedEnvelope{
		V:     CryptoEnvelopeVersion,
		Alg:   CryptoAlgorithmAES256GCM,
		KID:   k.dataKeyID,
		Nonce: base64.StdEncoding.EncodeToString(nonce),
		CT:    base64.StdEncoding.EncodeToString(ct),
	}
	b, err := json.Marshal(env)
	if err != nil {
		return "", fmt.Errorf("store: marshal encrypted envelope: %w", err)
	}
	return string(b), nil
}

// Decrypt verifies envelope format, key ID, and AES-256-GCM tag against the expected AAD.
func (k *CryptoKeyRing) Decrypt(envelopeJSON string, aad CipherAAD) ([]byte, error) {
	if k == nil {
		return nil, ErrWrongKey
	}
	aadBytes, err := encodeAAD(aad)
	if err != nil {
		return nil, err
	}

	var env EncryptedEnvelope
	dec := json.NewDecoder(bytes.NewReader([]byte(envelopeJSON)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&env); err != nil {
		return nil, ErrEnvelopeInvalid
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, ErrEnvelopeInvalid
	}
	if env.V != CryptoEnvelopeVersion || env.Alg != CryptoAlgorithmAES256GCM {
		return nil, ErrEnvelopeInvalid
	}
	if subtle.ConstantTimeCompare([]byte(env.KID), []byte(k.dataKeyID)) != 1 {
		return nil, ErrWrongKey
	}

	block, err := aes.NewCipher(k.dataKey[:])
	if err != nil {
		return nil, fmt.Errorf("store: init aes cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("store: init gcm: %w", err)
	}

	nonce, err := base64.StdEncoding.Strict().DecodeString(env.Nonce)
	if err != nil || len(nonce) != gcm.NonceSize() {
		return nil, ErrEnvelopeInvalid
	}
	ct, err := base64.StdEncoding.Strict().DecodeString(env.CT)
	if err != nil || len(ct) < gcm.Overhead() {
		return nil, ErrEnvelopeInvalid
	}

	pt, err := gcm.Open(nil, nonce, ct, aadBytes)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return pt, nil
}

func encodeAAD(aad CipherAAD) ([]byte, error) {
	if aad.ObjectKind == "" || aad.RecordID == "" || aad.OwnerID == "" || aad.Field == "" {
		return nil, errors.New("store: incomplete AAD fields")
	}
	var buf bytes.Buffer
	buf.WriteString("koigo-aad-v1\x00")
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], 4)
	buf.Write(countBuf[:])
	var lenBuf [8]byte
	for _, s := range []string{aad.ObjectKind, aad.RecordID, aad.OwnerID, aad.Field} {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(s)))
		buf.Write(lenBuf[:])
		buf.WriteString(s)
	}
	return buf.Bytes(), nil
}

func hmacSHA256Raw(secret []byte, tag string, parts ...string) []byte {
	mac := hmac.New(sha256.New, secret)
	_, _ = mac.Write([]byte(tag))
	_, _ = mac.Write([]byte{0})
	var countBuf [4]byte
	binary.BigEndian.PutUint32(countBuf[:], uint32(len(parts)))
	_, _ = mac.Write(countBuf[:])
	var lenBuf [8]byte
	for _, p := range parts {
		binary.BigEndian.PutUint64(lenBuf[:], uint64(len(p)))
		_, _ = mac.Write(lenBuf[:])
		_, _ = mac.Write([]byte(p))
	}
	return mac.Sum(nil)
}

func decodeStrictBase64Key(raw string) ([]byte, error) {
	decoded, err := base64.StdEncoding.Strict().DecodeString(raw)
	if err != nil {
		return nil, ErrKeyInvalidBase64
	}
	if len(decoded) != RequiredKeyBytes {
		return nil, ErrKeyInvalidLength
	}
	return decoded, nil
}

func isValidEnvVarName(name string) bool {
	if len(name) == 0 || len(name) > 128 {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		isLetter := (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '_'
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isLetter {
			return false
		}
		if i > 0 && !isLetter && !isDigit {
			return false
		}
	}
	return true
}

func isAllZero(b []byte) bool {
	var acc byte
	for _, v := range b {
		acc |= v
	}
	return acc == 0
}
