package types

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"math/big"
	"sort"
)

func GenerateP256Key() (*ecdsa.PrivateKey, Bytes, Bytes, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, nil, err
	}
	priv, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		return nil, nil, nil, err
	}
	return key, CloneBytes(priv), COSEEncodeES256PublicKey(&key.PublicKey), nil
}

func ParseP256PrivateKey(data []byte) (*ecdsa.PrivateKey, error) {
	return x509.ParseECPrivateKey(data)
}

func SignES256(key *ecdsa.PrivateKey, parts ...[]byte) (Bytes, error) {
	h := sha256.New()
	for _, part := range parts {
		if _, err := h.Write(part); err != nil {
			return nil, err
		}
	}
	sum := h.Sum(nil)
	return ecdsa.SignASN1(rand.Reader, key, sum)
}

func VerifyES256(pub *ecdsa.PublicKey, signature []byte, parts ...[]byte) bool {
	h := sha256.New()
	for _, part := range parts {
		_, _ = h.Write(part)
	}
	return ecdsa.VerifyASN1(pub, h.Sum(nil), signature)
}

func COSEEncodeES256PublicKey(pub *ecdsa.PublicKey) Bytes {
	x := pub.X.FillBytes(make([]byte, 32))
	y := pub.Y.FillBytes(make([]byte, 32))
	m := cborMap{
		{key: int64(1), value: int64(2)},  // kty: EC2
		{key: int64(3), value: int64(-7)}, // alg: ES256
		{key: int64(-1), value: int64(1)}, // crv: P-256
		{key: int64(-2), value: Bytes(x)}, // x
		{key: int64(-3), value: Bytes(y)}, // y
	}
	return m.bytes()
}

func PublicKeyFromXY(x, y []byte) (*ecdsa.PublicKey, error) {
	if len(x) != 32 || len(y) != 32 {
		return nil, errors.New("p256 public key coordinates must be 32 bytes")
	}
	pub := &ecdsa.PublicKey{Curve: elliptic.P256(), X: new(big.Int).SetBytes(x), Y: new(big.Int).SetBytes(y)}
	if !pub.Curve.IsOnCurve(pub.X, pub.Y) {
		return nil, errors.New("point is not on P-256")
	}
	return pub, nil
}

type cborPair struct {
	key   int64
	value any
}

type cborMap []cborPair

func (m cborMap) bytes() Bytes {
	out := appendMajor(nil, 5, uint64(len(m)))
	for _, p := range m {
		out = appendInt(out, p.key)
		out = appendCBORValue(out, p.value)
	}
	return out
}

func CBORAttestationObject(format string, authData []byte, attStmt map[string]any) Bytes {
	m := cborStringMap{
		{key: "fmt", value: format},
		{key: "authData", value: Bytes(authData)},
		{key: "attStmt", value: attStmt},
	}
	return m.bytes()
}

type cborStringPair struct {
	key   string
	value any
}

type cborStringMap []cborStringPair

func (m cborStringMap) bytes() Bytes {
	out := appendMajor(nil, 5, uint64(len(m)))
	for _, p := range m {
		out = appendText(out, p.key)
		out = appendCBORValue(out, p.value)
	}
	return out
}

func appendCBORValue(out []byte, value any) []byte {
	switch v := value.(type) {
	case nil:
		return append(out, 0xf6)
	case string:
		return appendText(out, v)
	case []byte:
		return appendBytes(out, v)
	case Bytes:
		return appendBytes(out, v)
	case int:
		return appendInt(out, int64(v))
	case int64:
		return appendInt(out, v)
	case uint64:
		return appendMajor(out, 0, v)
	case uint8:
		return appendMajor(out, 0, uint64(v))
	case bool:
		if v {
			return append(out, 0xf5)
		}
		return append(out, 0xf4)
	case cborTextMap:
		return append(out, v.bytes()...)
	case cborMap:
		return append(out, v.bytes()...)
	case []any:
		out = appendMajor(out, 4, uint64(len(v)))
		for _, item := range v {
			out = appendCBORValue(out, item)
		}
		return out
	case map[string]any:
		keys := make([]string, 0, len(v))
		for k := range v {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		out = appendMajor(out, 5, uint64(len(keys)))
		for _, k := range keys {
			out = appendText(out, k)
			out = appendCBORValue(out, v[k])
		}
		return out
	default:
		return append(out, 0xf6)
	}
}

func appendText(out []byte, s string) []byte {
	out = appendMajor(out, 3, uint64(len(s)))
	return append(out, s...)
}

func appendBytes(out []byte, b []byte) []byte {
	out = appendMajor(out, 2, uint64(len(b)))
	return append(out, b...)
}

func appendInt(out []byte, n int64) []byte {
	if n >= 0 {
		return appendMajor(out, 0, uint64(n))
	}
	return appendMajor(out, 1, uint64(-1-n))
}

func appendMajor(out []byte, major byte, n uint64) []byte {
	prefix := major << 5
	switch {
	case n < 24:
		return append(out, prefix|byte(n))
	case n <= 0xff:
		return append(out, prefix|24, byte(n))
	case n <= 0xffff:
		return append(out, prefix|25, byte(n>>8), byte(n))
	case n <= 0xffffffff:
		return append(out, prefix|26, byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	default:
		return append(out, prefix|27, byte(n>>56), byte(n>>48), byte(n>>40), byte(n>>32), byte(n>>24), byte(n>>16), byte(n>>8), byte(n))
	}
}
