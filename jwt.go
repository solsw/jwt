package jwt

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

// Sentinel errors returned (wrapped) by this package; test for them with [errors.Is].
var (
	// ErrMalformed indicates the JWT is not well-formed (empty, wrong number of
	// parts, invalid base64url, or a header or payload that is not a JSON object).
	ErrMalformed = errors.New("malformed JWT")
	// ErrClaimNotFound indicates the requested claim is absent from the payload.
	ErrClaimNotFound = errors.New("claim not found")
	// ErrClaimType indicates the claim exists but is not an int64-valued number.
	ErrClaimType = errors.New("claim is not an int64-valued number")
)

// Parse [parses] a [JWT]. Surrounding whitespace (e.g. a trailing newline) is ignored.
// The decoded header and payload must each contain one UTF-8 JSON object.
//
// On error, the components decoded before the failure are still returned (so a payload
// error yields the already-decoded header, and so on); all later components are zero.
//
// [parses]: https://en.wikipedia.org/wiki/JSON_Web_Token#Structure
// [JWT]: https://en.wikipedia.org/wiki/JSON_Web_Token
func Parse(jwt string) (header, payload string, signature []byte, err error) {
	jwt = strings.TrimSpace(jwt)
	if len(jwt) == 0 {
		return "", "", nil, fmt.Errorf("%w: empty", ErrMalformed)
	}
	pp := strings.Split(jwt, ".")
	if len(pp) != 3 {
		return "", "", nil, fmt.Errorf("%w: want 3 dot-separated parts, got %d", ErrMalformed, len(pp))
	}
	header, err = decodeObject(pp[0])
	if err != nil {
		return "", "", nil, fmt.Errorf("%w: header: %w", ErrMalformed, err)
	}
	payload, err = decodeObject(pp[1])
	if err != nil {
		return header, "", nil, fmt.Errorf("%w: payload: %w", ErrMalformed, err)
	}
	signature, err = decodeSegment(pp[2])
	if err != nil {
		return header, payload, nil, fmt.Errorf("%w: signature: %w", ErrMalformed, err)
	}
	return header, payload, signature, nil
}

func decodeSegment(segment string) ([]byte, error) {
	// DecodeString silently skips CR and LF.
	if i := strings.IndexAny(segment, "\r\n"); i >= 0 {
		return nil, base64.CorruptInputError(i)
	}
	return base64.RawURLEncoding.DecodeString(segment)
}

func decodeObject(segment string) (string, error) {
	data, err := decodeSegment(segment)
	if err != nil {
		return "", err
	}
	if !bytes.HasPrefix(bytes.TrimLeft(data, " \t\r\n"), []byte("{")) || !utf8.Valid(data) || !json.Valid(data) {
		return "", errors.New("expected a UTF-8 JSON object")
	}
	return string(data), nil
}

// Valid reports whether 'jwt' is well-formed (i.e. successfully parses via [Parse]).
//
// Valid performs NO cryptographic verification: it does not check the signature,
// expiration ('exp'), 'nbf', issuer or any other claim. It must not be used on its
// own to decide whether a token is authentic or authorized.
func Valid(jwt string) error {
	_, _, _, err := Parse(jwt)
	return err
}

// UnixTime returns Unix time from claim with 'code' (if any) from [JWT]'s [payload]
// (e.g., may be used to get 'Issued at' from JWT's payload [Standard fields]).
//
// [JWT]: https://en.wikipedia.org/wiki/JSON_Web_Token
// [payload]: https://en.wikipedia.org/wiki/JSON_Web_Token#Structure
// [Standard fields]: https://en.wikipedia.org/wiki/JSON_Web_Token#Standard_fields
func UnixTime(jwt, code string) (int64, error) {
	_, payload, _, err := Parse(jwt)
	if err != nil {
		return 0, err
	}
	// UseNumber so large integer claims are not silently truncated to float64.
	dec := json.NewDecoder(strings.NewReader(payload))
	dec.UseNumber()
	var pl map[string]any
	if err := dec.Decode(&pl); err != nil {
		return 0, fmt.Errorf("%w: payload is not a JSON object: %w", ErrMalformed, err)
	}
	v, ok := pl[code]
	if !ok {
		return 0, fmt.Errorf("%w: code %q", ErrClaimNotFound, code)
	}
	num, ok := v.(json.Number)
	if !ok {
		return 0, fmt.Errorf("%w: code %q is not a number", ErrClaimType, code)
	}
	seconds, ok := roundedInt64(num)
	if !ok {
		return 0, fmt.Errorf("%w: code %q is out of int64 range", ErrClaimType, code)
	}
	return seconds, nil
}

// roundedInt64 rounds a syntactically valid JSON number, with ties away from zero.
func roundedInt64(num json.Number) (int64, bool) {
	if n, err := num.Int64(); err == nil {
		return n, true
	}
	mantissa, negative := strings.CutPrefix(num.String(), "-")
	var exponent int64
	if i := strings.IndexAny(mantissa, "eE"); i >= 0 {
		// ParseInt saturates on overflow. Either limit puts the decimal point
		// far enough from the significant digits to decide the result below.
		exponent, _ = strconv.ParseInt(mantissa[i+1:], 10, 64)
		mantissa = mantissa[:i]
	}
	whole, fraction, _ := strings.Cut(mantissa, ".")
	digits := strings.TrimLeft(whole+fraction, "0")
	if len(digits) == 0 {
		return 0, true
	}
	// point counts significant digits before the decimal point. Compare before
	// adding the exponent so even extreme exponents cannot overflow the sum.
	point := int64(len(digits) - len(fraction))
	if exponent < -point {
		return 0, true
	}
	if exponent > 19-point {
		return 0, false
	}
	point += exponent
	var magnitude uint64
	for i := int64(0); i < point; i++ {
		magnitude *= 10
		if i < int64(len(digits)) {
			magnitude += uint64(digits[i] - '0')
		}
	}
	if point < int64(len(digits)) && digits[point] >= '5' {
		magnitude++
	}
	if negative && magnitude == uint64(1)<<63 {
		return math.MinInt64, true
	}
	if magnitude > math.MaxInt64 {
		return 0, false
	}
	if negative {
		return -int64(magnitude), true
	}
	return int64(magnitude), true
}

// Time returns the time from the claim with 'code' (if any) from [JWT]'s payload,
// interpreting the claim's value as Unix time in seconds (see [UnixTime]).
// It is a convenience wrapper that may be used for standard time claims like
// 'iat', 'exp' and 'nbf'.
//
// [JWT]: https://en.wikipedia.org/wiki/JSON_Web_Token
func Time(jwt, code string) (time.Time, error) {
	ut, err := UnixTime(jwt, code)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(ut, 0), nil
}
