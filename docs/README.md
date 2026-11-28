# jwt
[![Go Reference](https://pkg.go.dev/badge/github.com/solsw/jwt.svg)](https://pkg.go.dev/github.com/solsw/jwt)
[![GitHub](https://img.shields.io/badge/github--green?logo=github)](https://github.com/solsw/jwt)

Package **jwt** decodes three-part JSON Web Tokens (JWTs) and reads numeric time claims such as `iat`, `exp`, and `nbf`.

> [!IMPORTANT]
> Treat decoded claims as untrusted input. Before using a token for authorization,
> use a JWT verification library to verify its signature and enforce your
> application's claim requirements, including expiration and issuer.

## Install

Requires Go 1.26 or later.

```sh
go get github.com/solsw/jwt
```

## API

### `func Parse(jwt string) (header, payload string, signature []byte, err error)`

Returns the original decoded JSON text of the header and payload, including JSON
whitespace, and the raw signature bytes.

- Surrounding whitespace (e.g. a trailing newline) is ignored.
- The token must contain three dot-separated, unpadded base64url segments. Embedded line
  breaks are rejected. The signature segment may be empty.
- The decoded header and payload must each contain exactly one UTF-8 JSON object.
- A malformed token returns `ErrMalformed`. An empty or invalid payload still
  returns the valid header. An invalid signature encoding returns both the valid
  header and payload. The signature is `nil` on every error.

### `func Valid(jwt string) error`

Returns `nil` when `Parse` succeeds and the same error when it fails. A token
with an expired `exp` claim can pass this structural check.

### `func UnixTime(jwt, code string) (int64, error)`

Reads the top-level JSON number named `code` as seconds since the Unix epoch.
For example, `UnixTime(token, "exp")` returns the expiration timestamp.

- Integer claims that fit in `int64` are returned exactly (no float64 precision loss).
- Fractional values are rounded to the nearest second, with ties away from zero.
  For example, `1.5` becomes `2` and `-5e-1` becomes `-1`.
- A rounded value outside the `int64` range yields `ErrClaimType`.

### `func Time(jwt, code string) (time.Time, error)`

Returns `time.Unix(n, 0)` for the seconds read by `UnixTime`. On error it
returns the zero `time.Time` and propagates the same error.

## Errors

Use `errors.Is(err, jwt.ErrMalformed)` or the corresponding sentinel below to
identify a wrapped error.

| Error | Meaning |
| --- | --- |
| `ErrMalformed` | The token has the wrong segment count, an invalid encoding, or a header or payload that fails the JSON object check. |
| `ErrClaimNotFound` | The payload is a valid object and the requested key is absent. |
| `ErrClaimType` | The claim contains a nonnumeric value (including `null` or a quoted number), or its rounded value exceeds the `int64` range. |

## Examples

```go
package main

import (
	"errors"
	"fmt"

	"github.com/solsw/jwt"
)

func main() {
	const token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." +
		"eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiaWF0IjoxNTE2MjM5MDIyfQ." +
		"SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"

	header, payload, _, err := jwt.Parse(token)
	if err != nil {
		panic(err)
	}
	fmt.Println(header)  // {"alg":"HS256","typ":"JWT"}
	fmt.Println(payload) // {"sub":"1234567890","name":"John Doe","iat":1516239022}

	iat, err := jwt.Time(token, "iat")
	if err != nil {
		panic(err)
	}
	fmt.Println(iat.UTC()) // 2018-01-18 01:30:22 +0000 UTC

	exp, err := jwt.UnixTime(token, "exp")
	switch {
	case errors.Is(err, jwt.ErrClaimNotFound):
		fmt.Println("no expiration claim")
	case err != nil:
		panic(err)
	default:
		fmt.Println("expiration in Unix seconds", exp)
	}
}
```
