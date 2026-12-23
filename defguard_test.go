package wireproxy

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

var testPSK = base64.StdEncoding.EncodeToString(make([]byte, 32))

func totpTestCode(t *testing.T, secret string, at time.Time) string {
	t.Helper()
	code, err := totpCode(secret, at)
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func TestTOTPCodeKnownVector(t *testing.T) {
	// RFC 6238 SHA-1 test secret "12345678901234567890", T=59s -> 287082 (6-digit)
	secret := "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
	got := totpTestCode(t, secret, time.Unix(59, 0))
	if got != "287082" {
		t.Fatalf("totp = %s, want 287082", got)
	}
	// spaces/lowercase/missing padding tolerated
	got = totpTestCode(t, "gezd gnbv gy3tqojq gezdgnbvgy3tqojq", time.Unix(59, 0))
	if got != "287082" {
		t.Fatalf("totp (messy secret) = %s, want 287082", got)
	}
	if _, err := decodeTOTPSecret("not!base32"); err == nil {
		t.Fatal("expected invalid TOTP secret to be rejected")
	}
}

// legacyEdge mocks a pre-2.2 Edge proxy's client-mfa endpoints.
func legacyEdge(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("bad request body: %v", err)
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		switch r.URL.Path {
		case "/api/v1/client-mfa/start":
			if body["location_id"] != float64(7) {
				t.Errorf("location_id = %v, want 7", body["location_id"])
			}
			if pub, _ := body["pubkey"].(string); len(pub) != 44 {
				t.Errorf("pubkey = %q, want 44-char base64", pub)
			}
			if body["method"] != float64(MfaMethodTOTP) {
				t.Errorf("method = %v, want TOTP(%d)", body["method"], MfaMethodTOTP)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"token": "tok-1"})
		case "/api/v1/mfa-flow/start":
			w.WriteHeader(http.StatusNotFound)
			_, _ = w.Write([]byte("Not found"))
		case "/api/v1/client-mfa/finish":
			expect := totpTestCode(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0))
			if body["token"] != "tok-1" || body["code"] != expect {
				t.Errorf("finish = %v, want token tok-1 code %s", body, expect)
				w.WriteHeader(http.StatusUnauthorized)
				_, _ = w.Write([]byte("invalid code"))
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"preshared_key": testPSK})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func testDefGuardConf(url string) *Configuration {
	privHex, err := encodeBase64ToHex("LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=")
	if err != nil {
		panic(err)
	}
	pubHex, err := encodeBase64ToHex("e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=")
	if err != nil {
		panic(err)
	}
	return &Configuration{
		Device: &DeviceConfig{
			SecretKey: privHex,
			Peers:     []PeerConfig{{PublicKey: pubHex}},
		},
		DefGuard: &DefGuardConfig{
			URL: url, LocationID: 7, Method: MfaMethodTOTP, Contract: "auto",
			TotpSecret: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ",
		},
	}
}

func TestDefGuardLegacyExchangeAutoFallback(t *testing.T) {
	edge := legacyEdge(t)
	defer edge.Close()

	conf := testDefGuardConf(edge.URL)
	opts := DefGuardOptions{Now: func() time.Time { return time.Unix(59, 0) }}
	if err := ApplyDefGuardMFA(conf, opts); err != nil {
		t.Fatal(err)
	}
	wantHex, _ := encodeBase64ToHex(testPSK)
	if conf.Device.Peers[0].PreSharedKey != wantHex {
		t.Fatalf("peer preshared_key = %s, want %s", conf.Device.Peers[0].PreSharedKey, wantHex)
	}
}

// multiStepEdge mocks a 2.x Edge with a two-step (TOTP then email) flow.
func multiStepEdge(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		switch r.URL.Path {
		case "/api/v1/mfa-flow/start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"accepted": map[string]any{
					"token":      "flow-tok",
					"first_step": map[string]any{"step_attempt_id": "attempt-1"},
				},
			})
		case "/api/v1/mfa-flow/step-finish":
			if body["step_attempt_id"] == "attempt-1" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"result": map[string]any{"outcome": map[string]any{"Advanced": map[string]any{"next_step": float64(1)}}},
				})
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"result": map[string]any{"outcome": map[string]any{"Completed": map[string]any{"preshared_key": testPSK}}},
			})
		case "/api/v1/mfa-flow/step-start":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"started": map[string]any{"step_attempt_id": "attempt-2"},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
}

func TestDefGuardMultiStepExchange(t *testing.T) {
	edge := multiStepEdge(t)
	defer edge.Close()

	conf := testDefGuardConf(edge.URL)
	conf.DefGuard.Contract = "multistep"
	conf.DefGuard.Methods = []int{MfaMethodTOTP, MfaMethodEmail}
	codes := []string{"111111", "222222"}
	i := 0
	opts := DefGuardOptions{CodeFunc: func(method int) (string, error) {
		code := codes[i]
		i++
		return code, nil
	}}
	if err := ApplyDefGuardMFA(conf, opts); err != nil {
		t.Fatal(err)
	}
	wantHex, _ := encodeBase64ToHex(testPSK)
	if conf.Device.Peers[0].PreSharedKey != wantHex {
		t.Fatalf("peer preshared_key = %s, want %s", conf.Device.Peers[0].PreSharedKey, wantHex)
	}
	if i != 2 {
		t.Fatalf("code provider called %d times, want 2", i)
	}
}

func TestDefGuardInteractivePrompt(t *testing.T) {
	edge := legacyEdge(t)
	defer edge.Close()

	conf := testDefGuardConf(edge.URL)
	conf.DefGuard.Contract = "legacy"
	conf.DefGuard.TotpSecret = ""
	// Now() pinned so the prompted code matches the mock's expectation.
	opts := DefGuardOptions{
		Now:       func() time.Time { return time.Unix(59, 0) },
		PromptIn:  strings.NewReader(totpTestCode(t, "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ", time.Unix(59, 0)) + "\n"),
		PromptOut: ioDiscard{},
	}
	if err := ApplyDefGuardMFA(conf, opts); err != nil {
		t.Fatal(err)
	}
}

type ioDiscard struct{}

func (ioDiscard) Write(p []byte) (int, error) { return len(p), nil }

func TestParseDefGuardConfig(t *testing.T) {
	const config = `
[Interface]
PrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=
Address = 10.5.0.2/32

[Peer]
PublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=
Endpoint = 94.140.11.15:51820

[DefGuard]
URL = https://vpn.example.com/
LocationID = 7
Method = EMAIL
TotpSecret = $WIREPROXY_TEST_TOTP_SECRET
ReauthInterval = 600

[Socks5]
BindAddress = 127.0.0.1:25344
`
	t.Setenv("WIREPROXY_TEST_TOTP_SECRET", "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ")
	path := t.TempDir() + "/wireproxy.conf"
	if err := os.WriteFile(path, []byte(config), 0o600); err != nil {
		t.Fatal(err)
	}
	conf, err := ParseConfig(path)
	if err != nil {
		t.Fatal(err)
	}
	if conf.DefGuard == nil {
		t.Fatal("DefGuard config not parsed")
	}
	if conf.DefGuard.LocationID != 7 || conf.DefGuard.Method != MfaMethodEmail || conf.DefGuard.ReauthInterval != 600 {
		t.Fatalf("unexpected DefGuard config: %+v", conf.DefGuard)
	}
	if conf.DefGuard.TotpSecret == "" {
		t.Fatal("TotpSecret env expansion failed")
	}
}

func TestParseDefGuardConfigRejectsBadValues(t *testing.T) {
	for name, dg := range map[string]string{
		"missing location": "[DefGuard]\nURL = https://vpn.example.com\n",
		"bad method":       "[DefGuard]\nURL = https://vpn.example.com\nLocationID = 1\nMethod = FIDO2\n",
		"bad totp secret":  "[DefGuard]\nURL = https://vpn.example.com\nLocationID = 1\nTotpSecret = not!base32\n",
		"missing url":      "[DefGuard]\nLocationID = 1\n",
	} {
		t.Run(name, func(t *testing.T) {
			const base = "[Interface]\nPrivateKey = LAr1aNSNF9d0MjwUgAVC4020T0N/E5NUtqVv5EnsSz0=\nAddress = 10.5.0.2/32\n\n[Peer]\nPublicKey = e8LKAc+f9xEzq9Ar7+MfKRrs+gZ/4yzvpRJLRJ/VJ1w=\nEndpoint = 94.140.11.15:51820\n\n"
			path := t.TempDir() + "/wireproxy.conf"
			if err := os.WriteFile(path, []byte(base+dg), 0o600); err != nil {
				t.Fatal(err)
			}
			if _, err := ParseConfig(path); err == nil {
				t.Fatalf("expected %s to be rejected", name)
			}
		})
	}
}
