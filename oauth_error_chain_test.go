package main

// N5：OAuth（鉴权路径）错误链回归。
//
// 目的只有一个：证明 discovery / JWKS / token endpoint 三处失败时，
// 底层传输错误没有被字符串化吞掉，调用方仍能用 errors.Is 判断原因。
// 测试不联网：用自定义 RoundTripper 返回 context.Canceled，再由
// net/http 包成 *url.Error —— 这正好模拟"客户端取消/超时"这类真实原因。

import (
	"context"
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"testing"
	"time"
)

type oauthErrRoundTripper func(*http.Request) (*http.Response, error)

func (f oauthErrRoundTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	return f(r)
}

// withOAuthTransportError 把全局短连接客户端换成一个必定失败的 Transport。
// 配置指向 127.0.0.1:9（discard 端口），但请求根本不会出网。
func withOAuthTransportError(t *testing.T) {
	t.Helper()
	resetConfigForTest(t)
	cfgMu.Lock()
	cfg.OAuth = OAuthCfg{
		Enabled:     true,
		IssuerURL:   "http://127.0.0.1:9",
		ClientID:    "tsg-test",
		RedirectURL: "http://127.0.0.1:18889/oauth/callback",
	}
	cfgMu.Unlock()
	oidcInvalidateMeta()

	saved := httpClientShort
	httpClientShort = &http.Client{Transport: oauthErrRoundTripper(func(*http.Request) (*http.Response, error) {
		return nil, context.Canceled
	})}
	t.Cleanup(func() {
		httpClientShort = saved
		oidcInvalidateMeta()
	})
}

// primeOIDCDiscovery 跳过 discovery 网络请求，让 JWKS/token 用例只测自己的出站。
func primeOIDCDiscovery(jwksURI, tokenEndpoint string) {
	oidcMu.Lock()
	oidcDisco = &oidcDiscovery{
		Issuer:                "http://127.0.0.1:9",
		AuthorizationEndpoint: "http://127.0.0.1:9/auth",
		TokenEndpoint:         tokenEndpoint,
		JWKSURI:               jwksURI,
	}
	oidcDiscoAt = time.Now()
	oidcMu.Unlock()
}

func TestOAuthDiscoveryErrorKeepsCause(t *testing.T) {
	withOAuthTransportError(t)

	_, err := oidcFetchDiscovery()
	if err == nil {
		t.Fatal("discovery 请求失败却返回 nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("discovery 错误链丢了底层原因：%v", err)
	}
	if !strings.Contains(err.Error(), "discovery 拉取失败") {
		t.Fatalf("discovery 错误缺少上下文：%v", err)
	}
}

func TestOAuthJWKSErrorKeepsCause(t *testing.T) {
	withOAuthTransportError(t)
	primeOIDCDiscovery("http://127.0.0.1:9/jwks", "http://127.0.0.1:9/token")

	_, err := oidcFetchJWKS()
	if err == nil {
		t.Fatal("JWKS 请求失败却返回 nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("JWKS 错误链丢了底层原因：%v", err)
	}
	if !strings.Contains(err.Error(), "JWKS 拉取失败") {
		t.Fatalf("JWKS 错误缺少上下文：%v", err)
	}
}

func TestOAuthTokenEndpointErrorKeepsCause(t *testing.T) {
	withOAuthTransportError(t)
	primeOIDCDiscovery("http://127.0.0.1:9/jwks", "http://127.0.0.1:9/token")

	_, err := oauthExchangeVerify(nil, "code", "verifier")
	if err == nil {
		t.Fatal("token endpoint 请求失败却返回 nil")
	}
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("token endpoint 错误链丢了底层原因：%v", err)
	}
	if !strings.Contains(err.Error(), "token endpoint 请求失败") {
		t.Fatalf("token endpoint 错误缺少上下文：%v", err)
	}
}

// TestOAuthSignatureErrorKeepsDetail 覆盖签名校验失败这一层：
// 它不是传输错误，没有可 errors.Is 的哨兵，但包装后原始原因必须还在。
func TestOAuthSignatureErrorKeepsDetail(t *testing.T) {
	withOAuthTransportError(t)
	cfgMu.Lock()
	c := cfg.OAuth
	cfgMu.Unlock()
	primeOIDCDiscovery("http://127.0.0.1:9/jwks", "http://127.0.0.1:9/token")

	// 256 字节的 n 让 RSA 模长刚好 2048 位；签名全 0，数学上不可能匹配。
	oidcMu.Lock()
	oidcJWKS = map[string]interface{}{
		"kid1": map[string]interface{}{
			"kty": "RSA",
			"alg": "RS256",
			"n":   base64.RawURLEncoding.EncodeToString(make([]byte, 256)),
			"e":   "AQAB",
		},
	}
	oidcJWKSAt = time.Now()
	oidcMu.Unlock()

	token := strings.Join([]string{
		base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","kid":"kid1"}`)),
		base64.RawURLEncoding.EncodeToString([]byte(`{"iss":"http://127.0.0.1:9","aud":"tsg-test","exp":9999999999}`)),
		base64.RawURLEncoding.EncodeToString(make([]byte, 256)),
	}, ".")

	_, err := oauthVerifyIDToken(token, c, &oidcDiscovery{Issuer: "http://127.0.0.1:9"})
	if err == nil {
		t.Fatal("签名无效却通过了校验")
	}
	if !strings.Contains(err.Error(), "签名校验失败") || !strings.Contains(err.Error(), "RS256 签名不匹配") {
		t.Fatalf("签名错误链丢了底层原因：%v", err)
	}
}
