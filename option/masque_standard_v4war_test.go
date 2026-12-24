package option_test

import (
	stdtls "crypto/tls"
	"crypto/x509"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func TestV4WarMASQUEStandard(t *testing.T) {
	keys := newWARPKeys(t)
	for _, withKey := range []bool{false, true} {
		content := `{"profile":"standard","server":"a.example","tls":{"server_name":"s.example"},"tunnel_idle_timeout":"30s"`
		if withKey {
			content += `,"private_key":"` + keys.privateKey + `","public_key":"` + keys.publicKey + `"`
		}
		original := decodeMASQUEClient(t, content+`}`)
		expanded, _, err := original.ExpandLXProfile()
		require.NoError(t, err)
		require.NotNil(t, expanded)
		require.Equal(t, "standard", original.Profile)
		require.Empty(t, expanded.Profile)
		require.False(t, expanded.WARP)
		require.Equal(t, "connect-ip", expanded.Protocol)
		require.EqualValues(t, 3, expanded.Version)
		require.True(t, expanded.DisableVersionFallback)
		require.Empty(t, expanded.Headers)
		require.True(t, expanded.TLS.Enabled)
		require.False(t, expanded.TLS.Insecure)
		require.Equal(t, "s.example", expanded.TLS.ServerName)
		require.Empty(t, expanded.TLS.CertificatePublicKeySHA256)
		require.NotNil(t, expanded.TunnelIdleTimeout)
		require.Equal(t, 30*time.Second, time.Duration(*expanded.TunnelIdleTimeout))
		if !withKey {
			require.Empty(t, expanded.TLS.ClientCertificate)
			require.Empty(t, expanded.TLS.ClientKey)
			continue
		}
		pair, err := stdtls.X509KeyPair([]byte(strings.Join(expanded.TLS.ClientCertificate, "\n")), []byte(strings.Join(expanded.TLS.ClientKey, "\n")))
		require.NoError(t, err)
		leaf, err := x509.ParseCertificate(pair.Certificate[0])
		require.NoError(t, err)
		require.True(t, keys.private.PublicKey.Equal(leaf.PublicKey))
		require.NoError(t, leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature))
		require.Equal(t, 24*time.Hour, leaf.NotAfter.Sub(leaf.NotBefore))
	}
}

func TestV4WarMASQUEStandardRejects(t *testing.T) {
	keys := newWARPKeys(t)
	for _, tc := range []struct{ extra, want string }{
		{`,"private_key":"!!!!"`, "parse private_key"},
		{`,"public_key":"!!!!"`, "parse public_key"},
		{`,"version":2`, "HTTP/3"},
		{`,"handshake_detour":"other"`, "handshake_detour"},
		{`,"private_key":"` + keys.privateKey + `","tls":{"client_key":["x"]}`, "conflicts"},
	} {
		expanded, _, err := decodeMASQUEClient(t, `{"profile":"standard","server":"a.example"`+tc.extra+`}`).ExpandLXProfile()
		require.ErrorContains(t, err, tc.want)
		require.Nil(t, expanded)
	}
}
