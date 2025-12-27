package authorization

import (
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"os"
	"testing"

	"github.com/stretchr/testify/assert"
	"google.golang.org/grpc/credentials"
)

func Test_CertClaimMapper(t *testing.T) {

	assert := assert.New(t)

	rolesJson, err := os.ReadFile("testdata/roles.json")
	assert.NoError(err)

	mapper, err := NewCertClaimMapperFromJson(rolesJson, nil)
	assert.NoError(err)

	// missing tls
	_, err = mapper.GetClaims(&AuthInfo{})
	assert.Error(err)

	// missing certificate
	_, err = mapper.GetClaims(&AuthInfo{
		TLSConnection: &credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{},
			},
		},
	})
	assert.Error(err)

	// unknown cert name
	claims, err := mapper.GetClaims(&AuthInfo{
		TLSConnection: &credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{
					{
						Subject: pkix.Name{
							CommonName: "bogus",
						},
					},
				},
			},
		},
	})
	assert.NoError(err)
	assert.Equal(claims.System, RoleUndefined)
	assert.Empty(claims.Namespaces)

	// global_admin
	claims, err = mapper.GetClaims(&AuthInfo{
		TLSConnection: &credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{
					{
						Subject: pkix.Name{
							CommonName: "global_admin",
						},
					},
				},
			},
		},
	})
	assert.NoError(err)
	assert.Equal(claims.System, RoleAdmin)
	assert.Empty(claims.Namespaces)

	// antiqueoverlord_dev_galen_worker
	claims, err = mapper.GetClaims(&AuthInfo{
		TLSConnection: &credentials.TLSInfo{
			State: tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{
					{
						Subject: pkix.Name{
							CommonName: "antiqueoverlord_dev_galen_worker",
						},
					},
				},
			},
		},
	})
	assert.NoError(err)
	assert.Equal(claims.System, RoleUndefined)
	assert.Len(claims.Namespaces, 1)
	assert.Equal(claims.Namespaces["antiqueoverlord-dev-galen"], RoleWorker)
}
