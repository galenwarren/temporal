package authorization

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"go.temporal.io/server/common/config"
	"go.temporal.io/server/common/log"
)

type CertClaimMapper struct {
	claimsBySubject map[string]*Claims
}

func (m *CertClaimMapper) GetClaims(authInfo *AuthInfo) (*Claims, error) {

	// ensure we have client cert
	if authInfo.TLSConnection == nil || len(authInfo.TLSConnection.State.PeerCertificates) == 0 {
		return nil, errors.New("client certificate is required")
	}

	// get the subject
	subject := authInfo.TLSConnection.State.PeerCertificates[0].Subject.CommonName
	claims, ok := m.claimsBySubject[subject]
	if !ok {
		// didn't find the subject, return a claims object
		// with no roles defined
		claims = &Claims{Subject: subject}
	}

	return claims, nil
}

// Factory function to inject into the server
func NewCertClaimMapperFromJson(rolesJson []byte, logger log.Logger) (*CertClaimMapper, error) {

	// read/parse the roles file
	var rolesMap map[string]map[string]string
	err := json.Unmarshal(rolesJson, &rolesMap)
	if err != nil {
		return nil, fmt.Errorf("failed to parse roles json: %w", err)
	}

	// create a map of claims by user
	claimsBySubject := make(map[string]*Claims)
	for subject, roles := range rolesMap {

		// init the claims for this subject
		claims := &Claims{Subject: subject}
		claims.Namespaces = make(map[string]Role)
		claimsBySubject[subject] = claims

		// process roles
		for namespace, roleName := range roles {
			// determine the role
			var role Role
			switch roleName {
			case "admin":
				role = RoleAdmin
			case "worker":
				role = RoleWorker
			case "reader":
				role = RoleReader
			case "writer":
				role = RoleWriter
			default:
				return nil, fmt.Errorf("unsupported role %s", roleName)
			}

			// store the role
			if namespace == "system" {
				claims.System = role
			} else {
				claims.Namespaces[namespace] = role
			}
		}
	}

	// log startup if we have a logger
	if logger != nil {
		logger.Info(fmt.Sprintf("created CertClaimMapper with roles: %s", string(rolesJson)))
	}

	// return the mapper
	return &CertClaimMapper{claimsBySubject}, nil
}

func NewCertClaimMapper(config *config.Authorization, logger log.Logger) (*CertClaimMapper, error) {

	rolesFilename := os.Getenv("WSC_TEMPORAL_ROLES")
	if rolesFilename == "" {
		return nil, errors.New("WSC_TEMPORAL_ROLES must be set to location of roles file")
	}

	rolesJson, err := os.ReadFile(rolesFilename)
	if err != nil {
		return nil, fmt.Errorf("failed to read roles file at %s: %w", rolesFilename, err)
	}

	return NewCertClaimMapperFromJson(rolesJson, logger)
}
