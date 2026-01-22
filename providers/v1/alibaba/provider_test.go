/*
Copyright © 2025 ESO Maintainer Team

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    https://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

package alibaba

import (
	"testing"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	esmeta "github.com/external-secrets/external-secrets/apis/meta/v1"
)

func TestValidateAccessKeyStore(t *testing.T) {
	provider := Provider{}

	store := &esv1.SecretStore{
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Alibaba: &esv1.AlibabaProvider{
					RegionID: "region-1",
					Auth: esv1.AlibabaAuth{
						SecretRef: &esv1.AlibabaAuthSecretRef{
							AccessKeyID: esmeta.SecretKeySelector{
								Name: "accessKeyID",
								Key:  "key-1",
							},
							AccessKeySecret: esmeta.SecretKeySelector{
								Name: "accessKeySecret",
								Key:  "key-1",
							},
						},
					},
				},
			},
		},
	}

	_, err := provider.ValidateStore(store)
	if err != nil {
		t.Error(err.Error())
	}
}

func TestValidateRRSAStore(t *testing.T) {
	provider := Provider{}

	store := &esv1.SecretStore{
		Spec: esv1.SecretStoreSpec{
			Provider: &esv1.SecretStoreProvider{
				Alibaba: &esv1.AlibabaProvider{
					RegionID: "region-1",
					Auth: esv1.AlibabaAuth{
						RRSAAuth: &esv1.AlibabaRRSAAuth{
							OIDCProviderARN:   "acs:ram::1234:oidc-provider/ack-rrsa-ce123456",
							OIDCTokenFilePath: "/var/run/secrets/tokens/oidc-token",
							RoleARN:           "acs:ram::1234:role/test-role",
							SessionName:       "secrets",
						},
					},
				},
			},
		},
	}

	_, err := provider.ValidateStore(store)
	if err != nil {
		t.Error(err.Error())
	}
}
