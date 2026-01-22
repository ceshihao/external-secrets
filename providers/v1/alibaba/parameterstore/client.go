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

package parameterstore

import (
	"fmt"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	oos "github.com/alibabacloud-go/oos-20190601/v3/client"

	"github.com/external-secrets/external-secrets/runtime/esutils"
)

// oosClient wraps the Alibaba OOS SDK client.
type oosClient struct {
	client   *oos.Client
	endpoint string
}

var _ PSInterface = (*oosClient)(nil)

func newOOSClient(config *openapi.Config) (*oos.Client, error) {
	client, err := oos.NewClient(config)
	if err != nil {
		return nil, fmt.Errorf("failed to create Alibaba OOS client: %w", err)
	}

	return client, nil
}

// GetSecretParameter retrieves a secret parameter from Alibaba OOS.
func (c *oosClient) GetSecretParameter(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
	return c.client.GetSecretParameter(request)
}

// GetSecretParametersByPath retrieves secret parameters by path from Alibaba OOS.
func (c *oosClient) GetSecretParametersByPath(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error) {
	return c.client.GetSecretParametersByPath(request)
}

// Endpoint returns the endpoint URL of the OOS client.
func (c *oosClient) Endpoint() string {
	if c.endpoint != "" {
		return c.endpoint
	}
	if c.client != nil && c.client.Endpoint != nil {
		return esutils.Deref(c.client.Endpoint)
	}
	return ""
}
