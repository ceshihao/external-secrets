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

// Package fake provides mock implementations for Alibaba OOS Parameter Store provider testing.
package fake

import (
	oos "github.com/alibabacloud-go/oos-20190601/v3/client"
)

// MockClient implements a mock client for Alibaba OOS Parameter Store service.
type MockClient struct {
	GetSecretParameterFn        func(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error)
	GetSecretParametersByPathFn func(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error)
}

// GetSecretParameter retrieves a secret parameter using the mock function.
func (mc *MockClient) GetSecretParameter(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
	return mc.GetSecretParameterFn(request)
}

// GetSecretParametersByPath retrieves secret parameters by path using the mock function.
func (mc *MockClient) GetSecretParametersByPath(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error) {
	return mc.GetSecretParametersByPathFn(request)
}

// Endpoint returns the endpoint URL of the mock client.
func (mc *MockClient) Endpoint() string {
	return "mock-endpoint"
}

// WithGetSecretParameter sets the mock function for GetSecretParameter.
func (mc *MockClient) WithGetSecretParameter(fn func(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error)) *MockClient {
	mc.GetSecretParameterFn = fn
	return mc
}

// WithGetSecretParametersByPath sets the mock function for GetSecretParametersByPath.
func (mc *MockClient) WithGetSecretParametersByPath(fn func(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error)) *MockClient {
	mc.GetSecretParametersByPathFn = fn
	return mc
}
