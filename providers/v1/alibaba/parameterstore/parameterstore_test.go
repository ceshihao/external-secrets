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
	"context"
	"errors"
	"testing"

	oos "github.com/alibabacloud-go/oos-20190601/v3/client"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/stretchr/testify/assert"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	"github.com/external-secrets/external-secrets/providers/v1/alibaba/parameterstore/fake"
)

func TestGetSecret(t *testing.T) {
	testCases := []struct {
		name        string
		ref         esv1.ExternalSecretDataRemoteRef
		mockFn      func(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error)
		expectError string
		expectValue string
	}{
		{
			name: "get secret successfully",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test-secret",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return &oos.GetSecretParameterResponse{
					Body: &oos.GetSecretParameterResponseBody{
						Parameter: &oos.GetSecretParameterResponseBodyParameter{
							Name:  tea.String("test-secret"),
							Value: tea.String("secret-value"),
						},
					},
				}, nil
			},
			expectValue: "secret-value",
		},
		{
			name: "get secret with property",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:      "test-secret",
				Property: "username",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return &oos.GetSecretParameterResponse{
					Body: &oos.GetSecretParameterResponseBody{
						Parameter: &oos.GetSecretParameterResponseBodyParameter{
							Name:  tea.String("test-secret"),
							Value: tea.String(`{"username":"admin","password":"secret"}`),
						},
					},
				}, nil
			},
			expectValue: "admin",
		},
		{
			name: "get secret with version",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:     "test-secret",
				Version: "2",
			},
			mockFn: func(req *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				if req.ParameterVersion != nil && *req.ParameterVersion == 2 {
					return &oos.GetSecretParameterResponse{
						Body: &oos.GetSecretParameterResponseBody{
							Parameter: &oos.GetSecretParameterResponseBodyParameter{
								Name:  tea.String("test-secret"),
								Value: tea.String("version-2-value"),
							},
						},
					}, nil
				}
				return nil, errors.New("version not found")
			},
			expectValue: "version-2-value",
		},
		{
			name: "property not found",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key:      "test-secret",
				Property: "nonexistent",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return &oos.GetSecretParameterResponse{
					Body: &oos.GetSecretParameterResponseBody{
						Parameter: &oos.GetSecretParameterResponseBodyParameter{
							Name:  tea.String("test-secret"),
							Value: tea.String(`{"username":"admin"}`),
						},
					},
				}, nil
			},
			expectError: "key nonexistent does not exist in secret test-secret",
		},
		{
			name: "api error",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test-secret",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return nil, errors.New("api error")
			},
			expectError: "api error",
		},
		{
			name: "nil client error",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test-secret",
			},
			mockFn:      nil,
			expectError: errUninitializedParameterStore,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			ps := &ParameterStore{}

			if tc.mockFn != nil {
				mockClient := &fake.MockClient{}
				mockClient.WithGetSecretParameter(tc.mockFn)
				ps.Client = mockClient
			}

			value, err := ps.GetSecret(context.Background(), tc.ref)

			if tc.expectError != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.expectError)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectValue, string(value))
			}
		})
	}
}

func TestGetSecretMap(t *testing.T) {
	testCases := []struct {
		name        string
		ref         esv1.ExternalSecretDataRemoteRef
		mockFn      func(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error)
		expectError string
		expectMap   map[string][]byte
	}{
		{
			name: "get secret map successfully",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test-secret",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return &oos.GetSecretParameterResponse{
					Body: &oos.GetSecretParameterResponseBody{
						Parameter: &oos.GetSecretParameterResponseBodyParameter{
							Name:  tea.String("test-secret"),
							Value: tea.String(`{"username":"admin","password":"secret"}`),
						},
					},
				}, nil
			},
			expectMap: map[string][]byte{
				"username": []byte("admin"),
				"password": []byte("secret"),
			},
		},
		{
			name: "invalid json",
			ref: esv1.ExternalSecretDataRemoteRef{
				Key: "test-secret",
			},
			mockFn: func(_ *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error) {
				return &oos.GetSecretParameterResponse{
					Body: &oos.GetSecretParameterResponseBody{
						Parameter: &oos.GetSecretParameterResponseBodyParameter{
							Name:  tea.String("test-secret"),
							Value: tea.String("not-json"),
						},
					},
				}, nil
			},
			expectError: "unable to unmarshal secret",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockClient := &fake.MockClient{}
			mockClient.WithGetSecretParameter(tc.mockFn)

			ps := &ParameterStore{
				Client: mockClient,
			}

			result, err := ps.GetSecretMap(context.Background(), tc.ref)

			if tc.expectError != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.expectError)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectMap, result)
			}
		})
	}
}

func TestGetAllSecrets(t *testing.T) {
	testCases := []struct {
		name        string
		ref         esv1.ExternalSecretFind
		mockFn      func(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error)
		expectError string
		expectMap   map[string][]byte
	}{
		{
			name: "find by name pattern",
			ref: esv1.ExternalSecretFind{
				Name: &esv1.FindName{RegExp: "test-.*"},
				Path: tea.String("/secrets/"),
			},
			mockFn: func(_ *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error) {
				return &oos.GetSecretParametersByPathResponse{
					Body: &oos.GetSecretParametersByPathResponseBody{
						Parameters: []*oos.GetSecretParametersByPathResponseBodyParameters{
							{
								Name:  tea.String("test-secret-1"),
								Value: tea.String("value1"),
							},
							{
								Name:  tea.String("test-secret-2"),
								Value: tea.String("value2"),
							},
							{
								Name:  tea.String("other-secret"),
								Value: tea.String("other"),
							},
						},
					},
				}, nil
			},
			expectMap: map[string][]byte{
				"test-secret-1": []byte("value1"),
				"test-secret-2": []byte("value2"),
			},
		},
		{
			name: "no name pattern returns error",
			ref: esv1.ExternalSecretFind{
				Path: tea.String("/secrets/"),
			},
			expectError: errUnexpectedFindOperator,
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			mockClient := &fake.MockClient{}
			if tc.mockFn != nil {
				mockClient.WithGetSecretParametersByPath(tc.mockFn)
			}

			ps := &ParameterStore{
				Client: mockClient,
			}

			result, err := ps.GetAllSecrets(context.Background(), tc.ref)

			if tc.expectError != "" {
				assert.Error(t, err)
				assert.Contains(t, err.Error(), tc.expectError)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expectMap, result)
			}
		})
	}
}

func TestCapabilities(t *testing.T) {
	ps := &ParameterStore{}
	assert.Equal(t, esv1.SecretStoreReadOnly, ps.Capabilities())
}

func TestClose(t *testing.T) {
	ps := &ParameterStore{}
	err := ps.Close(context.Background())
	assert.NoError(t, err)
}

func TestPushSecret(t *testing.T) {
	ps := &ParameterStore{}
	err := ps.PushSecret(context.Background(), nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), errNotImplemented)
}

func TestDeleteSecret(t *testing.T) {
	ps := &ParameterStore{}
	err := ps.DeleteSecret(context.Background(), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), errNotImplemented)
}

func TestSecretExists(t *testing.T) {
	ps := &ParameterStore{}
	exists, err := ps.SecretExists(context.Background(), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), errNotImplemented)
	assert.False(t, exists)
}
