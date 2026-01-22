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

// Package parameterstore implements the Alibaba Cloud OOS Parameter Store backend for external-secrets
package parameterstore

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	openapi "github.com/alibabacloud-go/darabonba-openapi/v2/client"
	oos "github.com/alibabacloud-go/oos-20190601/v3/client"
	util "github.com/alibabacloud-go/tea-utils/v2/service"
	"github.com/alibabacloud-go/tea/tea"
	"github.com/avast/retry-go/v4"
	"github.com/tidwall/gjson"
	corev1 "k8s.io/api/core/v1"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	aliutil "github.com/external-secrets/external-secrets/providers/v1/alibaba/util"
	"github.com/external-secrets/external-secrets/runtime/esutils"
	"github.com/external-secrets/external-secrets/runtime/find"
)

const (
	errUninitializedParameterStore = "provider Alibaba Parameter Store is not initialized"
	errNotImplemented              = "not implemented"
	errUnexpectedFindOperator      = "unexpected find operator"
)

// https://github.com/external-secrets/external-secrets/issues/644
var _ esv1.SecretsClient = &ParameterStore{}

// ParameterStore implements the Alibaba OOS Parameter Store client for External Secrets.
type ParameterStore struct {
	Client  PSInterface
	Config  *openapi.Config
	Options *util.RuntimeOptions
}

// PSInterface defines the interface for interacting with the Alibaba OOS Parameter Store.
type PSInterface interface {
	GetSecretParameter(request *oos.GetSecretParameterRequest) (*oos.GetSecretParameterResponse, error)
	GetSecretParametersByPath(request *oos.GetSecretParametersByPathRequest) (*oos.GetSecretParametersByPathResponse, error)
	Endpoint() string
}

// New creates a new ParameterStore client.
func New(_ context.Context, config *openapi.Config, options *util.RuntimeOptions) (*ParameterStore, error) {
	client, err := newOOSClient(config)
	if err != nil {
		return nil, fmt.Errorf("cannot setup new Alibaba OOS client: %w", err)
	}

	return &ParameterStore{
		Client:  &oosClient{client: client},
		Config:  config,
		Options: options,
	}, nil
}

// PushSecret implements the SecretsClient PushSecret interface for Alibaba Cloud OOS Parameter Store.
func (ps *ParameterStore) PushSecret(_ context.Context, _ *corev1.Secret, _ esv1.PushSecretData) error {
	return errors.New(errNotImplemented)
}

// DeleteSecret implements the SecretsClient DeleteSecret interface for Alibaba Cloud OOS Parameter Store.
func (ps *ParameterStore) DeleteSecret(_ context.Context, _ esv1.PushSecretRemoteRef) error {
	return errors.New(errNotImplemented)
}

// SecretExists implements the SecretsClient SecretExists interface for Alibaba Cloud OOS Parameter Store.
func (ps *ParameterStore) SecretExists(_ context.Context, _ esv1.PushSecretRemoteRef) (bool, error) {
	return false, errors.New(errNotImplemented)
}

// GetAllSecrets returns all secrets from the provider.
func (ps *ParameterStore) GetAllSecrets(ctx context.Context, ref esv1.ExternalSecretFind) (map[string][]byte, error) {
	if ref.Name != nil {
		return ps.findByName(ctx, ref)
	}
	return nil, errors.New(errUnexpectedFindOperator)
}

func (ps *ParameterStore) findByName(_ context.Context, ref esv1.ExternalSecretFind) (map[string][]byte, error) {
	matcher, err := find.New(*ref.Name)
	if err != nil {
		return nil, err
	}

	path := "/"
	if ref.Path != nil {
		path = *ref.Path
	}

	data := make(map[string][]byte)
	var nextToken *string

	for {
		request := &oos.GetSecretParametersByPathRequest{
			Path:           tea.String(path),
			Recursive:      tea.Bool(true),
			WithDecryption: tea.Bool(true),
			NextToken:      nextToken,
			MaxResults:     tea.Int32(10),
		}

		resp, err := ps.Client.GetSecretParametersByPath(request)
		if err != nil {
			return nil, aliutil.SanitizeErr(err)
		}

		if resp.Body != nil && resp.Body.Parameters != nil {
			for _, param := range resp.Body.Parameters {
				if param.Name == nil {
					continue
				}
				if !matcher.MatchName(*param.Name) {
					continue
				}
				if param.Value != nil {
					data[*param.Name] = []byte(*param.Value)
				}
			}
		}

		if resp.Body == nil || resp.Body.NextToken == nil || *resp.Body.NextToken == "" {
			break
		}
		nextToken = resp.Body.NextToken
	}

	return data, nil
}

// GetSecret returns a single secret from the provider.
func (ps *ParameterStore) GetSecret(_ context.Context, ref esv1.ExternalSecretDataRemoteRef) ([]byte, error) {
	if esutils.IsNil(ps.Client) {
		return nil, errors.New(errUninitializedParameterStore)
	}

	request := &oos.GetSecretParameterRequest{
		Name:           tea.String(ref.Key),
		WithDecryption: tea.Bool(true),
	}

	if ref.Version != "" {
		version, err := parseVersion(ref.Version)
		if err != nil {
			return nil, fmt.Errorf("invalid version format: %w", err)
		}
		request.ParameterVersion = tea.Int32(version)
	}

	resp, err := ps.Client.GetSecretParameter(request)
	if err != nil {
		return nil, aliutil.SanitizeErr(err)
	}

	if resp.Body == nil || resp.Body.Parameter == nil || resp.Body.Parameter.Value == nil {
		return nil, fmt.Errorf("invalid secret received. no value for key: %s", ref.Key)
	}

	value := *resp.Body.Parameter.Value

	if ref.Property == "" {
		return []byte(value), nil
	}

	val := gjson.Get(value, ref.Property)
	if !val.Exists() {
		return nil, fmt.Errorf("key %s does not exist in secret %s", ref.Property, ref.Key)
	}
	return []byte(val.String()), nil
}

func parseVersion(version string) (int32, error) {
	var v int32
	_, err := fmt.Sscanf(version, "%d", &v)
	if err != nil {
		return 0, err
	}
	return v, nil
}

// GetSecretMap returns multiple k/v pairs from the provider.
func (ps *ParameterStore) GetSecretMap(ctx context.Context, ref esv1.ExternalSecretDataRemoteRef) (map[string][]byte, error) {
	data, err := ps.GetSecret(ctx, ref)
	if err != nil {
		return nil, err
	}
	kv := make(map[string]string)
	err = json.Unmarshal(data, &kv)
	if err != nil {
		return nil, fmt.Errorf("unable to unmarshal secret %s: %w", ref.Key, err)
	}
	secretData := make(map[string][]byte)
	for k, v := range kv {
		secretData[k] = []byte(v)
	}
	return secretData, nil
}

// Capabilities return the provider supported capabilities (ReadOnly, WriteOnly, ReadWrite).
func (ps *ParameterStore) Capabilities() esv1.SecretStoreCapabilities {
	return esv1.SecretStoreReadOnly
}

// Close cleans up resources when the provider is done being used.
func (ps *ParameterStore) Close(_ context.Context) error {
	return nil
}

// Validate checks if the provider is properly configured and ready to use.
func (ps *ParameterStore) Validate() (esv1.ValidationResult, error) {
	err := retry.Do(
		func() error {
			if _, err := ps.Config.Credential.GetCredential(); err != nil {
				return err
			}

			return nil
		},
		retry.Attempts(5),
	)
	if err != nil {
		return esv1.ValidationResultError, aliutil.SanitizeErr(err)
	}

	return esv1.ValidationResultReady, nil
}
