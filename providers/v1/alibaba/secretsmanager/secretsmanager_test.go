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

package secretsmanager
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

package secretsmanager

import (
	"context"
	"errors"
	"reflect"
	"strings"
	"testing"

	kmssdk "github.com/alibabacloud-go/kms-20160120/v3/client"

	esv1 "github.com/external-secrets/external-secrets/apis/externalsecrets/v1"
	fakesm "github.com/external-secrets/external-secrets/providers/v1/alibaba/secretsmanager/fake"
	"github.com/external-secrets/external-secrets/runtime/esutils"
)

const (
	secretName  = "test-example"
	secretValue = "value"
)

type secretsManagerTestCase struct {
	mockClient     *fakesm.MockClient
	apiInput       *kmssdk.GetSecretValueRequest
	apiOutput      *kmssdk.GetSecretValueResponseBody
	ref            *esv1.ExternalSecretDataRemoteRef
	apiErr         error
	expectError    string
	expectedSecret string
	// for testing secretmap
	expectedData map[string][]byte
}

func makeValidTestCase() *secretsManagerTestCase {
	tc := secretsManagerTestCase{
		mockClient:     &fakesm.MockClient{},
		apiInput:       makeValidAPIInput(),
		ref:            makeValidRef(),
		apiOutput:      makeValidAPIOutput(),
		apiErr:         nil,
		expectError:    "",
		expectedSecret: "",
		expectedData:   make(map[string][]byte),
	}
	tc.mockClient.WithValue(tc.apiInput, tc.apiOutput, tc.apiErr)
	return &tc
}

func makeValidRef() *esv1.ExternalSecretDataRemoteRef {
	return &esv1.ExternalSecretDataRemoteRef{
		Key: secretName,
	}
}

func makeValidAPIInput() *kmssdk.GetSecretValueRequest {
	return &kmssdk.GetSecretValueRequest{
		SecretName: esutils.Ptr(secretName),
	}
}

func makeValidAPIOutput() *kmssdk.GetSecretValueResponseBody {
	response := &kmssdk.GetSecretValueResponseBody{
		SecretName:    esutils.Ptr(secretName),
		SecretData:    esutils.Ptr(secretValue),
		VersionStages: &kmssdk.GetSecretValueResponseBodyVersionStages{},
	}
	return response
}

func makeValidTestCaseCustom(tweaks ...func(tc *secretsManagerTestCase)) *secretsManagerTestCase {
	tc := makeValidTestCase()
	for _, fn := range tweaks {
		fn(tc)
	}
	tc.mockClient.WithValue(tc.apiInput, tc.apiOutput, tc.apiErr)
	return tc
}

var setAPIErr = func(tc *secretsManagerTestCase) {
	tc.apiErr = errors.New("oh no")
	tc.expectError = "oh no"
}

var setNilMockClient = func(tc *secretsManagerTestCase) {
	tc.mockClient = nil
	tc.expectError = errUninitializedSecretsManager
}

func TestSecretsManagerGetSecret(t *testing.T) {
	secretValue := "changedvalue"

	// good case: default version is set
	// key is passed in, output is sent back
	setSecretString := func(tc *secretsManagerTestCase) {
		tc.apiOutput.SecretName = esutils.Ptr(secretName)
		tc.apiOutput.SecretData = esutils.Ptr(secretValue)
		tc.expectedSecret = secretValue
	}

	// good case: custom version set
	setCustomKey := func(tc *secretsManagerTestCase) {
		tc.apiOutput.SecretName = esutils.Ptr("test-example-other")
		tc.ref.Key = "test-example-other"
		tc.apiOutput.SecretData = esutils.Ptr(secretValue)
		tc.expectedSecret = secretValue
	}

	successCases := []*secretsManagerTestCase{
		makeValidTestCaseCustom(setSecretString),
		makeValidTestCaseCustom(setCustomKey),
		makeValidTestCaseCustom(setAPIErr),
		makeValidTestCaseCustom(setNilMockClient),
	}

	sm := SecretsManager{}
	for k, v := range successCases {
		sm.Client = v.mockClient
		out, err := sm.GetSecret(context.Background(), *v.ref)
		if !ErrorContains(err, v.expectError) {
			t.Errorf("[%d] unexpected error: %s, expected: '%s'", k, err.Error(), v.expectError)
		}
		if string(out) != v.expectedSecret {
			t.Errorf("[%d] unexpected secret: expected %s, got %s", k, v.expectedSecret, string(out))
		}
	}
}

func TestGetSecretMap(t *testing.T) {
	// good case: default version & deserialization
	setDeserialization := func(tc *secretsManagerTestCase) {
		tc.apiOutput.SecretName = esutils.Ptr("foo")
		tc.expectedData["foo"] = []byte("bar")
		tc.apiOutput.SecretData = esutils.Ptr(`{"foo":"bar"}`)
	}

	// bad case: invalid json
	setInvalidJSON := func(tc *secretsManagerTestCase) {
		tc.apiOutput.SecretData = esutils.Ptr("-----------------")
		tc.expectError = "unable to unmarshal secret"
	}

	successCases := []*secretsManagerTestCase{
		makeValidTestCaseCustom(setDeserialization),
		makeValidTestCaseCustom(setInvalidJSON),
		makeValidTestCaseCustom(setNilMockClient),
		makeValidTestCaseCustom(setAPIErr),
	}

	sm := SecretsManager{}
	for k, v := range successCases {
		sm.Client = v.mockClient
		out, err := sm.GetSecretMap(context.Background(), *v.ref)
		if !ErrorContains(err, v.expectError) {
			t.Errorf("[%d] unexpected error: %s, expected: '%s'", k, err.Error(), v.expectError)
		}
		if err == nil && !reflect.DeepEqual(out, v.expectedData) {
			t.Errorf("[%d] unexpected secret data: expected %#v, got %#v", k, v.expectedData, out)
		}
	}
}

func ErrorContains(out error, want string) bool {
	if out == nil {
		return want == ""
	}
	if want == "" {
		return false
	}
	return strings.Contains(out.Error(), want)
}
