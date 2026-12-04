package impl_test

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/DevLabFoundry/configmanager-plugin-awssecretsmanager/impl"
	"github.com/DevLabFoundry/configmanager/v3/config"
	"github.com/aws/aws-sdk-go-v2/service/secretsmanager"
	"github.com/hashicorp/go-hclog"
)

const (
	TestPhrase            string = "got: %v want: %v\n"
	TestPhraseWithContext string = "%s\n got: %v\n\n want: %v\n"
)

type mockSecretsApi func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error)

func (m mockSecretsApi) GetSecretValue(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
	return m(ctx, params, optFns...)
}

func awsSecretsMgrGetChecker(t *testing.T, params *secretsmanager.GetSecretValueInput) {
	t.Helper()

	if strings.Contains(*params.SecretId, "#") {
		t.Errorf("incorrectly stripped token separator")
	}

	if strings.Contains(*params.SecretId, string(config.SecretMgrPrefix)) {
		t.Errorf("incorrectly stripped prefix")
	}
}

func Test_GetSecretMgr(t *testing.T) {
	var (
		tsuccessSecret = "dsgkbdsf"
	)
	tests := map[string]struct {
		token      func() string
		metadata   func() []byte
		expect     string
		mockClient func(t *testing.T) mockSecretsApi
	}{
		"successVal": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte { return []byte{} },
			tsuccessSecret, func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					if params.VersionStage != nil {
						t.Errorf("expect version stage to be nil")
					}
					if params.VersionId != nil {
						t.Errorf("expect versionId to be nil")
					}
					return &secretsmanager.GetSecretValueOutput{
						SecretString: &tsuccessSecret,
					}, nil
				})
			},
		},
		"success with version label": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte {
				b, _ := json.Marshal(&impl.SecretsMgrConfig{Version: "AWSCURRENT"})
				return b
			},
			tsuccessSecret, func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					if *params.VersionStage != "AWSCURRENT" {
						t.Errorf("expected version AWSCURRENT, got %s", *params.VersionStage)
					}

					if params.VersionId != nil {
						t.Errorf("expect versionId to be nil")
					}
					return &secretsmanager.GetSecretValueOutput{
						SecretString: &tsuccessSecret,
					}, nil
				})
			},
		},
		"error with version label misspelled should use VersionID": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte {
				b, _ := json.Marshal(&impl.SecretsMgrConfig{Version: "AWSCURRENTO"})
				return b
			},
			"unable to retrieve secret", func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					if params.VersionStage != nil {
						t.Errorf("expect version stage to be nil")
					}

					if *params.VersionId != "AWSCURRENTO" {
						t.Errorf("expect versionId to be nil")
					}
					return nil, fmt.Errorf("unable to retrieve secret")
				})
			},
		},
		"success with versionId": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte {
				b, _ := json.Marshal(&impl.SecretsMgrConfig{Version: "123-abc"})
				return b
			},
			tsuccessSecret, func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					if params.VersionStage != nil {
						t.Errorf("expected version to be nil, got %s", *params.VersionStage)
					}

					if *params.VersionId != "123-abc" {
						t.Errorf("expected versionId to be '123-abc', got %s", *params.VersionId)

					}
					return &secretsmanager.GetSecretValueOutput{
						SecretString: &tsuccessSecret,
					}, nil
				})
			},
		},
		"success with binary": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte { return []byte{} },
			tsuccessSecret, func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					if params.VersionStage != nil {
						t.Errorf("expect version stage to be nil")
					}
					if params.VersionId != nil {
						t.Errorf("expect versionId to be nil")
					}

					// fmt.Errorf("unable to retrieve secret")
					return &secretsmanager.GetSecretValueOutput{
						SecretBinary: []byte(tsuccessSecret),
					}, nil
				})
			},
		},
		"errored": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte { return []byte{} },
			"unable to retrieve secret", func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					return nil, fmt.Errorf("unable to retrieve secret")
				})
			},
		},
		"nil to empty": {
			func() string {
				tkn, _ := config.NewParsedToken(config.SecretMgrPrefix, *config.NewConfig())
				tkn.WithSanitizedToken("/token/1")
				tkn.WithKeyPath("")
				tkn.WithMetadata("")
				return tkn.StoreToken()
			},
			func() []byte { return []byte{} },
			"", func(t *testing.T) mockSecretsApi {
				return mockSecretsApi(func(ctx context.Context, params *secretsmanager.GetSecretValueInput, optFns ...func(*secretsmanager.Options)) (*secretsmanager.GetSecretValueOutput, error) {
					awsSecretsMgrGetChecker(t, params)
					return &secretsmanager.GetSecretValueOutput{
						SecretString: nil,
					}, nil
				})
			},
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			i, err := impl.NewSecretsMgr(context.TODO(), hclog.NewNullLogger())
			if err != nil {
				t.Errorf(TestPhrase, err.Error(), nil)
			}
			i.WithSvc(tt.mockClient(t))

			got, err := i.Value(tt.token(), tt.metadata())
			if err != nil {
				if err.Error() != tt.expect {
					t.Errorf(TestPhrase, err.Error(), tt.expect)
				}
				return
			}
			if got != tt.expect {
				t.Errorf(TestPhrase, got, tt.expect)
			}
		})
	}
}
