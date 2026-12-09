package pgauth

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
)

// isolateAWSEnv points the AWS SDK at static environment credentials and
// empty shared config files, and sends every AWS API call to endpoint.
func isolateAWSEnv(t *testing.T, endpoint string) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("AWS_CONFIG_FILE", filepath.Join(dir, "config"))
	t.Setenv("AWS_SHARED_CREDENTIALS_FILE", filepath.Join(dir, "credentials"))
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIDBASE")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "base-secret")
	t.Setenv("AWS_SESSION_TOKEN", "")
	t.Setenv("AWS_PROFILE", "")
	t.Setenv("AWS_EC2_METADATA_DISABLED", "true")
	t.Setenv("AWS_ENDPOINT_URL", endpoint)
	for _, k := range []string{
		"AWS_IGNORE_CONFIGURED_ENDPOINT_URLS", "AWS_ENDPOINT_URL_STS", "AWS_ENDPOINT_URL_REDSHIFT",
		"AWS_ROLE_ARN", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
		"AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_REGION", "AWS_DEFAULT_REGION",
	} {
		t.Setenv(k, "")
	}
}

const assumeRoleResponse = `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
<AssumeRoleResult><Credentials><AccessKeyId>ASIAROLE</AccessKeyId><SecretAccessKey>role-secret</SecretAccessKey>
<SessionToken>role-token</SessionToken><Expiration>2099-01-01T00:00:00Z</Expiration></Credentials>
<AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/r/s</Arn><AssumedRoleId>AROA:s</AssumedRoleId></AssumedRoleUser>
</AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>`

// stsServer answers AssumeRole and records the form of each request.
func stsServer(t *testing.T) (*httptest.Server, func() []url.Values) {
	t.Helper()
	var mu sync.Mutex
	var forms []url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ := url.ParseQuery(string(body))
		mu.Lock()
		forms = append(forms, form)
		mu.Unlock()
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(assumeRoleResponse))
	}))
	t.Cleanup(srv.Close)
	return srv, func() []url.Values {
		mu.Lock()
		defer mu.Unlock()
		return append([]url.Values{}, forms...)
	}
}

// Both loaders build an assume-role provider from the configured role,
// session name, duration and external ID, and keep the configured region.
func TestLoadAWSConfigFromEnv_AssumeRole(t *testing.T) {
	loaders := map[string]func(context.Context, rdsAWSConfigKey) (aws.Config, error){
		"rds":      loadRDSAWSConfigFromEnv,
		"redshift": loadRedshiftAWSConfigFromEnv,
	}
	for name, load := range loaders {
		t.Run(name, func(t *testing.T) {
			srv, forms := stsServer(t)
			isolateAWSEnv(t, srv.URL)
			key := rdsAWSConfigKey{
				region:      "eu-west-1",
				roleARN:     "arn:aws:iam::123456789012:role/reader",
				externalID:  "ext-42",
				sessionName: "pgproxy-test",
				duration:    1800,
			}
			awsCfg, err := load(context.Background(), key)
			if err != nil {
				t.Fatal(err)
			}
			if awsCfg.Region != "eu-west-1" {
				t.Errorf("region = %q", awsCfg.Region)
			}
			if !aws.IsCredentialsProvider(awsCfg.Credentials, (*stscreds.AssumeRoleProvider)(nil)) {
				t.Fatalf("credentials are not an assume-role provider: %T", awsCfg.Credentials)
			}
			creds, err := awsCfg.Credentials.Retrieve(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			if creds.AccessKeyID != "ASIAROLE" {
				t.Errorf("credentials = %q, want the assumed role's", creds.AccessKeyID)
			}
			got := forms()
			if len(got) != 1 {
				t.Fatalf("STS calls = %d, want 1", len(got))
			}
			f := got[0]
			if f.Get("Action") != "AssumeRole" || f.Get("RoleArn") != key.roleARN || f.Get("RoleSessionName") != "pgproxy-test" ||
				f.Get("DurationSeconds") != "1800" || f.Get("ExternalId") != "ext-42" {
				t.Errorf("AssumeRole request = %v", f)
			}
		})
	}
}

func TestLoadAWSConfigFromEnv_NoRoleAndLoadError(t *testing.T) {
	for name, load := range map[string]func(context.Context, rdsAWSConfigKey) (aws.Config, error){
		"rds":      loadRDSAWSConfigFromEnv,
		"redshift": loadRedshiftAWSConfigFromEnv,
	} {
		t.Run(name, func(t *testing.T) {
			isolateAWSEnv(t, "http://127.0.0.1:1")
			awsCfg, err := load(context.Background(), rdsAWSConfigKey{region: "us-east-2"})
			if err != nil {
				t.Fatal(err)
			}
			creds, err := awsCfg.Credentials.Retrieve(context.Background())
			if err != nil || creds.AccessKeyID != "AKIDBASE" {
				t.Errorf("base credentials = %q, %v", creds.AccessKeyID, err)
			}

			t.Setenv("AWS_PROFILE", "missing-profile")
			if _, err := load(context.Background(), rdsAWSConfigKey{region: "us-east-2"}); err == nil || !strings.Contains(err.Error(), "failed to load AWS config") {
				t.Errorf("err = %v", err)
			}
		})
	}
}

// The RDS token replaces the password and forces verified TLS.
func TestApplyIAMAuthToConnectionString_Success(t *testing.T) {
	fakeAWSLoader(t, false)
	out, err := ApplyIAMAuthToConnectionString(context.Background(), iamTestConfig(),
		"postgres://someone:oldpw@db.example:5432/app?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	u, err := url.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	if u.User.Username() != "iam_user" || pw == "oldpw" || !strings.Contains(pw, "X-Amz-Signature") || !strings.HasPrefix(pw, "db.example:5432?Action=connect&DBUser=iam_user&") {
		t.Errorf("user=%q password=%q", u.User.Username(), pw)
	}
	if u.Query().Get("sslmode") != "verify-full" {
		t.Errorf("sslmode = %q, want verify-full", u.Query().Get("sslmode"))
	}
}

func TestIAMConnConfig_UnparseableConfig(t *testing.T) {
	if _, _, err := iamConnConfig("postgres://u@db.example:5432/app?sslrootcert=/nonexistent/ca.pem"); err == nil || !strings.Contains(err.Error(), "failed to parse connection string") {
		t.Errorf("err = %v", err)
	}
}

func TestOpenDB_IAM(t *testing.T) {
	cfg := iamTestConfig()
	if _, err := OpenDB(context.Background(), cfg, "host=db.example user=u"); err == nil {
		t.Error("keyword/value connection string accepted under IAM")
	}
	db, err := OpenDB(context.Background(), cfg, "postgres://u@db.example:5432/app")
	if err != nil {
		t.Fatal(err)
	}
	_ = db.Close()
}

// The temporary Redshift credentials replace the URL's credentials, and TLS
// is verified unless REDSHIFT_SSLMODE says otherwise.
func TestApplyRedshiftIAMAuthToConnectionString_Success(t *testing.T) {
	var form url.Values
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		form, _ = url.ParseQuery(string(body))
		w.Header().Set("Content-Type", "text/xml")
		_, _ = w.Write([]byte(`<GetClusterCredentialsResponse xmlns="http://redshift.amazonaws.com/doc/2012-12-01/">
<GetClusterCredentialsResult><DbUser>IAM:dbuser</DbUser><DbPassword>temp:pw/with?chars</DbPassword>
<Expiration>2099-01-01T00:00:00Z</Expiration></GetClusterCredentialsResult>
<ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></GetClusterCredentialsResponse>`))
	}))
	defer srv.Close()

	fakeRedshiftAWSLoader(t, false)
	origLoad := loadRedshiftAWSConfig
	loadRedshiftAWSConfig = func(ctx context.Context, key rdsAWSConfigKey) (aws.Config, error) {
		cfg, err := origLoad(ctx, key)
		cfg.BaseEndpoint = aws.String(srv.URL)
		cfg.Credentials = aws.NewCredentialsCache(credentials.NewStaticCredentialsProvider("AKID", "SECRET", ""))
		return cfg, err
	}

	cfg := redshiftTestConfig()
	cfg.RedshiftDBName = "analytics"
	out, err := ApplyRedshiftIAMAuthToConnectionString(context.Background(), cfg,
		"postgres://old:oldpw@cluster.example:5439/analytics?sslmode=require")
	if err != nil {
		t.Fatal(err)
	}
	if form.Get("Action") != "GetClusterCredentials" || form.Get("ClusterIdentifier") != "my-cluster" ||
		form.Get("DbUser") != "dbuser" || form.Get("DbName") != "analytics" || form.Get("AutoCreate") != "false" {
		t.Errorf("request = %v", form)
	}
	u, err := url.Parse(out)
	if err != nil {
		t.Fatal(err)
	}
	pw, _ := u.User.Password()
	if u.User.Username() != "IAM:dbuser" || pw != "temp:pw/with?chars" {
		t.Errorf("user=%q password=%q", u.User.Username(), pw)
	}
	if u.Query().Get("sslmode") != "verify-full" {
		t.Errorf("sslmode = %q", u.Query().Get("sslmode"))
	}

	cfg.RedshiftSSLMode = "verify-ca"
	out, err = ApplyRedshiftIAMAuthToConnectionString(context.Background(), cfg, "postgres://cluster.example:5439/analytics")
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := url.Parse(out); u.Query().Get("sslmode") != "verify-ca" {
		t.Errorf("override not applied: %s", out)
	}

	if _, err := ApplyRedshiftIAMAuthToConnectionString(context.Background(), cfg, "postgres:///analytics"); err == nil {
		t.Error("URL without a host accepted")
	}
}
