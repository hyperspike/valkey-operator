package backup

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"

	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

// The environment the backup Job and the restore init container read their
// object store from.
const (
	EnvS3Endpoint = "S3_ENDPOINT"
	EnvS3Bucket   = "S3_BUCKET"
	EnvS3Region   = "S3_REGION"
	EnvS3Insecure = "S3_INSECURE"
)

// DefaultEndpoint is the object store used when none is given.
const DefaultEndpoint = "s3.amazonaws.com"

// Store is a bucket in an S3-compatible object store.
type Store struct {
	client *minio.Client
	bucket string
}

// StoreFromEnv connects to the bucket the environment names. Credentials
// come from AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY, else from the
// web identity, ECS or EC2 metadata the pod has.
func StoreFromEnv() (*Store, error) {
	bucket := os.Getenv(EnvS3Bucket)
	if bucket == "" {
		return nil, fmt.Errorf("%s is not set", EnvS3Bucket)
	}
	endpoint := os.Getenv(EnvS3Endpoint)
	if endpoint == "" {
		endpoint = DefaultEndpoint
	}
	insecure, _ := strconv.ParseBool(os.Getenv(EnvS3Insecure))
	creds := credentials.NewChainCredentials([]credentials.Provider{
		&credentials.EnvAWS{},
		&credentials.IAM{},
	})
	c, err := minio.New(endpoint, &minio.Options{
		Creds:  creds,
		Secure: !insecure,
		Region: os.Getenv(EnvS3Region),
	})
	if err != nil {
		return nil, fmt.Errorf("connecting to %s: %w", endpoint, err)
	}
	return &Store{client: c, bucket: bucket}, nil
}

// Put streams r to the object key. size is -1 when unknown.
func (s *Store) Put(ctx context.Context, key string, r io.Reader, size int64, contentType string) error {
	_, err := s.client.PutObject(ctx, s.bucket, key, r, size, minio.PutObjectOptions{
		ContentType: contentType,
		// Parts of 64MiB: an unknown size is uploaded in parts of this
		// size, up to 10000 of them, so up to 625GiB.
		PartSize: 64 << 20,
	})
	if err != nil {
		return fmt.Errorf("writing s3://%s/%s: %w", s.bucket, key, err)
	}
	return nil
}

// Get copies the object key to w and returns its size.
func (s *Store) Get(ctx context.Context, key string, w io.Writer) (int64, error) {
	obj, err := s.client.GetObject(ctx, s.bucket, key, minio.GetObjectOptions{})
	if err != nil {
		return 0, fmt.Errorf("reading s3://%s/%s: %w", s.bucket, key, err)
	}
	defer func() { _ = obj.Close() }()
	n, err := io.Copy(w, obj)
	if err != nil {
		return n, fmt.Errorf("reading s3://%s/%s: %w", s.bucket, key, err)
	}
	return n, nil
}
