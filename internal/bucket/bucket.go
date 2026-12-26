// Package bucket keeps recordings in S3 compatible storage. They arrive there
// encrypted, so the provider can read nothing.
package bucket

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/adamdekan/lockdown/internal/store"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

type Bucket struct {
	c      *minio.Client
	name   string
	prefix string
	lock   minio.RetentionMode // empty: the bucket has no object lock
}

// Open takes s3://BUCKET/PREFIX with these options in the query:
// endpoint (https://HOST:PORT, default AWS), region, and lock=compliance or
// lock=governance for a bucket with object lock. keyFile holds the access key
// id and the secret on two lines. Without it the usual AWS sources are used:
// environment, shared file, role of the machine.
func Open(ctx context.Context, raw, keyFile string) (*Bucket, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "s3" || u.Host == "" {
		return nil, errors.New("recordings go to s3://BUCKET/PREFIX")
	}
	q := u.Query()
	b := &Bucket{name: u.Host, prefix: strings.Trim(u.Path, "/")}
	if b.prefix != "" {
		b.prefix += "/"
	}
	switch l := q.Get("lock"); l {
	case "":
	case "compliance", "governance":
		b.lock = minio.RetentionMode(strings.ToUpper(l))
	default:
		return nil, fmt.Errorf("lock is compliance or governance, not %q", l)
	}
	ep := &url.URL{Scheme: "https", Host: "s3.amazonaws.com"}
	if e := q.Get("endpoint"); e != "" {
		if ep, err = url.Parse(e); err != nil || ep.Host == "" || ep.Scheme != "https" && ep.Scheme != "http" {
			return nil, fmt.Errorf("bad endpoint %q", e)
		}
	}
	cr := credentials.NewChainCredentials([]credentials.Provider{&credentials.EnvAWS{}, &credentials.FileAWSCredentials{}, &credentials.IAM{}})
	if keyFile != "" {
		f, err := os.ReadFile(keyFile)
		if err != nil {
			return nil, err
		}
		w := strings.Fields(string(f))
		if len(w) != 2 {
			return nil, fmt.Errorf("%s must hold the access key id and the secret on two lines", keyFile)
		}
		cr = credentials.NewStaticV4(w[0], w[1], "")
	}
	if b.c, err = minio.New(ep.Host, &minio.Options{Creds: cr, Secure: ep.Scheme == "https", Region: q.Get("region")}); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	ok, err := b.c.BucketExists(ctx, b.name)
	if err != nil {
		return nil, fmt.Errorf("bucket %s: %w", b.name, err)
	}
	if !ok {
		return nil, fmt.Errorf("there is no bucket %s", b.name)
	}
	if b.lock != "" {
		if on, _, _, _, err := b.c.GetObjectLockConfig(ctx, b.name); err != nil || on != "Enabled" {
			return nil, errors.Join(fmt.Errorf("bucket %s has no object lock, it can only be turned on for the bucket itself", b.name), err)
		}
	}
	return b, nil
}

func (b *Bucket) key(id string, n int64) string { return fmt.Sprintf("%s%s/%08d", b.prefix, id, n) }

func (b *Bucket) Put(ctx context.Context, id string, n int64, data []byte, keep time.Time) error {
	o := minio.PutObjectOptions{ContentType: "application/octet-stream", DisableMultipart: true}
	o.SetMatchETagExcept("*") // never over something that is there
	if b.lock != "" {
		o.SendContentMd5 = true
		if time.Until(keep) > 0 {
			o.Mode, o.RetainUntilDate = b.lock, keep.UTC()
		}
	}
	_, err := b.c.PutObject(ctx, b.name, b.key(id, n), bytes.NewReader(data), int64(len(data)), o)
	if e := minio.ToErrorResponse(err); err != nil && (e.StatusCode == http.StatusPreconditionFailed || e.StatusCode == http.StatusConflict) {
		old, err := b.Get(ctx, id, n)
		if err != nil {
			return err
		}
		if old != nil && bytes.Equal(old, data) {
			return nil
		}
		return store.ErrConflict
	}
	return err
}

func (b *Bucket) Get(ctx context.Context, id string, n int64) ([]byte, error) {
	o, err := b.c.GetObject(ctx, b.name, b.key(id, n), minio.GetObjectOptions{})
	if err != nil {
		return nil, err
	}
	defer o.Close()
	d, err := io.ReadAll(io.LimitReader(o, 64<<20))
	if minio.ToErrorResponse(err).Code == minio.NoSuchKey {
		return nil, nil
	}
	return d, err
}

// Delete removes every version. A plain delete in a bucket with versions would
// only hide the data.
func (b *Bucket) Delete(ctx context.Context, id string) error {
	for _, versions := range []bool{true, false} {
		for o := range b.c.ListObjectsIter(ctx, b.name, minio.ListObjectsOptions{Prefix: b.prefix + id + "/", Recursive: true, WithVersions: versions}) {
			if o.Err != nil {
				if versions && minio.ToErrorResponse(o.Err).StatusCode == http.StatusNotImplemented {
					break // storage without versions
				}
				return o.Err
			}
			if err := b.c.RemoveObject(ctx, b.name, o.Key, minio.RemoveObjectOptions{VersionID: o.VersionID}); err != nil {
				return fmt.Errorf("delete %s: %w", o.Key, err)
			}
		}
	}
	return nil
}
