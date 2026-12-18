package query

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	sdkaws "github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"

	"github.com/contember/sonda/api"
	"github.com/contember/sonda/internal/apierr"
	"github.com/contember/sonda/internal/authz"
	"github.com/contember/sonda/internal/config"
	"github.com/contember/sonda/internal/connector/aws"
	"github.com/contember/sonda/internal/identities"
)

// fakeRegistry answers the ECR JSON protocol: repository "shop" holds three images,
// "shop-worker" one image with a completed basic scan.
func fakeRegistry(t *testing.T) *httptest.Server {
	t.Helper()
	digest := func(i int) string { return fmt.Sprintf("sha256:%064d", i) }
	images := map[string][]map[string]any{
		"shop": {
			{"repositoryName": "shop", "registryId": "123456789012", "imageDigest": digest(1), "imageTags": []string{"v1"}, "imagePushedAt": 1763600000},
			{"repositoryName": "shop", "registryId": "123456789012", "imageDigest": digest(3), "imageTags": []string{"v3"}, "imagePushedAt": 1763800000},
			{"repositoryName": "shop", "registryId": "123456789012", "imageDigest": digest(2), "imagePushedAt": 1763700000},
		},
		"shop-worker": {
			{"repositoryName": "shop-worker", "registryId": "123456789012", "imageDigest": digest(9), "imagePushedAt": 1763900000},
		},
	}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			RepositoryName string `json:"repositoryName"`
			ImageIds       []struct {
				ImageDigest string `json:"imageDigest"`
			} `json:"imageIds"`
			ImageID struct {
				ImageDigest string `json:"imageDigest"`
			} `json:"imageId"`
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &in); err != nil {
			t.Errorf("request body: %v", err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		notFound := func(kind string) {
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprintf(w, `{"__type":"%s","message":"not found"}`, kind)
		}
		repo := images[in.RepositoryName]
		switch target := r.Header.Get("X-Amz-Target"); {
		case strings.HasSuffix(target, ".DescribeImages") && len(in.ImageIds) > 0:
			for _, image := range repo {
				if image["imageDigest"] == in.ImageIds[0].ImageDigest {
					json.NewEncoder(w).Encode(map[string]any{"imageDetails": []any{image}})
					return
				}
			}
			notFound("ImageNotFoundException")
		case strings.HasSuffix(target, ".DescribeImages"):
			json.NewEncoder(w).Encode(map[string]any{"imageDetails": repo})
		case strings.HasSuffix(target, ".BatchGetImage"):
			manifest := `{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
			  "annotations": {"org.nodejs.version": "v22.12.0", "build.args": "token=hunter2", "org.example.api-token": "abc123", "org.example.pat": "ghp_abc", "bad": "\u001b[2J"}}`
			json.NewEncoder(w).Encode(map[string]any{"images": []any{map[string]any{
				"repositoryName": in.RepositoryName,
				"imageId":        map[string]any{"imageDigest": in.ImageIds[0].ImageDigest},
				"imageManifest":  manifest,
			}}})
		case strings.HasSuffix(target, ".DescribeImageScanFindings"):
			if in.RepositoryName != "shop-worker" {
				notFound("ScanNotFoundException")
				return
			}
			json.NewEncoder(w).Encode(map[string]any{
				"repositoryName":  in.RepositoryName,
				"imageId":         map[string]any{"imageDigest": in.ImageID.ImageDigest},
				"imageScanStatus": map[string]any{"status": "COMPLETE"},
				"imageScanFindings": map[string]any{"findingSeverityCounts": map[string]int{"HIGH": 1, "CRITICAL": 1}, "findings": []any{
					map[string]any{"name": "CVE-2", "severity": "HIGH", "attributes": []any{map[string]string{"key": "package_name", "value": "busybox"}}},
					map[string]any{"name": "CVE-1", "severity": "CRITICAL", "attributes": []any{map[string]string{"key": "package_name", "value": "openssl"}}},
				}},
			})
		default:
			t.Errorf("unexpected call %s", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
}

func registryService(t *testing.T) (*Service, *authz.Identity) {
	t.Helper()
	return registryServiceFor(t, fakeRegistry(t))
}

func registryServiceFor(t *testing.T, server *httptest.Server) (*Service, *authz.Identity) {
	t.Helper()
	t.Cleanup(server.Close)
	cfg, err := config.Parse([]byte(`
redact: ['^ghp_\w+']
sources:
  aws: { type: aws, region: eu-central-1 }
projects:
  shop:
    services:
      web:
        environments:
          production:
            images: { source: aws, repositories: [shop, shop-worker] }
`), func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatal(err)
	}
	sdk := sdkaws.Config{
		Region:           "eu-central-1",
		Credentials:      credentials.NewStaticCredentialsProvider("AKIDTEST", "secret", ""),
		BaseEndpoint:     sdkaws.String(server.URL),
		RetryMaxAttempts: 1,
	}
	connectors := Connectors{AWS: map[string]*aws.Client{"aws": aws.New(cfg.Sources["aws"], sdk)}}
	s, err := New(cfg, authz.New(cfg, nil), connectors, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s, &authz.Identity{Name: "agent", Grants: []identities.Grant{
		{Project: "shop", Environment: "production", Capability: api.CapabilityImages},
	}}
}

func TestImagesNewestFirstThroughECR(t *testing.T) {
	s, identity := registryService(t)
	resp, err := s.Images(context.Background(), identity, "web", api.ImagesRequest{Repository: "shop", Limit: 2})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 2 || resp.Data[0].Tags[0] != "v3" || resp.Data[1].Digest != fmt.Sprintf("sha256:%064d", 2) || !resp.Meta.Truncated {
		t.Errorf("images = %+v, truncated = %v", resp.Data, resp.Meta.Truncated)
	}
	if resp.Data[0].PushedAt == nil || resp.Data[0].PushedAt.Unix() != 1763800000 {
		t.Errorf("pushedAt = %v", resp.Data[0].PushedAt)
	}
	if len(resp.Meta.Sources) != 1 || !strings.Contains(resp.Meta.Sources[0].URL, "/ecr/repositories/private/123456789012/shop?region=eu-central-1") {
		t.Errorf("sources = %+v", resp.Meta.Sources)
	}
}

func TestImagesByDigestAcrossRepositories(t *testing.T) {
	s, identity := registryService(t)
	running := fmt.Sprintf("sha256:%064d", 9)
	resp, err := s.Images(context.Background(), identity, "web", api.ImagesRequest{Digests: []string{running, running}})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Data) != 1 || resp.Data[0].Repository != "shop-worker" || resp.Meta.Truncated {
		t.Fatalf("images = %+v", resp.Data)
	}
	if scan := resp.Data[0].Scan; scan == nil || scan.Status != "COMPLETE" || scan.Counts["CRITICAL"] != 1 {
		t.Errorf("scan = %+v", scan)
	}
}

func TestImageDetailThroughECR(t *testing.T) {
	s, identity := registryService(t)
	resp, err := s.Image(context.Background(), identity, "web", fmt.Sprintf("sha256:%064d", 9), api.ImagesRequest{Limit: 1})
	if err != nil {
		t.Fatal(err)
	}
	if got := resp.Data.Findings; len(got) != 1 || got[0].ID != "CVE-1" || got[0].Package != "openssl" || !resp.Meta.Truncated {
		t.Errorf("findings = %+v, truncated = %v", got, resp.Meta.Truncated)
	}

	resp, err = s.Image(context.Background(), identity, "web", fmt.Sprintf("sha256:%064d", 1), api.ImagesRequest{})
	if err != nil || resp.Data.Scan != nil || len(resp.Data.Findings) != 0 {
		t.Errorf("never scanned: %+v, err = %v", resp.Data, err)
	}
	resp, err = s.Image(context.Background(), identity, "web", fmt.Sprintf("sha256:%064d", 9), api.ImagesRequest{})
	if scan := resp.Data.Scan; err != nil || scan == nil || scan.Status != "COMPLETE" || scan.Counts["HIGH"] != 1 {
		t.Errorf("scanned: scan = %+v, err = %v", scan, err)
	}
	// Annotations come from the image manifest, values redacted, and are marked untrusted.
	// A key that names a secret redacts its value, as does an anchored pattern of the
	// configuration; an entry left out marks the response truncated.
	want := map[string]string{"org.nodejs.version": "v22.12.0", "build.args": "token=[REDACTED]", "org.example.api-token": "[REDACTED]", "org.example.pat": "[REDACTED]"}
	if !maps.Equal(resp.Data.Annotations, want) || !slices.Contains(resp.Meta.Untrusted, "data.annotations") || !resp.Meta.Truncated {
		t.Errorf("annotations = %v, untrusted = %v, truncated = %v", resp.Data.Annotations, resp.Meta.Untrusted, resp.Meta.Truncated)
	}

	_, err = s.Image(context.Background(), identity, "web", fmt.Sprintf("sha256:%064d", 7), api.ImagesRequest{})
	if apiErr, ok := apierr.As(err); !ok || apiErr.Code != api.CodeNotFound {
		t.Errorf("unknown digest: error = %v", err)
	}
}

const (
	indexDigest       = "sha256:a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1"
	platformDigest    = "sha256:b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2"
	attestationDigest = "sha256:c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3"
	buildCacheDigest  = "sha256:d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4"
)

// recordedIndexRegistry replays responses recorded from ECR for an image buildx pushed with
// attestations: an OCI index listing one linux/arm64 image manifest, scanned on push with no
// findings, an attestation manifest, and the build cache buildx exported to the same repository.
// The index has no scan; ECR fails the scans of the attestation and the cache as unsupported.
func recordedIndexRegistry(t *testing.T) (*httptest.Server, *[]string) {
	t.Helper()
	fixture := func(name string) []byte {
		body, err := os.ReadFile(filepath.Join("testdata", "ecr-index", name))
		if err != nil {
			t.Fatal(err)
		}
		return body
	}
	var (
		mu    sync.Mutex
		calls []string
	)
	record := func(call string) {
		mu.Lock()
		defer mu.Unlock()
		calls = append(calls, call)
	}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var in struct {
			ImageIds []struct {
				ImageDigest string `json:"imageDigest"`
			} `json:"imageIds"`
			ImageID struct {
				ImageDigest string `json:"imageDigest"`
			} `json:"imageId"`
			AcceptedMediaTypes []string `json:"acceptedMediaTypes"`
		}
		body, _ := io.ReadAll(r.Body)
		if err := json.Unmarshal(body, &in); err != nil {
			t.Errorf("request body: %v", err)
		}
		target := r.Header.Get("X-Amz-Target")
		w.Header().Set("Content-Type", "application/x-amz-json-1.1")
		switch {
		case strings.HasSuffix(target, ".DescribeImages") && len(in.ImageIds) > 0:
			record("DescribeImages " + in.ImageIds[0].ImageDigest)
			var all struct {
				ImageDetails []map[string]any `json:"imageDetails"`
			}
			if err := json.Unmarshal(fixture("describe-images.json"), &all); err != nil {
				t.Fatal(err)
			}
			for _, image := range all.ImageDetails {
				if image["imageDigest"] == in.ImageIds[0].ImageDigest {
					json.NewEncoder(w).Encode(map[string]any{"imageDetails": []any{image}})
					return
				}
			}
			w.WriteHeader(http.StatusBadRequest)
			fmt.Fprint(w, `{"__type":"ImageNotFoundException","message":"not found"}`)
		case strings.HasSuffix(target, ".DescribeImages"):
			w.Write(fixture("describe-images.json"))
		case strings.HasSuffix(target, ".BatchGetImage"):
			record("BatchGetImage " + in.ImageIds[0].ImageDigest)
			if !slices.Contains(in.AcceptedMediaTypes, "application/vnd.oci.image.index.v1+json") {
				t.Errorf("accepted media types = %v", in.AcceptedMediaTypes)
			}
			if in.ImageIds[0].ImageDigest == platformDigest {
				// Not recorded: the image manifest of the platform, with an annotation buildx wrote.
				// The second annotation holds a control character and is left out.
				manifest := `{"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json", "annotations": {"org.nodejs.version": "v22.12.0", "bad": "\u001b[2J"}}`
				json.NewEncoder(w).Encode(map[string]any{"images": []any{map[string]any{
					"repositoryName": "shop",
					"imageId":        map[string]any{"imageDigest": platformDigest},
					"imageManifest":  manifest,
				}}})
				return
			}
			w.Write(fixture("batch-get-image.json"))
		case strings.HasSuffix(target, ".DescribeImageScanFindings"):
			record("DescribeImageScanFindings " + in.ImageID.ImageDigest)
			switch in.ImageID.ImageDigest {
			case platformDigest:
				w.Write(fixture("scan-findings-platform.json"))
				return
			case attestationDigest, buildCacheDigest:
				t.Errorf("scan of %s, which is not an image", in.ImageID.ImageDigest)
			}
			w.WriteHeader(http.StatusBadRequest)
			w.Write(fixture("scan-not-found.json"))
		default:
			t.Errorf("unexpected call %s", target)
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	return server, &calls
}

func TestImagesResolveIndexToPlatformScans(t *testing.T) {
	server, _ := recordedIndexRegistry(t)
	s, identity := registryServiceFor(t, server)
	resp, err := s.Images(context.Background(), identity, "web", api.ImagesRequest{Repository: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	byDigest := map[string]api.Image{}
	for _, image := range resp.Data {
		byDigest[image.Digest] = image
	}
	if len(byDigest) != 4 || resp.Data[0].Digest != indexDigest {
		t.Fatalf("images = %+v", resp.Data)
	}

	index := byDigest[indexDigest]
	if index.Scan != nil || len(index.Platforms) != 1 {
		t.Fatalf("index = %+v", index)
	}
	platform := index.Platforms[0]
	if platform.Digest != platformDigest || platform.Platform != "linux/arm64" {
		t.Errorf("platform = %+v", platform)
	}
	// A scan with no findings has empty counts; one never made has no scan.
	if scan := platform.Scan; scan == nil || scan.Status != "COMPLETE" || scan.Counts == nil || len(scan.Counts) != 0 || scan.CompletedAt == nil {
		t.Errorf("platform scan = %+v", scan)
	}
	if scan := byDigest[platformDigest].Scan; scan == nil || scan.Status != "COMPLETE" || scan.Counts == nil {
		t.Errorf("platform manifest listed on its own: scan = %+v", scan)
	}
	// Manifests that are not images are labelled, not shown as failed scans.
	if attestation := byDigest[attestationDigest]; attestation.Artifact != "attestation" || attestation.Scan != nil || attestation.Platforms != nil {
		t.Errorf("attestation = %+v", attestation)
	}
	if cache := byDigest[buildCacheDigest]; cache.Artifact != "build-cache" || cache.Scan != nil || !slices.Equal(cache.Tags, []string{"buildcache"}) {
		t.Errorf("build cache = %+v", cache)
	}
	if index.Artifact != "" || byDigest[platformDigest].Artifact != "" {
		t.Errorf("images labelled as artifacts: %+v", resp.Data)
	}
	wire, err := json.Marshal(resp.Data)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(wire); strings.Count(got, `"counts":{}`) != 2 || strings.Contains(got, `"counts":null`) {
		t.Errorf("JSON = %s, want counts {} for the two clean scans and no other counts", got)
	}
	if got := string(wire); !strings.Contains(got, `"artifact":"attestation"`) || !strings.Contains(got, `"artifact":"build-cache"`) {
		t.Errorf("JSON = %s, want the artifact labels", got)
	}
}

func TestImagesListedTwiceReadEachScanOnce(t *testing.T) {
	server, calls := recordedIndexRegistry(t)
	s, identity := registryServiceFor(t, server)
	scans := func() []string {
		var got []string
		for _, call := range *calls {
			if strings.HasPrefix(call, "DescribeImageScanFindings ") {
				got = append(got, call)
			}
		}
		return got
	}
	first, err := s.Images(context.Background(), identity, "web", api.ImagesRequest{Repository: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	// The platform manifest is listed on its own and under its index; one call serves both.
	if got := scans(); !slices.Equal(got, []string{"DescribeImageScanFindings " + platformDigest}) {
		t.Fatalf("first listing: scan calls = %v", got)
	}
	second, err := s.Images(context.Background(), identity, "web", api.ImagesRequest{Repository: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if got := scans(); len(got) != 1 {
		t.Errorf("second listing: scan calls = %v, want none beyond the first listing's", got)
	}
	a, err := json.Marshal(first.Data)
	if err != nil {
		t.Fatal(err)
	}
	b, err := json.Marshal(second.Data)
	if err != nil {
		t.Fatal(err)
	}
	if string(a) != string(b) {
		t.Errorf("second listing differs:\n%s\n%s", a, b)
	}
}

func TestImageDetailOfIndex(t *testing.T) {
	server, calls := recordedIndexRegistry(t)
	s, identity := registryServiceFor(t, server)
	resp, err := s.Image(context.Background(), identity, "web", indexDigest, api.ImagesRequest{Repository: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	detail := resp.Data
	if detail.Scan != nil || len(detail.Platforms) != 1 || detail.Platforms[0].Scan == nil || detail.Platforms[0].Scan.Status != "COMPLETE" {
		t.Errorf("detail = %+v", detail)
	}
	// Truncated only by the annotation of the platform manifest left out.
	if detail.Findings == nil || len(detail.Findings) != 0 || !resp.Meta.Truncated {
		t.Errorf("findings = %#v, truncated = %v", detail.Findings, resp.Meta.Truncated)
	}
	if len(detail.Annotations) != 0 || !maps.Equal(detail.Platforms[0].Annotations, map[string]string{"org.nodejs.version": "v22.12.0"}) {
		t.Errorf("annotations: index = %v, platform = %v", detail.Annotations, detail.Platforms[0].Annotations)
	}
	// The index itself is never asked for a scan, and the attestation manifest is not read.
	want := []string{
		"DescribeImages " + indexDigest, "BatchGetImage " + indexDigest, "BatchGetImage " + indexDigest,
		"DescribeImageScanFindings " + platformDigest, "BatchGetImage " + platformDigest,
	}
	if !slices.Equal(*calls, want) {
		t.Errorf("calls = %v, want %v", *calls, want)
	}
}

func TestImageDetailOfAttestation(t *testing.T) {
	server, calls := recordedIndexRegistry(t)
	s, identity := registryServiceFor(t, server)
	resp, err := s.Image(context.Background(), identity, "web", attestationDigest, api.ImagesRequest{Repository: "shop"})
	if err != nil {
		t.Fatal(err)
	}
	if detail := resp.Data; detail.Artifact != "attestation" || detail.Scan != nil || detail.Findings == nil || len(detail.Findings) != 0 {
		t.Errorf("detail = %+v", detail)
	}
	if want := []string{"DescribeImages " + attestationDigest}; !slices.Equal(*calls, want) {
		t.Errorf("calls = %v, want %v", *calls, want)
	}
}
