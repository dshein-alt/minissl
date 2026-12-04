package ca

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// newTestCA builds a throwaway installation, in the ca package itself: these
// tests check the guard of a read, which is a property of the code, not of the
// API in front of it.
func newTestCA(t *testing.T) *CA {
	t.Helper()
	c, err := Init(t.TempDir(), InitOptions{PublicURL: "http://localhost:19080", Token: "test-token"})
	if err != nil {
		t.Fatalf("Init: %v", err)
	}
	return c
}

// ReadLeafMaterial reads what it is asked for and nothing else. That is the
// property the MCP endpoint's key guard rests on, so it is checked here, at the
// layer that owns the files.
func TestReadLeafMaterialSelects(t *testing.T) {
	c := newTestCA(t)
	if _, err := c.Issue(IssueRequest{ID: "sel.local", SANs: []string{"dns:sel.local"}}); err != nil {
		t.Fatal(err)
	}

	rec, mat, err := c.ReadLeafMaterial("sel.local", LeafMaterialOptions{Cert: true})
	if err != nil {
		t.Fatalf("cert-only read: %v", err)
	}
	if rec.ID != "sel.local" || rec.Serial == "" {
		t.Errorf("record = %+v", rec)
	}
	if len(mat.CertPEM) == 0 {
		t.Error("the selected certificate is missing")
	}
	if mat.KeyPEM != nil || mat.ChainPEM != nil {
		t.Error("an unselected file was read")
	}

	// Metadata only: no PEM at all, and no file needed to get it.
	rec, mat, err = c.ReadLeafMaterial("sel.local", LeafMaterialOptions{})
	if err != nil {
		t.Fatalf("metadata read: %v", err)
	}
	if rec.Status != StatusActive || mat.CertPEM != nil || mat.KeyPEM != nil || mat.ChainPEM != nil {
		t.Errorf("metadata-only read returned %+v / %+v", rec, mat)
	}

	// All three, in one view.
	_, mat, err = c.ReadLeafMaterial("sel.local", LeafMaterialOptions{Cert: true, Key: true, Chain: true})
	if err != nil {
		t.Fatalf("full read: %v", err)
	}
	if len(mat.CertPEM) == 0 || len(mat.KeyPEM) == 0 || len(mat.ChainPEM) == 0 {
		t.Error("a selected file is missing")
	}

	if _, _, err := c.ReadLeafMaterial("nope", LeafMaterialOptions{}); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown id: %v, want ErrNotFound", err)
	}
	for _, bad := range []string{"", "..", "UPPER", "a/b", "../escape"} {
		if _, _, err := c.ReadLeafMaterial(bad, LeafMaterialOptions{}); err == nil {
			t.Errorf("id %q was accepted", bad)
		}
	}
}

// A client directory that has lost its key is still readable: the public
// certificate, the chain, and the record itself. Refusing a read of the
// metadata because a private key file is gone would turn a missing file into a
// missing certificate.
func TestReadLeafMaterialMissingFile(t *testing.T) {
	c := newTestCA(t)
	if _, err := c.Issue(IssueRequest{ID: "lost.local", SANs: []string{"dns:lost.local"}}); err != nil {
		t.Fatal(err)
	}
	dir := c.ClientDir("lost.local")
	if err := os.Remove(filepath.Join(dir, FileKey)); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(dir, FileChain)); err != nil {
		t.Fatal(err)
	}

	rec, mat, err := c.ReadLeafMaterial("lost.local", LeafMaterialOptions{Cert: true})
	if err != nil {
		t.Fatalf("the public read failed with the key gone: %v", err)
	}
	if rec.ID != "lost.local" || len(mat.CertPEM) == 0 {
		t.Errorf("read = %+v", rec)
	}
	if _, _, err := c.ReadLeafMaterial("lost.local", LeafMaterialOptions{}); err != nil {
		t.Errorf("the metadata read failed with the key gone: %v", err)
	}
	if _, _, err := c.ReadLeafMaterial("lost.local", LeafMaterialOptions{Key: true}); !errors.Is(err, ErrNotFound) {
		t.Errorf("reading the missing key: %v, want ErrNotFound", err)
	}
}

// The CA's own leaf key is refused, and refused before a file is opened: the
// state directory here has no server key at all, so a guard that ran after the
// read would report a missing file, and a client would learn that the file is
// the reason.
func TestReadLeafMaterialRefusesTheServerKey(t *testing.T) {
	c := newTestCA(t)
	if _, _, err := c.EnsureServerCert(30 * 24 * time.Hour); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(filepath.Join(c.ClientDir(IDServer), FileKey)); err != nil {
		t.Fatal(err)
	}

	_, _, err := c.ReadLeafMaterial(IDServer, LeafMaterialOptions{Key: true})
	if !errors.Is(err, ErrServerKeyForbidden) {
		t.Fatalf("server key read: %v, want ErrServerKeyForbidden", err)
	}
	// The public material of the same leaf is served: the refusal is about the key.
	rec, mat, err := c.ReadLeafMaterial(IDServer, LeafMaterialOptions{Cert: true, Chain: true})
	if err != nil {
		t.Fatalf("server certificate read: %v", err)
	}
	if rec.Kind != KindServer || len(mat.CertPEM) == 0 || len(mat.ChainPEM) == 0 {
		t.Errorf("read = %+v", rec)
	}
	// A record that is not the server's, filed under a name that is not the
	// server's, keeps its key: the guard is the kind, not a string.
	if _, err := c.Issue(IssueRequest{ID: "client.local", SANs: []string{"dns:client.local"}}); err != nil {
		t.Fatal(err)
	}
	if _, mat, err := c.ReadLeafMaterial("client.local", LeafMaterialOptions{Key: true}); err != nil || len(mat.KeyPEM) == 0 {
		t.Errorf("client key read: %v", err)
	}
}
