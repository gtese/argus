package main

import (
	"bytes"
	"testing"
)

func TestInitCARequiresOfflineRootKeyPath(t *testing.T) {
	var out bytes.Buffer
	err := runInitCA([]string{
		"--root-cert", t.TempDir() + "/root.crt",
		"--issuing-cert", t.TempDir() + "/issuing.crt",
		"--issuing-key", t.TempDir() + "/issuing.key",
	}, &out)
	if err == nil {
		t.Fatal("runInitCA accepted an omitted root key path")
	}
}

func TestInitCARejectsRootKeyUnderOnlineDirectory(t *testing.T) {
	var out bytes.Buffer
	err := runInitCA([]string{
		"--root-cert", t.TempDir() + "/root.crt",
		"--root-key", "/etc/argus/pki/root-ca.key",
		"--issuing-cert", t.TempDir() + "/issuing.crt",
		"--issuing-key", t.TempDir() + "/issuing.key",
	}, &out)
	if err == nil {
		t.Fatal("runInitCA accepted a root key under /etc/argus")
	}
}
