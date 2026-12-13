// Copyright 2026 Malicious Packages Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/ossf/malicious-packages/internal/config"
)

const (
	activeReport    = `{"schema_version": "1.5.0", "id": "MAL-2026-1", "affected": [{"package": {"ecosystem": "npm", "name": "example"}, "versions": ["1.0.0"]}]}`
	withdrawnReport = `{"schema_version": "1.5.0", "id": "MAL-2026-1", "withdrawn": "2026-01-02T03:04:05Z", "affected": [{"package": {"ecosystem": "npm", "name": "example"}, "versions": ["1.0.0"]}]}`
)

func writeReport(t *testing.T, basePath, content string) string {
	t.Helper()
	dir := filepath.Join(basePath, "npm", "example")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatalf("MkdirAll() = %v; want no error", err)
	}
	path := filepath.Join(dir, "MAL-2026-1.json")
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatalf("WriteFile() = %v; want no error", err)
	}
	return path
}

func TestValidateReport_Withdrawn(t *testing.T) {
	tests := []struct {
		name    string
		content string
		rule    withdrawnRule
		wantErr bool
	}{
		{"active report, forbidden", activeReport, withdrawnForbidden, false},
		{"withdrawn report, forbidden", withdrawnReport, withdrawnForbidden, true},
		{"active report, required", activeReport, withdrawnRequired, true},
		{"withdrawn report, required", withdrawnReport, withdrawnRequired, false},
		{"active report, any", activeReport, withdrawnAny, false},
		{"withdrawn report, any", withdrawnReport, withdrawnAny, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			basePath := t.TempDir()
			path := writeReport(t, basePath, test.content)

			err := validateReport(path, basePath, "MAL", test.rule)
			if test.wantErr && err == nil {
				t.Error("validateReport() = nil; want an error")
			}
			if !test.wantErr && err != nil {
				t.Errorf("validateReport() = %v; want no error", err)
			}
		})
	}
}

func TestValidateRepo_Withdrawn(t *testing.T) {
	tests := []struct {
		name    string
		dir     string
		content string
		wantErr bool
	}{
		{"active report in malicious", "malicious", activeReport, false},
		{"withdrawn report in malicious", "malicious", withdrawnReport, true},
		{"active report in withdrawn", "withdrawn", activeReport, true},
		{"withdrawn report in withdrawn", "withdrawn", withdrawnReport, false},
		{"active report in unmergable", "unmergable", activeReport, false},
		{"withdrawn report in unmergable", "unmergable", withdrawnReport, false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			root := t.TempDir()
			c := &config.Config{
				IDPrefix:          "MAL",
				MaliciousPath:     filepath.Join(root, "malicious"),
				FalsePositivePath: filepath.Join(root, "withdrawn"),
				UnmergablePath:    filepath.Join(root, "unmergable"),
			}
			writeReport(t, filepath.Join(root, test.dir), test.content)

			err := validateRepo(c)
			if test.wantErr && err == nil {
				t.Error("validateRepo() = nil; want an error")
			}
			if !test.wantErr && err != nil {
				t.Errorf("validateRepo() = %v; want no error", err)
			}
		})
	}
}
