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
	"slices"
	"testing"
)

func TestEarliestReport(t *testing.T) {
	tests := []struct {
		name  string
		paths []string
		want  string
	}{
		{
			name:  "no paths",
			paths: nil,
			want:  "",
		},
		{
			name:  "single report",
			paths: []string{"npm/a/MAL-2024-1.json"},
			want:  "npm/a/MAL-2024-1.json",
		},
		{
			name:  "earlier year with a larger number",
			paths: []string{"npm/a/MAL-2023-500.json", "npm/a/MAL-2024-1.json"},
			want:  "npm/a/MAL-2023-500.json",
		},
		{
			name:  "same year compares numbers, not strings",
			paths: []string{"npm/a/MAL-2026-10890.json", "npm/a/MAL-2026-6299.json"},
			want:  "npm/a/MAL-2026-6299.json",
		},
		{
			name:  "more than two reports",
			paths: []string{"npm/a/MAL-2024-7.json", "npm/a/MAL-2023-500.json", "npm/a/MAL-2025-1.json"},
			want:  "npm/a/MAL-2023-500.json",
		},
		{
			name:  "reports without a valid ID are ignored",
			paths: []string{"npm/a/MAL-0000-example.json", "npm/a/MAL-2022-x.json", "npm/a/MAL-2024-1.json"},
			want:  "npm/a/MAL-2024-1.json",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if got := earliestReport("MAL", test.paths); got != test.want {
				t.Errorf("earliestReport() = %q; want %q", got, test.want)
			}

			// The result must not depend on the order of the paths.
			reversed := slices.Clone(test.paths)
			slices.Reverse(reversed)
			if got := earliestReport("MAL", reversed); got != test.want {
				t.Errorf("earliestReport() with reversed paths = %q; want %q", got, test.want)
			}
		})
	}
}
