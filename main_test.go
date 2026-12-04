package main

import (
	"testing"

	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func Test_run(t *testing.T) {
	type args struct {
		extractedDir               string
		affectedRepositoryListPath string
	}
	tests := []struct {
		name    string
		args    args
		golden  string
		wantErr bool
	}{
		{
			name: "vex",
			args: args{
				extractedDir:               "./testdata/fixtures/vex",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
			},
			golden: "./testdata/golden/vex",
		},
		{
			name: "csaf",
			args: args{
				extractedDir:               "./testdata/fixtures/csaf",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
			},
			golden: "./testdata/golden/csaf",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Fixture file names are URL-escaped like golden's (e.g. RHSA-2026%3A7002.json).
			extractedDir, err := utiltest.QueryUnescapeFileTree(t.TempDir(), tt.args.extractedDir)
			if err != nil {
				t.Fatalf("query unescape file tree %s. err: %v", tt.args.extractedDir, err)
			}

			dir := t.TempDir()
			err = filter(extractedDir, tt.args.affectedRepositoryListPath, dir)
			switch {
			case err != nil && !tt.wantErr:
				t.Error("unexpected error:", err)
			case err == nil && tt.wantErr:
				t.Error("expected error has not occurred")
			case err != nil && tt.wantErr:
				return
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}
