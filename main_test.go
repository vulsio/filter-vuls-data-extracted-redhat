package main

import (
	"os"
	"path/filepath"
	"runtime/debug"
	"testing"

	utiltest "github.com/MaineK00n/vuls-data-update/pkg/extract/util/test"
)

func Test_run(t *testing.T) {
	type args struct {
		extractedDir               string
		affectedRepositoryListPath string
		build                      string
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
				build:                      "filter-vuls-data-extracted-redhat v0.0.0-20261204030211-2ab0f071dafb",
			},
			golden: "./testdata/golden/vex",
		},
		{
			name: "csaf",
			args: args{
				extractedDir:               "./testdata/fixtures/csaf",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
				build:                      "filter-vuls-data-extracted-redhat v0.0.0-20261204030211-2ab0f071dafb",
			},
			golden: "./testdata/golden/csaf",
		},
		{
			name: "unknown member in datasource.json",
			args: args{
				extractedDir:               "./testdata/fixtures/unknown-member",
				affectedRepositoryListPath: "./testdata/fixtures/affected_repository_list.json",
				build:                      "filter-vuls-data-extracted-redhat v0.0.0-20261204030211-2ab0f071dafb",
			},
			wantErr: true,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			// Fixture file names are URL-escaped like golden's (e.g. RHSA-2026%3A7002.json).
			extractedDir, err := utiltest.QueryUnescapeFileTree(t.TempDir(), tt.args.extractedDir)
			if err != nil {
				t.Fatalf("query unescape file tree %s. err: %v", tt.args.extractedDir, err)
			}

			// The output holds a file an earlier run left. A run that succeeds
			// sweeps it, which the comparison with golden shows, and one that is
			// refused leaves it as it was.
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, "earlier.json"), []byte("{}"), 0o644); err != nil {
				t.Fatalf("write %s. err: %v", filepath.Join(dir, "earlier.json"), err)
			}

			err = filter(extractedDir, tt.args.affectedRepositoryListPath, dir, tt.args.build)
			switch {
			case err != nil && !tt.wantErr:
				t.Error("unexpected error:", err)
			case err == nil && tt.wantErr:
				t.Error("expected error has not occurred")
			case err != nil && tt.wantErr:
				bs, err := os.ReadFile(filepath.Join(dir, "earlier.json"))
				if err != nil || string(bs) != "{}" {
					t.Errorf("earlier output not left as it was: %q, %v", bs, err)
				}
			default:
				if err := utiltest.Diff(tt.golden, dir); err != nil {
					t.Error("unexpected error:", err)
				}
			}
		})
	}
}

func Test_formatBuild(t *testing.T) {
	type args struct {
		info *debug.BuildInfo
		ok   bool
	}
	tests := []struct {
		name string
		args args
		want string
	}{
		{
			name: "no build info",
			args: args{
				ok: false,
			},
			want: "filter-vuls-data-extracted-redhat (unknown)",
		},
		{
			name: "no version recorded",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat (devel)",
		},
		{
			name: "built without a checkout",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat", Version: "(devel)"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat (devel)",
		},
		{
			name: "built in a checkout",
			args: args{
				info: &debug.BuildInfo{Main: debug.Module{Path: "filter-vuls-data-extracted-redhat", Version: "v0.0.0-20261204030211-2ab0f071dafb"}},
				ok:   true,
			},
			want: "filter-vuls-data-extracted-redhat v0.0.0-20261204030211-2ab0f071dafb",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := formatBuild(tt.args.info, tt.args.ok); got != tt.want {
				t.Errorf("formatBuild() = %q, want %q", got, tt.want)
			}
		})
	}
}
